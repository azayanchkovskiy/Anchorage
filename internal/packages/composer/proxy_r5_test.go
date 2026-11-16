package composer

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"anchorage/internal/packages/pkgutil/pkgtest"
	"anchorage/internal/store"
)

// R5-1: a hosted name is canonical — upstream versions are never merged or fetched.
func TestProxyHostedNameIsCanonical(t *testing.T) {
	e := newProxyEnv(t)
	hosted := makeZip(t, "", `{"name":"acme/lib","description":"Hosted"}`, nil)
	e.Expect(e.Do("PUT", "/repository/composer/proj/upload?version=1.0", pkgtest.Developer, bytes.NewReader(hosted)), 201, "hosted upload")

	r := e.Do("GET", "/repository/composer/proj/p2/acme/lib.json", pkgtest.Guest, nil)
	e.Expect(r, 200, "p2")
	vs := versionsByVer(t, r, "acme/lib")
	if len(vs) != 1 || vs["1.0"]["description"] != "Hosted" {
		t.Fatalf("want only hosted 1.0, got %s", r)
	}
	e.Expect(e.Do("GET", "/repository/composer/proj/p2/acme/lib~dev.json", pkgtest.Guest, nil), 200, "p2 dev")
	e.Expect(e.Do("GET", "/repository/composer/proj/proxy-dist/acme/lib/2.0.0.zip", pkgtest.Guest, nil), 404, "upstream-only version")
	e.Expect(e.Do("GET", "/repository/composer/proj/proxy-dist/acme/lib/dev-main.zip", pkgtest.Guest, nil), 404, "upstream-only dev version")
	e.Expect(e.Do("GET", "/repository/composer/proj/proxy-dist/acme/lib/1.0.zip", pkgtest.Guest, nil), 200, "hosted version via proxy-dist")
	if h, d := e.up.metaHit.Load(), e.up.distHit.Load(); h != 0 || d != 0 {
		t.Fatalf("upstream contacted for a hosted name: %d metadata, %d dist requests", h, d)
	}

	// A version cached from the upstream earlier is hidden once the name
	// becomes hosted.
	e.Expect(e.Do("GET", "/repository/composer/pub/proxy-dist/acme/lib/2.0.0.zip", pkgtest.Anonymous, nil), 200, "cache 2.0.0 in pub")
	e.Expect(e.Do("PUT", "/repository/composer/pub/upload?version=0.1.0", pkgtest.Developer, bytes.NewReader(hosted)), 201, "hosted upload pub")
	r = e.Do("GET", "/repository/composer/pub/p2/acme/lib.json", pkgtest.Anonymous, nil)
	if vs := versionsByVer(t, r, "acme/lib"); len(vs) != 1 || vs["0.1.0"] == nil {
		t.Fatalf("pub: want only hosted 0.1.0, got %s", r)
	}
	e.Expect(e.Do("GET", "/repository/composer/pub/proxy-dist/acme/lib/2.0.0.zip", pkgtest.Anonymous, nil), 404, "cached upstream version of hosted name")
}

// R5-3: rendered responses are cached and served with validators and gzip.
func TestProxyP2ConditionalAndGzip(t *testing.T) {
	e := newProxyEnv(t)
	const p2 = "/repository/composer/proj/p2/acme/lib.json"
	// Last-Modified is the later of the upstream's and the project's last
	// change (setting the upstream, just now), and is not sent while it is
	// the current second (R6-2).
	time.Sleep(1100 * time.Millisecond)
	r := e.Do("GET", p2, pkgtest.Guest, nil)
	e.Expect(r, 200, "p2")
	etag, lm := r.Header.Get("ETag"), r.Header.Get("Last-Modified")
	lmt, _ := http.ParseTime(lm)
	upt, _ := http.ParseTime(e.up.lastMod)
	if etag == "" || lmt.Before(upt) || lmt.IsZero() || !strings.Contains(r.Header.Get("Vary"), "Accept-Encoding") {
		t.Fatalf("validators: etag %q last-modified %q vary %q", etag, lm, r.Header.Get("Vary"))
	}
	r2 := e.Do("GET", p2, pkgtest.Guest, nil, "If-None-Match", etag)
	e.Expect(r2, 304, "If-None-Match")
	if len(r2.Body) != 0 {
		t.Fatal("304 with body")
	}
	e.Expect(e.Do("GET", p2, pkgtest.Guest, nil, "If-Modified-Since", lm), 304, "If-Modified-Since")
	e.Expect(e.Do("GET", p2, pkgtest.Guest, nil, "If-None-Match", `"other"`), 200, "other etag")

	rz := e.Do("GET", p2, pkgtest.Guest, nil, "Accept-Encoding", "gzip")
	e.Expect(rz, 200, "gzip")
	if rz.Header.Get("Content-Encoding") != "gzip" {
		t.Fatalf("not gzipped: %v", rz.Header)
	}
	zr, err := gzip.NewReader(bytes.NewReader(rz.Body))
	if err != nil {
		t.Fatal(err)
	}
	plain, _ := io.ReadAll(zr)
	if !bytes.Equal(plain, r.Body) {
		t.Fatal("gzip body differs from identity body")
	}
	if rz := e.Do("GET", p2, pkgtest.Guest, nil, "Accept-Encoding", "gzip;q=0"); rz.Header.Get("Content-Encoding") != "" {
		t.Fatal("gzip;q=0 honoured")
	}

	// Caching a version changes the response (and its ETag).
	e.Expect(e.Do("GET", "/repository/composer/proj/proxy-dist/acme/lib/2.0.0.zip", pkgtest.Guest, nil), 200, "cache 2.0.0")
	r3 := e.Do("GET", p2, pkgtest.Guest, nil, "If-None-Match", etag)
	e.Expect(r3, 200, "after caching a version")
	if r3.Header.Get("ETag") == etag || !strings.Contains(r3.String(), "/repository/composer/proj/dist/acme/lib/2.0.0.zip") {
		t.Fatalf("stale render: %s", r3)
	}

	// Hosted-only repositories get validators too.
	e.Private.ComposerProxyURL = ""
	e.Store.UpdateProject(context.Background(), e.Private)
	r4 := e.Do("GET", p2, pkgtest.Guest, nil)
	e.Expect(r4, 200, "hosted only")
	e.Expect(e.Do("GET", p2, pkgtest.Guest, nil, "If-None-Match", r4.Header.Get("ETag")), 304, "hosted 304")
}

// R5-3: parallel requests share one upstream fetch and one render; the
// memory cache stays within its byte budget.
func TestProxyParallelBoundedMemory(t *testing.T) {
	e := newProxyEnv(t)
	e.up.metaDelay.Store(int64(150 * time.Millisecond))
	const n = 50
	var wg sync.WaitGroup
	bodies := make([][]byte, n)
	status := make([]int, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			req, _ := http.NewRequest("GET", e.Server.URL+"/repository/composer/pub/p2/gen/big.json", nil)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Error(err)
				return
			}
			defer resp.Body.Close()
			bodies[i], _ = io.ReadAll(resp.Body)
			status[i] = resp.StatusCode
		}(i)
	}
	wg.Wait()
	for i := range bodies {
		if status[i] != 200 || !bytes.Equal(bodies[i], bodies[0]) {
			t.Fatalf("request %d: %d", i, status[i])
		}
	}
	if vs := versionsByVer(t, &pkgtest.Response{Body: bodies[0]}, "gen/big"); len(vs) != 300 {
		t.Fatalf("versions: %d", len(vs))
	}
	if h := e.up.genHit.Load(); h != 1 {
		t.Fatalf("%d upstream metadata fetches for %d parallel requests, want 1", h, n)
	}
	size, entries := e.m.px.mem.bytes()
	if size <= 0 || size > memCacheBytes || entries != 2 {
		t.Fatalf("cache: %d bytes, %d entries", size, entries)
	}
	// The rendered response is kept compressed: far below its plain size.
	if size > int64(len(bodies[0])) {
		t.Fatalf("cache holds %d bytes for a %d-byte response (+ raw upstream)", size, len(bodies[0]))
	}

	// Many distinct packages with a small budget: the LRU evicts.
	e.up.metaDelay.Store(0)
	const budget = 256 << 10
	e.m.px.mem = newLRU(budget)
	for i := 0; i < 12; i++ {
		e.Expect(e.Do("GET", fmt.Sprintf("/repository/composer/pub/p2/gen/pkg%d.json", i), pkgtest.Anonymous, nil), 200, "gen")
		if size, _ := e.m.px.mem.bytes(); size > budget {
			t.Fatalf("cache %d bytes > budget %d", size, budget)
		}
	}
	if _, entries := e.m.px.mem.bytes(); entries >= 2*12 {
		t.Fatalf("nothing evicted (%d entries)", entries)
	}
}

func TestLRU(t *testing.T) {
	c := newLRU(100)
	c.put("a", 1, 40)
	c.put("b", 2, 40)
	c.get("a") // b is now the least recently used
	c.put("c", 3, 40)
	if _, ok := c.get("b"); ok {
		t.Fatal("b not evicted")
	}
	if _, ok := c.get("a"); !ok {
		t.Fatal("a evicted")
	}
	c.put("huge", 4, 60) // > max/2: not cached
	if _, ok := c.get("huge"); ok {
		t.Fatal("oversized entry cached")
	}
	if size, n := c.bytes(); size != 80 || n != 2 {
		t.Fatalf("size %d n %d", size, n)
	}
}

// R5-5: upstream 404s are not persisted, only remembered briefly in memory;
// PurgeProjectCache removes the persisted cache.
func TestProxyNegativeCacheAndPurge(t *testing.T) {
	e := newProxyEnv(t)
	ctx := context.Background()
	for i := 0; i < 20; i++ {
		e.Expect(e.Do("GET", fmt.Sprintf("/repository/composer/pub/p2/nope/pkg%d.json", i), pkgtest.Anonymous, nil), 404, "unknown")
	}
	if keys, _ := e.Blobs.List(ctx, "proxy/composer/"); len(keys) != 0 {
		t.Fatalf("404s persisted: %v", keys)
	}
	hits := e.up.nfHit.Load()
	e.Expect(e.Do("GET", "/repository/composer/pub/p2/nope/pkg0.json", pkgtest.Anonymous, nil), 404, "unknown again")
	if e.up.nfHit.Load() != hits {
		t.Fatal("negative cache not used")
	}
	e.advance(negCacheTTL + time.Second)
	e.Expect(e.Do("GET", "/repository/composer/pub/p2/nope/pkg0.json", pkgtest.Anonymous, nil), 404, "after TTL")
	if e.up.nfHit.Load() != hits+1 {
		t.Fatal("negative cache entry did not expire")
	}
	var n negCache
	for i := 0; i < negCacheMax+100; i++ {
		n.add(fmt.Sprint(i), time.Now())
	}
	if n.len() > negCacheMax {
		t.Fatalf("negative cache unbounded: %d", n.len())
	}

	e.Expect(e.Do("GET", "/repository/composer/proj/p2/acme/lib.json", pkgtest.Guest, nil), 200, "proj p2")
	e.Expect(e.Do("GET", "/repository/composer/pub/p2/acme/lib~dev.json", pkgtest.Guest, nil), 200, "pub p2")
	if keys, _ := e.Blobs.List(ctx, "proxy/composer/proj/"); len(keys) != 1 {
		t.Fatalf("proj cache: %v", keys)
	}
	if err := PurgeProjectCache(ctx, e.Deps, "proj"); err != nil {
		t.Fatal(err)
	}
	if keys, _ := e.Blobs.List(ctx, "proxy/composer/proj/"); len(keys) != 0 {
		t.Fatalf("not purged: %v", keys)
	}
	if keys, _ := e.Blobs.List(ctx, "proxy/composer/pub/"); len(keys) != 1 {
		t.Fatalf("other project purged: %v", keys)
	}
	if err := PurgeProjectCache(ctx, e.Deps, "nonexistent"); err != nil {
		t.Fatalf("purge of empty prefix: %v", err)
	}
	for _, bad := range []string{"", "..", "a/b", "../pub"} {
		if err := PurgeProjectCache(ctx, e.Deps, bad); err == nil {
			t.Errorf("PurgeProjectCache(%q) accepted", bad)
		}
	}
}

// fakeSyncScans implements app.ScanQueue and ScanNow.
type fakeSyncScans struct {
	st     *store.Store
	policy *pkgtest.BlockPolicy
	mu     sync.Mutex
	calls  int
	fail   error
	vuln   bool
}

func (f *fakeSyncScans) Enqueue(int64) {}

func (f *fakeSyncScans) ScanNow(ctx context.Context, id int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.fail != nil {
		return f.fail
	}
	now := time.Now().UTC()
	if err := f.st.CreateScanReport(ctx, &store.ScanReport{ArtifactID: id, Scanner: "fake", Status: store.ScanSuccess, StartedAt: &now, FinishedAt: &now}); err != nil {
		return err
	}
	if f.vuln {
		f.policy.Block(id)
	}
	return nil
}

func (f *fakeSyncScans) count() int { f.mu.Lock(); defer f.mu.Unlock(); return f.calls }

// R5-4: with prevent_vulnerable the first proxied download is scanned before it is served.
func TestProxyPreventVulnerableFirstDownload(t *testing.T) {
	e := newProxyEnv(t)
	sc := &fakeSyncScans{st: e.Store, policy: e.Policy, fail: errors.New("scan did not finish within 90s")}
	e.Deps.Scans = sc
	e.Private.PreventVulnerable = true
	e.Store.UpdateProject(context.Background(), e.Private)

	r := e.Do("GET", "/repository/composer/proj/proxy-dist/acme/lib/2.0.0.zip", pkgtest.Guest, nil)
	e.Expect(r, 503, "scan not finished")
	if r.Header.Get("Retry-After") != "30" || !strings.Contains(r.String(), "scan") {
		t.Fatalf("503 response: %v %s", r.Header, r)
	}
	if strings.Contains(r.String(), "did not finish") { // R6-4: details only in the log
		t.Fatalf("503 leaks the internal error: %s", r)
	}
	if _, err := e.Store.FindArtifact(context.Background(), e.Private.ID, store.FormatComposer, "acme/lib", "2.0.0"); err != nil {
		t.Fatalf("artifact not kept: %v", err)
	}
	// The stored copy (also via /dist/) is not served while unscanned.
	e.Expect(e.Do("GET", "/repository/composer/proj/dist/acme/lib/2.0.0.zip", pkgtest.Guest, nil), 503, "dist while unscanned")

	sc.mu.Lock()
	sc.fail, sc.vuln = nil, true
	sc.mu.Unlock()
	e.Expect(e.Do("GET", "/repository/composer/proj/proxy-dist/acme/lib/2.0.0.zip", pkgtest.Guest, nil), 412, "vulnerable after scan")
	sc.mu.Lock()
	sc.vuln = false
	sc.mu.Unlock()
	e.Expect(e.Do("GET", "/repository/composer/proj/proxy-dist/acme/lib/1.0.0.zip", pkgtest.Guest, nil), 200, "clean first download")
	calls := sc.count()
	e.Expect(e.Do("GET", "/repository/composer/proj/proxy-dist/acme/lib/1.0.0.zip", pkgtest.Guest, nil), 200, "scanned: no rescan")
	if sc.count() != calls {
		t.Fatal("rescanned an artifact that has a successful report")
	}

	// Hosted uploads and projects without the policy are not affected.
	e.Expect(e.Do("GET", "/repository/composer/pub/proxy-dist/acme/lib/2.0.0.zip", pkgtest.Anonymous, nil), 200, "no policy")
	if sc.count() != calls {
		t.Fatal("scanned without prevent_vulnerable")
	}

	// Scanning disabled: previous behaviour (served, warning logged).
	e.Deps.Config.Scanner.Enabled = false
	e.Expect(e.Do("GET", "/repository/composer/proj/proxy-dist/acme/lib/1.1.0.zip", pkgtest.Guest, nil), 200, "scanning disabled")
	if sc.count() != calls {
		t.Fatal("ScanNow called while scanning is disabled")
	}
}

// R5-6: proxied dev versions follow the upstream branch.
func TestProxyDevVersionRefresh(t *testing.T) {
	e := newProxyEnv(t)
	const dist = "/repository/composer/proj/proxy-dist/acme/lib/dev-main.zip"
	old, _ := e.up.zip("dev-main")
	r := e.Do("GET", dist, pkgtest.Guest, nil)
	e.Expect(r, 200, "dev-main")
	if !bytes.Equal(r.Body, old) {
		t.Fatal("content")
	}
	e.Expect(e.Do("GET", dist, pkgtest.Guest, nil), 200, "dev-main cached")
	if h := e.up.distHit.Load(); h != 1 {
		t.Fatalf("unchanged branch re-downloaded (%d)", h)
	}

	newZip := makeZip(t, "acme-lib-new", `{"name":"acme/lib"}`, map[string]string{"VERSION": "dev-main 2"})
	e.up.setDevMain("ref-dev-main-2", newZip, "Thu, 22 Oct 2026 10:00:00 GMT")
	e.advance(metadataTTL + time.Minute)

	r = e.Do("GET", "/repository/composer/proj/p2/acme/lib~dev.json", pkgtest.Guest, nil)
	dm := versionsByVer(t, r, "acme/lib")["dev-main"]["dist"].(map[string]any)
	if dm["reference"] != "ref-dev-main-2" || !strings.Contains(dm["url"].(string), "/proxy-dist/") {
		t.Fatalf("p2 still advertises the old commit: %v", dm)
	}
	r = e.Do("GET", dist, pkgtest.Guest, nil)
	e.Expect(r, 200, "dev-main refreshed")
	if !bytes.Equal(r.Body, newZip) || e.up.distHit.Load() != 2 {
		t.Fatalf("not refreshed (dist hits %d)", e.up.distHit.Load())
	}
	a, err := e.Store.FindArtifact(context.Background(), e.Private.ID, store.FormatComposer, "acme/lib", "dev-main")
	if err != nil {
		t.Fatal(err)
	}
	var md meta
	json.Unmarshal(a.Metadata, &md)
	if md.Reference != "ref-dev-main-2" || md.SHA1 != sha1hex(newZip) {
		t.Fatalf("metadata: %s", a.Metadata)
	}
	r = e.Do("GET", "/repository/composer/proj/p2/acme/lib~dev.json", pkgtest.Guest, nil)
	dm = versionsByVer(t, r, "acme/lib")["dev-main"]["dist"].(map[string]any)
	if dm["reference"] != "ref-dev-main-2" || !strings.Contains(dm["url"].(string), "/dist/") {
		t.Fatalf("p2 after refresh: %v", dm)
	}
	if entries := auditActions(t, e); entries["proxy_refresh:guest"] != 1 {
		t.Fatalf("audit: %v", entries)
	}

	// Stable versions stay immutable even if the upstream changes them.
	e.Expect(e.Do("GET", "/repository/composer/proj/proxy-dist/acme/lib/2.0.0.zip", pkgtest.Guest, nil), 200, "stable")
	e.advance(metadataTTL + time.Minute)
	e.Expect(e.Do("GET", "/repository/composer/proj/proxy-dist/acme/lib/2.0.0.zip", pkgtest.Guest, nil), 200, "stable again")
	if e.up.distHit.Load() != 3 {
		t.Fatalf("stable version re-downloaded (%d)", e.up.distHit.Load())
	}
}

// R5-8: big dists may take long as long as data keeps flowing.
func TestProxyDownloadIdleTimeout(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /slow", func(w http.ResponseWriter, r *http.Request) {
		for i := 0; i < 8; i++ {
			w.Write(bytes.Repeat([]byte{'x'}, 1024))
			w.(http.Flusher).Flush()
			time.Sleep(100 * time.Millisecond)
		}
	})
	mux.HandleFunc("GET /stall", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "4096")
		w.Write(bytes.Repeat([]byte{'x'}, 1024))
		w.(http.Flusher).Flush()
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	px := newProxy()
	px.allowHTTP, px.allowPrivate = true, true
	px.idleTimeout = 300 * time.Millisecond

	sp, _, err := px.download(context.Background(), srv.URL+"/slow")
	if err != nil {
		t.Fatalf("slow but steady download (800ms > idle timeout): %v", err)
	}
	if sp.Size != 8*1024 {
		t.Fatalf("size %d", sp.Size)
	}
	sp.Close()

	start := time.Now()
	_, status, err := px.download(context.Background(), srv.URL+"/stall")
	if err == nil || status != http.StatusBadGateway || !strings.Contains(err.Error(), "no data") {
		t.Fatalf("stalled download: %d %v", status, err)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("stall detected after %s", d)
	}
	if px.client.Timeout != 0 {
		t.Fatal("client-wide timeout set")
	}
}
