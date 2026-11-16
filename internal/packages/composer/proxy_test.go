package composer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"anchorage/internal/app"
	"anchorage/internal/packages/pkgutil/pkgtest"
	"anchorage/internal/store"
)

// fakeUpstream serves minified p2 metadata and zip dists like repo.packagist.org.
type fakeUpstream struct {
	t       *testing.T
	srv     *httptest.Server
	zips    map[string][]byte // version -> zip
	down    atomic.Bool
	distHit atomic.Int32
	metaHit atomic.Int32
	notMod  atomic.Int32
	delay   time.Duration
	lastMod string

	mu        sync.Mutex // guards devRef, lastMod and zips updates after start
	devRef    string     // dist.reference of dev-main
	genHit    atomic.Int32
	nfHit     atomic.Int32 // p2 requests answered 404
	metaDelay atomic.Int64 // time.Duration
}

func (f *fakeUpstream) zip(v string) ([]byte, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	z, ok := f.zips[v]
	return z, ok
}

// setDevMain makes dev-main point to a new commit.
func (f *fakeUpstream) setDevMain(ref string, z []byte, lastMod string) {
	f.mu.Lock()
	f.devRef, f.zips["dev-main"], f.lastMod = ref, z, lastMod
	f.mu.Unlock()
}

// genP2 serves gen/<name> with many versions (large metadata).
func (f *fakeUpstream) genP2(w http.ResponseWriter, r *http.Request) {
	f.genHit.Add(1)
	time.Sleep(time.Duration(f.metaDelay.Load()))
	base := strings.TrimSuffix(r.PathValue("file"), ".json")
	if strings.HasSuffix(base, "~dev") {
		http.NotFound(w, r)
		return
	}
	name := "gen/" + base
	pad := strings.Repeat("lorem ipsum ", 20)
	vs := make([]map[string]any, 0, 300)
	for i := 300; i > 0; i-- {
		v := fmt.Sprintf("1.%d.0", i)
		vs = append(vs, map[string]any{"name": name, "version": v, "version_normalized": v + ".0", "description": pad + v,
			"dist": map[string]any{"type": "zip", "url": f.srv.URL + "/dists/" + v, "reference": "r" + v}})
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"packages": map[string]any{name: vs}})
}

func newFakeUpstream(t *testing.T) *fakeUpstream {
	f := &fakeUpstream{t: t, zips: map[string][]byte{}, lastMod: "Wed, 21 Oct 2026 10:00:00 GMT", devRef: "ref-dev-main"}
	for _, v := range []string{"2.0.0", "1.1.0", "1.0.0", "0.9.0", "dev-main", "dev-feature/x"} {
		f.zips[v] = makeZip(t, "acme-lib-0123abc", `{"name":"acme/lib"}`, map[string]string{"VERSION": v})
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /p2/acme/lib.json", f.p2)
	mux.HandleFunc("GET /p2/acme/lib~dev.json", f.p2)
	mux.HandleFunc("GET /p2/gen/{file}", f.genP2)
	mux.HandleFunc("GET /p2/{vendor}/{file}", func(w http.ResponseWriter, r *http.Request) {
		if f.down.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		f.nfHit.Add(1)
		http.NotFound(w, r)
	})
	mux.HandleFunc("GET /dists/{v}", func(w http.ResponseWriter, r *http.Request) {
		if f.down.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if r.Header.Get("User-Agent") != "Anchorage" {
			t.Errorf("dist request User-Agent %q", r.Header.Get("User-Agent"))
		}
		f.distHit.Add(1)
		time.Sleep(f.delay)
		z, ok := f.zip(r.PathValue("v"))
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/zip")
		w.Write(z)
	})
	mux.HandleFunc("GET /redirect/{v}", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/dists/"+r.PathValue("v"), http.StatusFound)
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeUpstream) dist(v, shasum string) map[string]any {
	return map[string]any{"type": "zip", "url": f.srv.URL + "/dists/" + strings.ReplaceAll(v, "/", "%2F"), "reference": "ref-" + v, "shasum": shasum}
}

func (f *fakeUpstream) p2(w http.ResponseWriter, r *http.Request) {
	if f.down.Load() {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	f.metaHit.Add(1)
	if d := time.Duration(f.metaDelay.Load()); d > 0 {
		select { // upstream latency; give up when the client does
		case <-time.After(d):
		case <-r.Context().Done():
			return
		}
	}
	f.mu.Lock()
	lastMod, devRef := f.lastMod, f.devRef
	f.mu.Unlock()
	if r.Header.Get("If-Modified-Since") == lastMod {
		f.notMod.Add(1)
		w.WriteHeader(http.StatusNotModified)
		return
	}
	var versions []map[string]any
	devDist := f.dist("dev-main", "") // like Packagist: no shasum for branches
	devDist["reference"] = devRef
	if strings.HasSuffix(r.URL.Path, "~dev.json") {
		versions = []map[string]any{
			{"name": "acme/lib", "version": "dev-main", "version_normalized": "dev-main", "dist": devDist},
			{"version": "dev-feature/x", "version_normalized": "dev-feature/x", "dist": f.dist("dev-feature/x", sha1hex(f.zips["dev-feature/x"]))},
		}
	} else {
		d11 := f.dist("1.1.0", sha1hex(f.zips["1.1.0"]))
		d11["url"] = f.srv.URL + "/redirect/1.1.0"
		versions = []map[string]any{
			{"name": "acme/lib", "description": "Lib", "version": "2.0.0", "version_normalized": "2.0.0.0", "license": []string{"MIT"},
				"require": map[string]any{"php": ">=8.1", "monolog/monolog": "1.0.0"}, "time": "2026-10-01T00:00:00+00:00",
				"source": map[string]any{"type": "git", "url": "https://github.com/acme/lib.git", "reference": "ref-2.0.0"},
				"dist":   f.dist("2.0.0", sha1hex(f.zips["2.0.0"]))},
			{"version": "1.1.0", "version_normalized": "1.1.0.0", "license": "__unset", "dist": d11},
			{"version": "1.0.0", "version_normalized": "1.0.0.0", "require": map[string]any{"php": ">=7.4"}, "dist": f.dist("1.0.0", sha1hex(f.zips["1.0.0"]))},
			// Wrong checksum.
			{"version": "0.9.0", "version_normalized": "0.9.0.0", "dist": f.dist("0.9.0", strings.Repeat("0", 40))},
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Last-Modified", lastMod)
	json.NewEncoder(w).Encode(map[string]any{"minified": "composer/2.0", "packages": map[string]any{"acme/lib": versions}})
}

type proxyEnv struct {
	*pkgtest.Env
	m   *Module
	up  *fakeUpstream
	now time.Time
	mu  sync.Mutex
}

func (pe *proxyEnv) advance(d time.Duration) {
	pe.mu.Lock()
	pe.now = pe.now.Add(d)
	pe.mu.Unlock()
}

func newProxyEnv(t *testing.T) *proxyEnv {
	pe := &proxyEnv{up: newFakeUpstream(t), now: time.Date(2026, 10, 22, 12, 0, 0, 0, time.UTC)}
	pe.Env = pkgtest.New(t, func(d *app.Deps, mux *http.ServeMux) {
		pe.m = New(d)
		pe.m.px.allowHTTP, pe.m.px.allowPrivate = true, true
		pe.m.px.now = func() time.Time { pe.mu.Lock(); defer pe.mu.Unlock(); return pe.now }
		pe.m.Register(mux)
	})
	for _, p := range []*store.Project{pe.Private, pe.Public} {
		p.ComposerProxyURL = pe.up.srv.URL + "/"
		if err := pe.Store.UpdateProject(context.Background(), p); err != nil {
			t.Fatal(err)
		}
	}
	return pe
}

func versionsByVer(t *testing.T, r *pkgtest.Response, name string) map[string]map[string]any {
	t.Helper()
	var doc p2doc
	if err := json.Unmarshal(r.Body, &doc); err != nil {
		t.Fatal(err)
	}
	out := map[string]map[string]any{}
	for _, v := range doc.Packages[name] {
		out[v["version"].(string)] = v
	}
	return out
}

func TestExpandMinified(t *testing.T) {
	in := []map[string]any{
		{"name": "a/b", "version": "3.0", "license": []any{"MIT"}, "require": map[string]any{"php": ">=8"}},
		{"version": "2.0", "license": "__unset"},
		{"version": "1.0", "require": map[string]any{"php": ">=7"}, "license": []any{"BSD"}},
		{"version": "0.1"},
	}
	got := expandMinified(in)
	want := []map[string]any{
		{"name": "a/b", "version": "3.0", "license": []any{"MIT"}, "require": map[string]any{"php": ">=8"}},
		{"name": "a/b", "version": "2.0", "require": map[string]any{"php": ">=8"}},
		{"name": "a/b", "version": "1.0", "require": map[string]any{"php": ">=7"}, "license": []any{"BSD"}},
		{"name": "a/b", "version": "0.1", "require": map[string]any{"php": ">=7"}, "license": []any{"BSD"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("expand:\n got %v\nwant %v", got, want)
	}
	// Non-minified documents are used as is.
	vs, ok, err := parseP2([]byte(`{"packages":{"a/b":[{"version":"1.0"},{"version":"2.0","license":"__unset"}]}}`), "a/b")
	if err != nil || !ok || len(vs) != 2 || vs[1]["license"] != "__unset" || vs[1]["name"] != nil {
		t.Fatalf("non-minified: %v %v %v", vs, ok, err)
	}
	if _, ok, _ := parseP2([]byte(`{"packages":{}}`), "a/b"); ok {
		t.Fatal("missing package reported as found")
	}
}

func TestProxyMetadataMerge(t *testing.T) {
	e := newProxyEnv(t)
	r := e.Do("GET", "/repository/composer/proj/packages.json", pkgtest.Guest, nil)
	e.Expect(r, 200, "packages.json")
	var pj map[string]any
	json.Unmarshal(r.Body, &pj)
	if _, ok := pj["available-packages"]; ok || pj["metadata-url"] != "/repository/composer/proj/p2/%package%.json" {
		t.Fatalf("proxy packages.json: %s", r)
	}

	r = e.Do("GET", "/repository/composer/proj/p2/acme/lib.json", pkgtest.Guest, nil)
	e.Expect(r, 200, "p2")
	if strings.Contains(r.String(), "minified") || strings.Contains(r.String(), "__unset") {
		t.Fatalf("response still minified: %s", r)
	}
	vs := versionsByVer(t, r, "acme/lib")
	if len(vs) != 4 || vs["1.0.0"] == nil {
		t.Fatalf("want 4 upstream versions (2.0.0, 1.1.0, 1.0.0, 0.9.0), got %s", r)
	}
	v2 := vs["2.0.0"]
	dist := v2["dist"].(map[string]any)
	if dist["url"] != e.Server.URL+"/repository/composer/proj/proxy-dist/acme/lib/2.0.0.zip" ||
		dist["shasum"] != sha1hex(e.up.zips["2.0.0"]) || dist["reference"] != "ref-2.0.0" || dist["type"] != "zip" {
		t.Fatalf("2.0.0 dist: %v", dist)
	}
	if src, _ := v2["source"].(map[string]any); src["url"] != "https://github.com/acme/lib.git" {
		t.Fatalf("source not kept: %v", v2)
	}
	v11 := vs["1.1.0"]
	if _, ok := v11["license"]; ok {
		t.Fatalf("__unset license still present: %v", v11)
	}
	if v11["name"] != "acme/lib" || v11["description"] != "Lib" || v11["require"].(map[string]any)["monolog/monolog"] != "1.0.0" {
		t.Fatalf("1.1.0 not expanded: %v", v11)
	}

	r = e.Do("GET", "/repository/composer/proj/p2/acme/lib~dev.json", pkgtest.Guest, nil)
	e.Expect(r, 200, "p2 dev")
	dv := versionsByVer(t, r, "acme/lib")
	if len(dv) != 2 || dv["dev-feature/x"]["dist"].(map[string]any)["url"] != e.Server.URL+"/repository/composer/proj/proxy-dist/acme/lib/dev-feature%2Fx.zip" {
		t.Fatalf("dev: %s", r)
	}

	e.Expect(e.Do("GET", "/repository/composer/proj/p2/acme/unknown.json", pkgtest.Guest, nil), 404, "upstream 404")

	// Metadata is cached: further requests within the TTL do not hit the upstream.
	hits := e.up.metaHit.Load()
	e.Expect(e.Do("GET", "/repository/composer/proj/p2/acme/lib.json", pkgtest.Guest, nil), 200, "cached p2")
	if e.up.metaHit.Load() != hits {
		t.Fatal("cached metadata re-fetched within TTL")
	}

	// A project without proxy keeps hosted behaviour.
	hosted := makeZip(t, "", `{"name":"acme/lib","description":"Hosted"}`, nil)
	e.Expect(e.Do("PUT", "/repository/composer/proj/upload?version=v1.0", pkgtest.Developer, bytes.NewReader(hosted)), 201, "hosted upload")
	e.Private.ComposerProxyURL = ""
	e.Store.UpdateProject(context.Background(), e.Private)
	r = e.Do("GET", "/repository/composer/proj/p2/acme/lib.json", pkgtest.Guest, nil)
	if vs := versionsByVer(t, r, "acme/lib"); len(vs) != 1 || vs["v1.0"] == nil {
		t.Fatalf("hosted only: %s", r)
	}
	r = e.Do("GET", "/repository/composer/proj/packages.json", pkgtest.Guest, nil)
	if !strings.Contains(r.String(), `"available-packages":["acme/lib"]`) {
		t.Fatalf("hosted packages.json: %s", r)
	}
	e.Expect(e.Do("GET", "/repository/composer/proj/proxy-dist/acme/lib/2.0.0.zip", pkgtest.Guest, nil), 404, "proxy-dist w/o proxy")
}

func TestProxyDistCachesArtifact(t *testing.T) {
	e := newProxyEnv(t)
	r := e.Do("GET", "/repository/composer/proj/proxy-dist/acme/lib/2.0.0.zip", pkgtest.Guest, nil)
	e.Expect(r, 200, "first download")
	if !bytes.Equal(r.Body, e.up.zips["2.0.0"]) || r.Header.Get("Content-Type") != "application/zip" {
		t.Fatal("content mismatch")
	}
	r = e.Do("GET", "/repository/composer/proj/proxy-dist/acme/lib/2.0.0.zip", pkgtest.Anonymous, nil)
	e.Expect(r, 401, "anonymous on private project")
	e.up.down.Store(true)
	r = e.Do("GET", "/repository/composer/proj/proxy-dist/acme/lib/2.0.0.zip", pkgtest.Guest, nil)
	e.Expect(r, 200, "second download (upstream down)")
	if !bytes.Equal(r.Body, e.up.zips["2.0.0"]) || e.up.distHit.Load() != 1 {
		t.Fatalf("second download hit upstream (%d hits)", e.up.distHit.Load())
	}
	e.Expect(e.Do("GET", "/repository/composer/proj/dist/acme/lib/2.0.0.zip", pkgtest.Guest, nil), 200, "hosted dist url")
	e.up.down.Store(false)

	a, err := e.Store.FindArtifact(context.Background(), e.Private.ID, store.FormatComposer, "acme/lib", "2.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(a.PushedBy, "proxy:127.0.0.1") || a.Size != int64(len(e.up.zips["2.0.0"])) {
		t.Fatalf("artifact: %+v", a)
	}
	var md struct {
		meta
		Composer map[string]any `json:"composer"`
	}
	json.Unmarshal(a.Metadata, &md)
	if !md.Proxied || md.VersionNormalized != "2.0.0.0" || md.Reference != "ref-2.0.0" || !strings.HasSuffix(md.Upstream, "/dists/2.0.0") ||
		md.Composer["require"].(map[string]any)["monolog/monolog"] != "1.0.0" || md.Composer["name"] != "acme/lib" || md.Composer["dist"] != nil {
		t.Fatalf("metadata: %s", a.Metadata)
	}

	// p2 now lists the cached artifact once (served from storage).
	r = e.Do("GET", "/repository/composer/proj/p2/acme/lib.json", pkgtest.Guest, nil)
	vs := versionsByVer(t, r, "acme/lib")
	if len(vs) != 4 || vs["2.0.0"]["dist"].(map[string]any)["reference"] != "ref-2.0.0" || vs["2.0.0"]["time"] != "2026-10-01T00:00:00+00:00" {
		t.Fatalf("p2 after caching: %s", r)
	}

	// Redirected dist (1.1.0) and dev branch with a slash.
	e.Expect(e.Do("GET", "/repository/composer/proj/proxy-dist/acme/lib/1.1.0.zip", pkgtest.Guest, nil), 200, "redirected dist")
	r = e.Do("GET", "/repository/composer/proj/proxy-dist/acme/lib/dev-feature%2Fx.zip", pkgtest.Guest, nil)
	e.Expect(r, 200, "dev branch with slash")
	if !bytes.Equal(r.Body, e.up.zips["dev-feature/x"]) {
		t.Fatal("dev branch content")
	}
	e.Expect(e.Do("GET", "/repository/composer/proj/proxy-dist/acme/lib/dev-main.zip", pkgtest.Guest, nil), 200, "dev-main (empty shasum)")
	e.Expect(e.Do("GET", "/repository/composer/proj/proxy-dist/acme/lib/9.9.9.zip", pkgtest.Guest, nil), 404, "unknown version")

	// Policy: once a scan flags the artifact, pulls are blocked.
	e.Policy.Block(a.ID)
	e.Expect(e.Do("GET", "/repository/composer/proj/proxy-dist/acme/lib/2.0.0.zip", pkgtest.Guest, nil), 412, "policy proxy-dist")
	e.Expect(e.Do("GET", "/repository/composer/proj/dist/acme/lib/2.0.0.zip", pkgtest.Guest, nil), 412, "policy dist")

	// Audit: push by the proxy and the fetch by the caller.
	entries := auditActions(t, e)
	if entries["push:proxy:127.0.0.1"] == 0 || entries["proxy_fetch:guest"] == 0 {
		t.Fatalf("audit: %v", entries)
	}
}

func auditActions(t *testing.T, e *proxyEnv) map[string]int {
	rows, err := e.Store.DB.Query(`SELECT action, username FROM audit_log`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var a, u string
		rows.Scan(&a, &u)
		out[a+":"+u]++
	}
	return out
}

func TestProxyShaMismatch(t *testing.T) {
	e := newProxyEnv(t)
	e.Expect(e.Do("GET", "/repository/composer/proj/proxy-dist/acme/lib/0.9.0.zip", pkgtest.Guest, nil), 502, "sha1 mismatch")
	if _, err := e.Store.FindArtifact(context.Background(), e.Private.ID, store.FormatComposer, "acme/lib", "0.9.0"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("artifact stored despite mismatch: %v", err)
	}
	keys, _ := e.Blobs.List(context.Background(), "packages/")
	if len(keys) != 0 {
		t.Fatalf("blobs stored: %v", keys)
	}
}

func TestProxyStaleMetadata(t *testing.T) {
	e := newProxyEnv(t)
	e.Expect(e.Do("GET", "/repository/composer/proj/p2/acme/lib.json", pkgtest.Guest, nil), 200, "warm cache")
	if _, err := e.Blobs.Stat(context.Background(), "proxy/composer/proj/p2/acme/lib.json"); err != nil {
		t.Fatalf("metadata not persisted: %v", err)
	}

	// After the TTL the refresh is conditional (304).
	e.advance(11 * time.Minute)
	e.Expect(e.Do("GET", "/repository/composer/proj/p2/acme/lib.json", pkgtest.Guest, nil), 200, "revalidate")
	if e.up.notMod.Load() != 1 {
		t.Fatalf("304 revalidations: %d", e.up.notMod.Load())
	}

	// Upstream down + memory cache dropped: the blob copy is served.
	e.advance(11 * time.Minute)
	e.up.down.Store(true)
	e.m.px.mem.clear()
	r := e.Do("GET", "/repository/composer/proj/p2/acme/lib.json", pkgtest.Guest, nil)
	e.Expect(r, 200, "stale")
	if vs := versionsByVer(t, r, "acme/lib"); len(vs) != 4 {
		t.Fatalf("stale versions: %s", r)
	}
	// The dist of a stale-listed version cannot be fetched while down.
	e.Expect(e.Do("GET", "/repository/composer/proj/proxy-dist/acme/lib/2.0.0.zip", pkgtest.Guest, nil), 502, "dist while down")
	// Nothing cached and upstream down: 502 (or hosted only).
	e.Expect(e.Do("GET", "/repository/composer/proj/p2/acme/other.json", pkgtest.Guest, nil), 502, "no cache, upstream down")
	z := makeZip(t, "", `{"name":"acme/other"}`, nil)
	e.Expect(e.Do("PUT", "/repository/composer/proj/upload?version=1.0.0", pkgtest.Developer, bytes.NewReader(z)), 201, "hosted other")
	r = e.Do("GET", "/repository/composer/proj/p2/acme/other.json", pkgtest.Guest, nil)
	e.Expect(r, 200, "hosted only while upstream down")
	if vs := versionsByVer(t, r, "acme/other"); len(vs) != 1 {
		t.Fatalf("hosted only: %s", r)
	}
}

func TestProxySSRFGuard(t *testing.T) {
	for _, s := range []string{"127.0.0.1", "10.1.2.3", "169.254.169.254", "192.168.1.1", "172.16.0.1", "100.64.0.1", "0.0.0.0", "::1", "fe80::1", "fc00::1", "fd12::1", "fec0::1", "::127.0.0.1", "::8.8.8.8", "::ffff:127.0.0.1", "ff02::1", "100::1", "64:ff9b::a00:1", "224.0.0.1"} {
		if publicAddr(netip.MustParseAddr(s)) {
			t.Errorf("publicAddr(%s) = true", s)
		}
	}
	for _, s := range []string{"8.8.8.8", "140.82.112.3", "2606:4700::1111"} {
		if !publicAddr(netip.MustParseAddr(s)) {
			t.Errorf("publicAddr(%s) = false", s)
		}
	}
	px := newProxy()
	for _, a := range []string{"127.0.0.1:443", "10.0.0.1:443", "169.254.169.254:80", "[::1]:443"} {
		if err := px.checkDial("tcp", a, nil); !errors.Is(err, errForbiddenAddr) {
			t.Errorf("checkDial(%s): %v", a, err)
		}
	}
	if err := px.checkDial("tcp", "8.8.8.8:443", nil); err != nil {
		t.Errorf("checkDial public: %v", err)
	}
	up := newFakeUpstream(t)
	// Plain http is rejected outside test mode.
	if _, err := px.get(context.Background(), up.srv.URL+"/dists/2.0.0", nil); !errors.Is(err, errScheme) {
		t.Fatalf("http allowed: %v", err)
	}
	// Loopback is rejected at dial time.
	px.allowHTTP = true
	if _, err := px.get(context.Background(), up.srv.URL+"/dists/2.0.0", nil); !errors.Is(err, errForbiddenAddr) {
		t.Fatalf("loopback allowed: %v", err)
	}
	// Via the handler: project proxying to a loopback upstream -> 502.
	e := newProxyEnv(t)
	e.m.px.allowPrivate = false
	e.Expect(e.Do("GET", "/repository/composer/proj/p2/acme/lib.json", pkgtest.Guest, nil), 502, "loopback upstream")
	if e.up.metaHit.Load() != 0 {
		t.Fatal("upstream reached")
	}
}

func TestProxyQuota(t *testing.T) {
	e := newProxyEnv(t)
	e.SetQuota(e.Private, 100)
	e.Expect(e.Do("GET", "/repository/composer/proj/proxy-dist/acme/lib/2.0.0.zip", pkgtest.Guest, nil), 413, "quota")
	if _, err := e.Store.FindArtifact(context.Background(), e.Private.ID, store.FormatComposer, "acme/lib", "2.0.0"); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("stored despite quota")
	}
}

func TestProxyPermissions(t *testing.T) {
	e := newProxyEnv(t)
	for _, c := range []struct {
		user   string
		status int
	}{{pkgtest.Anonymous, 401}, {pkgtest.Outsider, 404}, {pkgtest.RobotPull, 200}, {pkgtest.Guest, 200}} {
		e.Expect(e.Do("GET", "/repository/composer/proj/p2/acme/lib.json", c.user, nil), c.status, "p2 "+c.user)
		e.Expect(e.Do("GET", "/repository/composer/proj/proxy-dist/acme/lib/1.0.0.zip", c.user, nil), c.status, "proxy-dist "+c.user)
	}
	// Public project: anonymous callers may trigger proxy fetches.
	e.Expect(e.Do("GET", "/repository/composer/pub/proxy-dist/acme/lib/2.0.0.zip", pkgtest.Anonymous, nil), 200, "anon public")
	if a, err := e.Store.FindArtifact(context.Background(), e.Public.ID, store.FormatComposer, "acme/lib", "2.0.0"); err != nil || !strings.HasPrefix(a.PushedBy, "proxy:") {
		t.Fatalf("public artifact: %v %+v", err, a)
	}
	e.ExpectHiddenProject("GET", func(proj string) string { return "/repository/composer/" + proj + "/proxy-dist/acme/lib/2.0.0.zip" }, nil)
}

func TestProxyConcurrentFirstDownload(t *testing.T) {
	e := newProxyEnv(t)
	e.up.delay = 100 * time.Millisecond
	const n = 10
	var wg sync.WaitGroup
	status := make([]int, n)
	bodies := make([][]byte, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			req, _ := http.NewRequest("GET", e.Server.URL+"/repository/composer/proj/proxy-dist/acme/lib/2.0.0.zip", nil)
			req.SetBasicAuth(pkgtest.Guest, e.Secret(pkgtest.Guest))
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Error(err)
				return
			}
			defer resp.Body.Close()
			var buf bytes.Buffer
			buf.ReadFrom(resp.Body)
			status[i], bodies[i] = resp.StatusCode, buf.Bytes()
		}(i)
	}
	wg.Wait()
	for i := range status {
		if status[i] != 200 || !bytes.Equal(bodies[i], e.up.zips["2.0.0"]) {
			t.Fatalf("request %d: %d %.300s", i, status[i], bodies[i])
		}
	}
	if h := e.up.distHit.Load(); h != 1 {
		t.Fatalf("%d upstream downloads, want 1", h)
	}
	if h := e.up.metaHit.Load(); h != 1 {
		t.Fatalf("%d upstream metadata fetches, want 1", h)
	}
}

type recordScans struct {
	mu  sync.Mutex
	ids []int64
}

func (r *recordScans) Enqueue(id int64) { r.mu.Lock(); r.ids = append(r.ids, id); r.mu.Unlock() }

// Proxied artifacts go through OnPush: scan-on-push applies.
func TestProxyScanOnPush(t *testing.T) {
	e := newProxyEnv(t)
	rec := &recordScans{}
	e.Deps.Scans = rec
	e.Private.AutoScan = true
	e.Store.UpdateProject(context.Background(), e.Private)
	e.Expect(e.Do("GET", "/repository/composer/proj/proxy-dist/acme/lib/2.0.0.zip", pkgtest.Guest, nil), 200, "download")
	a, err := e.Store.FindArtifact(context.Background(), e.Private.ID, store.FormatComposer, "acme/lib", "2.0.0")
	if err != nil {
		t.Fatal(err)
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.ids) != 1 || rec.ids[0] != a.ID {
		t.Fatalf("scans enqueued: %v", rec.ids)
	}
}
