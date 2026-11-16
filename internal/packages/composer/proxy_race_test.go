package composer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync"
	"testing"
	"time"

	"anchorage/internal/packages/pkgutil"
	"anchorage/internal/packages/pkgutil/pkgtest"
	"anchorage/internal/store"
)

// getAs performs a GET without calling t.Fatal (usable from goroutines).
func getAs(e *proxyEnv, user, path string) (int, []byte, error) {
	req, err := http.NewRequest("GET", e.Server.URL+path, nil)
	if err != nil {
		return 0, nil, err
	}
	req.SetBasicAuth(user, e.Secret(user))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return resp.StatusCode, b, err
}

// insertProxiedRow creates the artifact row of a proxied version without
// its file row: the state between store.UpsertArtifact and
// store.AddArtifactFile inside pkgutil.Publish.
func insertProxiedRow(t *testing.T, e *proxyEnv, name, version string, z []byte) *store.Artifact {
	t.Helper()
	md, _ := json.Marshal(meta{Composer: map[string]any{"name": name}, VersionNormalized: version + ".0",
		SHA1: sha1hex(z), Proxied: true, Upstream: e.up.srv.URL + "/dists/" + version, Reference: "ref-" + version})
	a := &store.Artifact{ProjectID: e.Private.ID, Format: store.FormatComposer, Name: name, Version: version,
		Size: int64(len(z)), MediaType: "application/zip", Metadata: md, PushedBy: "proxy:test"}
	if err := e.Store.UpsertArtifact(context.Background(), a); err != nil {
		t.Fatal(err)
	}
	return a
}

// A request arriving while the first download is being published (artifact
// row stored, file row not yet) must wait for the publication, not answer
// 404. This is the interleaving that made TestProxyConcurrentFirstDownload
// fail under load; here it is forced deterministically by holding the
// per-version lock the way the downloading request does.
func TestProxyDistWhilePublishing(t *testing.T) {
	e := newProxyEnv(t)
	ctx := context.Background()
	const name, version = "acme/lib", "2.0.0"
	z := e.up.zips[version]

	lockKey := fmt.Sprintf("dist\x00%d\x00%s\x00%s", e.Private.ID, name, version)
	unlock := e.m.px.locks.lock(lockKey) // the "downloader"
	a := insertProxiedRow(t, e, name, version, z)

	type result struct {
		status int
		body   []byte
		err    error
	}
	done := make(chan result, 1)
	go func() {
		s, b, err := getAs(e, pkgtest.Guest, "/repository/composer/proj/proxy-dist/acme/lib/2.0.0.zip")
		done <- result{s, b, err}
	}()
	// Wait until the request queues on the per-version lock. Answering
	// before that is the bug (it saw an artifact without files).
	for {
		select {
		case r := <-done:
			unlock()
			t.Fatalf("answered during the publication instead of waiting: %d %s %v", r.status, r.body, r.err)
		default:
		}
		e.m.px.locks.mu.Lock()
		l := e.m.px.locks.m[lockKey]
		waiting := l != nil && l.refs == 2
		e.m.px.locks.mu.Unlock()
		if waiting {
			break
		}
		time.Sleep(time.Millisecond)
	}

	// Finish the publication, then release the lock.
	key := pkgutil.BlobKey(store.FormatComposer, e.Private.Name, name, version, "lib-"+version+".zip")
	if err := e.Blobs.Put(ctx, key, bytes.NewReader(z), int64(len(z))); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(z)
	if err := e.Store.AddArtifactFile(ctx, &store.ArtifactFile{ArtifactID: a.ID, Filename: "lib-" + version + ".zip",
		BlobKey: key, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(z))}); err != nil {
		t.Fatal(err)
	}
	unlock()

	r := <-done
	if r.err != nil || r.status != 200 || !bytes.Equal(r.body, z) {
		t.Fatalf("after publication: %d %.200s %v", r.status, r.body, r.err)
	}
	if h := e.up.distHit.Load(); h != 0 {
		t.Fatalf("%d upstream downloads, want 0 (the published copy is served)", h)
	}
}

// An artifact row left without files by an interrupted publication is
// repaired (re-downloaded) instead of answering 404 forever.
func TestProxyDistRepairsInterruptedPublication(t *testing.T) {
	e := newProxyEnv(t)
	insertProxiedRow(t, e, "acme/lib", "2.0.0", e.up.zips["2.0.0"])
	r := e.Do("GET", "/repository/composer/proj/proxy-dist/acme/lib/2.0.0.zip", pkgtest.Guest, nil)
	e.Expect(r, 200, "repaired")
	if !bytes.Equal(r.Body, e.up.zips["2.0.0"]) || e.up.distHit.Load() != 1 {
		t.Fatalf("body %d bytes, %d upstream downloads", len(r.Body), e.up.distHit.Load())
	}
}

// Slow upstream metadata and dists: concurrent first requests all succeed
// with one metadata fetch and one download, and nothing is negative-cached.
func TestProxySlowUpstreamNoSpurious404(t *testing.T) {
	e := newProxyEnv(t)
	e.up.metaDelay.Store(int64(300 * time.Millisecond))
	e.up.delay = 200 * time.Millisecond
	const n = 10
	var wg sync.WaitGroup
	status := make([]int, n)
	bodies := make([][]byte, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			var err error
			if status[i], bodies[i], err = getAs(e, pkgtest.Guest, "/repository/composer/proj/proxy-dist/acme/lib/2.0.0.zip"); err != nil {
				t.Error(err)
			}
		}(i)
	}
	wg.Wait()
	for i := range status {
		if status[i] != 200 || !bytes.Equal(bodies[i], e.up.zips["2.0.0"]) {
			t.Fatalf("request %d: %d %.200s", i, status[i], bodies[i])
		}
	}
	if d, m := e.up.distHit.Load(), e.up.metaHit.Load(); d != 1 || m != 1 {
		t.Fatalf("%d downloads, %d metadata fetches; want 1, 1", d, m)
	}
	if e.m.px.neg.len() != 0 {
		t.Fatal("slow upstream negative-cached")
	}
}

// A metadata timeout is a gateway timeout, never a 404, and is not
// negative-cached: the next request succeeds once the upstream is fast.
func TestProxyMetadataTimeoutIs504(t *testing.T) {
	e := newProxyEnv(t)
	e.m.px.metaTimeout = 100 * time.Millisecond
	e.up.metaDelay.Store(int64(30 * time.Second)) // the handler returns when the client gives up
	r := e.Do("GET", "/repository/composer/proj/proxy-dist/acme/lib/2.0.0.zip", pkgtest.Guest, nil)
	e.Expect(r, 504, "metadata timeout")
	if e.m.px.neg.len() != 0 {
		t.Fatal("timeout negative-cached")
	}
	e.up.metaDelay.Store(0)
	e.Expect(e.Do("GET", "/repository/composer/proj/proxy-dist/acme/lib/2.0.0.zip", pkgtest.Guest, nil), 200, "after timeout")
}

// A version missing from stale metadata (served because the upstream is
// failing) is an upstream error, not "version not found". Once fresh
// metadata confirms the version does not exist, it is a 404.
func TestProxyStaleMetadataMissingVersionNot404(t *testing.T) {
	e := newProxyEnv(t)
	e.Expect(e.Do("GET", "/repository/composer/proj/p2/acme/lib.json", pkgtest.Guest, nil), 200, "warm")
	e.Expect(e.Do("GET", "/repository/composer/proj/p2/acme/lib~dev.json", pkgtest.Guest, nil), 200, "warm dev")
	e.advance(metadataTTL + time.Minute)
	e.up.down.Store(true)
	e.Expect(e.Do("GET", "/repository/composer/proj/proxy-dist/acme/lib/3.0.0.zip", pkgtest.Guest, nil), 502, "absent from stale metadata")
	if e.m.px.neg.len() != 0 {
		t.Fatal("upstream failure negative-cached")
	}
	e.up.down.Store(false)
	e.advance(retryStale + time.Second)
	e.Expect(e.Do("GET", "/repository/composer/proj/proxy-dist/acme/lib/3.0.0.zip", pkgtest.Guest, nil), 404, "absent from fresh metadata")
	e.Expect(e.Do("GET", "/repository/composer/proj/proxy-dist/acme/lib/2.0.0.zip", pkgtest.Guest, nil), 200, "existing version")
}
