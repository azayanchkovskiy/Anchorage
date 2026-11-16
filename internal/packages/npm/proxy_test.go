package npm

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"anchorage/internal/packages/pkgutil/pkgtest"
	"anchorage/internal/store"
)

// fakeRegistry serves packuments and tarballs like registry.npmjs.org.
type fakeRegistry struct {
	srv      *httptest.Server
	mu       sync.Mutex
	tarballs map[string][]byte // "name@version" -> tgz
	corrupt  map[string]bool   // serve other bytes than announced
	down     atomic.Bool
	docHits  atomic.Int32
	tgzHits  atomic.Int32
	accepts  []string
}

func newFakeRegistry(t *testing.T) *fakeRegistry {
	f := &fakeRegistry{tarballs: map[string][]byte{}, corrupt: map[string]bool{}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeRegistry) add(name, version string, pj map[string]any) {
	if pj == nil {
		pj = map[string]any{}
	}
	pj["name"], pj["version"] = name, version
	f.mu.Lock()
	f.tarballs[name+"@"+version] = tgz(pkgJSON(pj))
	f.mu.Unlock()
}

func (f *fakeRegistry) serve(w http.ResponseWriter, r *http.Request) {
	if f.down.Load() {
		http.Error(w, "down", http.StatusServiceUnavailable)
		return
	}
	path := r.URL.EscapedPath()
	f.mu.Lock()
	defer f.mu.Unlock()
	if i := strings.Index(path, "/-/"); i >= 0 {
		f.tgzHits.Add(1)
		name := strings.ReplaceAll(strings.TrimPrefix(path[:i], "/"), "%2f", "/")
		file := path[i+3:]
		for k, b := range f.tarballs {
			n, v, _ := strings.Cut(k[1:], "@")
			n = k[:1] + n
			if n == name && TarballName(n, v) == file {
				if f.corrupt[k] {
					b = append([]byte{}, b...)
					b[len(b)-1] ^= 0xff
				}
				w.Write(b)
				return
			}
		}
		http.NotFound(w, r)
		return
	}
	f.docHits.Add(1)
	f.accepts = append(f.accepts, r.Header.Get("Accept"))
	name := strings.ReplaceAll(strings.TrimPrefix(path, "/"), "%2f", "/")
	versions := map[string]any{}
	latest := ""
	for k, b := range f.tarballs {
		n, v, _ := strings.Cut(k[1:], "@")
		n = k[:1] + n
		if n != name {
			continue
		}
		versions[v] = map[string]any{"name": n, "version": v, "dependencies": map[string]string{"dep": "^1.0.0"},
			"dist": map[string]any{"integrity": sri(b), "shasum": sha1hex(b), "signatures": []any{map[string]any{"keyid": "k"}},
				"tarball": f.srv.URL + "/" + escapedName(n) + "/-/" + TarballName(n, v)}}
		if latest == "" || CompareVersions(v, latest) > 0 {
			latest = v
		}
	}
	if len(versions) == 0 {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", abbreviatedType)
	json.NewEncoder(w).Encode(map[string]any{"name": name, "dist-tags": map[string]string{"latest": latest}, "versions": versions,
		"modified": "2026-10-01T00:00:00.000Z"})
}

func newProxyEnv(t *testing.T) (*env, *fakeRegistry) {
	e := newEnv(t)
	up := newFakeRegistry(t)
	e.m.px.allowHTTP, e.m.px.allowPrivate = true, true
	for _, p := range []*store.Project{e.Private, e.Public} {
		p.NpmProxyURL = up.srv.URL
		if err := e.Store.UpdateProject(context.Background(), p); err != nil {
			t.Fatal(err)
		}
	}
	return e, up
}

func TestProxy(t *testing.T) {
	e, up := newProxyEnv(t)
	up.add("lodash", "4.17.21", nil)
	up.add("lodash", "4.17.20", nil)
	up.add("@vue/shared", "3.4.0", nil)

	r := e.Do("GET", "/repository/npm/proj/lodash", pkgtest.Guest, nil, "Accept", abbreviatedType)
	e.Expect(r, 200, "proxied packument")
	doc := decode(t, r)
	if doc["dist-tags"].(map[string]any)["latest"] != "4.17.21" {
		t.Fatalf("tags: %s", r.Body)
	}
	dist := doc["versions"].(map[string]any)["4.17.21"].(map[string]any)["dist"].(map[string]any)
	tarball := dist["tarball"].(string)
	if tarball != e.Server.URL+"/repository/npm/proj/lodash/-/lodash-4.17.21.tgz" || dist["signatures"] != nil {
		t.Fatalf("dist not rewritten: %v", dist)
	}
	if !strings.Contains(up.accepts[0], abbreviatedType) {
		t.Fatalf("upstream asked with Accept %q", up.accepts[0])
	}
	// Cached packument: no second upstream request within the TTL.
	e.Do("GET", "/repository/npm/proj/lodash", pkgtest.Guest, nil)
	if up.docHits.Load() != 1 {
		t.Fatalf("packument fetched %d times", up.docHits.Load())
	}
	// Tarball: downloaded once, verified, cached as an artifact.
	r = e.Do("GET", tarball, pkgtest.Guest, nil)
	e.Expect(r, 200, "proxied tarball")
	if sri(r.Body) != dist["integrity"] {
		t.Fatal("integrity")
	}
	e.Expect(e.Do("GET", tarball, pkgtest.Guest, nil), 200, "cached tarball")
	if up.tgzHits.Load() != 1 {
		t.Fatalf("tarball fetched %d times", up.tgzHits.Load())
	}
	a, err := e.Store.FindArtifact(context.Background(), e.Private.ID, store.FormatNpm, "lodash", "4.17.21")
	if err != nil || !artifactMeta(a).Proxied || a.PushedBy != "proxy:127.0.0.1" {
		t.Fatalf("cached artifact: %+v %v", a, err)
	}
	// Upstream down: cached tarballs and the stale packument are served.
	up.down.Store(true)
	e.m.px.ttl = 0
	e.Expect(e.Do("GET", tarball, pkgtest.Guest, nil), 200, "cached tarball, upstream down")
	r = e.Do("GET", "/repository/npm/proj/lodash", pkgtest.Guest, nil, "Accept", abbreviatedType)
	e.Expect(r, 200, "stale packument")
	e.Expect(e.Do("GET", "/repository/npm/proj/lodash/-/lodash-4.17.20.tgz", pkgtest.Guest, nil), 502, "uncached tarball, upstream down")
	r = e.Do("GET", "/repository/npm/proj/unknown-pkg", pkgtest.Guest, nil)
	e.Expect(r, 502, "unknown package, upstream down")
	up.down.Store(false)
	e.Expect(e.Do("GET", "/repository/npm/proj/unknown-pkg", pkgtest.Guest, nil), 404, "unknown upstream")

	// Scoped proxied package with Vue marker.
	r = e.Do("GET", "/repository/npm/proj/@vue%2fshared", pkgtest.Guest, nil, "Accept", abbreviatedType)
	e.Expect(r, 200, "scoped proxied")
	e.Expect(e.Do("GET", "/repository/npm/proj/@vue/shared/-/shared-3.4.0.tgz", pkgtest.Guest, nil), 200, "scoped proxied tarball")
	a, _ = e.Store.FindArtifact(context.Background(), e.Private.ID, store.FormatNpm, "@vue/shared", "3.4.0")
	if fws, _ := e.Store.PackageFrameworks(context.Background(), []int64{a.ID}); len(fws[a.ID]) != 1 {
		t.Fatalf("vue marker missing: %v", fws)
	}
}

func TestProxyIntegrityMismatch(t *testing.T) {
	e, up := newProxyEnv(t)
	up.add("evil", "1.0.0", nil)
	up.corrupt["evil@1.0.0"] = true
	e.Expect(e.Do("GET", "/repository/npm/proj/evil/-/evil-1.0.0.tgz", pkgtest.Guest, nil), 502, "integrity mismatch")
	if _, err := e.Store.FindArtifact(context.Background(), e.Private.ID, store.FormatNpm, "evil", "1.0.0"); err == nil {
		t.Fatal("corrupt tarball was cached")
	}
}

// Hosted names and scopes are never proxied (dependency confusion).
func TestProxyHostedCanonical(t *testing.T) {
	e, up := newProxyEnv(t)
	up.add("internal-lib", "9.9.9", nil)
	up.add("@corp/secret", "9.9.9", nil)
	up.add("@corp/other", "1.0.0", nil)
	r, _ := e.publish("proj", pkgtest.Developer, "internal-lib", "1.0.0", "", nil)
	e.Expect(r, 201, "publish")
	r, _ = e.publish("proj", pkgtest.Developer, "@corp/secret", "1.0.0", "", nil)
	e.Expect(r, 201, "publish scoped")
	hits := up.docHits.Load()
	r = e.Do("GET", "/repository/npm/proj/internal-lib", pkgtest.Guest, nil, "Accept", abbreviatedType)
	vs := decode(t, r)["versions"].(map[string]any)
	if len(vs) != 1 || vs["1.0.0"] == nil {
		t.Fatalf("hosted packument mixed with upstream: %s", r.Body)
	}
	e.Expect(e.Do("GET", "/repository/npm/proj/internal-lib/-/internal-lib-9.9.9.tgz", pkgtest.Guest, nil), 404, "upstream version of hosted name")
	e.Expect(e.Do("GET", "/repository/npm/proj/@corp%2fother", pkgtest.Guest, nil), 404, "other name of a hosted scope")
	if up.docHits.Load() != hits {
		t.Fatal("upstream consulted for a hosted name or scope")
	}
	// Proxy turned off: only hosted packages.
	e.Private.NpmProxyURL = ""
	e.Store.UpdateProject(context.Background(), e.Private)
	e.Expect(e.Do("GET", "/repository/npm/proj/lodash", pkgtest.Guest, nil), 404, "proxy off")
}
