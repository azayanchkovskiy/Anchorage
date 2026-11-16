package goproxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"anchorage/internal/app"
	"anchorage/internal/packages/pkgutil/pkgtest"
	"anchorage/internal/store"
	"anchorage/internal/upstream"
)

// fakeProxy is a GOPROXY upstream (like proxy.golang.org) over TLS.
type fakeProxy struct {
	srv  *httptest.Server
	mu   sync.Mutex
	mods map[string]map[string]fakeVersion // module -> version -> files
	down atomic.Bool
	hits sync.Map // "list" | "latest" | "info" | "mod" | "zip" -> *atomic.Int32
}

type fakeVersion struct {
	zip, mod []byte
}

func newFakeProxy(t *testing.T) *fakeProxy {
	f := &fakeProxy{mods: map[string]map[string]fakeVersion{}}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeProxy) add(t *testing.T, mod, ver string, files map[string]string) {
	gomod := files["go.mod"]
	if gomod == "" {
		gomod = "module " + mod + "\n"
	}
	f.addRaw(mod, ver, modZip(t, mod, ver, files), []byte(gomod))
}

func (f *fakeProxy) addRaw(mod, ver string, zip, gomod []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.mods[mod] == nil {
		f.mods[mod] = map[string]fakeVersion{}
	}
	f.mods[mod][ver] = fakeVersion{zip: zip, mod: gomod}
}

func (f *fakeProxy) count(kind string) int32 {
	c, _ := f.hits.LoadOrStore(kind, new(atomic.Int32))
	return c.(*atomic.Int32).Load()
}

func (f *fakeProxy) total() int32 {
	var n int32
	for _, k := range []string{"list", "latest", "info", "mod", "zip"} {
		n += f.count(k)
	}
	return n
}

func (f *fakeProxy) serve(w http.ResponseWriter, r *http.Request) {
	if f.down.Load() {
		http.Error(w, "down", http.StatusServiceUnavailable)
		return
	}
	rq, err := parsePath(strings.TrimPrefix(r.URL.Path, "/"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	c, _ := f.hits.LoadOrStore(rq.kind, new(atomic.Int32))
	c.(*atomic.Int32).Add(1)
	f.mu.Lock()
	defer f.mu.Unlock()
	vs := f.mods[rq.module]
	if len(vs) == 0 {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	var all []string
	for v := range vs {
		all = append(all, v)
	}
	SortVersions(all)
	info := func(v string) {
		json.NewEncoder(w).Encode(map[string]any{"Version": v, "Time": "2024-05-06T07:08:09Z",
			"Origin": map[string]string{"VCS": "git", "URL": "https://example.invalid"}})
	}
	switch rq.kind {
	case "list":
		for _, v := range all {
			w.Write([]byte(v + "\n"))
		}
		return
	case "latest":
		info(latest(all))
		return
	}
	fv, ok := vs[rq.version]
	if !ok {
		http.Error(w, "not found", http.StatusGone)
		return
	}
	switch rq.kind {
	case "info":
		info(rq.version)
	case "mod":
		w.Write(fv.mod)
	case "zip":
		w.Write(fv.zip)
	}
}

func newProxyEnv(t *testing.T) (*pkgtest.Env, *Module, *fakeProxy) {
	var m *Module
	e := pkgtest.New(t, func(d *app.Deps, mux *http.ServeMux) { m = New(d); m.Register(mux) })
	up := newFakeProxy(t)
	m.px.client = up.srv.Client() // trusts the test certificate; loopback allowed
	for _, p := range []*store.Project{e.Private, e.Public} {
		p.GoProxyURL = up.srv.URL
		if err := e.Store.UpdateProject(context.Background(), p); err != nil {
			t.Fatal(err)
		}
	}
	return e, m, up
}

const rsc = "rsc.io/Quote"

func TestProxyOffByDefault(t *testing.T) {
	e := newEnv(t)
	if e.Private.GoProxyURL != "" {
		t.Fatal("go proxy enabled by default")
	}
	for _, p := range []string{"/@v/list", "/@latest", "/@v/v1.5.2.info", "/@v/v1.5.2.mod", "/@v/v1.5.2.zip"} {
		e.Expect(e.Do("GET", base("proj")+EscapePath(rsc)+p, pkgtest.Guest, nil), 404, "proxy off "+p)
	}
}

func TestProxyFetchStoreServe(t *testing.T) {
	e, m, up := newProxyEnv(t)
	esc := EscapePath(rsc)
	gomod := "module " + rsc + "\n\ngo 1.21\n"
	files := map[string]string{"go.mod": gomod, "quote.go": "package quote\n"}
	up.add(t, rsc, "v1.5.2", files)
	up.add(t, rsc, "v1.5.1", files)
	up.add(t, rsc, "v1.6.0-pre", files)

	r := e.Do("GET", base("proj")+esc+"/@v/list", pkgtest.Guest, nil)
	e.Expect(r, 200, "proxied list")
	if r.String() != "v1.5.1\nv1.5.2\nv1.6.0-pre\n" {
		t.Fatalf("list: %q", r)
	}
	e.Expect(e.Do("GET", base("proj")+esc+"/@v/list", pkgtest.Guest, nil), 200, "cached list")
	if up.count("list") != 1 {
		t.Fatalf("list fetched %d times", up.count("list"))
	}
	r = e.Do("GET", base("proj")+esc+"/@latest", pkgtest.Guest, nil)
	var info struct{ Version, Time, Origin string }
	if json.Unmarshal(r.Body, &info); info.Version != "v1.5.2" || info.Time != "2024-05-06T07:08:09Z" || strings.Contains(r.String(), "Origin") {
		t.Fatalf("latest: %s", r)
	}
	r = e.Do("GET", base("proj")+esc+"/@v/v1.5.1.info", pkgtest.Guest, nil)
	e.Expect(r, 200, "proxied info")
	r = e.Do("GET", base("proj")+esc+"/@v/v1.5.1.mod", pkgtest.Guest, nil)
	if r.StatusCode != 200 || r.String() != gomod {
		t.Fatalf("proxied mod: %d %q", r.StatusCode, r)
	}
	e.Expect(e.Do("GET", base("proj")+esc+"/@v/v1.6.0-pre.mod", pkgtest.Guest, nil), 200, "proxied mod (pre)")
	e.Expect(e.Do("GET", base("proj")+esc+"/@v/v9.9.9.info", pkgtest.Guest, nil), 404, "unknown version")
	e.Expect(e.Do("GET", base("proj")+esc+"/@v/v9.9.9.zip", pkgtest.Guest, nil), 404, "unknown version zip")
	e.Expect(e.Do("GET", base("proj")+"example.com/nope/@v/list", pkgtest.Guest, nil), 404, "unknown module")
	e.Expect(e.Do("GET", base("proj")+"example.com/nope/@latest", pkgtest.Guest, nil), 404, "unknown module latest")

	// Zip: downloaded once, validated, stored as an artifact, served.
	zip := up.mods[rsc]["v1.5.2"].zip
	r = e.Do("GET", base("proj")+esc+"/@v/v1.5.2.zip", pkgtest.Guest, nil)
	e.Expect(r, 200, "proxied zip")
	if !bytes.Equal(r.Body, zip) {
		t.Fatal("zip mismatch")
	}
	before := up.total()
	r = e.Do("GET", base("proj")+esc+"/@v/v1.5.2.zip", pkgtest.Guest, nil)
	e.Expect(r, 200, "stored zip")
	e.Expect(e.Do("GET", base("proj")+esc+"/@v/v1.5.2.mod", pkgtest.Guest, nil), 200, "stored mod")
	e.Expect(e.Do("GET", base("proj")+esc+"/@v/v1.5.2.info", pkgtest.Guest, nil), 200, "stored info")
	if up.total() != before || up.count("zip") != 1 {
		t.Fatalf("upstream consulted for a stored version (zip fetched %d times)", up.count("zip"))
	}
	a, err := e.Store.FindArtifact(context.Background(), e.Private.ID, store.FormatGo, rsc, "v1.5.2")
	if err != nil || !isProxied(a) || a.PushedBy != "proxy:127.0.0.1" {
		t.Fatalf("stored artifact: %+v %v", a, err)
	}
	var md goMeta
	json.Unmarshal(a.Metadata, &md)
	if md.Time.Format("2006-01-02") != "2024-05-06" || !strings.HasPrefix(md.H1, "h1:") || md.Upstream == "" {
		t.Fatalf("metadata: %+v", md)
	}
	keys, _ := e.Blobs.List(context.Background(), "packages/go/proj/rsc.io/!quote/v1.5.2/")
	if len(keys) != 2 {
		t.Fatalf("blob keys: %v", keys)
	}

	// Concurrent first downloads are coalesced.
	var wg sync.WaitGroup
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if r := e.Do("GET", base("proj")+esc+"/@v/v1.5.1.zip", pkgtest.Guest, nil); r.StatusCode != 200 {
				t.Errorf("concurrent zip: %d", r.StatusCode)
			}
		}()
	}
	wg.Wait()
	if up.count("zip") != 2 {
		t.Fatalf("zip fetched %d times", up.count("zip"))
	}

	// Upstream down: stored versions and cached metadata are served, the
	// rest is 502.
	up.down.Store(true)
	m.px.ttl = 0
	m.px.mem = map[string]*memDoc{}
	m.px.bytes = 0
	e.Expect(e.Do("GET", base("proj")+esc+"/@v/v1.5.2.zip", pkgtest.Guest, nil), 200, "stored zip, upstream down")
	e.Expect(e.Do("GET", base("proj")+esc+"/@v/v1.5.2.mod", pkgtest.Guest, nil), 200, "stored mod, upstream down")
	r = e.Do("GET", base("proj")+esc+"/@v/list", pkgtest.Guest, nil)
	if r.StatusCode != 200 || r.String() != "v1.5.1\nv1.5.2\n" {
		t.Fatalf("list, upstream down: %d %q", r.StatusCode, r)
	}
	r = e.Do("GET", base("proj")+esc+"/@latest", pkgtest.Guest, nil)
	if json.Unmarshal(r.Body, &info); r.StatusCode != 200 || info.Version != "v1.5.2" {
		t.Fatalf("latest, upstream down: %s", r)
	}
	// .mod / .info fetched before persist in blob storage.
	e.Expect(e.Do("GET", base("proj")+esc+"/@v/v1.6.0-pre.mod", pkgtest.Guest, nil), 200, "persisted mod, upstream down")
	e.Expect(e.Do("GET", base("proj")+esc+"/@v/v1.6.0-pre.zip", pkgtest.Guest, nil), 502, "uncached zip, upstream down")
	e.Expect(e.Do("GET", base("proj")+esc+"/@v/v1.6.0-pre.info", pkgtest.Guest, nil), 502, "uncached info, upstream down")
	e.Expect(e.Do("GET", base("proj")+"example.com/other/@v/list", pkgtest.Guest, nil), 502, "unknown module, upstream down")
	up.down.Store(false)

	// Proxy turned off: the stored copies are still served, nothing else.
	e.Private.GoProxyURL = ""
	if err := e.Store.UpdateProject(context.Background(), e.Private); err != nil {
		t.Fatal(err)
	}
	e.Expect(e.Do("GET", base("proj")+esc+"/@v/v1.5.2.zip", pkgtest.Guest, nil), 200, "stored zip, proxy off")
	e.Expect(e.Do("GET", base("proj")+esc+"/@v/v1.6.0-pre.info", pkgtest.Guest, nil), 404, "proxy off")
}

// A module with uploaded versions (or below an uploaded module path) is
// never looked up upstream.
func TestProxyDependencyConfusion(t *testing.T) {
	e, _, up := newProxyEnv(t)
	const mod = "corp.example/internal/lib"
	up.add(t, mod, "v9.9.9", map[string]string{"evil.go": "package lib\n"})
	up.add(t, mod+"/sub", "v9.9.9", map[string]string{"evil.go": "package sub\n"})
	up.add(t, "example.com/cached", "v1.0.0", map[string]string{"a.go": "package cached\n"})
	z := modZip(t, mod, "v1.0.0", map[string]string{"lib.go": "package lib\n"})
	e.Expect(e.Do("PUT", base("proj")+mod+"/@v/v1.0.0.zip", pkgtest.Developer, bytes.NewReader(z)), 201, "upload")

	r := e.Do("GET", base("proj")+mod+"/@v/list", pkgtest.Guest, nil)
	if r.StatusCode != 200 || r.String() != "v1.0.0\n" {
		t.Fatalf("hosted list mixed with upstream: %d %q", r.StatusCode, r)
	}
	e.Expect(e.Do("GET", base("proj")+mod+"/@v/v9.9.9.info", pkgtest.Guest, nil), 404, "upstream version of a hosted module")
	e.Expect(e.Do("GET", base("proj")+mod+"/@v/v9.9.9.zip", pkgtest.Guest, nil), 404, "upstream zip of a hosted module")
	e.Expect(e.Do("GET", base("proj")+mod+"/sub/@v/list", pkgtest.Guest, nil), 404, "module below a hosted path")
	e.Expect(e.Do("GET", base("proj")+mod+"/sub/@latest", pkgtest.Guest, nil), 404, "module below a hosted path")
	if n := up.total(); n != 0 {
		t.Fatalf("upstream consulted %d times for a hosted module", n)
	}

	// A module cached from the upstream becomes hosted by an upload: the
	// cached copy is no longer served.
	e.Expect(e.Do("GET", base("proj")+"example.com/cached/@v/v1.0.0.zip", pkgtest.Guest, nil), 200, "cached")
	z2 := modZip(t, "example.com/cached", "v1.1.0", map[string]string{"a.go": "package cached\n"})
	e.Expect(e.Do("PUT", base("proj")+"example.com/cached/@v/v1.1.0.zip", pkgtest.Developer, bytes.NewReader(z2)), 201, "upload over cached")
	e.Expect(e.Do("GET", base("proj")+"example.com/cached/@v/v1.0.0.zip", pkgtest.Guest, nil), 404, "cached copy of a now hosted module")
	r = e.Do("GET", base("proj")+"example.com/cached/@v/list", pkgtest.Guest, nil)
	if r.String() != "v1.1.0\n" {
		t.Fatalf("list: %q", r)
	}
}

func TestProxyBadZip(t *testing.T) {
	e, _, up := newProxyEnv(t)
	const mod = "example.com/bad"
	files := map[string]string{"go.mod": "module " + mod + "\n", "a.go": "package bad\n"}
	// go.mod inside the zip differs from the upstream .mod.
	up.addRaw(mod, "v1.0.0", modZip(t, mod, "v1.0.0", files), []byte("module "+mod+"\n\nrequire x.example/y v1.0.0\n"))
	// Not a zip at all.
	up.addRaw(mod, "v1.0.1", []byte("not a zip"), []byte("module "+mod+"\n"))
	// Entries outside the module prefix.
	up.addRaw(mod, "v1.0.2", modZip(t, "example.com/other", "v1.0.2", files), []byte("module "+mod+"\n"))
	// .mod for another module.
	up.addRaw(mod, "v1.0.3", modZip(t, mod, "v1.0.3", map[string]string{"a.go": "package bad\n"}), []byte("module example.com/evil\n"))
	for _, v := range []string{"v1.0.0", "v1.0.1", "v1.0.2", "v1.0.3"} {
		e.Expect(e.Do("GET", base("proj")+mod+"/@v/"+v+".zip", pkgtest.Guest, nil), 502, "bad zip "+v)
		if _, err := e.Store.FindArtifact(context.Background(), e.Private.ID, store.FormatGo, mod, v); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("%s: bad zip was stored (%v)", v, err)
		}
	}
	// A zip without go.mod is stored with the upstream's synthesized .mod.
	up.addRaw(mod, "v2.0.0+incompatible", modZip(t, mod, "v2.0.0+incompatible", map[string]string{"a.go": "package bad\n"}), []byte("module "+mod+"\n"))
	e.Expect(e.Do("GET", base("proj")+mod+"/@v/v2.0.0+incompatible.zip", pkgtest.Guest, nil), 200, "zip without go.mod")
	r := e.Do("GET", base("proj")+mod+"/@v/v2.0.0+incompatible.mod", pkgtest.Guest, nil)
	if r.String() != "module "+mod+"\n" {
		t.Fatalf("mod: %q", r)
	}
}

func TestProxyQuotaAndPolicy(t *testing.T) {
	e, _, up := newProxyEnv(t)
	const mod = "example.com/big"
	up.add(t, mod, "v1.0.0", map[string]string{"a.go": strings.Repeat("// padding\n", 200)})
	e.SetQuota(e.Private, 10)
	e.Expect(e.Do("GET", base("proj")+mod+"/@v/v1.0.0.zip", pkgtest.Guest, nil), 413, "over quota")
	e.SetQuota(e.Private, 1<<30)
	e.Expect(e.Do("GET", base("proj")+mod+"/@v/v1.0.0.zip", pkgtest.Guest, nil), 200, "quota lifted")
	a, _ := e.Store.FindArtifact(context.Background(), e.Private.ID, store.FormatGo, mod, "v1.0.0")
	e.Policy.Block(a.ID)
	e.Expect(e.Do("GET", base("proj")+mod+"/@v/v1.0.0.zip", pkgtest.Guest, nil), 412, "pull policy")
	// Access control applies as for hosted modules.
	e.Expect(e.Do("GET", base("proj")+mod+"/@v/list", pkgtest.Anonymous, nil), 401, "anonymous, private project")
	e.Expect(e.Do("GET", base("proj")+mod+"/@v/list", pkgtest.Outsider, nil), 404, "outsider")
}

// The production client refuses loopback / private upstream addresses.
func TestProxySSRFGuard(t *testing.T) {
	up := newFakeProxy(t)
	px := newProxy()
	_, err := px.fetch(context.Background(), up.srv.URL+"/example.com/x/@v/list", maxListDoc)
	if !errors.Is(err, upstream.ErrForbiddenAddr) {
		t.Fatalf("loopback upstream: %v", err)
	}
	if _, err := px.fetch(context.Background(), "http://proxy.golang.org/x/@v/list", maxListDoc); !errors.Is(err, errScheme) {
		t.Fatalf("http upstream: %v", err)
	}
}

// TestProxyGoCommand runs the real `go` tool against a project in proxy mode.
func TestProxyGoCommand(t *testing.T) {
	if testing.Short() {
		t.Skip("short")
	}
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go not in PATH")
	}
	e, _, up := newProxyEnv(t)
	files := map[string]string{"go.mod": "module " + rsc + "\n\ngo 1.21\n", "quote.go": "package quote\n\nconst Hello = 1\n"}
	up.add(t, rsc, "v1.5.2", files)
	u, _ := url.Parse(e.Server.URL + "/repository/go/pub")
	tmp := t.TempDir()
	cmd := exec.Command(goBin, "mod", "download", "-json", rsc+"@latest")
	cmd.Dir = tmp
	cmd.Env = append(os.Environ(), "GOPROXY="+u.String(), "GOSUMDB=off", "GOFLAGS=-modcacherw",
		"GOMODCACHE="+filepath.Join(tmp, "modcache"), "GOPATH="+filepath.Join(tmp, "gopath"), "GOTOOLCHAIN=local", "GO111MODULE=on")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go mod download: %v\n%s", err, out)
	}
	var res struct{ Version, Sum string }
	if err := json.Unmarshal(out, &res); err != nil || res.Version != "v1.5.2" {
		t.Fatalf("%v: %s", err, out)
	}
	a, err := e.Store.FindArtifact(context.Background(), e.Public.ID, store.FormatGo, rsc, "v1.5.2")
	if err != nil {
		t.Fatal(err)
	}
	var md goMeta
	json.Unmarshal(a.Metadata, &md)
	if md.H1 != res.Sum {
		t.Fatalf("go reports %s, stored %s", res.Sum, md.H1)
	}
}
