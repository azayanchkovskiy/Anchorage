package imports

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"anchorage/internal/app"
	"anchorage/internal/auth"
	"anchorage/internal/config"
	"anchorage/internal/registry/docker"
	"anchorage/internal/storage"
	"anchorage/internal/store"
	"anchorage/internal/store/storetest"
	"anchorage/internal/upstream"
	"anchorage/internal/upstream/upstreamtest"
)

type countScans struct {
	mu  sync.Mutex
	ids []int64
}

func (c *countScans) Enqueue(id int64) { c.mu.Lock(); c.ids = append(c.ids, id); c.mu.Unlock() }

type env struct {
	t     *testing.T
	d     *app.Deps
	reg   *docker.Module
	svc   *Service
	up    *upstreamtest.Registry
	proj  *store.Project
	scans *countScans
	srv   *httptest.Server // the Anchorage registry (pulls)
	user  *auth.Principal
}

func newEnv(t *testing.T) *env {
	t.Helper()
	st, err := storetest.Open(t)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	blobs, err := storage.NewFS(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sc := &countScans{}
	d := &app.Deps{Config: config.Default(), Store: st, Blobs: blobs, Auth: auth.New(st), Scans: sc, Policy: app.AllowAll{},
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ctx := context.Background()
	p := &store.Project{Name: "svc", AutoScan: true, Public: true}
	if err := st.CreateProject(ctx, p); err != nil {
		t.Fatal(err)
	}
	reg := docker.New(d)
	up := upstreamtest.New(t)
	s := New(d, reg)
	s.HTTP = up.Client()
	s.AllowHost = func(string) bool { return true }
	s.Heartbeat = 50 * time.Millisecond
	rctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Start(rctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	mux := http.NewServeMux()
	reg.Register(mux)
	srv := httptest.NewServer(d.Auth.Middleware(mux))
	t.Cleanup(srv.Close)
	return &env{t: t, d: d, reg: reg, svc: s, up: up, proj: p, scans: sc, srv: srv, user: &auth.Principal{Kind: auth.KindUser, Name: "alice"}}
}

func (e *env) run(req Request) *store.ImageImport {
	e.t.Helper()
	j, err := e.svc.Submit(context.Background(), e.proj, req, e.user)
	if err != nil {
		e.t.Fatal(err)
	}
	e.svc.Wait()
	j, err = e.d.Store.GetImageImport(context.Background(), j.ID)
	if err != nil {
		e.t.Fatal(err)
	}
	return j
}

func (e *env) src(repoTag string) string { return e.up.Host + "/" + repoTag }

// pull fetches a manifest through the Anchorage registry API.
func (e *env) pull(repo, ref string) (int, string, []byte) {
	req, _ := http.NewRequest(http.MethodGet, e.srv.URL+"/v2/svc/"+repo+"/manifests/"+ref, nil)
	req.Header.Set("Accept", upstream.MediaTypeDockerManifestList+", "+upstream.MediaTypeDockerManifest)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header.Get("Docker-Content-Digest"), b
}

func (e *env) blobStatus(repo, dg string) int {
	resp, err := http.Get(e.srv.URL + "/v2/svc/" + repo + "/blobs/" + dg)
	if err != nil {
		e.t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func TestImportSingleArch(t *testing.T) {
	e := newEnv(t)
	im := e.up.AddImage("library/nginx", "1.27", "linux/amd64", 3000, 5000)
	j := e.run(Request{Source: e.src("library/nginx:1.27")})
	if j.Status != store.ImportDone {
		t.Fatalf("status %s: %s", j.Status, j.Error)
	}
	if j.TargetRepository != "library/nginx" || j.TargetTag != "1.27" || j.ManifestDigest != im.Digest || j.SourceDigest != im.Digest {
		t.Fatalf("job %+v", j)
	}
	if j.BlobsTotal != 3 || j.BlobsDone != 3 || j.BytesDone != j.BytesTotal || j.BytesTotal != im.Size {
		t.Fatalf("progress %+v (size %d)", j, im.Size)
	}
	code, dg, body := e.pull("library/nginx", "1.27")
	if code != 200 || dg != im.Digest || string(body) != string(im.Body) {
		t.Fatalf("pull: %d %s", code, dg)
	}
	for _, l := range append(im.Layers, im.Config) {
		if c := e.blobStatus("library/nginx", l); c != 200 {
			t.Fatalf("blob %s: %d", l, c)
		}
	}
	a, err := e.d.Store.ResolveDockerTag(context.Background(), e.proj.ID, "library/nginx", "1.27")
	if err != nil {
		t.Fatal(err)
	}
	var meta docker.Metadata
	_ = json.Unmarshal(a.Metadata, &meta)
	if meta.Architecture != "amd64" || meta.OS != "linux" || len(meta.Tags) != 1 || meta.Tags[0] != "1.27" || a.PushedBy != "alice" {
		t.Fatalf("metadata %+v pushed by %q", meta, a.PushedBy)
	}
	if len(e.scans.ids) != 1 || e.scans.ids[0] != a.ID {
		t.Fatalf("scan-on-push: %v", e.scans.ids)
	}
	audit, _ := e.d.Store.ListAudit(context.Background(), &e.proj.ID, 50)
	actions := map[string]bool{}
	for _, x := range audit {
		actions[x.Action] = true
	}
	if !actions["push"] || !actions["image_import"] {
		t.Fatalf("audit: %v", actions)
	}

	// A second import of the same image transfers nothing.
	before := e.up.Hits("blob")
	j2 := e.run(Request{Source: e.src("library/nginx:1.27"), TargetTag: "stable"})
	if j2.Status != store.ImportDone || j2.BlobsSkipped != 3 || e.up.Hits("blob") != before {
		t.Fatalf("dedupe: %+v, blob hits %d → %d", j2, before, e.up.Hits("blob"))
	}
	if code, dg, _ := e.pull("library/nginx", "stable"); code != 200 || dg != im.Digest {
		t.Fatalf("second tag: %d %s", code, dg)
	}
}

func TestImportMultiArch(t *testing.T) {
	e := newEnv(t)
	ix := e.up.AddIndex("org/app", "v2", 2000, "linux/amd64", "linux/arm64/v8", "linux/s390x")

	// All platforms: the index is stored unchanged (same digest).
	j := e.run(Request{Source: e.src("org/app:v2"), Platforms: []string{"all"}, TargetRepository: "app"})
	if j.Status != store.ImportDone || j.ManifestDigest != ix.Digest || j.BlobsTotal != 6 {
		t.Fatalf("all: %+v", j)
	}
	for p, im := range ix.Children {
		if code, _, _ := e.pull("app", im.Digest); code != 200 {
			t.Fatalf("child %s: %d", p, code)
		}
	}

	// A platform filter keeps an index with the selected child only and
	// downloads nothing else.
	ix2 := e.up.AddIndex("org/app", "v3", 2000, "linux/amd64", "linux/arm64/v8")
	j2 := e.run(Request{Source: e.src("org/app:v3"), Platforms: []string{"linux/arm64"}, TargetRepository: "app"})
	if j2.Status != store.ImportDone || j2.ManifestDigest == ix2.Digest || j2.BlobsTotal != 2 {
		t.Fatalf("filtered: %+v", j2)
	}
	amd := ix2.Children["linux/amd64"]
	if e.up.BlobHits(amd.Layers[0]) != 0 {
		t.Fatal("blob of a skipped platform was downloaded")
	}
	code, dg, body := e.pull("app", "v3")
	if code != 200 || dg != j2.ManifestDigest {
		t.Fatalf("pull v3: %d %s", code, dg)
	}
	var idx upstream.ParsedManifest
	_ = json.Unmarshal(body, &idx)
	if len(idx.Manifests) != 1 || idx.Manifests[0].Digest != ix2.Children["linux/arm64/v8"].Digest {
		t.Fatalf("filtered index: %s", body)
	}
	if code, _, _ := e.pull("app", amd.Digest); code != 404 {
		t.Fatalf("skipped child stored: %d", code)
	}
	a, _ := e.d.Store.ResolveDockerTag(context.Background(), e.proj.ID, "app", "v3")
	var meta docker.Metadata
	_ = json.Unmarshal(a.Metadata, &meta)
	if len(meta.Manifests) != 1 {
		t.Fatalf("index metadata %+v", meta)
	}

	// Unknown platform: failed with the list of available ones.
	j3 := e.run(Request{Source: e.src("org/app:v3"), Platforms: []string{"windows/amd64"}, TargetRepository: "app"})
	if j3.Status != store.ImportFailed || !strings.Contains(j3.Error, "linux/arm64/v8") {
		t.Fatalf("unknown platform: %+v", j3)
	}
}

func TestImportTokenFlow(t *testing.T) {
	e := newEnv(t)
	e.up.Token, e.up.Username, e.up.Password = true, "bob", "s3cret-pass"
	e.up.AddImage("private/app", "1.0", "linux/amd64", 1000)
	j := e.run(Request{Source: e.src("private/app:1.0"), Credentials: &upstream.Credentials{Username: "bob", Password: "s3cret-pass"}})
	if j.Status != store.ImportDone {
		t.Fatalf("with credentials: %s %s", j.Status, j.Error)
	}
	if e.up.Hits("token") == 0 {
		t.Fatal("token endpoint not used")
	}
	j2 := e.run(Request{Source: e.src("private/app:1.0"), TargetRepository: "other"})
	if j2.Status != store.ImportFailed || !strings.Contains(j2.Error, "denied") {
		t.Fatalf("anonymous: %+v", j2)
	}
	j3 := e.run(Request{Source: e.src("private/app:1.0"), TargetRepository: "other", Credentials: &upstream.Credentials{Username: "bob", Password: "wrong"}})
	if j3.Status != store.ImportFailed || strings.Contains(j3.Error, "wrong") {
		t.Fatalf("wrong password: %+v", j3)
	}
	// Anonymous token flow (Docker Hub public images).
	e.up.Username = ""
	j4 := e.run(Request{Source: e.src("private/app:1.0"), TargetRepository: "anon"})
	if j4.Status != store.ImportDone {
		t.Fatalf("anonymous token: %s", j4.Error)
	}
}

func TestImportDigestMismatch(t *testing.T) {
	e := newEnv(t)
	im := e.up.AddImage("library/busybox", "1.36", "linux/amd64", 4000)
	e.up.Corrupt(im.Layers[0])
	j := e.run(Request{Source: e.src("library/busybox:1.36")})
	if j.Status != store.ImportFailed || !strings.Contains(j.Error, "digest") {
		t.Fatalf("%+v", j)
	}
	if _, err := e.d.Store.ResolveDockerTag(context.Background(), e.proj.ID, "library/busybox", "1.36"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("tag exists after a failed import: %v", err)
	}
	if c := e.blobStatus("library/busybox", im.Layers[0]); c != 404 {
		t.Fatalf("corrupt blob linked: %d", c)
	}
	// Source by digest that does not match the served manifest.
	j2 := e.run(Request{Source: e.src("library/busybox@sha256:" + strings.Repeat("a", 64)), TargetTag: "x"})
	if j2.Status != store.ImportFailed {
		t.Fatalf("unknown digest: %+v", j2)
	}
}

func TestImportQuotaAndLimit(t *testing.T) {
	e := newEnv(t)
	e.up.AddImage("library/big", "1", "linux/amd64", 20000)
	e.proj.QuotaBytes = 5000
	if err := e.d.Store.UpdateProject(context.Background(), e.proj); err != nil {
		t.Fatal(err)
	}
	j := e.run(Request{Source: e.src("library/big:1")})
	if j.Status != store.ImportFailed || !strings.Contains(j.Error, "quota") {
		t.Fatalf("quota: %+v", j)
	}
	e.proj.QuotaBytes = 0
	_ = e.d.Store.UpdateProject(context.Background(), e.proj)
	e.d.Config.Imports.MaxBytes = 1000
	j2 := e.run(Request{Source: e.src("library/big:1")})
	if j2.Status != store.ImportFailed || !strings.Contains(j2.Error, "imports.max_bytes") {
		t.Fatalf("max bytes: %+v", j2)
	}
}

func TestImportSSRFAndValidation(t *testing.T) {
	e := newEnv(t)
	e.up.AddImage("library/nginx", "1", "linux/amd64", 100)
	// The default allow list refuses unknown hosts before connecting.
	e.svc.AllowHost = nil
	for _, src := range []string{e.src("library/nginx:1"), "evil.example.com/x:1", "169.254.169.254/latest:1"} {
		if _, err := e.svc.Submit(context.Background(), e.proj, Request{Source: src}, e.user); !errors.Is(err, ErrHostNotAllowed) {
			t.Fatalf("%s: %v", src, err)
		}
	}
	// With "*" the guarded client still refuses internal addresses.
	e.d.Config.Imports.AllowedRegistries = []string{"*"}
	e.svc.HTTP = upstream.NewClient(true, 5*time.Second)
	j := e.run(Request{Source: e.src("library/nginx:1")})
	if j.Status != store.ImportFailed || !strings.Contains(j.Error, "internal network") {
		t.Fatalf("private address: %+v", j)
	}
	for _, src := range []string{"", "http://docker.io/nginx", "NGINX:1", "nginx:bad tag", "nginx@sha256:short"} {
		if _, err := e.svc.Submit(context.Background(), e.proj, Request{Source: src}, e.user); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%q: %v", src, err)
		}
	}
	if _, err := e.svc.Submit(context.Background(), e.proj, Request{Source: "nginx:1", Platforms: []string{"linux"}}, e.user); !errors.Is(err, ErrInvalid) {
		t.Fatalf("bad platform: %v", err)
	}
	pk := &store.Project{Name: "pkgs", Kind: store.KindPackages}
	_ = e.d.Store.CreateProject(context.Background(), pk)
	if _, err := e.svc.Submit(context.Background(), pk, Request{Source: "nginx:1"}, e.user); !errors.Is(err, ErrInvalid) {
		t.Fatalf("package repository: %v", err)
	}
}

func TestStaleJobsFailed(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	j := &store.ImageImport{ProjectID: e.proj.ID, Source: "docker.io/library/nginx:1", TargetRepository: "nginx", Status: store.ImportRunning}
	if err := e.d.Store.CreateImageImport(ctx, j); err != nil {
		t.Fatal(err)
	}
	// Fresh heartbeat: kept.
	if n, _ := e.svc.SweepStale(ctx); n != 0 {
		t.Fatalf("fresh job failed: %d", n)
	}
	e.svc.StaleAfter = -time.Minute // "the process stopped a while ago"
	if n, err := e.svc.SweepStale(ctx); err != nil || n != 1 {
		t.Fatalf("sweep: %d %v", n, err)
	}
	got, _ := e.d.Store.GetImageImport(ctx, j.ID)
	if got.Status != store.ImportFailed || !strings.Contains(got.Error, "restarted") || got.FinishedAt == nil {
		t.Fatalf("%+v", got)
	}
	// A new process (Start) sweeps at once.
	j2 := &store.ImageImport{ProjectID: e.proj.ID, Source: "docker.io/library/nginx:1", TargetRepository: "nginx", Status: store.ImportQueued}
	_ = e.d.Store.CreateImageImport(ctx, j2)
	s2 := New(e.d, e.reg)
	s2.StaleAfter = -time.Minute
	sctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { s2.Start(sctx); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		got, _ := e.d.Store.GetImageImport(ctx, j2.ID)
		if got.Status == store.ImportFailed {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("restart did not fail the job")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
}

func TestImportWatchAndInspect(t *testing.T) {
	e := newEnv(t)
	e.up.AddIndex("library/redis", "7.2", 500, "linux/amd64", "linux/arm64")
	in, err := e.svc.Inspect(context.Background(), e.src("library/redis:7.2"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !in.Index || len(in.Platforms) != 2 || in.Size <= 1000 || in.TargetRepository != "library/redis" || in.TargetTag != "7.2" {
		t.Fatalf("inspect %+v", in)
	}
	j := e.run(Request{Source: e.src("library/redis:7.2"), TargetRepository: "redis", Watch: true, AutoImport: true})
	if j.Status != store.ImportDone || j.WatchID == nil {
		t.Fatalf("%+v", j)
	}
	w, err := e.d.Store.GetWatch(context.Background(), *j.WatchID)
	if err != nil {
		t.Fatal(err)
	}
	if w.Name != "redis" || w.Upstream != e.up.Host+"/library/redis" || w.Current != "7.2" || w.Policy != store.PolicySemver || !w.AutoImport || w.CurrentDigest != j.SourceDigest {
		t.Fatalf("watch %+v", w)
	}
	// Importing a newer version through the watch advances current.
	e.up.AddImage("library/redis", "7.4", "linux/amd64", 100)
	j2 := e.run(Request{Source: e.src("library/redis:7.4"), TargetRepository: "redis", Watch: true, WatchID: &w.ID})
	if j2.Status != store.ImportDone {
		t.Fatal(j2.Error)
	}
	w, _ = e.d.Store.GetWatch(context.Background(), w.ID)
	if w.Current != "7.4" {
		t.Fatalf("current %q", w.Current)
	}
}
