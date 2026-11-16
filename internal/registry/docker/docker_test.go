package docker

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"anchorage/internal/app"
	"anchorage/internal/auth"
	"anchorage/internal/config"
	"anchorage/internal/storage"
	"anchorage/internal/store"
	"anchorage/internal/store/storetest"
)

const testPassword = "secret-pw"

var (
	hashOnce sync.Once
	pwHash   string
)

type fakePolicy struct {
	mu      sync.Mutex
	blocked map[int64]bool
}

func (f *fakePolicy) CheckPull(_ context.Context, _ *store.Project, id int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.blocked[id] {
		return fmt.Errorf("artifact %d: %w", id, app.ErrBlockedByPolicy)
	}
	return nil
}

type env struct {
	t      *testing.T
	srv    *httptest.Server
	d      *app.Deps
	proj   *store.Project // private
	pub    *store.Project // public
	policy *fakePolicy
}

func newEnv(t *testing.T) *env {
	t.Helper()
	ctx := context.Background()
	st, err := storetest.Open(t)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	blobs, err := storage.NewFS(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	hashOnce.Do(func() {
		// Minimum bcrypt cost keeps the race-enabled test run fast.
		h, _ := bcrypt.GenerateFromPassword([]byte(testPassword), bcrypt.MinCost)
		pwHash = string(h)
	})
	pol := &fakePolicy{blocked: map[int64]bool{}}
	d := &app.Deps{Config: config.Default(), Store: st, Blobs: blobs, Auth: auth.New(st), Scans: app.NoopScans{}, Policy: pol,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}

	mk := func(name string, admin bool) *store.User {
		u := &store.User{Username: name, PasswordHash: pwHash, IsAdmin: admin}
		if err := st.CreateUser(ctx, u); err != nil {
			t.Fatal(err)
		}
		return u
	}
	mk("admin", true)
	dev := mk("dev", false)
	guest := mk("guest", false)
	mk("outsider", false)
	proj := &store.Project{Name: "proj"}
	pub := &store.Project{Name: "pub", Public: true}
	for _, p := range []*store.Project{proj, pub} {
		if err := st.CreateProject(ctx, p); err != nil {
			t.Fatal(err)
		}
		if err := st.SetMember(ctx, p.ID, dev.ID, store.RoleDeveloper); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.SetMember(ctx, proj.ID, guest.ID, store.RoleGuest); err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	New(d).Register(mux)
	srv := httptest.NewServer(d.Auth.Middleware(mux))
	t.Cleanup(srv.Close)
	return &env{t: t, srv: srv, d: d, proj: proj, pub: pub, policy: pol}
}

type resp struct {
	*http.Response
	body []byte
}

func (r *resp) errCode() string {
	var e struct {
		Errors []ociError `json:"errors"`
	}
	_ = json.Unmarshal(r.body, &e)
	if len(e.Errors) == 0 {
		return ""
	}
	return e.Errors[0].Code
}

func (e *env) do(method, path, user string, body []byte, hdr map[string]string) *resp {
	e.t.Helper()
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	if !strings.HasPrefix(path, "http") {
		path = e.srv.URL + path
	}
	req, err := http.NewRequest(method, path, rd)
	if err != nil {
		e.t.Fatal(err)
	}
	if user != "" {
		req.SetBasicAuth(user, testPassword)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	res, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return &resp{res, b}
}

func expect(t *testing.T, r *resp, status int) {
	t.Helper()
	if r.StatusCode != status {
		t.Fatalf("%s %s: status %d, want %d; body=%s", r.Request.Method, r.Request.URL.Path, r.StatusCode, status, r.body)
	}
}

func (e *env) pushBlob(name, user string, data []byte) string {
	e.t.Helper()
	dg := sha256Digest(data)
	r := e.do("POST", "/v2/"+name+"/blobs/uploads/?digest="+dg, user, data, nil)
	expect(e.t, r, http.StatusCreated)
	return dg
}

// pushImage uploads a config + one layer and pushes a schema2 manifest.
// It returns the manifest digest.
func (e *env) pushImage(name, ref, user, arch string, layer []byte) (string, []byte) {
	e.t.Helper()
	cfg := []byte(fmt.Sprintf(`{"architecture":%q,"os":"linux","rootfs":{"type":"layers"}}`, arch))
	cdg := e.pushBlob(name, user, cfg)
	ldg := e.pushBlob(name, user, layer)
	mf := []byte(fmt.Sprintf(`{"schemaVersion":2,"mediaType":%q,"config":{"mediaType":%q,"digest":%q,"size":%d},"layers":[{"mediaType":"application/vnd.docker.image.rootfs.diff.tar.gzip","digest":%q,"size":%d}]}`,
		MediaTypeDockerManifest, mediaTypeDockerConfig, cdg, len(cfg), ldg, len(layer)))
	r := e.do("PUT", "/v2/"+name+"/manifests/"+ref, user, mf, map[string]string{"Content-Type": MediaTypeDockerManifest})
	expect(e.t, r, http.StatusCreated)
	dg := sha256Digest(mf)
	if got := r.Header.Get("Docker-Content-Digest"); got != dg {
		e.t.Fatalf("Docker-Content-Digest = %q, want %q", got, dg)
	}
	return dg, mf
}

// ---------- tests ----------

func TestParsePath(t *testing.T) {
	cases := map[string]route{
		"/v2/":                            {kind: "base"},
		"/v2/_catalog":                    {kind: "catalog"},
		"/v2/p/a/b/tags/list":             {"tags", "p/a/b", ""},
		"/v2/p/a/manifests/latest":        {"manifest", "p/a", "latest"},
		"/v2/p/blobs/x/blobs/sha256:ab":   {"blob", "p/blobs/x", "sha256:ab"},
		"/v2/p/a/blobs/uploads/":          {"upload", "p/a", ""},
		"/v2/p/a/blobs/uploads":           {"upload", "p/a", ""},
		"/v2/p/a/blobs/uploads/1234-abcd": {"upload", "p/a", "1234-abcd"},
		"/v2/p/a/referrers/sha256:ab":     {"referrers", "p/a", "sha256:ab"},
	}
	for in, want := range cases {
		got, ok := parsePath(in)
		if !ok || got != want {
			t.Errorf("parsePath(%q) = %+v, %v; want %+v", in, got, ok, want)
		}
	}
	if _, ok := parsePath("/v2/p/a/whatever"); ok {
		t.Error("expected unknown route")
	}
	if BlobKey("sha256:abcdef") != "docker/blobs/sha256/ab/abcdef" {
		t.Error("BlobKey layout")
	}
}

func TestBaseChallenge(t *testing.T) {
	e := newEnv(t)
	r := e.do("GET", "/v2/", "", nil, nil)
	expect(t, r, http.StatusUnauthorized)
	if r.Header.Get("WWW-Authenticate") != `Basic realm="Anchorage"` {
		t.Fatalf("challenge = %q", r.Header.Get("WWW-Authenticate"))
	}
	if r.errCode() != codeUnauthorized {
		t.Fatalf("code = %s", r.errCode())
	}
	r = e.do("GET", "/v2/", "dev", nil, nil)
	expect(t, r, http.StatusOK)
	if string(r.body) != "{}" || r.Header.Get("Docker-Distribution-API-Version") != "registry/2.0" {
		t.Fatalf("body=%s headers=%v", r.body, r.Header)
	}
	req, _ := http.NewRequest("GET", e.srv.URL+"/v2/", nil)
	req.SetBasicAuth("dev", "wrong")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong password: %d", res.StatusCode)
	}
}

func TestMonolithicUploadAndBlobFetch(t *testing.T) {
	e := newEnv(t)
	data := []byte("hello monolithic blob")
	dg := sha256Digest(data)
	r := e.do("POST", "/v2/proj/app/blobs/uploads/?digest="+dg, "dev", data, nil)
	expect(t, r, http.StatusCreated)
	if r.Header.Get("Location") != "/v2/proj/app/blobs/"+dg || r.Header.Get("Docker-Content-Digest") != dg {
		t.Fatalf("headers: %v", r.Header)
	}
	r = e.do("HEAD", "/v2/proj/app/blobs/"+dg, "dev", nil, nil)
	expect(t, r, http.StatusOK)
	if r.Header.Get("Content-Length") != fmt.Sprint(len(data)) || r.Header.Get("Docker-Content-Digest") != dg {
		t.Fatalf("HEAD headers: %v", r.Header)
	}
	r = e.do("GET", "/v2/proj/app/blobs/"+dg, "dev", nil, nil)
	expect(t, r, http.StatusOK)
	if !bytes.Equal(r.body, data) {
		t.Fatalf("body = %q", r.body)
	}
	r = e.do("GET", "/v2/proj/app/blobs/"+dg, "dev", nil, map[string]string{"Range": "bytes=6-15"})
	expect(t, r, http.StatusPartialContent)
	if string(r.body) != "monolithic" {
		t.Fatalf("range body = %q", r.body)
	}
	if _, err := e.d.Blobs.Stat(context.Background(), BlobKey(dg)); err != nil {
		t.Fatalf("blob not at expected key: %v", err)
	}
	// Blob is not visible from another repository (no link).
	r = e.do("HEAD", "/v2/proj/other/blobs/"+dg, "dev", nil, nil)
	expect(t, r, http.StatusNotFound)
	// Unknown blob.
	r = e.do("GET", "/v2/proj/app/blobs/"+sha256Digest([]byte("nope")), "dev", nil, nil)
	expect(t, r, http.StatusNotFound)
	if r.errCode() != codeBlobUnknown {
		t.Fatalf("code = %s", r.errCode())
	}
	// Delete blob link (developer lacks delete; admin can).
	expect(t, e.do("DELETE", "/v2/proj/app/blobs/"+dg, "dev", nil, nil), http.StatusForbidden)
	expect(t, e.do("DELETE", "/v2/proj/app/blobs/"+dg, "admin", nil, nil), http.StatusAccepted)
	expect(t, e.do("HEAD", "/v2/proj/app/blobs/"+dg, "dev", nil, nil), http.StatusNotFound)
}

func TestChunkedUpload(t *testing.T) {
	e := newEnv(t)
	parts := [][]byte{[]byte("chunk-one|"), []byte("chunk-two|"), []byte("final")}
	full := bytes.Join(parts, nil)
	dg := sha256Digest(full)

	r := e.do("POST", "/v2/proj/app/blobs/uploads/", "dev", nil, nil)
	expect(t, r, http.StatusAccepted)
	loc := r.Header.Get("Location")
	uuid := r.Header.Get("Docker-Upload-UUID")
	if !strings.HasPrefix(loc, "/v2/proj/app/blobs/uploads/") || uuid == "" || !strings.HasSuffix(loc, uuid) {
		t.Fatalf("location %q uuid %q", loc, uuid)
	}
	if r.Header.Get("Range") != "0-0" {
		t.Fatalf("range = %q", r.Header.Get("Range"))
	}

	r = e.do("PATCH", loc, "dev", parts[0], map[string]string{"Content-Range": "0-9", "Content-Type": "application/octet-stream"})
	expect(t, r, http.StatusAccepted)
	if r.Header.Get("Range") != "0-9" {
		t.Fatalf("range after chunk1 = %q", r.Header.Get("Range"))
	}
	loc = r.Header.Get("Location")
	// Out-of-order chunk.
	r = e.do("PATCH", loc, "dev", parts[1], map[string]string{"Content-Range": "5-14"})
	expect(t, r, http.StatusRequestedRangeNotSatisfiable)
	// Streamed chunk without Content-Range.
	r = e.do("PATCH", loc, "dev", parts[1], nil)
	expect(t, r, http.StatusAccepted)
	if r.Header.Get("Range") != "0-19" {
		t.Fatalf("range after chunk2 = %q", r.Header.Get("Range"))
	}
	r = e.do("GET", loc, "dev", nil, nil)
	expect(t, r, http.StatusNoContent)
	if r.Header.Get("Range") != "0-19" {
		t.Fatalf("status range = %q", r.Header.Get("Range"))
	}
	// Upload is scoped to its repository.
	expect(t, e.do("GET", "/v2/proj/other/blobs/uploads/"+uuid, "dev", nil, nil), http.StatusNotFound)

	keys, _ := e.d.Blobs.List(context.Background(), "docker/uploads/"+uuid+"/")
	if len(keys) != 2 {
		t.Fatalf("chunk objects = %v", keys)
	}
	r = e.do("PUT", loc+"?digest="+dg, "dev", parts[2], nil)
	expect(t, r, http.StatusCreated)
	if r.Header.Get("Docker-Content-Digest") != dg || r.Header.Get("Location") != "/v2/proj/app/blobs/"+dg {
		t.Fatalf("headers %v", r.Header)
	}
	r = e.do("GET", "/v2/proj/app/blobs/"+dg, "dev", nil, nil)
	expect(t, r, http.StatusOK)
	if !bytes.Equal(r.body, full) {
		t.Fatalf("assembled blob = %q", r.body)
	}
	keys, _ = e.d.Blobs.List(context.Background(), "docker/uploads/")
	if len(keys) != 0 {
		t.Fatalf("upload chunks not cleaned: %v", keys)
	}
	r = e.do("GET", loc, "dev", nil, nil)
	expect(t, r, http.StatusNotFound)
	if r.errCode() != codeBlobUploadUnknown {
		t.Fatalf("code = %s", r.errCode())
	}

	// Cancel an upload.
	r = e.do("POST", "/v2/proj/app/blobs/uploads/", "dev", nil, nil)
	loc = r.Header.Get("Location")
	expect(t, e.do("PATCH", loc, "dev", []byte("x"), nil), http.StatusAccepted)
	expect(t, e.do("DELETE", loc, "dev", nil, nil), http.StatusNoContent)
	expect(t, e.do("GET", loc, "dev", nil, nil), http.StatusNotFound)
}

func TestDigestMismatch(t *testing.T) {
	e := newEnv(t)
	wrong := sha256Digest([]byte("something else"))
	r := e.do("POST", "/v2/proj/app/blobs/uploads/?digest="+wrong, "dev", []byte("payload"), nil)
	expect(t, r, http.StatusBadRequest)
	if r.errCode() != codeDigestInvalid {
		t.Fatalf("code = %s", r.errCode())
	}
	if _, err := e.d.Blobs.Stat(context.Background(), BlobKey(wrong)); err == nil {
		t.Fatal("blob stored under wrong digest")
	}
	// Chunked path.
	r = e.do("POST", "/v2/proj/app/blobs/uploads/", "dev", nil, nil)
	loc := r.Header.Get("Location")
	e.do("PATCH", loc, "dev", []byte("payload"), nil)
	r = e.do("PUT", loc+"?digest="+wrong, "dev", nil, nil)
	expect(t, r, http.StatusBadRequest)
	if r.errCode() != codeDigestInvalid {
		t.Fatalf("code = %s", r.errCode())
	}
	r = e.do("PUT", loc+"?digest=md5:zzz", "dev", nil, nil)
	expect(t, r, http.StatusBadRequest)
}

func TestManifestUnknownBlob(t *testing.T) {
	e := newEnv(t)
	cfg := e.pushBlob("proj/app", "dev", []byte(`{"architecture":"amd64","os":"linux"}`))
	missing := sha256Digest([]byte("missing layer"))
	mf := fmt.Sprintf(`{"schemaVersion":2,"mediaType":%q,"config":{"mediaType":%q,"digest":%q,"size":10},"layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","digest":%q,"size":5}]}`,
		MediaTypeOCIManifest, mediaTypeOCIConfig, cfg, missing)
	r := e.do("PUT", "/v2/proj/app/manifests/v1", "dev", []byte(mf), map[string]string{"Content-Type": MediaTypeOCIManifest})
	expect(t, r, http.StatusBadRequest)
	if r.errCode() != codeManifestBlobUnknown {
		t.Fatalf("code = %s body=%s", r.errCode(), r.body)
	}
	// Garbage manifest.
	r = e.do("PUT", "/v2/proj/app/manifests/v1", "dev", []byte(`{not json`), map[string]string{"Content-Type": MediaTypeOCIManifest})
	expect(t, r, http.StatusBadRequest)
	if r.errCode() != codeManifestInvalid {
		t.Fatalf("code = %s", r.errCode())
	}
	// Invalid tag.
	r = e.do("PUT", "/v2/proj/app/manifests/-bad", "dev", []byte(mf), map[string]string{"Content-Type": MediaTypeOCIManifest})
	expect(t, r, http.StatusBadRequest)
	if r.errCode() != codeTagInvalid {
		t.Fatalf("code = %s", r.errCode())
	}
	// Invalid name.
	r = e.do("GET", "/v2/proj/App/tags/list", "dev", nil, nil)
	expect(t, r, http.StatusBadRequest)
	if r.errCode() != codeNameInvalid {
		t.Fatalf("code = %s", r.errCode())
	}
	r = e.do("GET", "/v2/nosuch/app/tags/list", "dev", nil, nil)
	expect(t, r, http.StatusNotFound)
	if r.errCode() != codeNameUnknown {
		t.Fatalf("code = %s", r.errCode())
	}
}

func TestManifestPushPull(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	layer := bytes.Repeat([]byte("L"), 1000)
	dg, mf := e.pushImage("proj/team/app", "v1", "dev", "arm64", layer)

	for _, ref := range []string{"v1", dg} {
		r := e.do("GET", "/v2/proj/team/app/manifests/"+ref, "guest", nil, map[string]string{"Accept": MediaTypeDockerManifest})
		expect(t, r, http.StatusOK)
		if !bytes.Equal(r.body, mf) || r.Header.Get("Content-Type") != MediaTypeDockerManifest || r.Header.Get("Docker-Content-Digest") != dg {
			t.Fatalf("GET %s: ct=%q dg=%q", ref, r.Header.Get("Content-Type"), r.Header.Get("Docker-Content-Digest"))
		}
		r = e.do("HEAD", "/v2/proj/team/app/manifests/"+ref, "guest", nil, nil)
		expect(t, r, http.StatusOK)
		if r.Header.Get("Content-Length") != fmt.Sprint(len(mf)) || len(r.body) != 0 {
			t.Fatalf("HEAD: %v", r.Header)
		}
	}
	expect(t, e.do("GET", "/v2/proj/team/app/manifests/nope", "dev", nil, nil), http.StatusNotFound)

	a, err := e.d.Store.ResolveDockerTag(ctx, e.proj.ID, "team/app", "v1")
	if err != nil {
		t.Fatal(err)
	}
	if a.Format != "docker" || a.Name != "team/app" || a.Version != dg || a.Digest != dg || a.MediaType != MediaTypeDockerManifest {
		t.Fatalf("artifact = %+v", a)
	}
	if a.Size != int64(len(mf)+len(layer)) || a.PushedBy != "dev" {
		t.Fatalf("size=%d pushed_by=%s", a.Size, a.PushedBy)
	}
	var meta Metadata
	if err := json.Unmarshal(a.Metadata, &meta); err != nil {
		t.Fatal(err)
	}
	if meta.Architecture != "arm64" || meta.OS != "linux" || len(meta.Layers) != 1 || meta.Config == "" ||
		len(meta.Tags) != 1 || meta.Tags[0] != "v1" || meta.Repository != "proj/team/app" {
		t.Fatalf("meta = %+v", meta)
	}

	// Add a second tag for the same manifest, then move "v1" to a new image.
	r := e.do("PUT", "/v2/proj/team/app/manifests/latest", "dev", mf, map[string]string{"Content-Type": MediaTypeDockerManifest})
	expect(t, r, http.StatusCreated)
	tags, _ := e.d.Store.ListDockerTags(ctx, a.ID)
	if strings.Join(tags, ",") != "latest,v1" {
		t.Fatalf("tags = %v", tags)
	}
	dg2, _ := e.pushImage("proj/team/app", "v1", "dev", "amd64", []byte("other layer"))
	if dg2 == dg {
		t.Fatal("same digest")
	}
	a, _ = e.d.Store.GetArtifact(ctx, a.ID)
	_ = json.Unmarshal(a.Metadata, &meta)
	if strings.Join(meta.Tags, ",") != "latest" {
		t.Fatalf("old artifact tags = %v", meta.Tags)
	}

	r = e.do("GET", "/v2/proj/team/app/tags/list", "guest", nil, nil)
	expect(t, r, http.StatusOK)
	var tl struct {
		Name string   `json:"name"`
		Tags []string `json:"tags"`
	}
	_ = json.Unmarshal(r.body, &tl)
	if tl.Name != "proj/team/app" || strings.Join(tl.Tags, ",") != "latest,v1" {
		t.Fatalf("tags list = %+v", tl)
	}
	r = e.do("GET", "/v2/proj/team/app/tags/list?n=1", "guest", nil, nil)
	expect(t, r, http.StatusOK)
	_ = json.Unmarshal(r.body, &tl)
	if strings.Join(tl.Tags, ",") != "latest" || !strings.Contains(r.Header.Get("Link"), `rel="next"`) ||
		!strings.Contains(r.Header.Get("Link"), "last=latest") {
		t.Fatalf("page1 = %+v link=%q", tl, r.Header.Get("Link"))
	}
	r = e.do("GET", "/v2/proj/team/app/tags/list?n=1&last=latest", "guest", nil, nil)
	_ = json.Unmarshal(r.body, &tl)
	if strings.Join(tl.Tags, ",") != "v1" || r.Header.Get("Link") != "" {
		t.Fatalf("page2 = %+v link=%q", tl, r.Header.Get("Link"))
	}
	expect(t, e.do("GET", "/v2/proj/none/tags/list", "dev", nil, nil), http.StatusNotFound)

	// Push by digest (untagged).
	r = e.do("PUT", "/v2/proj/team/app/manifests/"+dg, "dev", mf, map[string]string{"Content-Type": MediaTypeDockerManifest})
	expect(t, r, http.StatusCreated)
	r = e.do("PUT", "/v2/proj/team/app/manifests/"+dg2, "dev", mf, map[string]string{"Content-Type": MediaTypeDockerManifest})
	expect(t, r, http.StatusBadRequest)
	if r.errCode() != codeDigestInvalid {
		t.Fatalf("code = %s", r.errCode())
	}
}

func TestCatalogFiltering(t *testing.T) {
	e := newEnv(t)
	e.pushImage("proj/private-app", "v1", "dev", "amd64", []byte("a"))
	e.pushImage("pub/public-app", "v1", "dev", "amd64", []byte("b"))
	e.pushImage("pub/zeta", "v1", "dev", "amd64", []byte("c"))

	cat := func(user, q string) ([]string, string) {
		r := e.do("GET", "/v2/_catalog"+q, user, nil, nil)
		expect(t, r, http.StatusOK)
		var c struct {
			Repositories []string `json:"repositories"`
		}
		_ = json.Unmarshal(r.body, &c)
		return c.Repositories, r.Header.Get("Link")
	}
	if got, _ := cat("dev", ""); strings.Join(got, ",") != "proj/private-app,pub/public-app,pub/zeta" {
		t.Fatalf("dev catalog = %v", got)
	}
	if got, _ := cat("outsider", ""); strings.Join(got, ",") != "pub/public-app,pub/zeta" {
		t.Fatalf("outsider catalog = %v", got)
	}
	if got, _ := cat("", ""); strings.Join(got, ",") != "pub/public-app,pub/zeta" {
		t.Fatalf("anonymous catalog = %v", got)
	}
	got, link := cat("admin", "?n=2")
	if strings.Join(got, ",") != "proj/private-app,pub/public-app" || !strings.Contains(link, "last=pub%2Fpublic-app") {
		t.Fatalf("admin page = %v link=%q", got, link)
	}
	if got, link = cat("admin", "?n=2&last=pub/public-app"); strings.Join(got, ",") != "pub/zeta" || link != "" {
		t.Fatalf("admin page2 = %v link=%q", got, link)
	}
}

func TestAuthorization(t *testing.T) {
	e := newEnv(t)
	dg, _ := e.pushImage("proj/app", "v1", "dev", "amd64", []byte("layer"))
	e.pushImage("pub/app", "v1", "dev", "amd64", []byte("layer"))

	// Guest cannot push.
	r := e.do("POST", "/v2/proj/app/blobs/uploads/", "guest", nil, nil)
	expect(t, r, http.StatusForbidden)
	if r.errCode() != codeDenied {
		t.Fatalf("code = %s", r.errCode())
	}
	expect(t, e.do("PUT", "/v2/proj/app/manifests/v2", "guest", []byte("{}"), nil), http.StatusForbidden)
	// Outsider cannot pull private.
	expect(t, e.do("GET", "/v2/proj/app/manifests/v1", "outsider", nil, nil), http.StatusForbidden)
	// Anonymous on private: 401 with challenge.
	r = e.do("GET", "/v2/proj/app/manifests/v1", "", nil, nil)
	expect(t, r, http.StatusUnauthorized)
	if r.Header.Get("WWW-Authenticate") == "" || r.errCode() != codeUnauthorized {
		t.Fatalf("missing challenge: %v %s", r.Header, r.body)
	}
	// Anonymous on unknown project: 401 too (no project enumeration).
	expect(t, e.do("GET", "/v2/ghost/app/manifests/v1", "", nil, nil), http.StatusUnauthorized)
	// Anonymous on public can pull, but not push.
	expect(t, e.do("GET", "/v2/pub/app/manifests/v1", "", nil, nil), http.StatusOK)
	expect(t, e.do("GET", "/v2/pub/app/tags/list", "", nil, nil), http.StatusOK)
	expect(t, e.do("POST", "/v2/pub/app/blobs/uploads/", "", nil, nil), http.StatusUnauthorized)
	// Developer cannot delete; admin can.
	expect(t, e.do("DELETE", "/v2/proj/app/manifests/"+dg, "dev", nil, nil), http.StatusForbidden)
	expect(t, e.do("DELETE", "/v2/proj/app/manifests/"+dg, "admin", nil, nil), http.StatusAccepted)
}

func TestDeleteManifest(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	dg, mf := e.pushImage("proj/app", "v1", "admin", "amd64", []byte("layer"))
	expect(t, e.do("PUT", "/v2/proj/app/manifests/v2", "admin", mf, map[string]string{"Content-Type": MediaTypeDockerManifest}), http.StatusCreated)

	// Delete a tag only.
	expect(t, e.do("DELETE", "/v2/proj/app/manifests/v2", "admin", nil, nil), http.StatusAccepted)
	expect(t, e.do("GET", "/v2/proj/app/manifests/v2", "admin", nil, nil), http.StatusNotFound)
	expect(t, e.do("GET", "/v2/proj/app/manifests/v1", "admin", nil, nil), http.StatusOK)
	a, _ := e.d.Store.FindArtifact(ctx, e.proj.ID, "docker", "app", dg)
	var meta Metadata
	_ = json.Unmarshal(a.Metadata, &meta)
	if strings.Join(meta.Tags, ",") != "v1" {
		t.Fatalf("tags after tag delete = %v", meta.Tags)
	}
	// Delete the manifest by digest: tags go too.
	expect(t, e.do("DELETE", "/v2/proj/app/manifests/"+dg, "admin", nil, nil), http.StatusAccepted)
	r := e.do("GET", "/v2/proj/app/manifests/v1", "admin", nil, nil)
	expect(t, r, http.StatusNotFound)
	if r.errCode() != codeManifestUnknown {
		t.Fatalf("code = %s", r.errCode())
	}
	expect(t, e.do("GET", "/v2/proj/app/manifests/"+dg, "admin", nil, nil), http.StatusNotFound)
	expect(t, e.do("DELETE", "/v2/proj/app/manifests/"+dg, "admin", nil, nil), http.StatusNotFound)
	if _, err := e.d.Store.FindArtifact(ctx, e.proj.ID, "docker", "app", dg); err != store.ErrNotFound {
		t.Fatalf("artifact still present: %v", err)
	}
}

func TestManifestIndex(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	amd, amdMf := e.pushImage("proj/multi", "amd64", "dev", "amd64", []byte("amd layer"))
	arm, armMf := e.pushImage("proj/multi", "arm64", "dev", "arm64", []byte("arm layer"))
	mkIndex := func(children ...string) []byte {
		var parts []string
		for _, c := range children {
			parts = append(parts, c)
		}
		return []byte(fmt.Sprintf(`{"schemaVersion":2,"mediaType":%q,"manifests":[%s]}`, MediaTypeOCIIndex, strings.Join(parts, ",")))
	}
	desc := func(dg string, size int, arch string) string {
		return fmt.Sprintf(`{"mediaType":%q,"digest":%q,"size":%d,"platform":{"architecture":%q,"os":"linux"}}`, MediaTypeDockerManifest, dg, size, arch)
	}
	idx := mkIndex(desc(amd, len(amdMf), "amd64"), desc(arm, len(armMf), "arm64"))
	r := e.do("PUT", "/v2/proj/multi/manifests/latest", "dev", idx, map[string]string{"Content-Type": MediaTypeOCIIndex})
	expect(t, r, http.StatusCreated)
	r = e.do("GET", "/v2/proj/multi/manifests/latest", "dev", nil, nil)
	expect(t, r, http.StatusOK)
	if r.Header.Get("Content-Type") != MediaTypeOCIIndex || !bytes.Equal(r.body, idx) {
		t.Fatalf("index GET ct=%q", r.Header.Get("Content-Type"))
	}
	a, err := e.d.Store.ResolveDockerTag(ctx, e.proj.ID, "multi", "latest")
	if err != nil {
		t.Fatal(err)
	}
	var meta Metadata
	_ = json.Unmarshal(a.Metadata, &meta)
	if len(meta.Manifests) != 2 || meta.Manifests[1].Platform.Architecture != "arm64" {
		t.Fatalf("index meta = %+v", meta)
	}
	// Docker manifest list with an unknown child.
	bad := []byte(fmt.Sprintf(`{"schemaVersion":2,"mediaType":%q,"manifests":[%s]}`, MediaTypeDockerManifestList,
		desc(sha256Digest([]byte("ghost")), 10, "s390x")))
	r = e.do("PUT", "/v2/proj/multi/manifests/broken", "dev", bad, map[string]string{"Content-Type": MediaTypeDockerManifestList})
	expect(t, r, http.StatusBadRequest)
	if r.errCode() != codeManifestBlobUnknown {
		t.Fatalf("code = %s", r.errCode())
	}
	// Content-Type / mediaType mismatch.
	r = e.do("PUT", "/v2/proj/multi/manifests/x", "dev", idx, map[string]string{"Content-Type": MediaTypeDockerManifestList})
	expect(t, r, http.StatusBadRequest)
}

func TestReferrers(t *testing.T) {
	e := newEnv(t)
	subj, subjMf := e.pushImage("proj/app", "v1", "dev", "amd64", []byte("layer"))
	empty := e.pushBlob("proj/app", "dev", []byte("{}"))
	sbom := e.pushBlob("proj/app", "dev", []byte(`{"sbom":true}`))
	art := []byte(fmt.Sprintf(`{"schemaVersion":2,"mediaType":%q,"artifactType":"application/spdx+json","config":{"mediaType":"application/vnd.oci.empty.v1+json","digest":%q,"size":2},"layers":[{"mediaType":"application/spdx+json","digest":%q,"size":13}],"subject":{"mediaType":%q,"digest":%q,"size":%d}}`,
		MediaTypeOCIManifest, empty, sbom, MediaTypeDockerManifest, subj, len(subjMf)))
	r := e.do("PUT", "/v2/proj/app/manifests/"+sha256Digest(art), "dev", art, map[string]string{"Content-Type": MediaTypeOCIManifest})
	expect(t, r, http.StatusCreated)
	if r.Header.Get("OCI-Subject") != subj {
		t.Fatalf("OCI-Subject = %q", r.Header.Get("OCI-Subject"))
	}
	r = e.do("GET", "/v2/proj/app/referrers/"+subj, "guest", nil, nil)
	expect(t, r, http.StatusOK)
	var idx manifest
	_ = json.Unmarshal(r.body, &idx)
	if len(idx.Manifests) != 1 || idx.Manifests[0].Digest != sha256Digest(art) || idx.Manifests[0].ArtifactType != "application/spdx+json" ||
		idx.Manifests[0].Size != int64(len(art)) {
		t.Fatalf("referrers = %s", r.body)
	}
	r = e.do("GET", "/v2/proj/app/referrers/"+subj+"?artifactType=application/other", "guest", nil, nil)
	_ = json.Unmarshal(r.body, &idx)
	if len(idx.Manifests) != 0 || r.Header.Get("OCI-Filters-Applied") != "artifactType" {
		t.Fatalf("filtered referrers = %s", r.body)
	}
}

func TestCrossRepoMount(t *testing.T) {
	e := newEnv(t)
	dg := e.pushBlob("proj/src", "admin", []byte("shared layer"))
	r := e.do("POST", "/v2/pub/dst/blobs/uploads/?mount="+dg+"&from=proj/src", "dev", nil, nil)
	expect(t, r, http.StatusCreated)
	if r.Header.Get("Location") != "/v2/pub/dst/blobs/"+dg {
		t.Fatalf("location = %q", r.Header.Get("Location"))
	}
	expect(t, e.do("HEAD", "/v2/pub/dst/blobs/"+dg, "dev", nil, nil), http.StatusOK)
	// Guest has pull on proj but no push on pub, so it cannot mount into pub.
	expect(t, e.do("POST", "/v2/pub/other/blobs/uploads/?mount="+dg+"&from=proj/src", "guest", nil, nil), http.StatusForbidden)
	// Source not readable by caller -> falls back to a regular upload (202).
	ctx := context.Background()
	other := &store.Project{Name: "secret"}
	_ = e.d.Store.CreateProject(ctx, other)
	sdg := e.pushBlob("secret/x", "admin", []byte("secret layer"))
	r = e.do("POST", "/v2/pub/dst/blobs/uploads/?mount="+sdg+"&from=secret/x", "dev", nil, nil)
	expect(t, r, http.StatusAccepted)
	expect(t, e.do("HEAD", "/v2/pub/dst/blobs/"+sdg, "dev", nil, nil), http.StatusNotFound)
}

func TestPolicyBlock(t *testing.T) {
	e := newEnv(t)
	dg, _ := e.pushImage("proj/app", "v1", "dev", "amd64", []byte("vulnerable"))
	a, _ := e.d.Store.FindArtifact(context.Background(), e.proj.ID, "docker", "app", dg)
	e.policy.mu.Lock()
	e.policy.blocked[a.ID] = true
	e.policy.mu.Unlock()
	r := e.do("GET", "/v2/proj/app/manifests/v1", "dev", nil, nil)
	expect(t, r, http.StatusPreconditionFailed)
	if r.errCode() != codeDenied {
		t.Fatalf("code = %s", r.errCode())
	}
	expect(t, e.do("GET", "/v2/proj/app/manifests/"+dg, "dev", nil, nil), http.StatusPreconditionFailed)
}

func (e *env) setQuota(q int64) {
	e.t.Helper()
	e.proj.QuotaBytes = q
	if err := e.d.Store.UpdateProject(context.Background(), e.proj); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) usage() int64 {
	e.t.Helper()
	u, err := e.d.Store.ProjectQuotaUsage(context.Background(), e.proj.ID, time.Now().Add(-GCUploadMaxAge), "")
	if err != nil {
		e.t.Fatal(err)
	}
	return u
}

func expectQuota(t *testing.T, r *resp) {
	t.Helper()
	expect(t, r, http.StatusRequestEntityTooLarge)
	if r.errCode() != codeDenied {
		t.Fatalf("code = %s, body=%s", r.errCode(), r.body)
	}
}

func TestQuota(t *testing.T) {
	e := newEnv(t)
	e.setQuota(1000)
	e.pushImage("proj/app", "small", "dev", "amd64", []byte("tiny"))
	big := bytes.Repeat([]byte("x"), 300)
	cfg := []byte(`{"architecture":"amd64","os":"linux"}`)
	cdg := e.pushBlob("proj/app", "dev", cfg)
	ldg := e.pushBlob("proj/app", "dev", big)
	mf := []byte(fmt.Sprintf(`{"schemaVersion":2,"mediaType":%q,"config":{"mediaType":%q,"digest":%q,"size":%d},"layers":[{"mediaType":"application/vnd.docker.image.rootfs.diff.tar.gzip","digest":%q,"size":%d}]}`,
		MediaTypeDockerManifest, mediaTypeDockerConfig, cdg, len(cfg), ldg, len(big)))
	// The manifest body itself no longer fits.
	if used := e.usage(); used+int64(len(mf)) <= 1000 {
		t.Fatalf("test setup: usage %d + manifest %d fits the quota", used, len(mf))
	}
	r := e.do("PUT", "/v2/proj/app/manifests/big", "dev", mf, map[string]string{"Content-Type": MediaTypeDockerManifest})
	expectQuota(t, r)
	// A blob larger than the remaining quota is rejected at upload time.
	y := bytes.Repeat([]byte("y"), 700)
	expectQuota(t, e.do("POST", "/v2/proj/app/blobs/uploads/?digest="+sha256Digest(y), "dev", y, nil))
}

// Reviewer scenario: blobs without a manifest and in-progress uploads count.
func TestQuotaBlobsWithoutManifest(t *testing.T) {
	e := newEnv(t)
	e.setQuota(1000)
	var first []byte
	for i := 0; i < 5; i++ {
		b := bytes.Repeat([]byte{byte('a' + i)}, 900)
		r := e.do("POST", "/v2/proj/app/blobs/uploads/?digest="+sha256Digest(b), "dev", b, nil)
		if i == 0 {
			expect(t, r, http.StatusCreated)
			first = b
			continue
		}
		expectQuota(t, r)
	}
	if u := e.usage(); u != 900 {
		t.Fatalf("usage = %d, want 900", u)
	}
	// The same digest in another repository of the project is counted once.
	e.pushBlob("proj/other", "dev", first)
	if u := e.usage(); u != 900 {
		t.Fatalf("usage after re-link = %d, want 900", u)
	}
	// Deleting both links frees the quota.
	expect(t, e.do("DELETE", "/v2/proj/app/blobs/"+sha256Digest(first), "admin", nil, nil), http.StatusAccepted)
	expect(t, e.do("DELETE", "/v2/proj/other/blobs/"+sha256Digest(first), "admin", nil, nil), http.StatusAccepted)
	if u := e.usage(); u != 0 {
		t.Fatalf("usage after delete = %d, want 0", u)
	}

	// A single 5000-byte PATCH is rejected and the upload is discarded.
	r := e.do("POST", "/v2/proj/app/blobs/uploads/", "dev", nil, nil)
	expect(t, r, http.StatusAccepted)
	loc := r.Header.Get("Location")
	expectQuota(t, e.do("PATCH", loc, "dev", bytes.Repeat([]byte("z"), 5000), nil))
	expect(t, e.do("GET", loc, "dev", nil, nil), http.StatusNotFound)
	if keys, _ := e.d.Blobs.List(context.Background(), "docker/uploads/"); len(keys) != 0 {
		t.Fatalf("chunks left after rejected PATCH: %v", keys)
	}

	// Same with a streamed body of unknown length (chunked transfer encoding).
	r = e.do("POST", "/v2/proj/app/blobs/uploads/", "dev", nil, nil)
	loc = e.srv.URL + r.Header.Get("Location")
	req, _ := http.NewRequest("PATCH", loc, io.MultiReader(bytes.NewReader(bytes.Repeat([]byte("z"), 5000))))
	req.SetBasicAuth("dev", testPassword)
	res, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("streamed PATCH status = %d, want 413", res.StatusCode)
	}
	if keys, _ := e.d.Blobs.List(context.Background(), "docker/uploads/"); len(keys) != 0 {
		t.Fatalf("chunks left after rejected streamed PATCH: %v", keys)
	}

	// In-progress uploads count: 600 bytes pending leave room for < 400.
	r = e.do("POST", "/v2/proj/app/blobs/uploads/", "dev", nil, nil)
	pending := r.Header.Get("Location")
	pendingUUID := r.Header.Get("Docker-Upload-UUID")
	expect(t, e.do("PATCH", pending, "dev", bytes.Repeat([]byte("p"), 600), nil), http.StatusAccepted)
	if u := e.usage(); u != 600 {
		t.Fatalf("usage with pending upload = %d, want 600", u)
	}
	b5 := bytes.Repeat([]byte("q"), 500)
	expectQuota(t, e.do("POST", "/v2/proj/app/blobs/uploads/?digest="+sha256Digest(b5), "dev", b5, nil))
	// Chunks of one upload add up: a second 500-byte PATCH crosses the quota.
	expectQuota(t, e.do("PATCH", pending, "dev", b5, nil))
	// Abandoned uploads (idle longer than GCUploadMaxAge) are not counted.
	r = e.do("POST", "/v2/proj/app/blobs/uploads/", "dev", nil, nil)
	stale := r.Header.Get("Docker-Upload-UUID")
	expect(t, e.do("PATCH", r.Header.Get("Location"), "dev", bytes.Repeat([]byte("s"), 600), nil), http.StatusAccepted)
	if _, err := e.d.Store.DB.Exec(`UPDATE docker_uploads SET updated_unix=? WHERE uuid=?`, time.Now().Add(-2*GCUploadMaxAge).Unix(), stale); err != nil {
		t.Fatal(err)
	}
	if u := e.usage(); u != 0 { // the 600-byte upload above was dropped by the rejected PATCH
		t.Fatalf("usage with stale upload = %d, want 0 (pending %s)", u, pendingUUID)
	}
	expect(t, e.do("POST", "/v2/proj/app/blobs/uploads/?digest="+sha256Digest(b5), "dev", b5, nil), http.StatusCreated)
}

func TestQuotaMount(t *testing.T) {
	e := newEnv(t)
	e.setQuota(1000)
	small := e.pushBlob("pub/src", "dev", bytes.Repeat([]byte("m"), 400))
	large := e.pushBlob("pub/src", "dev", bytes.Repeat([]byte("n"), 700))
	expect(t, e.do("POST", "/v2/proj/a/blobs/uploads/?mount="+small+"&from=pub/src", "dev", nil, nil), http.StatusCreated)
	// Mounting a blob already held by the project (another repo) is free.
	expect(t, e.do("POST", "/v2/proj/b/blobs/uploads/?mount="+small+"&from=proj/a", "dev", nil, nil), http.StatusCreated)
	if u := e.usage(); u != 400 {
		t.Fatalf("usage = %d, want 400", u)
	}
	expectQuota(t, e.do("POST", "/v2/proj/a/blobs/uploads/?mount="+large+"&from=pub/src", "dev", nil, nil))
	expect(t, e.do("HEAD", "/v2/proj/a/blobs/"+large, "dev", nil, nil), http.StatusNotFound)
}

func TestPolicyBlocksLayers(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	layer := []byte("vulnerable layer")
	dg, mfb := e.pushImage("proj/app", "v1", "dev", "amd64", layer)
	var mf manifest
	_ = json.Unmarshal(mfb, &mf)
	a, _ := e.d.Store.FindArtifact(ctx, e.proj.ID, "docker", "app", dg)
	e.policy.mu.Lock()
	e.policy.blocked[a.ID] = true
	e.policy.mu.Unlock()
	ldg, cdg := mf.Layers[0].Digest, mf.Config.Digest

	// Without prevent_vulnerable the policy is not consulted for blobs.
	expect(t, e.do("GET", "/v2/proj/app/blobs/"+ldg, "dev", nil, nil), http.StatusOK)

	e.proj.PreventVulnerable = true
	if err := e.d.Store.UpdateProject(ctx, e.proj); err != nil {
		t.Fatal(err)
	}
	r := e.do("GET", "/v2/proj/app/blobs/"+ldg, "dev", nil, nil)
	expect(t, r, http.StatusPreconditionFailed)
	if r.errCode() != codeDenied {
		t.Fatalf("code = %s", r.errCode())
	}
	expect(t, e.do("HEAD", "/v2/proj/app/blobs/"+ldg, "dev", nil, nil), http.StatusOK)
	expect(t, e.do("GET", "/v2/proj/app/blobs/"+cdg, "dev", nil, nil), http.StatusOK)
	other := e.pushBlob("proj/app", "dev", []byte("unreferenced"))
	expect(t, e.do("GET", "/v2/proj/app/blobs/"+other, "dev", nil, nil), http.StatusOK)

	// Once an allowed manifest also uses the layer, it can be fetched.
	e.pushImage("proj/app", "v2", "dev", "arm64", layer)
	expect(t, e.do("GET", "/v2/proj/app/blobs/"+ldg, "dev", nil, nil), http.StatusOK)
}

func TestGC(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	old := GCBlobGracePeriod
	GCBlobGracePeriod = 0
	t.Cleanup(func() { GCBlobGracePeriod = old })

	dg, _ := e.pushImage("proj/app", "v1", "dev", "amd64", []byte("kept layer"))
	orphan := e.pushBlob("proj/app", "dev", []byte("orphan layer"))
	deletedImg, _ := e.pushImage("proj/gone", "v1", "admin", "riscv64", []byte("deleted image layer"))
	expect(t, e.do("DELETE", "/v2/proj/gone/manifests/"+deletedImg, "admin", nil, nil), http.StatusAccepted)

	// A stale upload session with one chunk.
	r := e.do("POST", "/v2/proj/app/blobs/uploads/", "dev", nil, nil)
	uuid := r.Header.Get("Docker-Upload-UUID")
	expect(t, e.do("PATCH", r.Header.Get("Location"), "dev", []byte("partial"), nil), http.StatusAccepted)
	if _, err := e.d.Store.DB.Exec(`UPDATE docker_uploads SET updated_unix=? WHERE uuid=?`, time.Now().Add(-48*time.Hour).Unix(), uuid); err != nil {
		t.Fatal(err)
	}
	// A fresh upload must survive.
	r = e.do("POST", "/v2/proj/app/blobs/uploads/", "dev", nil, nil)
	fresh := r.Header.Get("Location")
	expect(t, e.do("PATCH", fresh, "dev", []byte("in progress"), nil), http.StatusAccepted)

	deleted, freed, err := GC(ctx, e.d)
	if err != nil {
		t.Fatal(err)
	}
	// orphan layer + deleted image's manifest, config and layer + stale chunk.
	if deleted != 5 || freed <= 0 {
		t.Fatalf("deleted=%d freed=%d", deleted, freed)
	}
	if _, err := e.d.Blobs.Stat(ctx, BlobKey(orphan)); err == nil {
		t.Fatal("orphan blob survived GC")
	}
	if _, err := e.d.Store.DockerBlobLink(ctx, e.proj.ID, "app", orphan); err != store.ErrNotFound {
		t.Fatalf("orphan link survived: %v", err)
	}
	expect(t, e.do("GET", "/v2/proj/app/manifests/"+dg, "dev", nil, nil), http.StatusOK)
	keys, _ := e.d.Blobs.List(ctx, "docker/uploads/")
	if len(keys) != 1 || strings.Contains(keys[0], uuid) {
		t.Fatalf("upload keys after GC = %v", keys)
	}
	expect(t, e.do("GET", fresh, "dev", nil, nil), http.StatusNoContent)
	// Pull the kept image fully.
	r = e.do("GET", "/v2/proj/app/manifests/v1", "dev", nil, nil)
	var mf manifest
	_ = json.Unmarshal(r.body, &mf)
	for _, d := range append([]descriptor{*mf.Config}, mf.Layers...) {
		expect(t, e.do("GET", "/v2/proj/app/blobs/"+d.Digest, "dev", nil, nil), http.StatusOK)
	}
	// Second run is a no-op.
	if deleted, _, err = GC(ctx, e.d); err != nil || deleted != 0 {
		t.Fatalf("second GC: deleted=%d err=%v", deleted, err)
	}
}

func TestRunGCStops(t *testing.T) {
	e := newEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { RunGC(ctx, e.d, 5*time.Millisecond); close(done) }()
	time.Sleep(30 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("RunGC did not stop after cancel")
	}
	RunGC(context.Background(), e.d, 0) // disabled: returns immediately
}
