package server_test

// End-to-end test of the fully assembled server (server.New) driven only
// through HTTP: projects, users, members, robots, docker push/pull, PyPI,
// Composer and Go uploads, artifact listing, search, RBAC, scan-on-push with
// a fake OSV server and pull blocking, quotas, audit, project deletion and GC.

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"anchorage/internal/config"
	"anchorage/internal/registry/docker"
	"anchorage/internal/server"
	"anchorage/internal/storage"
	"anchorage/internal/store"
	"anchorage/internal/store/storetest"
)

type e2e struct {
	t    *testing.T
	base string
}

type resp struct {
	Status int
	Header http.Header
	Body   []byte
}

func (r *resp) JSON(t *testing.T, v any) {
	t.Helper()
	if err := json.Unmarshal(r.Body, v); err != nil {
		t.Fatalf("decode JSON %q: %v", r.Body, err)
	}
}

// do sends a request; creds is "user:pass" or "" for anonymous.
func (e *e2e) do(method, path, creds string, body io.Reader, hdr ...string) *resp {
	e.t.Helper()
	req, err := http.NewRequest(method, e.base+path, body)
	if err != nil {
		e.t.Fatal(err)
	}
	if creds != "" {
		u, p, _ := strings.Cut(creds, ":")
		req.SetBasicAuth(u, p)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	cl := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := cl.Do(req)
	if err != nil {
		e.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return &resp{res.StatusCode, res.Header, b}
}

func (e *e2e) json(method, path, creds string, v any) *resp {
	e.t.Helper()
	var body io.Reader
	if v != nil {
		b, _ := json.Marshal(v)
		body = bytes.NewReader(b)
	}
	return e.do(method, path, creds, body, "Content-Type", "application/json")
}

func (e *e2e) expect(r *resp, status int, what string) *resp {
	e.t.Helper()
	if r.Status != status {
		e.t.Fatalf("%s: status %d, want %d; body: %s", what, r.Status, status, r.Body)
	}
	return r
}

func digestOf(b []byte) string {
	s := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(s[:])
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

// pushBlobChunked uploads a blob with POST + PATCH + PUT.
func (e *e2e) pushBlobChunked(repo, creds string, blob []byte) string {
	e.t.Helper()
	r := e.expect(e.do("POST", "/v2/"+repo+"/blobs/uploads/", creds, nil), http.StatusAccepted, "start upload")
	loc := r.Header.Get("Location")
	if !strings.HasPrefix(loc, "/v2/"+repo+"/blobs/uploads/") {
		e.t.Fatalf("unexpected upload Location %q", loc)
	}
	half := len(blob) / 2
	e.expect(e.do("PATCH", loc, creds, bytes.NewReader(blob[:half]), "Content-Type", "application/octet-stream",
		"Content-Range", fmt.Sprintf("0-%d", half-1)), http.StatusAccepted, "patch 1")
	r = e.expect(e.do("PATCH", loc, creds, bytes.NewReader(blob[half:]), "Content-Type", "application/octet-stream"),
		http.StatusAccepted, "patch 2")
	if got := r.Header.Get("Range"); got != fmt.Sprintf("0-%d", len(blob)-1) {
		e.t.Fatalf("Range after patches = %q", got)
	}
	dg := digestOf(blob)
	r = e.expect(e.do("PUT", loc+"?digest="+dg, creds, nil), http.StatusCreated, "finish upload")
	if r.Header.Get("Docker-Content-Digest") != dg {
		e.t.Fatalf("digest header %q, want %q", r.Header.Get("Docker-Content-Digest"), dg)
	}
	return dg
}

// pushBlobMonolithic uploads a blob with a single POST ?digest=.
func (e *e2e) pushBlobMonolithic(repo, creds string, blob []byte) *resp {
	e.t.Helper()
	return e.do("POST", "/v2/"+repo+"/blobs/uploads/?digest="+digestOf(blob), creds, bytes.NewReader(blob),
		"Content-Type", "application/octet-stream")
}

func imageManifest(cfg, layer []byte) []byte {
	m := map[string]any{
		"schemaVersion": 2,
		"mediaType":     "application/vnd.oci.image.manifest.v1+json",
		"config":        map[string]any{"mediaType": "application/vnd.oci.image.config.v1+json", "digest": digestOf(cfg), "size": len(cfg)},
		"layers": []any{map[string]any{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
			"digest": digestOf(layer), "size": len(layer)}},
	}
	b, _ := json.Marshal(m)
	return b
}

func pypiUpload(name, version, filename string, content []byte) (io.Reader, string) {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	sum := sha256.Sum256(content)
	for _, kv := range [][2]string{{":action", "file_upload"}, {"protocol_version", "1"}, {"metadata_version", "2.1"},
		{"name", name}, {"version", version}, {"filetype", "sdist"}, {"pyversion", "source"},
		{"summary", "e2e test package"}, {"sha256_digest", hex.EncodeToString(sum[:])}} {
		_ = mw.WriteField(kv[0], kv[1])
	}
	fw, _ := mw.CreateFormFile("content", filename)
	_, _ = fw.Write(content)
	_ = mw.Close()
	return &buf, mw.FormDataContentType()
}

func zipOf(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(w, body)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

type artifactItem struct {
	ID      int64    `json:"id"`
	Format  string   `json:"format"`
	Name    string   `json:"name"`
	Version string   `json:"version"`
	Project string   `json:"project"`
	Tags    []string `json:"tags"`
}

// fakeOSV reports one CRITICAL vulnerability for PyPI package "vulnpkg".
func fakeOSV(t *testing.T, calls *atomic.Int64) *httptest.Server {
	vuln := map[string]any{
		"id": "GHSA-e2e0-0000-0001", "summary": "e2e critical vulnerability", "modified": "2026-01-01T00:00:00Z",
		"database_specific": map[string]any{"severity": "CRITICAL"},
		"affected": []any{map[string]any{
			"package": map[string]any{"name": "vulnpkg", "ecosystem": "PyPI"},
			"ranges":  []any{map[string]any{"type": "ECOSYSTEM", "events": []any{map[string]string{"introduced": "0"}, map[string]string{"fixed": "2.0.0"}}}},
		}},
	}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/query":
			var q struct {
				Package struct{ Name string } `json:"package"`
			}
			_ = json.NewDecoder(r.Body).Decode(&q)
			if q.Package.Name == "vulnpkg" {
				_ = json.NewEncoder(w).Encode(map[string]any{"vulns": []any{vuln}})
				return
			}
			_, _ = io.WriteString(w, `{}`)
		case "/v1/querybatch":
			var q struct {
				Queries []json.RawMessage `json:"queries"`
			}
			_ = json.NewDecoder(r.Body).Decode(&q)
			res := make([]map[string]any, len(q.Queries))
			for i := range res {
				res[i] = map[string]any{}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"results": res})
		default:
			if strings.HasPrefix(r.URL.Path, "/v1/vulns/") {
				_ = json.NewEncoder(w).Encode(vuln)
				return
			}
			http.NotFound(w, r)
		}
	}))
}

func TestE2EFullStack(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var osvCalls atomic.Int64
	osv := fakeOSV(t, &osvCalls)
	defer osv.Close()

	blobRoot := t.TempDir()
	blobs, err := storage.NewFS(blobRoot)
	if err != nil {
		t.Fatal(err)
	}
	st, err := storetest.Open(t)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	var handler http.Handler
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { handler.ServeHTTP(w, r) }))
	defer ts.Close()

	cfg := config.Default()
	cfg.UI.AnonymousBrowse = true // these tests check what anonymous visitors may see
	cfg.ExternalURL = ts.URL
	cfg.Admin.Username, cfg.Admin.Password = "admin", "Adminpass123"
	cfg.Scanner.Enabled = true
	cfg.Scanner.Workers = 1
	cfg.Scanner.OSVURL = osv.URL
	cfg.Scanner.TrivyPath = filepath.Join(t.TempDir(), "no-trivy") // make image scans fail fast and deterministically

	srv, err := server.New(ctx, cfg, st, blobs, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	handler = srv.Handler
	srv.Scanner.SweepInterval = 100 * time.Millisecond
	scanDone := make(chan struct{})
	go func() { srv.Scanner.Start(ctx); close(scanDone) }()
	defer func() {
		cancel()
		select {
		case <-scanDone:
		case <-time.After(10 * time.Second):
			t.Error("scan service did not stop after context cancellation (goroutine leak)")
		}
	}()

	e := &e2e{t: t, base: ts.URL}
	const admin = "admin:Adminpass123"

	// ---------- admin: project, users, members, robot ----------
	e.expect(e.json("POST", "/api/v1/projects", admin, map[string]any{"name": "team", "public": false}), http.StatusCreated, "create project")
	e.expect(e.json("POST", "/api/v1/projects", admin, map[string]any{"name": "other"}), http.StatusCreated, "create project other")
	var alice, bob struct{ ID int64 }
	e.expect(e.json("POST", "/api/v1/users", admin, map[string]any{"username": "alice", "password": "Alicepass1", "system_role": "developer"}), http.StatusCreated, "create alice").JSON(t, &alice)
	e.expect(e.json("POST", "/api/v1/users", admin, map[string]any{"username": "bob", "password": "Bobpass123", "system_role": "developer"}), http.StatusCreated, "create bob").JSON(t, &bob)
	e.expect(e.json("POST", "/api/v1/projects/team/members", admin, map[string]any{"username": "alice", "role": "developer"}), http.StatusCreated, "add developer")
	e.expect(e.json("POST", "/api/v1/projects/team/members", admin, map[string]any{"user_id": bob.ID, "role": "guest"}), http.StatusCreated, "add guest")
	const aliceC, bobC = "alice:Alicepass1", "bob:Bobpass123"

	// Developer (not project admin) must not manage robots / project settings.
	e.expect(e.json("POST", "/api/v1/projects/team/robots", aliceC, map[string]any{"name": "evil", "permissions": []any{map[string]any{"actions": []string{"push"}}}}), http.StatusForbidden, "developer creates robot")
	e.expect(e.json("PUT", "/api/v1/projects/team", aliceC, map[string]any{"public": true}), http.StatusForbidden, "developer updates project")

	var rb struct {
		Name   string `json:"name"`
		Secret string `json:"secret"`
	}
	e.expect(e.json("POST", "/api/v1/projects/team/robots", admin, map[string]any{"name": "ci", "duration_days": 1,
		"permissions": []any{map[string]any{"project": "team", "actions": []string{"pull", "push"}}}}), http.StatusCreated, "create robot").JSON(t, &rb)
	if rb.Name != "robot$team+ci" || rb.Secret == "" {
		t.Fatalf("unexpected robot response %+v", rb)
	}
	robot := rb.Name + ":" + rb.Secret
	// Robot secret / password hashes must never appear in listings.
	if r := e.expect(e.do("GET", "/api/v1/projects/team/robots", admin, nil), http.StatusOK, "list robots"); bytes.Contains(r.Body, []byte(rb.Secret)) || bytes.Contains(r.Body, []byte("secret_hash")) {
		t.Fatalf("robot listing leaks secret: %s", r.Body)
	}
	if r := e.expect(e.do("GET", "/api/v1/users", admin, nil), http.StatusOK, "list users"); bytes.Contains(r.Body, []byte("$2a$")) || bytes.Contains(r.Body, []byte("password")) {
		t.Fatalf("user listing leaks password hash: %s", r.Body)
	}
	// A robot cannot mint robots (privilege escalation).
	e.expect(e.json("POST", "/api/v1/projects/team/robots", robot, map[string]any{"name": "x", "permissions": []any{map[string]any{"actions": []string{"pull"}}}}), http.StatusForbidden, "robot creates robot")
	// Robot is scoped to its project.
	e.expect(e.do("GET", "/v2/other/app/tags/list", robot, nil), http.StatusForbidden, "robot reads foreign project")

	// ---------- docker push / pull (robot) ----------
	e.expect(e.do("GET", "/v2/", robot, nil), http.StatusOK, "v2 ping")
	cfgBlob := []byte(`{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]},"config":{}}`)
	layer := randBytes(4096)
	cfgDigest := e.pushBlobChunked("team/app", robot, cfgBlob)
	r := e.expect(e.pushBlobMonolithic("team/app", robot, layer), http.StatusCreated, "monolithic layer upload")
	layerDigest := r.Header.Get("Docker-Content-Digest")
	e.expect(e.do("HEAD", "/v2/team/app/blobs/"+layerDigest, robot, nil), http.StatusOK, "HEAD blob")
	man := imageManifest(cfgBlob, layer)
	manDigest := digestOf(man)
	r = e.expect(e.do("PUT", "/v2/team/app/manifests/v1", robot, bytes.NewReader(man), "Content-Type", "application/vnd.oci.image.manifest.v1+json"), http.StatusCreated, "put manifest")
	if r.Header.Get("Docker-Content-Digest") != manDigest {
		t.Fatalf("manifest digest %q, want %q", r.Header.Get("Docker-Content-Digest"), manDigest)
	}
	r = e.expect(e.do("GET", "/v2/team/app/manifests/v1", robot, nil, "Accept", "application/vnd.oci.image.manifest.v1+json"), http.StatusOK, "get manifest")
	if !bytes.Equal(r.Body, man) || r.Header.Get("Content-Type") != "application/vnd.oci.image.manifest.v1+json" {
		t.Fatalf("pulled manifest mismatch: %s (%s)", r.Body, r.Header.Get("Content-Type"))
	}
	r = e.expect(e.do("GET", "/v2/team/app/blobs/"+layerDigest, robot, nil), http.StatusOK, "get layer")
	if !bytes.Equal(r.Body, layer) {
		t.Fatal("pulled layer differs")
	}
	r = e.expect(e.do("GET", "/v2/team/app/tags/list", robot, nil), http.StatusOK, "tags list")
	if !strings.Contains(string(r.Body), `"v1"`) {
		t.Fatalf("tags list: %s", r.Body)
	}
	// Blob key layout (contract 6).
	hexd := strings.TrimPrefix(layerDigest, "sha256:")
	layerPath := filepath.Join(blobRoot, "docker", "blobs", "sha256", hexd[:2], hexd)
	if _, err := os.Stat(layerPath); err != nil {
		t.Fatalf("layer not stored at contract key: %v", err)
	}
	// Cross-project blob isolation: admin cannot read team's layer through project "other",
	// nor reference it in a manifest without uploading it there.
	e.expect(e.do("GET", "/v2/other/app/blobs/"+layerDigest, admin, nil), http.StatusNotFound, "cross-project blob read")
	e.expect(e.do("PUT", "/v2/other/app/manifests/v1", admin, bytes.NewReader(man), "Content-Type", "application/vnd.oci.image.manifest.v1+json"), http.StatusBadRequest, "cross-project manifest blob reference")
	// Cross-repo mount needs pull rights on the source: alice (developer in team, nobody in other) cannot mount into other.
	r = e.do("POST", "/v2/other/app/blobs/uploads/?mount="+layerDigest+"&from=team/app", aliceC, nil)
	if r.Status != http.StatusForbidden {
		t.Fatalf("alice mount into other: %d %s", r.Status, r.Body)
	}
	_ = cfgDigest

	// ---------- PyPI (robot, twine-style multipart) ----------
	sdist := randBytes(300)
	body, ct := pypiUpload("Demo_Pkg", "1.0.0", "demo_pkg-1.0.0.tar.gz", sdist)
	e.expect(e.do("POST", "/repository/pypi/team/", robot, body, "Content-Type", ct), http.StatusOK, "twine upload")
	body, ct = pypiUpload("Demo_Pkg", "1.0.0", "demo_pkg-1.0.0.tar.gz", sdist)
	e.expect(e.do("POST", "/repository/pypi/team/legacy/", robot, body, "Content-Type", ct), http.StatusConflict, "duplicate file")
	body, ct = pypiUpload("demo-pkg", "1.0.0", "../evil-1.0.0.tar.gz", []byte("x"))
	e.expect(e.do("POST", "/repository/pypi/team/", robot, body, "Content-Type", ct), http.StatusBadRequest, "path traversal filename")
	r = e.expect(e.do("GET", "/repository/pypi/team/simple/demo-pkg/", robot, nil), http.StatusOK, "simple index")
	if !strings.Contains(string(r.Body), "demo_pkg-1.0.0.tar.gz") {
		t.Fatalf("simple index: %s", r.Body)
	}
	r = e.expect(e.do("GET", "/repository/pypi/team/simple/", robot, nil, "Accept", "application/vnd.pypi.simple.v1+json"), http.StatusOK, "simple root json")
	if !strings.Contains(string(r.Body), `"demo-pkg"`) {
		t.Fatalf("simple root: %s", r.Body)
	}
	r = e.expect(e.do("GET", "/repository/pypi/team/packages/demo-pkg/1.0.0/demo_pkg-1.0.0.tar.gz", robot, nil), http.StatusOK, "pypi download")
	if !bytes.Equal(r.Body, sdist) {
		t.Fatal("pypi download differs")
	}
	if _, err := os.Stat(filepath.Join(blobRoot, "packages", "pypi", "team", "demo-pkg", "1.0.0", "demo_pkg-1.0.0.tar.gz")); err != nil {
		t.Fatalf("pypi blob key layout: %v", err)
	}

	// ---------- Composer ----------
	czip := zipOf(t, map[string]string{"lib-1.0.0/composer.json": `{"name":"acme/lib","type":"library","require":{"php":">=8.1"}}`, "lib-1.0.0/src/Lib.php": "<?php\n"})
	e.expect(e.do("PUT", "/repository/composer/team/upload?version=1.0.0", robot, bytes.NewReader(czip), "Content-Type", "application/zip"), http.StatusCreated, "composer upload")
	e.expect(e.do("PUT", "/repository/composer/team/upload?version=1.0.0", robot, bytes.NewReader(czip), "Content-Type", "application/zip"), http.StatusConflict, "composer immutable")
	r = e.expect(e.do("GET", "/repository/composer/team/packages.json", robot, nil), http.StatusOK, "packages.json")
	if !strings.Contains(string(r.Body), "acme/lib") {
		t.Fatalf("packages.json: %s", r.Body)
	}
	r = e.expect(e.do("GET", "/repository/composer/team/p2/acme/lib.json", robot, nil), http.StatusOK, "p2 metadata")
	var p2 struct {
		Packages map[string][]struct {
			Version string `json:"version"`
			Dist    struct {
				URL string `json:"url"`
			} `json:"dist"`
		} `json:"packages"`
	}
	r.JSON(t, &p2)
	if len(p2.Packages["acme/lib"]) != 1 || p2.Packages["acme/lib"][0].Version != "1.0.0" {
		t.Fatalf("p2: %s", r.Body)
	}
	distPath := strings.TrimPrefix(p2.Packages["acme/lib"][0].Dist.URL, ts.URL)
	r = e.expect(e.do("GET", distPath, robot, nil), http.StatusOK, "composer dist")
	if !bytes.Equal(r.Body, czip) {
		t.Fatal("composer dist differs")
	}

	// ---------- Go module ----------
	gzip := zipOf(t, map[string]string{
		"example.com/hello@v1.0.0/go.mod":   "module example.com/hello\n\ngo 1.21\n",
		"example.com/hello@v1.0.0/hello.go": "package hello\n\nfunc Hello() string { return \"hi\" }\n",
	})
	e.expect(e.do("PUT", "/repository/go/team/example.com/hello/@v/v1.0.0.zip", robot, bytes.NewReader(gzip)), http.StatusCreated, "go upload")
	r = e.expect(e.do("GET", "/repository/go/team/example.com/hello/@v/list", robot, nil), http.StatusOK, "go list")
	if strings.TrimSpace(string(r.Body)) != "v1.0.0" {
		t.Fatalf("go list: %q", r.Body)
	}
	e.expect(e.do("GET", "/repository/go/team/example.com/hello/@v/v1.0.0.info", robot, nil), http.StatusOK, "go info")
	r = e.expect(e.do("GET", "/repository/go/team/example.com/hello/@v/v1.0.0.mod", robot, nil), http.StatusOK, "go mod")
	if !strings.HasPrefix(string(r.Body), "module example.com/hello") {
		t.Fatalf("go.mod: %q", r.Body)
	}
	r = e.expect(e.do("GET", "/repository/go/team/example.com/hello/@v/v1.0.0.zip", robot, nil), http.StatusOK, "go zip")
	if !bytes.Equal(r.Body, gzip) {
		t.Fatal("go zip differs")
	}
	e.expect(e.do("GET", "/repository/go/team/example.com/hello/@latest", robot, nil), http.StatusOK, "go latest")

	// ---------- REST artifacts + search ----------
	var list struct {
		Items []artifactItem `json:"items"`
		Total int            `json:"total"`
	}
	e.expect(e.do("GET", "/api/v1/projects/team/artifacts", aliceC, nil), http.StatusOK, "list artifacts").JSON(t, &list)
	formats := map[string]artifactItem{}
	for _, it := range list.Items {
		formats[it.Format] = it
	}
	for _, f := range []string{"docker", "pypi", "composer", "go"} {
		if _, ok := formats[f]; !ok {
			t.Fatalf("artifact list lacks %s: %+v", f, list.Items)
		}
	}
	if list.Total != 4 || len(formats["docker"].Tags) != 1 || formats["docker"].Tags[0] != "v1" {
		t.Fatalf("artifact list total=%d docker=%+v", list.Total, formats["docker"])
	}
	e.expect(e.do("GET", "/api/v1/projects/team/artifacts?format=go", aliceC, nil), http.StatusOK, "list go").JSON(t, &list)
	if list.Total != 1 || list.Items[0].Name != "example.com/hello" {
		t.Fatalf("format filter: %+v", list)
	}
	var found struct {
		Items []artifactItem `json:"items"`
	}
	e.expect(e.do("GET", "/api/v1/search?q=lib", aliceC, nil), http.StatusOK, "search").JSON(t, &found)
	if len(found.Items) != 1 || found.Items[0].Name != "acme/lib" || found.Items[0].Project != "team" {
		t.Fatalf("search q=lib: %+v", found.Items)
	}
	e.expect(e.do("GET", "/api/v1/search?q=", aliceC, nil), http.StatusOK, "search all").JSON(t, &found)
	if len(found.Items) != 4 {
		t.Fatalf("search all as alice: %d items", len(found.Items))
	}
	e.expect(e.do("GET", "/api/v1/search?q=", "", nil), http.StatusOK, "anonymous search").JSON(t, &found)
	if len(found.Items) != 0 {
		t.Fatalf("anonymous search leaks private artifacts: %+v", found.Items)
	}

	// ---------- RBAC: guest pulls but cannot push; anonymous gets 401 ----------
	e.expect(e.do("GET", "/v2/team/app/manifests/v1", bobC, nil), http.StatusOK, "guest pulls image")
	e.expect(e.do("GET", "/repository/pypi/team/packages/demo-pkg/1.0.0/demo_pkg-1.0.0.tar.gz", bobC, nil), http.StatusOK, "guest pulls pypi")
	e.expect(e.do("GET", "/repository/go/team/example.com/hello/@v/v1.0.0.zip", bobC, nil), http.StatusOK, "guest pulls go")
	e.expect(e.do("POST", "/v2/team/app/blobs/uploads/", bobC, nil), http.StatusForbidden, "guest docker push")
	e.expect(e.do("PUT", "/v2/team/app/manifests/v2", bobC, bytes.NewReader(man), "Content-Type", "application/vnd.oci.image.manifest.v1+json"), http.StatusForbidden, "guest manifest push")
	body, ct = pypiUpload("guestpkg", "1.0", "guestpkg-1.0.tar.gz", []byte("g"))
	e.expect(e.do("POST", "/repository/pypi/team/", bobC, body, "Content-Type", ct), http.StatusForbidden, "guest pypi push")
	e.expect(e.do("PUT", "/repository/composer/team/upload?version=2.0.0", bobC, bytes.NewReader(czip)), http.StatusForbidden, "guest composer push")
	e.expect(e.do("DELETE", "/api/v1/artifacts/"+fmt.Sprint(formats["go"].ID), bobC, nil), http.StatusForbidden, "guest delete")
	e.expect(e.do("DELETE", "/api/v1/artifacts/"+fmt.Sprint(formats["go"].ID), robot, nil), http.StatusForbidden, "robot without delete")
	for _, p := range []string{
		"/v2/team/app/manifests/v1",
		"/v2/team/app/blobs/" + layerDigest,
		"/repository/pypi/team/simple/",
		"/repository/pypi/team/packages/demo-pkg/1.0.0/demo_pkg-1.0.0.tar.gz",
		"/repository/composer/team/packages.json",
		"/repository/go/team/example.com/hello/@v/list",
		"/api/v1/projects/team",
		"/api/v1/projects/team/artifacts",
		"/api/v1/artifacts/" + fmt.Sprint(formats["pypi"].ID),
		"/api/v1/artifacts/" + fmt.Sprint(formats["pypi"].ID) + "/vulnerabilities",
	} {
		r := e.do("GET", p, "", nil)
		if r.Status != http.StatusUnauthorized || r.Header.Get("WWW-Authenticate") == "" {
			t.Errorf("anonymous GET %s: %d (WWW-Authenticate=%q), want 401 with challenge", p, r.Status, r.Header.Get("WWW-Authenticate"))
		}
	}
	e.expect(e.do("GET", "/v2/", "robot$team+ci:wrong", nil), http.StatusUnauthorized, "wrong robot secret")
	// Outsider: authenticated user without membership.
	e.expect(e.json("POST", "/api/v1/users", admin, map[string]any{"username": "carol", "password": "Carolpass1", "system_role": "developer"}), http.StatusCreated, "create carol")
	e.expect(e.do("GET", "/v2/team/app/manifests/v1", "carol:Carolpass1", nil), http.StatusForbidden, "outsider pulls image")
	e.expect(e.do("GET", "/api/v1/projects/team", "carol:Carolpass1", nil), http.StatusNotFound, "outsider sees private project")

	// ---------- scan-on-push + prevent vulnerable ----------
	e.expect(e.json("PUT", "/api/v1/projects/team", admin, map[string]any{"auto_scan": true, "prevent_vulnerable": true, "severity_threshold": "HIGH"}), http.StatusOK, "enable scanning")
	vulnFile := randBytes(200)
	body, ct = pypiUpload("vulnpkg", "1.0.0", "vulnpkg-1.0.0.tar.gz", vulnFile)
	e.expect(e.do("POST", "/repository/pypi/team/", robot, body, "Content-Type", ct), http.StatusOK, "upload vulnerable package")
	e.expect(e.do("GET", "/api/v1/projects/team/artifacts?q=vulnpkg", admin, nil), http.StatusOK, "find vulnpkg").JSON(t, &list)
	if len(list.Items) != 1 {
		t.Fatalf("vulnpkg not listed: %+v", list)
	}
	vulnID := list.Items[0].ID
	var vr struct {
		Report *struct {
			Status  string         `json:"status"`
			Scanner string         `json:"scanner"`
			Error   string         `json:"error"`
			Summary map[string]int `json:"summary"`
		} `json:"report"`
		Vulnerabilities []struct {
			ID       string `json:"id"`
			Severity string `json:"severity"`
			Package  string `json:"package"`
		} `json:"vulnerabilities"`
	}
	deadline := time.Now().Add(15 * time.Second)
	for {
		e.expect(e.do("GET", fmt.Sprintf("/api/v1/artifacts/%d/vulnerabilities", vulnID), bobC, nil), http.StatusOK, "vulnerabilities").JSON(t, &vr)
		if vr.Report != nil && (vr.Report.Status == store.ScanSuccess || vr.Report.Status == store.ScanError) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("scan did not finish: %+v (osv calls %d)", vr.Report, osvCalls.Load())
		}
		time.Sleep(50 * time.Millisecond)
	}
	if vr.Report.Status != store.ScanSuccess || vr.Report.Scanner != "osv" || vr.Report.Summary["CRITICAL"] != 1 {
		t.Fatalf("scan report: %+v", vr.Report)
	}
	if len(vr.Vulnerabilities) != 1 || vr.Vulnerabilities[0].ID != "GHSA-e2e0-0000-0001" || vr.Vulnerabilities[0].Severity != "CRITICAL" {
		t.Fatalf("vulnerabilities: %+v", vr.Vulnerabilities)
	}
	r = e.do("GET", "/repository/pypi/team/packages/vulnpkg/1.0.0/vulnpkg-1.0.0.tar.gz", robot, nil)
	if r.Status != http.StatusPreconditionFailed {
		t.Fatalf("download of vulnerable package: %d %s, want 412", r.Status, r.Body)
	}
	// Clean artifact in the same project is still downloadable.
	e.expect(e.do("GET", "/repository/pypi/team/packages/demo-pkg/1.0.0/demo_pkg-1.0.0.tar.gz", robot, nil), http.StatusOK, "clean package still downloadable")
	// Raising the threshold above the finding (CRITICAL stays blocked only at CRITICAL) — lower to CRITICAL keeps block.
	e.expect(e.json("PUT", "/api/v1/projects/team", admin, map[string]any{"severity_threshold": "CRITICAL"}), http.StatusOK, "threshold critical")
	e.expect(e.do("GET", "/repository/pypi/team/packages/vulnpkg/1.0.0/vulnpkg-1.0.0.tar.gz", robot, nil), http.StatusPreconditionFailed, "still blocked at CRITICAL")
	e.expect(e.json("PUT", "/api/v1/projects/team", admin, map[string]any{"prevent_vulnerable": false}), http.StatusOK, "disable prevention")
	e.expect(e.do("GET", "/repository/pypi/team/packages/vulnpkg/1.0.0/vulnpkg-1.0.0.tar.gz", robot, nil), http.StatusOK, "unblocked when policy off")
	e.expect(e.json("PUT", "/api/v1/projects/team", admin, map[string]any{"auto_scan": false}), http.StatusOK, "disable auto scan")

	// ---------- quota ----------
	var pv struct {
		UsageBytes int64 `json:"usage_bytes"`
	}
	e.expect(e.do("GET", "/api/v1/projects/team", admin, nil), http.StatusOK, "project usage").JSON(t, &pv)
	if pv.UsageBytes <= 0 {
		t.Fatalf("usage_bytes = %d", pv.UsageBytes)
	}
	e.expect(e.json("PUT", "/api/v1/projects/team", admin, map[string]any{"quota_bytes": pv.UsageBytes + 10}), http.StatusOK, "set quota")
	body, ct = pypiUpload("bigpkg", "1.0", "bigpkg-1.0.tar.gz", randBytes(100))
	e.expect(e.do("POST", "/repository/pypi/team/", robot, body, "Content-Type", ct), http.StatusRequestEntityTooLarge, "pypi over quota")
	e.expect(e.pushBlobMonolithic("team/app", robot, randBytes(100)), http.StatusRequestEntityTooLarge, "docker blob over quota")
	gz2 := zipOf(t, map[string]string{"example.com/hello@v1.1.0/go.mod": "module example.com/hello\n", "example.com/hello@v1.1.0/big.txt": string(randBytes(100))})
	e.expect(e.do("PUT", "/repository/go/team/example.com/hello/@v/v1.1.0.zip", robot, bytes.NewReader(gz2)), http.StatusRequestEntityTooLarge, "go over quota")
	e.expect(e.json("PUT", "/api/v1/projects/team", admin, map[string]any{"quota_bytes": 0}), http.StatusOK, "clear quota")

	// ---------- GC: orphan blob (no manifest) is removed ----------
	oldGrace := docker.GCBlobGracePeriod
	docker.GCBlobGracePeriod = 0
	defer func() { docker.GCBlobGracePeriod = oldGrace }()
	orphan := randBytes(64)
	r = e.expect(e.pushBlobMonolithic("team/app", robot, orphan), http.StatusCreated, "orphan blob upload")
	orphanDigest := r.Header.Get("Docker-Content-Digest")
	e.expect(e.do("POST", "/api/v1/system/gc", aliceC, nil), http.StatusForbidden, "non-admin gc")
	var gcRes struct {
		Deleted int   `json:"deleted_blobs"`
		Freed   int64 `json:"freed_bytes"`
	}
	e.expect(e.do("POST", "/api/v1/system/gc", admin, nil), http.StatusOK, "gc").JSON(t, &gcRes)
	if gcRes.Deleted < 1 || gcRes.Freed < int64(len(orphan)) {
		t.Fatalf("gc result %+v", gcRes)
	}
	e.expect(e.do("GET", "/v2/team/app/blobs/"+orphanDigest, robot, nil), http.StatusNotFound, "orphan gone")
	e.expect(e.do("GET", "/v2/team/app/blobs/"+layerDigest, robot, nil), http.StatusOK, "referenced layer survives gc")
	e.expect(e.do("GET", "/v2/team/app/manifests/v1", robot, nil), http.StatusOK, "manifest survives gc")

	// ---------- delete project ----------
	e.expect(e.do("DELETE", "/api/v1/projects/team", aliceC, nil), http.StatusForbidden, "developer deletes project")
	e.expect(e.do("DELETE", "/api/v1/projects/team", admin, nil), http.StatusNoContent, "delete project")
	e.expect(e.do("GET", "/api/v1/projects/team", admin, nil), http.StatusNotFound, "project gone")
	e.expect(e.do("GET", "/v2/", robot, nil), http.StatusUnauthorized, "robot of deleted project")
	var leftovers []string
	_ = filepath.WalkDir(filepath.Join(blobRoot, "packages"), func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.Contains(p, string(filepath.Separator)+"team"+string(filepath.Separator)) {
			leftovers = append(leftovers, p)
		}
		return nil
	})
	if len(leftovers) > 0 {
		t.Fatalf("package blobs left after project deletion: %v", leftovers)
	}
	e.expect(e.do("POST", "/api/v1/system/gc", admin, nil), http.StatusOK, "gc after delete").JSON(t, &gcRes)
	if _, err := os.Stat(layerPath); !os.IsNotExist(err) {
		t.Fatalf("docker layer of deleted project not collected by gc (err=%v)", err)
	}

	// ---------- audit ----------
	var audit []struct {
		Username string `json:"username"`
		Action   string `json:"action"`
		Resource string `json:"resource"`
	}
	e.expect(e.do("GET", "/api/v1/audit?legacy=1&limit=1000", admin, nil), http.StatusOK, "audit").JSON(t, &audit)
	seen := map[string]bool{}
	for _, a := range audit {
		seen[a.Action] = true
		if a.Action == "push" && a.Username != rb.Name && a.Username != "admin" {
			t.Errorf("push audited as %q", a.Username)
		}
	}
	for _, a := range []string{"create_project", "add_member", "create_robot", "push", "update_project", "gc", "delete_project"} {
		if !seen[a] {
			t.Errorf("audit log lacks action %q", a)
		}
	}
	e.expect(e.do("GET", "/api/v1/audit", aliceC, nil), http.StatusForbidden, "non-admin global audit")
}
