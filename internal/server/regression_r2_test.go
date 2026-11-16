package server_test

// Round-2 review regression tests: each subtest pins the fix of a round-1
// finding from docs/REVIEW.md, exercised through the assembled server.

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"anchorage/internal/config"
	"anchorage/internal/server"
	"anchorage/internal/storage"
	"anchorage/internal/store"
	"anchorage/internal/store/storetest"
)

type r2env struct {
	*e2e
	st  *store.Store
	srv *server.Server
}

func newR2(t *testing.T, mut func(*config.Config)) *r2env {
	t.Helper()
	st, err := storetest.Open(t)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return newR2Store(t, st, mut)
}

// newR2Store is newR2 over an already opened store.
func newR2Store(t *testing.T, st *store.Store, mut func(*config.Config)) *r2env {
	t.Helper()
	blobs, err := storage.NewFS(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var handler http.Handler
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { handler.ServeHTTP(w, r) }))
	t.Cleanup(ts.Close)
	cfg := config.Default()
	cfg.UI.AnonymousBrowse = true // these tests check what anonymous visitors may see
	cfg.ExternalURL = ts.URL
	cfg.Admin.Username, cfg.Admin.Password = "admin", "Adminpass123"
	cfg.Scanner.Enabled = false
	if mut != nil {
		mut(cfg)
	}
	srv, err := server.New(context.Background(), cfg, st, blobs, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	handler = srv.Handler
	return &r2env{&e2e{t: t, base: ts.URL}, st, srv}
}

const r2adm = "admin:Adminpass123"

// Finding 1: docker blobs and in-progress uploads count towards the quota.
func TestR2DockerQuota(t *testing.T) {
	e := newR2(t, nil)
	e.expect(e.json("POST", "/api/v1/projects", r2adm, map[string]any{"name": "qq"}), 201, "create")
	e.expect(e.json("PUT", "/api/v1/projects/qq", r2adm, map[string]any{"quota_bytes": 1000}), 200, "quota")
	e.expect(e.pushBlobMonolithic("qq/app", r2adm, randBytes(900)), 201, "first blob")
	e.expect(e.pushBlobMonolithic("qq/app", r2adm, randBytes(900)), 413, "second blob over quota")
	loc := e.expect(e.do("POST", "/v2/qq/app/blobs/uploads/", r2adm, nil), 202, "start").Header.Get("Location")
	e.expect(e.do("PATCH", loc, r2adm, bytes.NewReader(randBytes(5000)), "Content-Type", "application/octet-stream"), 413, "PATCH over quota")
	loc = e.expect(e.do("POST", "/v2/qq/app/blobs/uploads/", r2adm, nil), 202, "start").Header.Get("Location")
	pr, pw := io.Pipe()
	go func() { pw.Write(randBytes(3000)); pw.Close() }()
	e.expect(e.do("PATCH", loc, r2adm, pr, "Content-Type", "application/octet-stream"), 413, "streamed PATCH over quota")
}

// Findings 2 and 13: robot permissions are bound to the project ID and
// removed on deletion; project creation can be restricted to admins.
func TestR2RobotBindingAndCreation(t *testing.T) {
	e := newR2(t, nil)
	e.expect(e.json("POST", "/api/v1/projects", r2adm, map[string]any{"name": "alpha"}), 201, "alpha")
	var rb struct{ Name, Secret string }
	e.expect(e.json("POST", "/api/v1/robots", r2adm, map[string]any{"name": "sys", "permissions": []any{
		map[string]any{"project": "alpha", "actions": []string{"pull", "push"}}}}), 201, "robot").JSON(t, &rb)
	robot := rb.Name + ":" + rb.Secret
	e.expect(e.pushBlobMonolithic("alpha/x", robot, randBytes(10)), 201, "robot push")
	e.expect(e.json("POST", "/api/v1/users", r2adm, map[string]any{"username": "mallory", "password": "Mallory123", "system_role": "developer"}), 201, "user")
	e.expect(e.do("DELETE", "/api/v1/projects/alpha", r2adm, nil), 204, "delete")
	e.expect(e.json("POST", "/api/v1/projects", "mallory:Mallory123", map[string]any{"name": "alpha"}), 201, "recreate")
	e.expect(e.pushBlobMonolithic("alpha/x", robot, randBytes(10)), 403, "stale robot into recreated project")

	r := newR2(t, func(c *config.Config) { c.Projects.CreationRestriction = config.CreationAdminOnly })
	r.expect(r.json("POST", "/api/v1/users", r2adm, map[string]any{"username": "uu", "password": "Userpass12", "system_role": "developer"}), 201, "user")
	r.expect(r.json("POST", "/api/v1/projects", "uu:Userpass12", map[string]any{"name": "zz"}), 403, "user creates project (admin_only)")
	r.expect(r.json("POST", "/api/v1/projects", r2adm, map[string]any{"name": "zz"}), 201, "admin creates project")
}

// Finding 3: robots never get "manage", even with legacy stored permissions.
func TestR2RobotNoManage(t *testing.T) {
	e := newR2(t, nil)
	e.expect(e.json("POST", "/api/v1/projects", r2adm, map[string]any{"name": "beta"}), 201, "beta")
	e.expect(e.json("POST", "/api/v1/projects/beta/robots", r2adm, map[string]any{"name": "m", "permissions": []any{
		map[string]any{"project": "beta", "actions": []string{"pull", "manage"}}}}), 400, "robot with manage")
	var rb struct{ Name, Secret string }
	e.expect(e.json("POST", "/api/v1/projects/beta/robots", r2adm, map[string]any{"name": "m3", "permissions": []any{
		map[string]any{"project": "beta", "actions": []string{"pull"}}}}), 201, "robot").JSON(t, &rb)
	if _, err := e.st.DB.Exec(`UPDATE robots SET permissions='[{"project":"beta","actions":["pull","manage"]}]' WHERE name=?`, rb.Name); err != nil {
		t.Fatal(err)
	}
	e.st.Cache().Flush(context.Background()) // raw SQL bypasses the Redis cache (ANCHORAGE_TEST_REDIS)
	e.srv.Deps.Auth.InvalidateCache()
	m := rb.Name + ":" + rb.Secret
	e.expect(e.json("POST", "/api/v1/projects/beta/members", m, map[string]any{"username": "admin", "role": "guest"}), 403, "legacy manage robot adds member")
	e.expect(e.json("PUT", "/api/v1/projects/beta", m, map[string]any{"prevent_vulnerable": false}), 403, "legacy manage robot updates project")
	e.expect(e.do("DELETE", "/api/v1/projects/beta", m, nil), 403, "legacy manage robot deletes project")
}

// Finding 4: CSRF guard on /api/v1 without breaking CLI, UI and registry clients.
func TestR2CSRF(t *testing.T) {
	e := newR2(t, nil)
	body := `{"username":"evil","password":"Evilpass123","is_admin":true}`
	e.expect(e.do("POST", "/api/v1/users", r2adm, strings.NewReader(body), "Content-Type", "text/plain"), 415, "text/plain body")
	e.expect(e.do("POST", "/api/v1/users", r2adm, strings.NewReader(body), "Content-Type", "application/json", "Origin", "https://evil.example"), 403, "foreign Origin")
	e.expect(e.do("POST", "/api/v1/users", r2adm, strings.NewReader(body), "Content-Type", "application/json", "Sec-Fetch-Site", "cross-site"), 403, "cross-site")
	e.expect(e.do("POST", "/api/v1/system/gc", r2adm, nil, "Origin", "https://evil.example"), 403, "bodyless POST, foreign Origin")
	e.expect(e.do("POST", "/api/v1/projects/x/scan", r2adm, strings.NewReader("x"), "Content-Type", "text/plain"), 415, "scan endpoint text/plain")
	e.expect(e.do("POST", "/api/v1/projects", r2adm, strings.NewReader(`{"name":"cli"}`), "Content-Type", "application/json; charset=utf-8"), 201, "CLI JSON")
	e.expect(e.do("POST", "/api/v1/projects", r2adm, strings.NewReader(`{"name":"ui"}`), "Content-Type", "application/json",
		"Origin", e.base, "Sec-Fetch-Site", "same-origin", "X-Requested-With", "XMLHttpRequest"), 201, "UI same-origin")
	b, ct := pypiUpload("csrfpkg", "1.0", "csrfpkg-1.0.tar.gz", []byte("x"))
	e.expect(e.do("POST", "/repository/pypi/ui/", r2adm, b, "Content-Type", ct), 200, "twine multipart upload")
}

// Findings 7, 8, 9: hidden private projects, ".." rejected with 400, LIKE escaping.
func TestR2PackagesMisc(t *testing.T) {
	e := newR2(t, nil)
	e.expect(e.json("POST", "/api/v1/projects", r2adm, map[string]any{"name": "beta"}), 201, "beta")
	for _, path := range []string{"/repository/pypi/%s/simple/", "/repository/composer/%s/packages.json", "/repository/go/%s/example.com/a/@v/list"} {
		for _, proj := range []string{"nonexistent", "beta"} {
			e.expect(e.do("GET", strings.Replace(path, "%s", proj, 1), "", nil), 401, "anonymous "+path+" "+proj)
		}
	}
	gz := zipOf(t, map[string]string{"example.com/a..b@v1.0.0/go.mod": "module example.com/a..b\n"})
	e.expect(e.do("PUT", "/repository/go/beta/example.com/a..b/@v/v1.0.0.zip", r2adm, bytes.NewReader(gz)), 400, "go a..b")
	cz := zipOf(t, map[string]string{"composer.json": `{"name":"acme/x","type":"library"}`})
	e.expect(e.do("PUT", "/repository/composer/beta/upload?version=dev-a..b", r2adm, bytes.NewReader(cz)), 400, "composer dev-a..b")
	e.expect(e.do("PUT", "/repository/composer/beta/upload?version=1.0.0", r2adm, bytes.NewReader(cz)), 201, "composer upload")
	for _, q := range []string{"_", "%25", "%5C"} {
		if r := e.expect(e.do("GET", "/api/v1/search?q="+q, r2adm, nil), 200, "search"); !bytes.Contains(r.Body, []byte(`"total":0`)) {
			t.Fatalf("search q=%s matched wildcard: %s", q, r.Body)
		}
	}
}
