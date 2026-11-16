package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"anchorage/internal/app"
	"anchorage/internal/auth"
	"anchorage/internal/config"
	"anchorage/internal/limits"
	"anchorage/internal/storage"
	"anchorage/internal/store"
	"anchorage/internal/store/storetest"
)

type env struct {
	t   *testing.T
	d   *app.Deps
	srv *httptest.Server
}

type cred struct{ user, pass string }

var (
	admin = cred{"admin", "Admin12345"}
	alice = cred{"alice", "Alice12345"}
	bob   = cred{"bob", "Bob123456"}
	anon  = cred{}
)

func newEnv(t *testing.T) *env { t.Helper(); return newEnvWith(t, nil) }

// newEnvWith is newEnv with a config mutator applied before the server starts.
func newEnvWith(t *testing.T, mut func(*config.Config)) *env {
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
	cfg := config.Default()
	cfg.UI.AnonymousBrowse = true // these tests check what anonymous visitors may see
	cfg.ExternalURL = "http://registry.test"
	if mut != nil {
		mut(cfg)
	}
	d := &app.Deps{Config: cfg, Store: st, Blobs: blobs, Auth: auth.New(st), Scans: app.NoopScans{}, Policy: app.AllowAll{}}
	d.Limits = limits.New(cfg, st, nil, nil)
	mux := http.NewServeMux()
	New(d).Register(mux)
	srv := httptest.NewServer(CSRFGuard(cfg.ExternalURL, d.Auth.Middleware(mux)))
	t.Cleanup(srv.Close)
	e := &env{t: t, d: d, srv: srv}
	for _, c := range []struct {
		cred
		admin bool
	}{{admin, true}, {alice, false}, {bob, false}} {
		h, _ := auth.HashPassword(c.pass)
		if err := st.CreateUser(context.Background(), &store.User{Username: c.user, PasswordHash: h, IsAdmin: c.admin}); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

// do performs a request and decodes the JSON response into out (if non-nil).
func (e *env) do(c cred, method, path string, body any, out any) int {
	e.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, e.srv.URL+path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.user != "" {
		req.SetBasicAuth(c.user, c.pass)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			e.t.Fatalf("%s %s: decode %q: %v", method, path, raw, err)
		}
	}
	return resp.StatusCode
}

func (e *env) raw(c cred, method, path string, body any) (int, string) {
	e.t.Helper()
	var s json.RawMessage
	code := e.do(c, method, path, body, &s)
	return code, string(s)
}

func (e *env) expect(c cred, method, path string, body any, want int) string {
	e.t.Helper()
	code, s := e.raw(c, method, path, body)
	if code != want {
		e.t.Fatalf("%s %s as %q: got %d want %d: %s", method, path, c.user, code, want, s)
	}
	return s
}

func (e *env) userID(name string) int64 {
	u, err := e.d.Store.GetUserByName(context.Background(), name)
	if err != nil {
		e.t.Fatal(err)
	}
	return u.ID
}

func (e *env) addArtifact(project, format, name, version string, withFile bool) *store.Artifact {
	e.t.Helper()
	ctx := context.Background()
	p, err := e.d.Store.GetProjectByName(ctx, project)
	if err != nil {
		e.t.Fatal(err)
	}
	a := &store.Artifact{ProjectID: p.ID, Format: format, Name: name, Version: version, Size: 10, PushedBy: "alice"}
	if format == store.FormatDocker {
		a.Metadata = json.RawMessage(`{"tags":["latest","v1"]}`)
	}
	if err := e.d.Store.UpsertArtifact(ctx, a); err != nil {
		e.t.Fatal(err)
	}
	if format == store.FormatDocker {
		// Tags live in the docker module's table when it is compiled in;
		// otherwise the metadata fallback is used.
		for _, tag := range []string{"latest", "v1"} {
			_, _ = e.d.Store.DB.ExecContext(ctx, `INSERT INTO docker_tags(project_id,repository,tag,artifact_id,updated_at) VALUES(?,?,?,?,?)`,
				p.ID, name, tag, a.ID, time.Now())
		}
	}
	if withFile {
		key := fmt.Sprintf("packages/%s/%s/%s/%s/%s-%s.tar.gz", format, project, name, version, name, version)
		if err := e.d.Blobs.Put(ctx, key, strings.NewReader("0123456789"), 10); err != nil {
			e.t.Fatal(err)
		}
		if err := e.d.Store.AddArtifactFile(ctx, &store.ArtifactFile{ArtifactID: a.ID, Filename: name + "-" + version + ".tar.gz", BlobKey: key, SHA256: "x", Size: 10}); err != nil {
			e.t.Fatal(err)
		}
	}
	return a
}

func projectNames(e *env, c cred) []string {
	var ps []map[string]any
	if code := e.do(c, "GET", "/api/v1/projects", nil, &ps); code != 200 {
		e.t.Fatalf("list projects: %d", code)
	}
	var out []string
	for _, p := range ps {
		out = append(out, p["name"].(string))
	}
	return out
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

// ---------- tests ----------

func TestSystemInfoAndMe(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	var info map[string]any
	if code := e.do(anon, "GET", "/api/v1/systeminfo", nil, &info); code != 200 {
		t.Fatal(code)
	}
	if info["storage_driver"] != "filesystem" || info["external_url"] != "http://registry.test" {
		t.Fatalf("systeminfo: %v", info)
	}
	e.expect(anon, "GET", "/api/v1/me", nil, 401)
	e.expect(alice, "POST", "/api/v1/projects", map[string]any{"name": "team"}, 201)
	var me struct {
		Name     string
		IsAdmin  bool `json:"is_admin"`
		Projects []projectRole
	}
	e.do(alice, "GET", "/api/v1/me", nil, &me)
	if me.Name != "alice" || me.IsAdmin || len(me.Projects) != 1 || me.Projects[0].Role != store.RoleProjectAdmin {
		t.Fatalf("me: %+v", me)
	}
	if s := e.expect(alice, "GET", "/api/v1/me", nil, 200); strings.Contains(s, "password") {
		t.Fatalf("me leaks password: %s", s)
	}
	// wrong credentials
	e.expect(cred{"alice", "wrong"}, "GET", "/api/v1/me", nil, 401)
}

func TestChangeOwnPassword(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.expect(alice, "POST", "/api/v1/me/password", map[string]string{"old_password": "bad", "new_password": "NewPass123"}, 403)
	e.expect(alice, "POST", "/api/v1/me/password", map[string]string{"old_password": alice.pass, "new_password": "short1"}, 400)
	e.expect(alice, "POST", "/api/v1/me/password", map[string]string{"old_password": alice.pass, "new_password": "NewPass123"}, 204)
	e.expect(alice, "GET", "/api/v1/me", nil, 401)
	e.expect(cred{"alice", "NewPass123"}, "GET", "/api/v1/me", nil, 200)
	e.expect(alice, "POST", "/api/v1/me/password", "{bad", 401) // old creds no longer valid
}

func TestBadJSON(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	req, _ := http.NewRequest("POST", e.srv.URL+"/api/v1/projects", strings.NewReader("{not json"))
	req.Header.Set("Content-Type", "application/json")
	req.SetBasicAuth(alice.user, alice.pass)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 400 {
		t.Fatalf("got %d", resp.StatusCode)
	}
}

func TestUsersAdminOnlyAndPasswordPolicy(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.expect(anon, "GET", "/api/v1/users", nil, 401)
	e.expect(alice, "GET", "/api/v1/users", nil, 403)
	e.expect(alice, "POST", "/api/v1/users", map[string]any{"username": "eve", "password": "Password1"}, 403)

	s := e.expect(admin, "GET", "/api/v1/users", nil, 200)
	if strings.Contains(s, "password") || strings.Contains(s, "$2a$") {
		t.Fatalf("users list leaks hashes: %s", s)
	}
	for _, pw := range []string{"short1", "onlyletters", "12345678"} {
		e.expect(admin, "POST", "/api/v1/users", map[string]any{"username": "carol", "password": pw}, 400)
	}
	e.expect(admin, "POST", "/api/v1/users", map[string]any{"username": "bad name", "password": "Password1"}, 400)
	var u store.User
	if code := e.do(admin, "POST", "/api/v1/users", map[string]any{"username": "carol", "email": "c@x", "password": "Password1"}, &u); code != 201 {
		t.Fatal(code)
	}
	e.expect(admin, "POST", "/api/v1/users", map[string]any{"username": "carol", "password": "Password1"}, 409)
	e.expect(cred{"carol", "Password1"}, "GET", "/api/v1/me", nil, 200)

	path := fmt.Sprintf("/api/v1/users/%d", u.ID)
	e.expect(admin, "GET", path, nil, 200)
	e.expect(alice, "GET", path, nil, 403)
	e.expect(admin, "PUT", path, map[string]any{"password": "weak"}, 400)
	e.expect(admin, "PUT", path, map[string]any{"email": "carol@x", "is_admin": true, "password": "Changed99"}, 200)
	e.expect(cred{"carol", "Changed99"}, "GET", "/api/v1/users", nil, 200) // now admin
	e.expect(admin, "GET", "/api/v1/users/9999", nil, 404)
	e.expect(admin, "GET", "/api/v1/users/abc", nil, 400)

	// cannot delete self; cannot demote last admin
	e.expect(admin, "DELETE", fmt.Sprintf("/api/v1/users/%d", e.userID("admin")), nil, 409)
	e.expect(admin, "DELETE", path, nil, 204)
	e.expect(admin, "PUT", fmt.Sprintf("/api/v1/users/%d", e.userID("admin")), map[string]any{"is_admin": false}, 409)
	e.expect(cred{"carol", "Changed99"}, "GET", "/api/v1/me", nil, 401)
}

func TestProjectCRUDAndVisibility(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.expect(anon, "POST", "/api/v1/projects", map[string]any{"name": "x1"}, 401)
	for _, n := range []string{"A", "a", "-ab", "ab-", "a..b", strings.Repeat("a", 64)} {
		e.expect(alice, "POST", "/api/v1/projects", map[string]any{"name": n}, 400)
	}
	e.expect(alice, "POST", "/api/v1/projects", map[string]any{"name": "priv", "severity_threshold": "bogus"}, 400)
	var pv map[string]any
	if code := e.do(alice, "POST", "/api/v1/projects", map[string]any{"name": "priv", "description": "d"}, &pv); code != 201 {
		t.Fatal(code)
	}
	if pv["severity_threshold"] != "HIGH" || pv["public"] != false {
		t.Fatalf("defaults: %v", pv)
	}
	e.expect(alice, "POST", "/api/v1/projects", map[string]any{"name": "priv"}, 409)
	e.expect(alice, "POST", "/api/v1/projects", map[string]any{"name": "pub.lib", "public": true}, 201)
	e.expect(bob, "POST", "/api/v1/projects", map[string]any{"name": "bobs"}, 201)

	if got := projectNames(e, admin); len(got) != 3 {
		t.Fatalf("admin sees %v", got)
	}
	if got := projectNames(e, bob); !contains(got, "pub.lib") || !contains(got, "bobs") || contains(got, "priv") {
		t.Fatalf("bob sees %v", got)
	}
	if got := projectNames(e, anon); len(got) != 1 || got[0] != "pub.lib" {
		t.Fatalf("anon sees %v", got)
	}
	e.expect(bob, "GET", "/api/v1/projects/priv", nil, 404)
	e.expect(anon, "GET", "/api/v1/projects/priv", nil, 401)
	e.expect(anon, "GET", "/api/v1/projects/pub.lib", nil, 200)
	e.expect(bob, "PUT", "/api/v1/projects/pub.lib", map[string]any{"public": false}, 403)

	e.addArtifact("priv", store.FormatPyPI, "lib", "1.0", true)
	var got map[string]any
	e.do(alice, "PUT", "/api/v1/projects/priv", map[string]any{"public": true, "auto_scan": true, "quota_bytes": 1000, "severity_threshold": "critical"}, &got)
	if got["public"] != true || got["auto_scan"] != true || got["severity_threshold"] != "CRITICAL" || got["quota_bytes"].(float64) != 1000 ||
		got["usage_bytes"].(float64) != 10 || got["artifact_count"].(float64) != 1 {
		t.Fatalf("update: %v", got)
	}
	if got["effective_quota_bytes"].(float64) != 1000 {
		t.Fatalf("effective quota: %v", got)
	}
	e.expect(alice, "PUT", "/api/v1/projects/priv", map[string]any{"quota_bytes": -2}, 400)
	// -1: explicitly unlimited; 0: the default quota (100 GiB).
	e.do(alice, "PUT", "/api/v1/projects/priv", map[string]any{"quota_bytes": -1}, &got)
	if got["quota_bytes"].(float64) != -1 || got["effective_quota_bytes"].(float64) != 0 {
		t.Fatalf("unlimited: %v", got)
	}
	e.do(alice, "PUT", "/api/v1/projects/priv", map[string]any{"quota_bytes": 0}, &got)
	if got["quota_bytes"].(float64) != 0 || got["effective_quota_bytes"].(float64) != float64(store.DefaultProjectQuotaBytes) {
		t.Fatalf("default: %v", got)
	}
	e.expect(bob, "GET", "/api/v1/projects/priv", nil, 200)

	// delete removes package blobs
	key := "packages/pypi/priv/lib/1.0/lib-1.0.tar.gz"
	if _, err := e.d.Blobs.Stat(context.Background(), key); err != nil {
		t.Fatal(err)
	}
	e.expect(bob, "DELETE", "/api/v1/projects/priv", nil, 403)
	e.expect(alice, "DELETE", "/api/v1/projects/priv", nil, 204)
	if _, err := e.d.Blobs.Stat(context.Background(), key); err != storage.ErrNotFound {
		t.Fatalf("blob not deleted: %v", err)
	}
	e.expect(alice, "GET", "/api/v1/projects/priv", nil, 404)
	e.expect(admin, "DELETE", "/api/v1/projects/bobs", nil, 204)
}

func TestMembersRolesAndLastAdmin(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.expect(alice, "POST", "/api/v1/projects", map[string]any{"name": "team"}, 201)
	a := e.addArtifact("team", store.FormatComposer, "acme/lib", "1.0.0", true)
	bobID := e.userID("bob")
	aliceID := e.userID("alice")

	e.expect(bob, "GET", "/api/v1/projects/team/artifacts", nil, 404)
	e.expect(bob, "POST", "/api/v1/projects/team/members", map[string]any{"username": "bob", "role": "guest"}, 404)
	e.expect(alice, "POST", "/api/v1/projects/team/members", map[string]any{"username": "bob", "role": "boss"}, 400)
	e.expect(alice, "POST", "/api/v1/projects/team/members", map[string]any{"username": "nobody", "role": "guest"}, 404)

	// limited guest: visible, but no read
	e.expect(alice, "POST", "/api/v1/projects/team/members", map[string]any{"username": "bob", "role": "limited_guest"}, 201)
	e.expect(alice, "POST", "/api/v1/projects/team/members", map[string]any{"username": "bob", "role": "guest"}, 409)
	e.expect(bob, "GET", "/api/v1/projects/team", nil, 200)
	e.expect(bob, "GET", "/api/v1/projects/team/artifacts", nil, 403)

	mpath := fmt.Sprintf("/api/v1/projects/team/members/%d", bobID)
	e.expect(alice, "PUT", mpath, map[string]any{"role": "guest"}, 200)
	e.expect(bob, "GET", "/api/v1/projects/team/artifacts", nil, 200)
	e.expect(bob, "GET", "/api/v1/projects/team/members", nil, 200)
	e.expect(bob, "DELETE", fmt.Sprintf("/api/v1/artifacts/%d", a.ID), nil, 403)
	e.expect(bob, "PUT", mpath, map[string]any{"role": "project_admin"}, 403)

	e.expect(alice, "PUT", mpath, map[string]any{"role": "maintainer"}, 200)
	e.expect(bob, "PUT", "/api/v1/projects/team", map[string]any{"public": true}, 403)

	// last admin protection
	apath := fmt.Sprintf("/api/v1/projects/team/members/%d", aliceID)
	e.expect(alice, "PUT", apath, map[string]any{"role": "developer"}, 409)
	e.expect(alice, "DELETE", apath, nil, 409)
	// user deletion that would orphan the project is refused
	e.expect(admin, "DELETE", fmt.Sprintf("/api/v1/users/%d", aliceID), nil, 409)

	e.expect(alice, "PUT", mpath, map[string]any{"role": "project_admin"}, 200)
	e.expect(bob, "PUT", "/api/v1/projects/team", map[string]any{"public": true}, 200)
	e.expect(bob, "DELETE", apath, nil, 204)
	e.expect(alice, "PUT", "/api/v1/projects/team", map[string]any{"public": false}, 403) // no longer a member
	var ms []store.Member
	e.do(bob, "GET", "/api/v1/projects/team/members", nil, &ms)
	if len(ms) != 1 || ms[0].Username != "bob" {
		t.Fatalf("members: %+v", ms)
	}
	e.expect(bob, "DELETE", mpath, nil, 409)

	// delete artifact removes its blob
	e.expect(bob, "DELETE", fmt.Sprintf("/api/v1/artifacts/%d", a.ID), nil, 204)
	if files, _ := e.d.Blobs.List(context.Background(), "packages/"); len(files) != 0 {
		t.Fatalf("blobs left: %v", files)
	}
	e.expect(bob, "GET", fmt.Sprintf("/api/v1/artifacts/%d", a.ID), nil, 404)
}

func TestProjectRobots(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.expect(alice, "POST", "/api/v1/projects", map[string]any{"name": "team"}, 201)
	e.expect(bob, "POST", "/api/v1/projects", map[string]any{"name": "other"}, 201)
	e.addArtifact("team", store.FormatDocker, "app", "sha256:abc", false)
	e.addArtifact("other", store.FormatDocker, "secret", "sha256:def", false)

	body := map[string]any{"name": "ci", "description": "CI", "duration_days": -1,
		"permissions": []map[string]any{{"project": "team", "actions": []string{"pull", "push", "read"}}}}
	e.expect(bob, "POST", "/api/v1/projects/team/robots", body, 404)
	e.expect(alice, "POST", "/api/v1/projects/team/robots", map[string]any{"name": "ci",
		"permissions": []map[string]any{{"project": "team", "actions": []string{"fly"}}}}, 400)
	e.expect(alice, "POST", "/api/v1/projects/team/robots", map[string]any{"name": "ci",
		"permissions": []map[string]any{{"project": "other", "actions": []string{"pull"}}}}, 400)
	e.expect(alice, "POST", "/api/v1/projects/team/robots", map[string]any{"name": "ci", "permissions": []any{}}, 400)

	var sec secretResponse
	if code := e.do(alice, "POST", "/api/v1/projects/team/robots", body, &sec); code != 201 {
		t.Fatal(code)
	}
	if sec.Name != "robot$team+ci" || sec.Secret == "" || sec.ExpiresAt != nil {
		t.Fatalf("create: %+v", sec)
	}
	e.expect(alice, "POST", "/api/v1/projects/team/robots", body, 409)

	// authenticate with the secret
	if _, err := e.d.Auth.Login(context.Background(), sec.Name, sec.Secret); err != nil {
		t.Fatalf("login: %v", err)
	}
	robot := cred{sec.Name, sec.Secret}
	e.expect(robot, "GET", "/api/v1/projects/team/artifacts", nil, 200)
	e.expect(robot, "GET", "/api/v1/projects/other/artifacts", nil, 404)
	if got := projectNames(e, robot); len(got) != 1 || got[0] != "team" {
		t.Fatalf("robot sees %v", got)
	}
	e.expect(robot, "PUT", "/api/v1/projects/team", map[string]any{"public": true}, 403)
	e.expect(robot, "POST", "/api/v1/projects", map[string]any{"name": "robotproj"}, 403)
	e.expect(robot, "GET", "/api/v1/projects/team/robots", nil, 403)
	var sr map[string]any
	e.do(robot, "GET", "/api/v1/search?q=", nil, &sr)
	if sr["total"].(float64) != 1 {
		t.Fatalf("robot search: %v", sr)
	}

	// secret never returned by GET
	path := fmt.Sprintf("/api/v1/projects/team/robots/%d", sec.ID)
	for _, p := range []string{"/api/v1/projects/team/robots", path} {
		s := e.expect(alice, "GET", p, nil, 200)
		if strings.Contains(s, sec.Secret) || strings.Contains(s, "secret") || strings.Contains(s, auth.HashRobotSecret(sec.Secret)) {
			t.Fatalf("GET %s leaks secret: %s", p, s)
		}
	}
	var rv robotResponse
	e.do(alice, "GET", path, nil, &rv)
	if rv.Level != "project" || len(rv.Permissions) != 1 || rv.Permissions[0].Project != "team" ||
		strings.Join(rv.Permissions[0].Actions, ",") != "read,pull,push" {
		t.Fatalf("robot view: %+v", rv)
	}
	// robot of another project is not reachable via this project
	e.expect(bob, "GET", fmt.Sprintf("/api/v1/projects/other/robots/%d", sec.ID), nil, 404)
	e.expect(admin, "GET", fmt.Sprintf("/api/v1/robots/%d", sec.ID), nil, 404)

	// disable -> rejected
	e.expect(alice, "PUT", path, map[string]any{"disabled": true}, 200)
	e.expect(robot, "GET", "/api/v1/projects/team/artifacts", nil, 401)
	e.expect(alice, "PUT", path, map[string]any{"disabled": false}, 200)
	e.expect(robot, "GET", "/api/v1/projects/team/artifacts", nil, 200)

	// refresh -> old secret invalid
	var sec2 secretResponse
	if code := e.do(alice, "POST", path+"/refresh", nil, &sec2); code != 200 || sec2.Secret == "" || sec2.Secret == sec.Secret {
		t.Fatalf("refresh: %d %+v", code, sec2)
	}
	e.expect(robot, "GET", "/api/v1/projects/team/artifacts", nil, 401)
	robot = cred{sec.Name, sec2.Secret}
	e.expect(robot, "GET", "/api/v1/projects/team/artifacts", nil, 200)

	// expired -> rejected
	rb, _ := e.d.Store.GetRobot(context.Background(), sec.ID)
	past := time.Now().Add(-time.Hour)
	rb.ExpiresAt = &past
	if err := e.d.Store.UpdateRobot(context.Background(), rb); err != nil {
		t.Fatal(err)
	}
	e.d.Auth.InvalidateCache()
	if _, err := e.d.Auth.Login(context.Background(), sec.Name, sec2.Secret); err == nil {
		t.Fatal("expired robot authenticated")
	}
	e.expect(robot, "GET", "/api/v1/projects/team/artifacts", nil, 401)
	e.do(alice, "GET", path, nil, &rv)
	if !rv.Expired {
		t.Fatal("expected expired=true")
	}

	// default expiry is 30 days
	var sec3 secretResponse
	e.do(alice, "POST", "/api/v1/projects/team/robots", map[string]any{"name": "tmp", "permissions": []map[string]any{{"actions": []string{"pull"}}}}, &sec3)
	if sec3.ExpiresAt == nil || sec3.ExpiresAt.Sub(time.Now()) < 29*24*time.Hour {
		t.Fatalf("default expiry: %+v", sec3)
	}
	e.expect(alice, "DELETE", path, nil, 204)
	e.expect(alice, "GET", path, nil, 404)

	// audit
	var entries []store.AuditEntry
	e.do(alice, "GET", "/api/v1/audit?legacy=1&project=team", nil, &entries)
	want := map[string]bool{"create_robot": false, "update_robot": false, "refresh_robot_secret": false, "delete_robot": false, "create_project": false}
	for _, en := range entries {
		if _, ok := want[en.Action]; ok {
			want[en.Action] = true
		}
	}
	for k, v := range want {
		if !v {
			t.Errorf("audit missing %s: %+v", k, entries)
		}
	}
}

func TestSystemRobots(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.expect(alice, "POST", "/api/v1/projects", map[string]any{"name": "p1"}, 201)
	e.expect(bob, "POST", "/api/v1/projects", map[string]any{"name": "p2"}, 201)
	e.addArtifact("p1", store.FormatGo, "example.com/m", "v1.0.0", false)
	e.addArtifact("p2", store.FormatGo, "example.com/n", "v1.0.0", false)

	body := map[string]any{"name": "builder", "duration_days": 7,
		"permissions": []map[string]any{{"project": "p1", "actions": []string{"read", "pull"}}}}
	e.expect(alice, "POST", "/api/v1/robots", body, 403)
	e.expect(alice, "GET", "/api/v1/robots", nil, 403)
	e.expect(admin, "POST", "/api/v1/robots", map[string]any{"name": "x",
		"permissions": []map[string]any{{"project": "missing", "actions": []string{"read"}}}}, 400)
	var sec secretResponse
	if code := e.do(admin, "POST", "/api/v1/robots", body, &sec); code != 201 || sec.Name != "robot$builder" {
		t.Fatalf("create: %d %+v", code, sec)
	}
	r := cred{sec.Name, sec.Secret}
	e.expect(r, "GET", "/api/v1/projects/p1/artifacts", nil, 200)
	e.expect(r, "GET", "/api/v1/projects/p2/artifacts", nil, 404)

	path := fmt.Sprintf("/api/v1/robots/%d", sec.ID)
	e.expect(admin, "PUT", path, map[string]any{"permissions": []map[string]any{{"project": "*", "actions": []string{"read"}}}}, 200)
	e.expect(r, "GET", "/api/v1/projects/p2/artifacts", nil, 200)
	var sr map[string]any
	e.do(r, "GET", "/api/v1/search?q=example", nil, &sr)
	if sr["total"].(float64) != 2 {
		t.Fatalf("search: %v", sr)
	}
	s := e.expect(admin, "GET", "/api/v1/robots", nil, 200)
	if strings.Contains(s, sec.Secret) || strings.Contains(s, "secret") {
		t.Fatalf("leak: %s", s)
	}
	e.expect(admin, "POST", path+"/refresh", nil, 200)
	e.expect(r, "GET", "/api/v1/projects/p1/artifacts", nil, 401)
	e.expect(admin, "DELETE", path, nil, 204)
}

func TestArtifactsAndSearchVisibility(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.expect(alice, "POST", "/api/v1/projects", map[string]any{"name": "team"}, 201)
	e.expect(bob, "POST", "/api/v1/projects", map[string]any{"name": "pub", "public": true}, 201)
	d := e.addArtifact("team", store.FormatDocker, "web", "sha256:1", false)
	e.addArtifact("team", store.FormatPyPI, "webtools", "2.0", true)
	e.addArtifact("pub", store.FormatPyPI, "webkit", "1.0", true)

	var list struct {
		Items []artifactView
		Total int
	}
	e.do(alice, "GET", "/api/v1/projects/team/artifacts?format=docker", nil, &list)
	if list.Total != 1 || len(list.Items) != 1 || strings.Join(list.Items[0].Tags, ",") != "latest,v1" || list.Items[0].Project != "team" {
		t.Fatalf("list: %+v", list)
	}
	e.do(alice, "GET", "/api/v1/projects/team/artifacts?q=tools&page_size=1", nil, &list)
	if list.Total != 1 || list.Items[0].Name != "webtools" {
		t.Fatalf("q: %+v", list)
	}
	e.do(alice, "GET", "/api/v1/projects/team/artifacts?page=2&page_size=1", nil, &list)
	if list.Total != 2 || len(list.Items) != 1 {
		t.Fatalf("paging: %+v", list)
	}
	e.expect(alice, "GET", "/api/v1/projects/team/artifacts?format=maven", nil, 400)

	var av artifactView
	e.do(alice, "GET", fmt.Sprintf("/api/v1/artifacts/%d", d.ID), nil, &av)
	if av.Name != "web" || len(av.Tags) != 2 {
		t.Fatalf("get: %+v", av)
	}
	e.expect(bob, "GET", fmt.Sprintf("/api/v1/artifacts/%d", d.ID), nil, 404)
	e.expect(anon, "GET", fmt.Sprintf("/api/v1/artifacts/%d", d.ID), nil, 401)

	var sr struct {
		Items []artifactView
		Total int
	}
	e.do(bob, "GET", "/api/v1/search?q=web", nil, &sr)
	if sr.Total != 1 || sr.Items[0].Name != "webkit" {
		t.Fatalf("bob search: %+v", sr)
	}
	e.do(anon, "GET", "/api/v1/search?q=web", nil, &sr)
	if sr.Total != 1 {
		t.Fatalf("anon search: %+v", sr)
	}
	e.do(alice, "GET", "/api/v1/search?q=web", nil, &sr)
	if sr.Total != 3 {
		t.Fatalf("alice search: %+v", sr)
	}
	e.do(alice, "GET", "/api/v1/search?q=web&format=pypi", nil, &sr)
	if sr.Total != 2 {
		t.Fatalf("alice search pypi: %+v", sr)
	}
	e.do(admin, "GET", "/api/v1/search?q=web", nil, &sr)
	if sr.Total != 3 {
		t.Fatalf("admin search: %+v", sr)
	}

	// docker delete removes only the row
	e.expect(alice, "DELETE", fmt.Sprintf("/api/v1/artifacts/%d", d.ID), nil, 204)
	var entries []store.AuditEntry
	e.do(admin, "GET", "/api/v1/audit?legacy=1", nil, &entries)
	if len(entries) == 0 || entries[0].Action != "delete" || entries[0].Username != "alice" {
		t.Fatalf("audit: %+v", entries)
	}
}

func TestAuditAccess(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.expect(alice, "POST", "/api/v1/projects", map[string]any{"name": "team"}, 201)
	e.expect(alice, "POST", "/api/v1/projects/team/members", map[string]any{"username": "bob", "role": "developer"}, 201)
	e.expect(anon, "GET", "/api/v1/audit", nil, 401)
	e.expect(alice, "GET", "/api/v1/audit", nil, 403)
	e.expect(bob, "GET", "/api/v1/audit?project=team", nil, 403)
	e.expect(alice, "GET", "/api/v1/audit?project=nope", nil, 403)
	var entries []store.AuditEntry
	e.do(alice, "GET", "/api/v1/audit?legacy=1&project=team&limit=1", nil, &entries)
	if len(entries) != 1 || entries[0].Action != "add_member" {
		t.Fatalf("audit: %+v", entries)
	}
	e.do(admin, "GET", "/api/v1/audit?legacy=1", nil, &entries)
	if len(entries) < 2 {
		t.Fatalf("admin audit: %+v", entries)
	}
}

func TestGC(t *testing.T) {
	e := newEnv(t)
	e.expect(alice, "POST", "/api/v1/system/gc", nil, 403)
	old := GCFunc
	t.Cleanup(func() { GCFunc = old })
	GCFunc = nil
	e.expect(admin, "POST", "/api/v1/system/gc", nil, 501)
	GCFunc = func(ctx context.Context, d *app.Deps) (int, int64, error) { return 3, 300, nil }
	var res map[string]float64
	if code := e.do(admin, "POST", "/api/v1/system/gc", nil, &res); code != 200 || res["deleted_blobs"] != 3 || res["freed_bytes"] != 300 {
		t.Fatalf("gc: %d %v", code, res)
	}
}

func TestUIRequestsGetNoChallenge(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	req, _ := http.NewRequest("GET", e.srv.URL+"/api/v1/me", nil)
	req.Header.Set("X-Requested-With", "XMLHttpRequest")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 401 || resp.Header.Get("WWW-Authenticate") != "" {
		t.Fatalf("got %d %q", resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
	}
}

func TestRoutesDoNotConflictWithScanner(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	mux := http.NewServeMux()
	New(e.d).Register(mux)
	h := func(http.ResponseWriter, *http.Request) {}
	// Routes owned by other modules must register without panicking.
	mux.HandleFunc("POST /api/v1/artifacts/{id}/scan", h)
	mux.HandleFunc("GET /api/v1/artifacts/{id}/vulnerabilities", h)
	mux.HandleFunc("POST /api/v1/projects/{name}/scan", h)
	mux.HandleFunc("GET /api/v1/scanners", h)
	mux.HandleFunc("GET /healthz", h)
	mux.Handle("/v2/", http.HandlerFunc(h))
	mux.Handle("/repository/", http.HandlerFunc(h))
}

// GET /api/v1/robots?scope=all lists system robots and every project's
// robots (level "project" with the project name); the plain list stays
// system-only.
func TestAllRobotsListing(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.expect(alice, "POST", "/api/v1/projects", map[string]any{"name": "p1"}, 201)
	e.expect(admin, "POST", "/api/v1/robots", map[string]any{"name": "sys",
		"permissions": []map[string]any{{"project": "p1", "actions": []string{"read"}}}}, 201)
	e.expect(alice, "POST", "/api/v1/projects/p1/robots", map[string]any{"name": "ci",
		"permissions": []map[string]any{{"project": "p1", "actions": []string{"read", "pull"}}}}, 201)
	var plain, all []robotResponse
	e.do(admin, "GET", "/api/v1/robots", nil, &plain)
	if len(plain) != 1 || plain[0].Level != "system" {
		t.Fatalf("plain: %+v", plain)
	}
	e.do(admin, "GET", "/api/v1/robots?scope=all", nil, &all)
	if len(all) != 2 || all[1].Level != "project" || all[1].Project != "p1" || all[1].Name != "robot$p1+ci" {
		t.Fatalf("all: %+v", all)
	}
	e.expect(alice, "GET", "/api/v1/robots?scope=all", nil, 403)
	if s := e.expect(admin, "GET", "/api/v1/robots?scope=all", nil, 200); strings.Contains(s, "secret") {
		t.Fatalf("leak: %s", s)
	}
}
