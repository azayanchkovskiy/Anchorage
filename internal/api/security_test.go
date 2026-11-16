package api

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"anchorage/internal/auth"
	"anchorage/internal/config"
	"anchorage/internal/store"
)

// rawReq sends body as-is with the given extra headers and returns the status.
func (e *env) rawReq(c cred, method, path, body string, hdr ...string) int {
	e.t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, _ := http.NewRequest(method, e.srv.URL+path, rd)
	if c.user != "" {
		req.SetBasicAuth(c.user, c.pass)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func (e *env) robotPerms(id int64) []store.RobotPermission {
	e.t.Helper()
	rb, err := e.d.Store.GetRobot(context.Background(), id)
	if err != nil {
		e.t.Fatal(err)
	}
	return rb.Permissions
}

// Finding 2: system robot permissions must not survive project deletion and
// must not apply to a new project that reuses the name.
func TestSystemRobotPermissionsDoNotSurviveProjectRecreation(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.expect(alice, "POST", "/api/v1/projects", map[string]any{"name": "alpha"}, 201)
	e.expect(alice, "POST", "/api/v1/projects", map[string]any{"name": "keep"}, 201)
	var sec secretResponse
	if code := e.do(admin, "POST", "/api/v1/robots", map[string]any{"name": "ci", "duration_days": -1,
		"permissions": []map[string]any{
			{"project": "alpha", "actions": []string{"read", "pull", "push"}},
			{"project": "keep", "actions": []string{"read"}},
		}}, &sec); code != 201 {
		t.Fatalf("create robot: %d", code)
	}
	perms := e.robotPerms(sec.ID)
	if len(perms) != 2 || perms[0].ProjectID == 0 || perms[1].ProjectID == 0 {
		t.Fatalf("permissions not bound to project IDs: %+v", perms)
	}
	robot := cred{sec.Name, sec.Secret}
	e.expect(robot, "GET", "/api/v1/projects/alpha/artifacts", nil, 200)

	e.expect(alice, "DELETE", "/api/v1/projects/alpha", nil, 204)
	perms = e.robotPerms(sec.ID)
	if len(perms) != 1 || perms[0].Project != "keep" {
		t.Fatalf("alpha permission not stripped on delete: %+v", perms)
	}

	// mallory (bob) recreates "alpha": the old CI robot must not reach it.
	e.expect(bob, "POST", "/api/v1/projects", map[string]any{"name": "alpha"}, 201)
	e.expect(robot, "GET", "/api/v1/projects/alpha/artifacts", nil, 404)
	e.expect(robot, "GET", "/api/v1/projects/keep/artifacts", nil, 200)
	newAlpha, _ := e.d.Store.GetProjectByName(context.Background(), "alpha")
	p, err := e.d.Auth.Login(context.Background(), sec.Name, sec.Secret)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range []auth.Action{auth.ActionRead, auth.ActionPull, auth.ActionPush} {
		if e.d.Auth.Can(context.Background(), p, newAlpha, a) {
			t.Fatalf("old robot may %s on recreated project", a)
		}
	}
}

// Even if a permission survived (e.g. written by an old version), the stored
// project ID must not match a recreated project.
func TestRobotPermissionBoundToProjectID(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	e.expect(alice, "POST", "/api/v1/projects", map[string]any{"name": "beta"}, 201)
	beta, _ := e.d.Store.GetProjectByName(ctx, "beta")
	stale := &store.Robot{ID: 1, Name: "robot$x", Permissions: []store.RobotPermission{{Project: "beta", ProjectID: beta.ID + 1000, Actions: []string{"pull"}}}}
	p := &auth.Principal{Kind: auth.KindRobot, Name: stale.Name, Robot: stale}
	if e.d.Auth.Can(ctx, p, beta, auth.ActionPull) || New(e.d).robotSees(ctx, stale, beta) {
		t.Fatal("permission with a foreign project_id matched by name")
	}
	stale.Permissions[0].ProjectID = beta.ID
	if !e.d.Auth.Can(ctx, p, beta, auth.ActionPull) {
		t.Fatal("permission with matching project_id denied")
	}
	stale.Permissions[0].ProjectID = 0 // legacy entry: name only
	if !e.d.Auth.Can(ctx, p, beta, auth.ActionPull) {
		t.Fatal("legacy name-only permission denied")
	}
}

// Legacy name-only permissions are bound to IDs at startup and dangling ones dropped.
func TestNormalizeRobotPermissions(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	e.expect(alice, "POST", "/api/v1/projects", map[string]any{"name": "live"}, 201)
	live, _ := e.d.Store.GetProjectByName(ctx, "live")
	rb := &store.Robot{Name: "robot$legacy", SecretHash: "x", Permissions: []store.RobotPermission{
		{Project: "*", Actions: []string{"read"}},
		{Project: "live", Actions: []string{"pull"}},
		{Project: "ghost", Actions: []string{"push"}},
		{Project: "live", ProjectID: live.ID + 99, Actions: []string{"push"}},
	}}
	if err := e.d.Store.CreateRobot(ctx, rb); err != nil {
		t.Fatal(err)
	}
	if err := e.d.Store.NormalizeRobotPermissions(ctx); err != nil {
		t.Fatal(err)
	}
	got := e.robotPerms(rb.ID)
	if len(got) != 2 || got[0].Project != "*" || got[1].Project != "live" || got[1].ProjectID != live.ID {
		t.Fatalf("normalized permissions: %+v", got)
	}
}

// Finding 3: robots never administer projects.
func TestRobotsCannotAdministerProjects(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	e.expect(alice, "POST", "/api/v1/projects", map[string]any{"name": "beta"}, 201)
	e.expect(alice, "PUT", "/api/v1/projects/beta", map[string]any{"prevent_vulnerable": true, "auto_scan": true}, 200)

	// "manage" cannot be granted to project or system robots.
	e.expect(alice, "POST", "/api/v1/projects/beta/robots", map[string]any{"name": "m",
		"permissions": []map[string]any{{"actions": []string{"pull", "manage"}}}}, 400)
	e.expect(admin, "POST", "/api/v1/robots", map[string]any{"name": "m",
		"permissions": []map[string]any{{"project": "*", "actions": []string{"manage"}}}}, 400)
	var sec secretResponse
	e.do(alice, "POST", "/api/v1/projects/beta/robots", map[string]any{"name": "ok",
		"permissions": []map[string]any{{"actions": []string{"pull"}}}}, &sec)
	e.expect(alice, "PUT", fmt.Sprintf("/api/v1/projects/beta/robots/%d", sec.ID),
		map[string]any{"permissions": []map[string]any{{"actions": []string{"manage"}}}}, 400)

	// A robot that already holds "manage" (created by an older version) is still refused.
	beta, _ := e.d.Store.GetProjectByName(ctx, "beta")
	secret, hash := auth.NewRobotSecret()
	legacy := &store.Robot{Name: "robot$beta+m", ProjectID: &beta.ID, SecretHash: hash,
		Permissions: []store.RobotPermission{{Project: "beta", ProjectID: beta.ID, Actions: []string{"read", "pull", "push", "delete", "scan", "manage"}}}}
	if err := e.d.Store.CreateRobot(ctx, legacy); err != nil {
		t.Fatal(err)
	}
	r := cred{legacy.Name, secret}
	e.expect(r, "GET", "/api/v1/projects/beta/artifacts", nil, 200)
	e.expect(r, "POST", "/api/v1/projects/beta/members", map[string]any{"username": "bob", "role": "project_admin"}, 403)
	e.expect(r, "PUT", fmt.Sprintf("/api/v1/projects/beta/members/%d", e.userID("alice")), map[string]any{"role": "guest"}, 403)
	e.expect(r, "DELETE", fmt.Sprintf("/api/v1/projects/beta/members/%d", e.userID("alice")), nil, 403)
	e.expect(r, "PUT", "/api/v1/projects/beta", map[string]any{"prevent_vulnerable": false}, 403)
	e.expect(r, "DELETE", "/api/v1/projects/beta", nil, 403)
	e.expect(r, "GET", "/api/v1/projects/beta/robots", nil, 403)
	e.expect(r, "GET", "/api/v1/audit?project=beta", nil, 403)
	if pr, _ := e.d.Store.GetProjectByName(ctx, "beta"); !pr.PreventVulnerable || !pr.AutoScan {
		t.Fatalf("robot changed project policy: %+v", pr)
	}
	if _, err := e.d.Store.MemberRole(ctx, beta.ID, e.userID("bob")); err == nil {
		t.Fatal("robot added a member")
	}
}

// Finding 4: CSRF protection of the management API.
func TestCSRFProtection(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	userBody := `{"username":"evil","password":"Evilpass123","is_admin":true}`
	// text/plain form post (no CORS preflight) is refused
	if code := e.rawReq(admin, "POST", "/api/v1/users", userBody, "Content-Type", "text/plain"); code != http.StatusUnsupportedMediaType {
		t.Fatalf("text/plain: %d", code)
	}
	if code := e.rawReq(admin, "POST", "/api/v1/users", userBody); code != http.StatusUnsupportedMediaType {
		t.Fatalf("no content-type: %d", code)
	}
	if code := e.rawReq(admin, "POST", "/api/v1/users", "username=evil", "Content-Type", "application/x-www-form-urlencoded"); code != http.StatusUnsupportedMediaType {
		t.Fatalf("form: %d", code)
	}
	// foreign Origin / cross-site fetch metadata are refused even with JSON
	for _, h := range [][]string{
		{"Origin", "https://evil.example"},
		{"Origin", "null"},
		{"Sec-Fetch-Site", "cross-site"},
	} {
		if code := e.rawReq(admin, "POST", "/api/v1/users", userBody, "Content-Type", "application/json", h[0], h[1]); code != http.StatusForbidden {
			t.Fatalf("%s=%s: %d", h[0], h[1], code)
		}
	}
	// bodiless unsafe request with a foreign Origin is refused too
	if code := e.rawReq(admin, "POST", "/api/v1/system/gc", "", "Origin", "https://evil.example"); code != http.StatusForbidden {
		t.Fatalf("gc cross-origin: %d", code)
	}
	if _, err := e.d.Store.GetUserByName(context.Background(), "evil"); err == nil {
		t.Fatal("user created by forged request")
	}
	// same origin (request host or external_url) and CLI requests are accepted
	if code := e.rawReq(admin, "POST", "/api/v1/projects", `{"name":"p1"}`, "Content-Type", "application/json", "Origin", e.srv.URL, "Sec-Fetch-Site", "same-origin"); code != 201 {
		t.Fatalf("same origin: %d", code)
	}
	if code := e.rawReq(admin, "POST", "/api/v1/projects", `{"name":"p2"}`, "Content-Type", "application/json; charset=utf-8", "Origin", "http://registry.test"); code != 201 {
		t.Fatalf("external url origin: %d", code)
	}
	if code := e.rawReq(admin, "POST", "/api/v1/projects", `{"name":"p3"}`, "Content-Type", "application/json"); code != 201 {
		t.Fatalf("cli: %d", code)
	}
	// safe methods are not affected
	if code := e.rawReq(admin, "GET", "/api/v1/projects", "", "Origin", "https://evil.example", "Sec-Fetch-Site", "cross-site"); code != 200 {
		t.Fatalf("GET cross-site: %d", code)
	}
}

func TestCSRFGuardIgnoresRegistryPaths(t *testing.T) {
	t.Parallel()
	h := CSRFGuard("http://registry.test", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(299) }))
	for _, path := range []string{"/v2/team/app/blobs/uploads/", "/repository/pypi/team/", "/repository/composer/team/upload"} {
		req := httptest.NewRequest("POST", path, strings.NewReader("data"))
		req.Header.Set("Content-Type", "application/octet-stream")
		req.Header.Set("Origin", "https://evil.example")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != 299 {
			t.Fatalf("%s: guard interfered (%d)", path, rec.Code)
		}
	}
	// scanner endpoints under /api/v1 are covered
	req := httptest.NewRequest("POST", "/api/v1/projects/team/scan", nil)
	req.Header.Set("Origin", "https://evil.example")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("scan endpoint not guarded: %d", rec.Code)
	}
}

// Finding 13: projects.creation_restriction.
func TestProjectCreationRestriction(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.expect(alice, "POST", "/api/v1/projects", map[string]any{"name": "free"}, 201)
	e.d.Config.Projects.CreationRestriction = config.CreationAdminOnly
	e.expect(alice, "POST", "/api/v1/projects", map[string]any{"name": "blocked"}, 403)
	e.expect(admin, "POST", "/api/v1/projects", map[string]any{"name": "byadmin"}, 201)
	var info map[string]any
	e.do(anon, "GET", "/api/v1/systeminfo", nil, &info)
	if info["project_creation_restriction"] != config.CreationAdminOnly {
		t.Fatalf("systeminfo: %v", info)
	}
}

// Finding 9: LIKE wildcards in q are matched literally.
func TestSearchEscapesLikeWildcards(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.expect(alice, "POST", "/api/v1/projects", map[string]any{"name": "team"}, 201)
	e.addArtifact("team", store.FormatPyPI, "a_b", "1.0", false)
	e.addArtifact("team", store.FormatPyPI, "axb", "1.0", false)
	e.addArtifact("team", store.FormatPyPI, "pct", "1.0", false)
	var sr struct {
		Items []struct{ Name string }
		Total float64
	}
	e.do(alice, "GET", "/api/v1/search?q=_", nil, &sr)
	if sr.Total != 1 || sr.Items[0].Name != "a_b" {
		t.Fatalf("search _: %+v", sr)
	}
	e.do(alice, "GET", "/api/v1/projects/team/artifacts?q=%25", nil, &sr)
	if sr.Total != 0 || len(sr.Items) != 0 {
		t.Fatalf("list %%: %+v", sr)
	}
	e.do(alice, "GET", "/api/v1/projects/team/artifacts?q=a_", nil, &sr)
	if sr.Total != 1 || len(sr.Items) != 1 || sr.Items[0].Name != "a_b" {
		t.Fatalf("list a_: %+v", sr)
	}
	e.do(alice, "GET", "/api/v1/search?q=%5C", nil, &sr)
	if sr.Total != 0 {
		t.Fatalf("search backslash: %+v", sr)
	}
}
