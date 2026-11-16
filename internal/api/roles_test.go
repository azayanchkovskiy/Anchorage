package api

import (
	"fmt"
	"sort"
	"strings"
	"testing"

	"anchorage/internal/config"
	"anchorage/internal/store"
)

// roleEnv creates one user per system role (password "Passw0rd-<role>")
// and a private project "priv" (alice is its project admin).
func roleEnv(t *testing.T, mut func(*config.Config)) (*env, map[store.SystemRole]cred) {
	t.Helper()
	e := newEnvWith(t, mut)
	users := map[store.SystemRole]cred{}
	for _, r := range store.SystemRoles {
		c := cred{"u-" + string(r), "Passw0rd-" + string(r)}
		e.expect(admin, "POST", "/api/v1/users", map[string]any{"username": c.user, "password": c.pass, "system_role": r}, 201)
		users[r] = c
	}
	e.expect(admin, "POST", "/api/v1/projects", map[string]any{"name": "priv"}, 201)
	e.expect(admin, "POST", "/api/v1/projects/priv/members", map[string]any{"username": "alice", "role": "project_admin"}, 201)
	return e, users
}

func TestSystemRolesAPI(t *testing.T) {
	t.Parallel()
	e, u := roleEnv(t, func(c *config.Config) { c.Projects.CreationRestriction = config.CreationAdminOnly })

	type check struct {
		method, path string
		body         any
		want         map[store.SystemRole]int
	}
	all := func(code int) map[store.SystemRole]int {
		m := map[store.SystemRole]int{}
		for _, r := range store.SystemRoles {
			m[r] = code
		}
		return m
	}
	with := func(base map[store.SystemRole]int, over map[store.SystemRole]int) map[store.SystemRole]int {
		for k, v := range over {
			base[k] = v
		}
		return base
	}
	ops := []store.SystemRole{store.SysAdmin, store.SysDevOps, store.SysDevSecOps}
	opsOK := func(code int) map[store.SystemRole]int {
		m := all(403)
		for _, r := range ops {
			m[r] = code
		}
		return m
	}
	checks := []check{
		{"GET", "/api/v1/users", nil, with(all(403), map[store.SystemRole]int{store.SysAdmin: 200})},
		{"GET", "/api/v1/audit", nil, with(all(403), map[store.SystemRole]int{store.SysAdmin: 200, store.SysDevOps: 200, store.SysDevSecOps: 200, store.SysInfoSec: 200})},
		{"GET", "/api/v1/audit?project=priv", nil, with(all(403), map[store.SystemRole]int{store.SysAdmin: 200, store.SysDevOps: 200, store.SysDevSecOps: 200, store.SysInfoSec: 200})},
		{"GET", "/api/v1/robots", nil, opsOK(200)},
		{"POST", "/api/v1/system/gc", nil, opsOK(501)}, // GCFunc is nil in this test server
		{"GET", "/api/v1/projects/priv", nil, with(all(404), map[store.SystemRole]int{store.SysAdmin: 200, store.SysDevOps: 200, store.SysDevSecOps: 200, store.SysInfoSec: 200})},
		{"PUT", "/api/v1/projects/priv", map[string]any{"prevent_vulnerable": true, "severity_threshold": "CRITICAL", "auto_scan": true},
			with(all(404), map[store.SystemRole]int{store.SysAdmin: 200, store.SysDevOps: 200, store.SysDevSecOps: 200, store.SysInfoSec: 200})},
		{"PUT", "/api/v1/projects/priv", map[string]any{"quota_bytes": 1000},
			with(all(404), map[store.SystemRole]int{store.SysAdmin: 200, store.SysDevOps: 200, store.SysDevSecOps: 200, store.SysInfoSec: 403})},
		{"PUT", "/api/v1/projects/priv", map[string]any{"prevent_vulnerable": false, "description": "x"},
			with(all(404), map[store.SystemRole]int{store.SysAdmin: 200, store.SysDevOps: 200, store.SysDevSecOps: 200, store.SysInfoSec: 403})},
		{"GET", "/api/v1/projects/priv/members", nil, with(all(404), map[store.SystemRole]int{store.SysAdmin: 200, store.SysDevOps: 200, store.SysDevSecOps: 200, store.SysInfoSec: 200})},
		{"GET", "/api/v1/projects/priv/robots", nil, with(all(404), map[store.SystemRole]int{store.SysAdmin: 200, store.SysDevOps: 200, store.SysDevSecOps: 200, store.SysInfoSec: 403})},
		{"GET", "/api/v1/roles", nil, all(200)},
	}
	for _, c := range checks {
		for _, r := range store.SystemRoles {
			code, body := e.raw(u[r], c.method, c.path, c.body)
			if code != c.want[r] {
				t.Errorf("%s %s as %s: got %d want %d: %s", c.method, c.path, r, code, c.want[r], body)
			}
		}
	}
	// Groups: create needs the groups capability.
	for i, r := range store.SystemRoles {
		want := 403
		if r == store.SysAdmin || r == store.SysDevOps || r == store.SysDevSecOps {
			want = 201
		}
		e.expect(u[r], "POST", "/api/v1/groups", map[string]any{"name": fmt.Sprintf("g%d", i)}, want)
	}
	// Project creation (creation_restriction = admin_only): admin, DevOps,
	// DevSecOps only.
	for i, r := range store.SystemRoles {
		want := 403
		if r == store.SysAdmin || r == store.SysDevOps || r == store.SysDevSecOps {
			want = 201
		}
		e.expect(u[r], "POST", "/api/v1/projects", map[string]any{"name": fmt.Sprintf("p%d", i)}, want)
	}
	// Private projects are listed for read-all roles.
	for _, r := range store.SystemRoles {
		got := contains(projectNames(e, u[r]), "priv")
		want := r == store.SysAdmin || r == store.SysDevOps || r == store.SysDevSecOps || r == store.SysInfoSec
		if got != want {
			t.Errorf("%s sees priv in list: %v, want %v", r, got, want)
		}
	}
	e.expect(anon, "GET", "/api/v1/roles", nil, 401)
}

func TestSystemRoleCreationRestrictionEveryone(t *testing.T) {
	t.Parallel()
	e, u := roleEnv(t, nil)
	for i, r := range store.SystemRoles {
		want := 201
		if r == store.SysViewer || r == store.SysInfoSec || r == store.SysNoRole {
			want = 403
		}
		e.expect(u[r], "POST", "/api/v1/projects", map[string]any{"name": fmt.Sprintf("q%d", i)}, want)
	}
}

func TestViewerCeilingAndAllowedActions(t *testing.T) {
	t.Parallel()
	e, u := roleEnv(t, nil)
	viewer := u[store.SysViewer]
	dev := u[store.SysDeveloper]
	for _, c := range []cred{viewer, dev} {
		e.expect(alice, "POST", "/api/v1/projects/priv/members", map[string]any{"username": c.user, "role": "project_admin"}, 201)
	}
	actions := func(c cred) string {
		var p struct {
			Actions []string `json:"allowed_actions"`
		}
		if code := e.do(c, "GET", "/api/v1/projects/priv", nil, &p); code != 200 {
			t.Fatalf("get project as %s: %d", c.user, code)
		}
		sort.Strings(p.Actions)
		return strings.Join(p.Actions, ",")
	}
	if got := actions(viewer); got != "pull,read" {
		t.Errorf("viewer as project admin: %s", got)
	}
	if got := actions(dev); got != "delete,manage,members,policy,pull,push,read,robots,scan,settings" {
		t.Errorf("developer as project admin: %s", got)
	}
	if got := actions(u[store.SysInfoSec]); got != "policy,pull,read,scan" {
		t.Errorf("infosec: %s", got)
	}
	// Viewer cannot manage even as project admin.
	e.expect(viewer, "PUT", "/api/v1/projects/priv", map[string]any{"description": "x"}, 403)
	e.expect(viewer, "POST", "/api/v1/projects/priv/members", map[string]any{"username": "bob", "role": "guest"}, 403)
}

func TestSystemRoleChangeAPI(t *testing.T) {
	t.Parallel()
	e, u := roleEnv(t, nil)
	id := e.userID(u[store.SysDeveloper].user)
	path := fmt.Sprintf("/api/v1/users/%d", id)
	e.expect(admin, "PUT", path, map[string]any{"system_role": "nonsense"}, 400)
	e.expect(u[store.SysDevOps], "PUT", path, map[string]any{"system_role": "admin"}, 403)
	var got store.User
	if code := e.do(admin, "PUT", path, map[string]any{"system_role": "devsecops"}, &got); code != 200 || got.SystemRole != store.SysDevSecOps || got.IsAdmin {
		t.Fatalf("set role: %d %+v", code, got)
	}
	// is_admin is a shorthand for the admin role.
	if code := e.do(admin, "PUT", path, map[string]any{"is_admin": true}, &got); code != 200 || got.SystemRole != store.SysAdmin || !got.IsAdmin {
		t.Fatalf("is_admin=true: %d %+v", code, got)
	}
	// is_admin=false: the default role of new users (no_role by default).
	if code := e.do(admin, "PUT", path, map[string]any{"is_admin": false}, &got); code != 200 || got.SystemRole != store.SysNoRole || got.IsAdmin {
		t.Fatalf("is_admin=false: %d %+v", code, got)
	}
	// The new role applies to the next request.
	var me map[string]any
	e.expect(admin, "PUT", path, map[string]any{"system_role": "infosec"}, 200)
	if code := e.do(u[store.SysDeveloper], "GET", "/api/v1/me", nil, &me); code != 200 || me["system_role"] != "infosec" {
		t.Fatalf("me after role change: %v", me)
	}
	caps, _ := me["capabilities"].([]any)
	if len(caps) == 0 {
		t.Fatalf("me: no capabilities: %v", me)
	}
	// The last administrator keeps the role. Demote the extra admin first.
	e.expect(admin, "PUT", fmt.Sprintf("/api/v1/users/%d", e.userID(u[store.SysAdmin].user)), map[string]any{"system_role": "viewer"}, 200)
	e.expect(admin, "PUT", fmt.Sprintf("/api/v1/users/%d", e.userID("admin")), map[string]any{"system_role": "devops"}, 409)
	// Audit records role changes.
	var entries []store.AuditEntry
	e.do(admin, "GET", "/api/v1/audit?legacy=1&limit=200", nil, &entries)
	found := false
	for _, a := range entries {
		if a.Action == "set_system_role" && a.Resource == "user:"+u[store.SysDeveloper].user && a.Detail == "no_role -> infosec" {
			found = true
		}
	}
	if !found {
		t.Error("set_system_role not audited")
	}
	// Roles matrix.
	var m struct {
		Roles []struct {
			ID   string   `json:"id"`
			Caps []string `json:"capabilities"`
		} `json:"roles"`
		Capabilities []map[string]string `json:"capabilities"`
	}
	if code := e.do(alice, "GET", "/api/v1/roles", nil, &m); code != 200 || len(m.Roles) != len(store.SystemRoles) || len(m.Capabilities) == 0 {
		t.Fatalf("roles: %d %+v", code, m)
	}
}
