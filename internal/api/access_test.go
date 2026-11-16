package api

import (
	"fmt"
	"net/url"
	"strings"
	"testing"

	"anchorage/internal/store"
)

func (e *env) createUser(c cred, body map[string]any, want int) store.User {
	e.t.Helper()
	var u store.User
	if code := e.do(c, "POST", "/api/v1/users", body, &u); code != want {
		e.t.Fatalf("create user %v: got %d want %d (%+v)", body["username"], code, want, u)
	}
	return u
}

func (e *env) group(c cred, name string, role store.SystemRole) int64 {
	e.t.Helper()
	var g store.UserGroup
	if code := e.do(c, "POST", "/api/v1/user-groups", map[string]any{"name": name, "system_role": role}, &g); code != 201 {
		e.t.Fatalf("create group %s: %d", name, code)
	}
	return g.ID
}

func (e *env) audited(action, resource, detail string) bool {
	e.t.Helper()
	var entries []store.AuditEntry
	e.do(admin, "GET", "/api/v1/audit?legacy=1&limit=500", nil, &entries)
	for _, a := range entries {
		if a.Action == action && (resource == "" || a.Resource == resource) && (detail == "" || strings.Contains(a.Detail, detail)) {
			return true
		}
	}
	return false
}

// Bug: users created without SSO always got the developer role (the
// default of the users table and of store.CreateUser), the UI offered no
// role selector and an unknown field ("role") was silently ignored.
func TestLocalUserDefaultAndExplicitRole(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	u := e.createUser(admin, map[string]any{"username": "u1", "password": "Passw0rd1"}, 201)
	if u.SystemRole != store.SysNoRole || u.IsAdmin {
		t.Fatalf("default role of a new user: %s", u.SystemRole)
	}
	// Least privilege: no project creation, nothing private.
	e.expect(cred{"u1", "Passw0rd1"}, "POST", "/api/v1/projects", map[string]any{"name": "mine"}, 403)
	for _, r := range []store.SystemRole{store.SysViewer, store.SysDevOps, store.SysInfoSec, store.SysDeveloper, store.SysAdmin} {
		got := e.createUser(admin, map[string]any{"username": "u-" + string(r), "password": "Passw0rd1", "system_role": r}, 201)
		if got.SystemRole != r || got.IsAdmin != (r == store.SysAdmin) {
			t.Errorf("explicit %s: %+v", r, got)
		}
	}
	// A misspelt field is refused instead of creating a user with the default.
	e.expect(admin, "POST", "/api/v1/users", map[string]any{"username": "u2", "password": "Passw0rd1", "role": "viewer"}, 400)
	e.expect(admin, "POST", "/api/v1/users", map[string]any{"username": "u2", "password": "Passw0rd1", "system_role": "custom:nope"}, 400)
	e.expect(admin, "POST", "/api/v1/users", map[string]any{"username": "u2", "password": "Passw0rd1", "system_role": "root"}, 400)
	// The default is a setting; existing users keep their role.
	e.expect(admin, "PUT", "/api/v1/roles/default", map[string]any{"role": "viewer"}, 200)
	if u2 := e.createUser(admin, map[string]any{"username": "u3", "password": "Passw0rd1"}, 201); u2.SystemRole != store.SysViewer {
		t.Fatalf("default viewer: %s", u2.SystemRole)
	}
	var again store.User
	e.do(admin, "GET", fmt.Sprintf("/api/v1/users/%d", u.ID), nil, &again)
	if again.SystemRole != store.SysNoRole {
		t.Fatalf("existing user changed: %s", again.SystemRole)
	}
	var roles struct {
		Default store.SystemRole `json:"default_user_role"`
	}
	e.do(alice, "GET", "/api/v1/roles", nil, &roles)
	if roles.Default != store.SysViewer {
		t.Fatalf("GET /roles default: %s", roles.Default)
	}
	e.expect(admin, "PUT", "/api/v1/roles/default", map[string]any{"role": "custom:nope"}, 400)
	e.expect(alice, "PUT", "/api/v1/roles/default", map[string]any{"role": "no_role"}, 403)
	if !e.audited("set_default_user_role", "system:settings", "no_role -> viewer") {
		t.Error("default role change not audited")
	}
	// Creating with groups puts the user into them.
	gid := e.group(admin, "ops", store.SysDevOps)
	var withGroup store.User
	if code := e.do(admin, "POST", "/api/v1/users", map[string]any{"username": "u4", "password": "Passw0rd1", "system_role": "no_role", "groups": []int64{gid}}, &withGroup); code != 201 {
		t.Fatalf("create with groups: %d", code)
	}
	var me map[string]any
	e.do(cred{"u4", "Passw0rd1"}, "GET", "/api/v1/me", nil, &me)
	if !strings.Contains(fmt.Sprint(me["capabilities"]), "gc") || !strings.Contains(fmt.Sprint(me["system_roles"]), "devops") {
		t.Fatalf("me of a group member: %v", me)
	}
	e.expect(admin, "POST", "/api/v1/users", map[string]any{"username": "u5", "password": "Passw0rd1", "groups": []int64{9999}}, 400)
}

// Bug: groups could get roles only through SSO mappings; local groups with
// a system role and groups as project members did not exist.
func TestUserGroupsRolesAndProjects(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	dave := cred{"dave", "Passw0rd1"}
	e.createUser(admin, map[string]any{"username": "dave", "password": dave.pass}, 201) // no_role
	e.expect(admin, "POST", "/api/v1/projects", map[string]any{"name": "priv"}, 201)
	e.expect(dave, "GET", "/api/v1/projects/priv", nil, 404)
	e.expect(dave, "GET", "/api/v1/audit", nil, 403)

	// Group system role is inherited.
	sec := e.group(admin, "security", store.SysInfoSec)
	e.expect(admin, "POST", fmt.Sprintf("/api/v1/user-groups/%d/members", sec), map[string]any{"username": "dave"}, 201)
	e.expect(dave, "GET", "/api/v1/audit", nil, 200)
	e.expect(dave, "GET", "/api/v1/projects/priv", nil, 200)
	e.expect(dave, "PUT", "/api/v1/projects/priv", map[string]any{"auto_scan": true}, 200) // policy
	e.expect(dave, "PUT", "/api/v1/projects/priv", map[string]any{"description": "x"}, 403)
	// Changing the group role applies at once.
	e.expect(admin, "PUT", fmt.Sprintf("/api/v1/user-groups/%d", sec), map[string]any{"system_role": ""}, 200)
	e.expect(dave, "GET", "/api/v1/audit", nil, 403)
	if !e.audited("set_group_system_role", "user_group:security", "infosec -> none") {
		t.Error("group role change not audited")
	}

	// A group as a project member: members inherit the project role.
	team := e.group(admin, "team-a", "")
	e.expect(admin, "POST", fmt.Sprintf("/api/v1/user-groups/%d/members", team), map[string]any{"user_id": e.userID("dave")}, 201)
	e.expect(admin, "POST", "/api/v1/projects/priv/group-members", map[string]any{"group": "TEAM-A", "role": "developer"}, 201)
	e.expect(admin, "POST", "/api/v1/projects/priv/group-members", map[string]any{"group": "team-a", "role": "guest"}, 409)
	var pv struct {
		Role    string   `json:"current_user_role"`
		Actions []string `json:"allowed_actions"`
	}
	e.do(dave, "GET", "/api/v1/projects/priv", nil, &pv)
	if pv.Role != "developer" || strings.Join(pv.Actions, ",") != "read,pull,push" {
		t.Fatalf("group member actions: %+v", pv)
	}
	var gms []store.ProjectGroupMember
	e.do(dave, "GET", "/api/v1/projects/priv/group-members", nil, &gms)
	if len(gms) != 1 || gms[0].Group != "team-a" || gms[0].MemberCount != 1 {
		t.Fatalf("group members: %+v", gms)
	}
	// Project listing and /me include projects reached through a group.
	if !contains(projectNames(e, dave), "priv") {
		t.Fatal("project of a group not listed")
	}
	var me struct {
		Projects []struct {
			Project string   `json:"project"`
			Role    string   `json:"role"`
			Roles   []string `json:"roles"`
		} `json:"projects"`
	}
	e.do(dave, "GET", "/api/v1/me", nil, &me)
	if len(me.Projects) != 1 || me.Projects[0].Role != "developer" {
		t.Fatalf("me projects: %+v", me.Projects)
	}
	e.expect(admin, "PUT", fmt.Sprintf("/api/v1/projects/priv/group-members/%d", team), map[string]any{"role": "maintainer"}, 200)
	e.do(dave, "GET", "/api/v1/projects/priv", nil, &pv)
	if !strings.Contains(strings.Join(pv.Actions, ","), "delete") {
		t.Fatalf("maintainer group: %+v", pv)
	}
	// Effective rights with their sources.
	var acc struct {
		SystemRoles []roleSource     `json:"system_roles"`
		Projects    []*projectAccess `json:"projects"`
		Groups      []groupRef       `json:"groups"`
	}
	e.do(admin, "GET", fmt.Sprintf("/api/v1/users/%d/access", e.userID("dave")), nil, &acc)
	if len(acc.Groups) != 2 || len(acc.Projects) != 1 || acc.Projects[0].Grants[0].Source != "group" || acc.Projects[0].Grants[0].Group != "team-a" {
		t.Fatalf("access: %+v", acc)
	}
	e.expect(dave, "GET", fmt.Sprintf("/api/v1/users/%d/access", e.userID("dave")), nil, 403)
	e.expect(dave, "GET", "/api/v1/me/access", nil, 200)
	// Removing the group from the project or the user from the group ends it.
	e.expect(admin, "DELETE", fmt.Sprintf("/api/v1/user-groups/%d/members/%d", team, e.userID("dave")), nil, 204)
	e.expect(dave, "GET", "/api/v1/projects/priv", nil, 404)
	if !e.audited("add_group_member", "project:priv/group:team-a", "developer") || !e.audited("remove_group_member", "user_group:team-a/member:dave", "") {
		t.Error("group membership not audited")
	}
	// Non-holders of the users right see group names only.
	var brief []map[string]any
	e.do(dave, "GET", "/api/v1/user-groups", nil, &brief)
	if len(brief) != 2 || brief[0]["system_role"] != nil || brief[0]["name"] == nil {
		t.Fatalf("brief groups: %v", brief)
	}
	e.expect(dave, "POST", "/api/v1/user-groups", map[string]any{"name": "x"}, 403)
	e.expect(admin, "POST", "/api/v1/user-groups", map[string]any{"name": "Team-A"}, 409)
	e.expect(admin, "POST", "/api/v1/user-groups", map[string]any{"name": "zz", "system_role": "custom:nope"}, 400)
	e.expect(admin, "DELETE", fmt.Sprintf("/api/v1/user-groups/%d", team), nil, 204)
	e.expect(admin, "GET", "/api/v1/projects/priv/group-members", nil, 200)
}

// Custom roles: system roles with chosen capabilities, project roles with
// chosen actions; built-ins are read-only; deleting a role in use needs a
// replacement; escalation is refused.
func TestCustomRoles(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.expect(admin, "POST", "/api/v1/roles", map[string]any{"scope": "system", "name": "auditor", "title": "Auditor", "permissions": []string{"audit", "read_all"}}, 201)
	e.expect(admin, "POST", "/api/v1/roles", map[string]any{"scope": "system", "name": "auditor", "title": "Dup"}, 409)
	e.expect(admin, "POST", "/api/v1/roles", map[string]any{"scope": "system", "name": "x", "title": "X", "permissions": []string{"fly"}}, 400)
	e.expect(admin, "POST", "/api/v1/roles", map[string]any{"scope": "galaxy", "name": "x", "title": "X"}, 400)
	e.expect(admin, "POST", "/api/v1/roles", map[string]any{"scope": "system", "name": "Bad Name", "title": "X"}, 400)
	e.expect(admin, "PUT", "/api/v1/roles/admin", map[string]any{"permissions": []string{}}, 409)
	e.expect(admin, "DELETE", "/api/v1/roles/developer", nil, 409)

	aud := cred{"aud", "Passw0rd1"}
	e.createUser(admin, map[string]any{"username": "aud", "password": aud.pass, "system_role": "custom:auditor"}, 201)
	e.expect(admin, "POST", "/api/v1/projects", map[string]any{"name": "priv"}, 201)
	e.expect(aud, "GET", "/api/v1/audit", nil, 200)
	e.expect(aud, "GET", "/api/v1/projects/priv", nil, 200)
	e.expect(aud, "GET", "/api/v1/users", nil, 403)
	e.expect(aud, "POST", "/api/v1/projects", map[string]any{"name": "q"}, 403)
	// Editing the role applies at once and is audited.
	e.expect(admin, "PUT", "/api/v1/roles/custom:auditor", map[string]any{"permissions": []string{"audit"}}, 200)
	e.expect(aud, "GET", "/api/v1/projects/priv", nil, 404)
	if !e.audited("update_role", "role:custom:auditor", "audit,read_all -> audit") || !e.audited("create_role", "role:custom:auditor", "") {
		t.Error("role changes not audited")
	}

	// Custom project role: scan + members, no push.
	e.expect(admin, "POST", "/api/v1/roles", map[string]any{"scope": "project", "name": "triage", "title": "Triage", "permissions": []string{"read", "pull", "scan", "members"}}, 201)
	e.expect(admin, "POST", "/api/v1/projects/priv/members", map[string]any{"username": "alice", "role": "custom:triage"}, 201)
	e.expect(admin, "POST", "/api/v1/projects/priv/members", map[string]any{"username": "bob", "role": "custom:nope"}, 400)
	var pv struct {
		Actions []string `json:"allowed_actions"`
	}
	e.do(alice, "GET", "/api/v1/projects/priv", nil, &pv)
	if strings.Join(pv.Actions, ",") != "read,pull,scan,members" {
		t.Fatalf("triage actions: %v", pv.Actions)
	}
	// members right: may add members, but only with roles within own rights.
	e.expect(alice, "POST", "/api/v1/projects/priv/members", map[string]any{"username": "bob", "role": "guest"}, 201)
	e.expect(alice, "PUT", fmt.Sprintf("/api/v1/projects/priv/members/%d", e.userID("bob")), map[string]any{"role": "developer"}, 403)
	e.expect(alice, "PUT", fmt.Sprintf("/api/v1/projects/priv/members/%d", e.userID("bob")), map[string]any{"role": "project_admin"}, 403)
	e.expect(alice, "PUT", "/api/v1/projects/priv", map[string]any{"description": "x"}, 403)
	e.expect(alice, "GET", "/api/v1/projects/priv/robots", nil, 403)
	e.expect(alice, "DELETE", "/api/v1/projects/priv", nil, 403)

	// robots right without push: cannot mint a pushing robot.
	e.expect(admin, "POST", "/api/v1/roles", map[string]any{"scope": "project", "name": "bots", "title": "Bots", "permissions": []string{"read", "pull", "robots"}}, 201)
	e.expect(admin, "PUT", fmt.Sprintf("/api/v1/projects/priv/members/%d", e.userID("alice")), map[string]any{"role": "custom:bots"}, 200)
	e.expect(alice, "POST", "/api/v1/projects/priv/robots", map[string]any{"name": "ci", "permissions": []map[string]any{{"project": "priv", "actions": []string{"pull", "push"}}}}, 400)
	e.expect(alice, "POST", "/api/v1/projects/priv/robots", map[string]any{"name": "ci", "permissions": []map[string]any{{"project": "priv", "actions": []string{"pull"}}}}, 201)

	// Who has the role; deleting a role in use.
	var holders struct {
		Users    []map[string]any `json:"users"`
		Projects []map[string]any `json:"projects"`
	}
	e.do(admin, "GET", "/api/v1/roles/custom:bots/holders", nil, &holders)
	if len(holders.Projects) != 1 || holders.Projects[0]["username"] != "alice" {
		t.Fatalf("holders: %+v", holders)
	}
	code, body := e.raw(admin, "DELETE", "/api/v1/roles/custom:bots", nil)
	if code != 409 || !strings.Contains(body, `"project_members":1`) {
		t.Fatalf("delete in use: %d %s", code, body)
	}
	e.expect(admin, "DELETE", "/api/v1/roles/custom:bots?reassign=custom:nope", nil, 400)
	e.expect(admin, "DELETE", "/api/v1/roles/custom:bots?reassign=guest", nil, 204)
	var ms []store.Member
	e.do(admin, "GET", "/api/v1/projects/priv/members", nil, &ms)
	for _, m := range ms {
		if m.Username == "alice" && m.Role != store.RoleGuest {
			t.Fatalf("reassigned member role: %s", m.Role)
		}
	}
	// The default role of new users counts as a use.
	e.expect(admin, "PUT", "/api/v1/roles/default", map[string]any{"role": "custom:auditor"}, 200)
	e.expect(admin, "DELETE", "/api/v1/roles/custom:auditor", nil, 409)
	e.expect(admin, "DELETE", "/api/v1/roles/custom:auditor?reassign=", nil, 204)
	var after store.User
	e.do(admin, "GET", fmt.Sprintf("/api/v1/users/%d", e.userID("aud")), nil, &after)
	var roles struct {
		Default store.SystemRole `json:"default_user_role"`
	}
	e.do(admin, "GET", "/api/v1/roles", nil, &roles)
	if after.SystemRole != store.SysNoRole || roles.Default != store.SysNoRole {
		t.Fatalf("after delete: user %s default %s", after.SystemRole, roles.Default)
	}
	if !e.audited("delete_role", "role:custom:auditor", "reassigned to none") {
		t.Error("role delete not audited")
	}

	// A holder of the users right that is not an administrator cannot hand
	// out more than it holds (custom role users + audit).
	e.expect(admin, "POST", "/api/v1/roles", map[string]any{"scope": "system", "name": "useradmin", "title": "User admin", "permissions": []string{"users", "audit"}}, 201)
	ua := cred{"ua", "Passw0rd1"}
	e.createUser(admin, map[string]any{"username": "ua", "password": ua.pass, "system_role": "custom:useradmin"}, 201)
	e.expect(ua, "GET", "/api/v1/users", nil, 200)
	e.expect(ua, "POST", "/api/v1/users", map[string]any{"username": "x1", "password": "Passw0rd1", "system_role": "admin"}, 403)
	e.expect(ua, "POST", "/api/v1/users", map[string]any{"username": "x1", "password": "Passw0rd1", "system_role": "devops"}, 403)
	e.expect(ua, "POST", "/api/v1/users", map[string]any{"username": "x1", "password": "Passw0rd1", "system_role": "viewer"}, 201)
	e.expect(ua, "PUT", fmt.Sprintf("/api/v1/users/%d", e.userID("ua")), map[string]any{"system_role": "admin"}, 403)
	e.expect(ua, "PUT", fmt.Sprintf("/api/v1/users/%d", e.userID("admin")), map[string]any{"system_role": "viewer"}, 403)
	e.expect(ua, "DELETE", fmt.Sprintf("/api/v1/users/%d", e.userID("admin")), nil, 403)
	e.expect(ua, "POST", "/api/v1/roles", map[string]any{"scope": "system", "name": "gcer", "title": "GC", "permissions": []string{"gc"}}, 403)
	e.expect(ua, "PUT", "/api/v1/roles/custom:useradmin", map[string]any{"permissions": []string{"users", "audit", "gc"}}, 403)
	gid := e.group(admin, "ops", store.SysDevOps)
	e.expect(ua, "POST", fmt.Sprintf("/api/v1/user-groups/%d/members", gid), map[string]any{"username": "ua"}, 403)
	e.expect(ua, "POST", "/api/v1/user-groups", map[string]any{"name": "admins2", "system_role": "admin"}, 403)
}

// Guardrail: the last administrator — by own role or through a group with
// the admin role — cannot be removed in any way.
func TestLastAdminWithGroups(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	adminID := e.userID("admin")
	// The only admin cannot be demoted or deleted.
	e.expect(admin, "PUT", fmt.Sprintf("/api/v1/users/%d", adminID), map[string]any{"system_role": "devops"}, 409)
	e.expect(admin, "PUT", fmt.Sprintf("/api/v1/users/%d", adminID), map[string]any{"is_admin": false}, 409)
	// Admin through a group: alice becomes the only admin.
	gid := e.group(admin, "admins", store.SysAdmin)
	e.expect(admin, "POST", fmt.Sprintf("/api/v1/user-groups/%d/members", gid), map[string]any{"username": "alice"}, 201)
	e.expect(alice, "GET", "/api/v1/users", nil, 200)
	e.expect(admin, "PUT", fmt.Sprintf("/api/v1/users/%d", adminID), map[string]any{"system_role": "no_role"}, 200)
	// Now the group holds the last administrator.
	e.expect(alice, "PUT", fmt.Sprintf("/api/v1/user-groups/%d", gid), map[string]any{"system_role": "devops"}, 409)
	e.expect(alice, "DELETE", fmt.Sprintf("/api/v1/user-groups/%d/members/%d", gid, e.userID("alice")), nil, 409)
	e.expect(alice, "DELETE", fmt.Sprintf("/api/v1/user-groups/%d", gid), nil, 409)
	e.expect(admin, "GET", "/api/v1/users", nil, 403) // admin was demoted
	// With a second admin the group may go.
	e.expect(alice, "PUT", fmt.Sprintf("/api/v1/users/%d", e.userID("bob")), map[string]any{"system_role": "admin"}, 200)
	e.expect(alice, "DELETE", fmt.Sprintf("/api/v1/user-groups/%d", gid), nil, 204)
	e.expect(bob, "DELETE", fmt.Sprintf("/api/v1/users/%d", e.userID("bob")), nil, 409) // self
	e.expect(bob, "PUT", fmt.Sprintf("/api/v1/users/%d", e.userID("bob")), map[string]any{"system_role": "viewer"}, 409)
}

// A group as project admin keeps a project administrable; the last project
// admin (user or non-empty group) is protected.
func TestProjectAdminThroughGroup(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.expect(admin, "POST", "/api/v1/projects", map[string]any{"name": "proj"}, 201)
	e.expect(admin, "POST", "/api/v1/projects/proj/members", map[string]any{"username": "alice", "role": "project_admin"}, 201)
	// The creator is a project admin too; leave alice alone.
	e.expect(admin, "DELETE", fmt.Sprintf("/api/v1/projects/proj/members/%d", e.userID("admin")), nil, 204)
	gid := e.group(admin, "leads", "")
	e.expect(admin, "POST", "/api/v1/projects/proj/group-members", map[string]any{"group_id": gid, "role": "project_admin"}, 201)
	// An empty group does not count: alice stays the last project admin.
	e.expect(admin, "PUT", fmt.Sprintf("/api/v1/projects/proj/members/%d", e.userID("alice")), map[string]any{"role": "guest"}, 409)
	e.expect(admin, "POST", fmt.Sprintf("/api/v1/user-groups/%d/members", gid), map[string]any{"username": "bob"}, 201)
	e.expect(admin, "PUT", fmt.Sprintf("/api/v1/projects/proj/members/%d", e.userID("alice")), map[string]any{"role": "guest"}, 200)
	// Now the group is the last project admin.
	e.expect(bob, "PUT", fmt.Sprintf("/api/v1/projects/proj/group-members/%d", gid), map[string]any{"role": "developer"}, 409)
	e.expect(bob, "DELETE", fmt.Sprintf("/api/v1/projects/proj/group-members/%d", gid), nil, 409)
	e.expect(admin, "DELETE", fmt.Sprintf("/api/v1/user-groups/%d", gid), nil, 409)
	// bob manages the project through the group.
	e.expect(bob, "PUT", "/api/v1/projects/proj", map[string]any{"description": "by group admin"}, 200)
	e.expect(bob, "POST", "/api/v1/projects/proj/members", map[string]any{"username": "alice", "role": "developer"}, 409) // already a member
	q := url.Values{"project": {"proj"}}
	e.expect(bob, "GET", "/api/v1/audit?"+q.Encode(), nil, 200)
}
