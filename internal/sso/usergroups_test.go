package sso

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

// SSO group mappings onto local user groups: the user gets the group's
// system role and project memberships; IdP memberships follow the IdP
// groups at every sign-in, manual ones stay. default_role "default" uses
// the server's default role of new users.
func TestMappingOntoLocalUserGroup(t *testing.T) {
	e := newEnv(t)
	idp := newIdP(t)
	id := e.createOIDC(idp, PresetKeycloak)
	path := "/api/v1/admin/auth/providers/" + itoa(id)

	var platform, manual struct{ ID int64 }
	e.do(adminC, "POST", "/api/v1/user-groups", map[string]any{"name": "platform", "system_role": "infosec"}, &platform)
	e.do(adminC, "POST", "/api/v1/user-groups", map[string]any{"name": "manual"}, &manual)
	e.expect(adminC, "POST", "/api/v1/projects", map[string]any{"name": "core"}, 201)
	e.expect(adminC, "POST", "/api/v1/projects/core/group-members", map[string]any{"group": "platform", "role": "maintainer"}, 201)
	e.expect(adminC, "POST", "/api/v1/roles", map[string]any{"scope": "system", "name": "ssorole", "title": "SSO role", "permissions": []string{"audit"}}, 201)

	// Default role from the server setting; mapping /devops → local group.
	var pv providerView
	if code := e.do(adminC, "PUT", path, map[string]any{"config": map[string]any{"issuer_url": idp.issuer, "client_id": "anchorage", "default_role": "default"}}, &pv); code != 200 || pv.Config.DefaultRole != DefaultRoleServer {
		t.Fatalf("default_role default: %d %+v", code, pv.Config)
	}
	e.expect(adminC, "PUT", path+"/mappings", map[string]any{"mappings": []any{
		map[string]any{"external_group": "devops", "user_group": "PLATFORM"},
		map[string]any{"external_group": "auditors", "system_role": "custom:ssorole"},
	}}, 200)
	e.expect(adminC, "PUT", path+"/mappings", map[string]any{"mappings": []any{map[string]any{"external_group": "x", "user_group": "nope"}}}, 400)
	e.expect(adminC, "PUT", path+"/mappings", map[string]any{"mappings": []any{map[string]any{"external_group": "x", "system_role": "custom:nope"}}}, 400)
	e.expect(adminC, "PUT", path+"/mappings", map[string]any{"mappings": []any{map[string]any{"external_group": "x", "project": "core", "project_role": "custom:nope"}}}, 400)
	var ms []map[string]any
	e.do(adminC, "GET", path+"/mappings", nil, &ms)
	if len(ms) != 2 || ms[0]["user_group"] != "platform" || ms[0]["user_group_id"] == nil {
		t.Fatalf("mappings: %v", ms)
	}
	e.expect(adminC, "PUT", "/api/v1/roles/default", map[string]any{"role": "viewer"}, 200)

	// kate is in /devops and /team-a.
	tok := e.tokenFrom(e.ssoLogin(idp, id, "sub-kate"))
	me := e.me(cred{bearer: tok})
	if me["system_role"] != "viewer" || !strings.Contains(fmt.Sprint(me["system_roles"]), "infosec") || !strings.Contains(fmt.Sprint(me["capabilities"]), "audit") {
		t.Fatalf("kate after login: %v", me)
	}
	if !strings.Contains(fmt.Sprint(me["groups"]), "platform") {
		t.Fatalf("kate not in platform: %v", me["groups"])
	}
	kateID := userID(t, e, "kate")
	e.expect(adminC, "POST", fmt.Sprintf("/api/v1/user-groups/%d/members", manual.ID), map[string]any{"user_id": kateID}, 201)
	// The group's project role applies (maintainer may delete; the viewer
	// own role is lifted by infosec's member_write).
	var proj struct {
		Actions []string `json:"allowed_actions"`
	}
	e.do(cred{bearer: tok}, "GET", "/api/v1/projects/core", nil, &proj)
	if !strings.Contains(strings.Join(proj.Actions, ","), "delete") {
		t.Fatalf("core through the mapped group: %v", proj.Actions)
	}
	if !e.audited("add_group_member", "user_group:platform/member:kate") {
		t.Error("idp group membership not audited")
	}

	// Leaving /devops at the IdP removes the IdP membership, not the manual one.
	idp.claims["groups"] = []string{"/team-a"}
	tok = e.tokenFrom(e.ssoLogin(idp, id, "sub-kate"))
	me = e.me(cred{bearer: tok})
	if strings.Contains(fmt.Sprint(me["groups"]), "platform") || !strings.Contains(fmt.Sprint(me["groups"]), "manual") {
		t.Fatalf("groups after leaving /devops: %v", me["groups"])
	}
	if strings.Contains(fmt.Sprint(me["capabilities"]), "audit") {
		t.Fatalf("capabilities after leaving the group: %v", me["capabilities"])
	}
	e.expect(cred{bearer: tok}, "GET", "/api/v1/projects/core", nil, 404)

	// A custom system role from a mapping.
	idp.claims["groups"] = []string{"/auditors"}
	tok = e.tokenFrom(e.ssoLogin(idp, id, "sub-kate"))
	if me = e.me(cred{bearer: tok}); me["system_role"] != "custom:ssorole" {
		t.Fatalf("custom role from a mapping: %v", me["system_role"])
	}
	e.expect(cred{bearer: tok}, "GET", "/api/v1/audit", nil, 200)

	// Deleting the provider ends IdP group memberships only.
	idp.claims["groups"] = []string{"/devops"}
	e.ssoLogin(idp, id, "sub-kate")
	e.expect(adminC, "DELETE", path, nil, 204)
	gs, err := e.d.Store.UserGroupsOf(context.Background(), kateID)
	if err != nil || len(gs) != 1 || gs[0].Name != "manual" {
		t.Fatalf("groups after provider delete: %+v %v", gs, err)
	}
}
