package store

import (
	"context"
	"errors"
	"testing"
)

// Flexible roles (migration 160): custom roles, user groups, groups as
// project members, IdP sync of local groups and the administrator set.
func TestFlexibleRolesStore(t *testing.T) {
	ctx := context.Background()
	s, err := openTestStore(t)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	mk := func(name string, role SystemRole) *User {
		u := &User{Username: name, PasswordHash: "x", SystemRole: role}
		if err := s.CreateUser(ctx, u); err != nil {
			t.Fatal(err)
		}
		return u
	}
	root := mk("root", SysAdmin)
	ann := mk("ann", SysNoRole)
	ben := mk("ben", SysViewer)
	if got, _ := s.GetUser(ctx, ann.ID); got.SystemRole != SysNoRole || got.IsAdmin {
		t.Fatalf("no_role kept: %+v", got)
	}
	proj := &Project{Name: "alpha"}
	if err := s.CreateProject(ctx, proj); err != nil {
		t.Fatal(err)
	}

	// Custom roles.
	rel := &CustomRole{ID: "custom:release", Scope: ScopeSystem, Title: "Release", Permissions: []string{"gc", "audit"}}
	if err := s.CreateCustomRole(ctx, rel); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateCustomRole(ctx, &CustomRole{ID: "custom:release", Scope: ScopeProject, Title: "dup"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate role id: %v", err)
	}
	tester := &CustomRole{ID: "custom:tester", Scope: ScopeProject, Title: "Tester", Permissions: []string{"read", "pull", "scan"}}
	if err := s.CreateCustomRole(ctx, tester); err != nil {
		t.Fatal(err)
	}
	rel.Permissions = []string{"gc"}
	rel.Title = "Releases"
	if err := s.UpdateCustomRole(ctx, rel); err != nil {
		t.Fatal(err)
	}
	if got, err := s.GetCustomRole(ctx, "custom:release"); err != nil || got.Title != "Releases" || len(got.Permissions) != 1 || got.Scope != ScopeSystem {
		t.Fatalf("updated role: %+v %v", got, err)
	}
	if ok, _ := s.CustomRoleExists(ctx, ScopeProject, "custom:release"); ok {
		t.Fatal("system role reported as project role")
	}
	if !SystemRole("custom:release").Valid() || SystemRole("custom:Bad").Valid() || !Role("custom:tester").Valid() || Role("custom:").Valid() {
		t.Fatal("custom role syntax")
	}

	// User groups.
	ops := &UserGroup{Name: " Ops ", SystemRole: "custom:release"}
	if err := s.CreateUserGroup(ctx, ops); err != nil || ops.Name != "Ops" {
		t.Fatalf("create group: %+v %v", ops, err)
	}
	if err := s.CreateUserGroup(ctx, &UserGroup{Name: "ops"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("case duplicate group: %v", err)
	}
	team := &UserGroup{Name: "team-a"}
	if err := s.CreateUserGroup(ctx, team); err != nil {
		t.Fatal(err)
	}
	if err := s.AddUserGroupMember(ctx, ops.ID, ann.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.AddUserGroupMember(ctx, team.ID, ann.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.AddUserGroupMember(ctx, 9999, ann.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown group: %v", err)
	}
	gs, err := s.UserGroupsOf(ctx, ann.ID)
	if err != nil || len(gs) != 2 || gs[0].Name != "Ops" || gs[0].SystemRole != "custom:release" {
		t.Fatalf("groups of ann: %+v %v", gs, err)
	}
	if g, err := s.GetUserGroupByName(ctx, "OPS"); err != nil || g.ID != ops.ID || g.MemberCount != 1 {
		t.Fatalf("group by name: %+v %v", g, err)
	}

	// Groups as project members: grants and ListUserProjectIDs.
	if err := s.SetProjectGroupMember(ctx, proj.ID, team.ID, Role("custom:tester")); err != nil {
		t.Fatal(err)
	}
	if err := s.SetMember(ctx, proj.ID, ben.ID, RoleGuest); err != nil {
		t.Fatal(err)
	}
	grants, err := s.ProjectGrants(ctx, proj.ID, ann.ID)
	if err != nil || len(grants) != 1 || grants[0].Role != "custom:tester" || grants[0].Group != "team-a" {
		t.Fatalf("grants of ann: %+v %v", grants, err)
	}
	if err := s.SetMember(ctx, proj.ID, ann.ID, RoleDeveloper); err != nil {
		t.Fatal(err)
	}
	grants, _ = s.ProjectGrants(ctx, proj.ID, ann.ID)
	if len(grants) != 2 || grants[0].GroupID != 0 || grants[0].Role != RoleDeveloper {
		t.Fatalf("own membership first: %+v", grants)
	}
	ids, _ := s.ListUserProjectIDs(ctx, ann.ID)
	own, _ := s.ListOwnProjectIDs(ctx, ann.ID)
	if ids[proj.ID] != RoleDeveloper || own[proj.ID] != RoleDeveloper {
		t.Fatalf("project ids: %v own %v", ids, own)
	}
	if err := s.RemoveMember(ctx, proj.ID, ann.ID); err != nil {
		t.Fatal(err)
	}
	ids, _ = s.ListUserProjectIDs(ctx, ann.ID)
	own, _ = s.ListOwnProjectIDs(ctx, ann.ID)
	if ids[proj.ID] != "custom:tester" || len(own) != 0 {
		t.Fatalf("membership through a group only: %v own %v", ids, own)
	}
	pgs, err := s.ListProjectGroupMembers(ctx, proj.ID)
	if err != nil || len(pgs) != 1 || pgs[0].MemberCount != 1 {
		t.Fatalf("project groups: %+v %v", pgs, err)
	}

	// Usage and deletion with reassignment.
	if err := s.SetUserSystemRole(ctx, ben.ID, "custom:release"); err != nil {
		t.Fatal(err)
	}
	u, err := s.RoleUsage(ctx, "custom:release")
	if err != nil || u.Users != 1 || u.Groups != 1 || u.Total() != 2 {
		t.Fatalf("usage: %+v %v", u, err)
	}
	if err := s.DeleteCustomRole(ctx, "custom:release", nil); !errors.Is(err, ErrRoleInUse) {
		t.Fatalf("delete in use: %v", err)
	}
	none := ""
	if err := s.DeleteCustomRole(ctx, "custom:release", &none); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.GetUser(ctx, ben.ID); got.SystemRole != SysNoRole {
		t.Fatalf("reassigned user role: %s", got.SystemRole)
	}
	if g, _ := s.GetUserGroup(ctx, ops.ID); g.SystemRole != "" {
		t.Fatalf("reassigned group role: %q", g.SystemRole)
	}
	if err := s.DeleteCustomRole(ctx, "custom:tester", &none); err == nil {
		t.Fatal("project role replaced by nothing")
	}
	guest := string(RoleGuest)
	if err := s.DeleteCustomRole(ctx, "custom:tester", &guest); err != nil {
		t.Fatal(err)
	}
	if pgs, _ := s.ListProjectGroupMembers(ctx, proj.ID); pgs[0].Role != RoleGuest {
		t.Fatalf("reassigned project group role: %+v", pgs[0])
	}
	if cs, _ := s.CustomRoles(ctx); len(cs) != 0 {
		t.Fatalf("roles left: %+v", cs)
	}

	// Administrators: own role and admin groups.
	admins := &UserGroup{Name: "admins", SystemRole: SysAdmin}
	if err := s.CreateUserGroup(ctx, admins); err != nil {
		t.Fatal(err)
	}
	if err := s.AddUserGroupMember(ctx, admins.ID, ben.ID); err != nil {
		t.Fatal(err)
	}
	all, ownAdm, via, err := s.AdminSet(ctx)
	if err != nil || len(all) != 2 || !ownAdm[root.ID] || ownAdm[ben.ID] || len(via[ben.ID]) != 1 {
		t.Fatalf("admin set: %v %v %v %v", all, ownAdm, via, err)
	}

	// IdP sync of local groups: manual memberships stay.
	prov := &AuthProvider{Type: "oidc", Preset: "keycloak", Name: "kc", Enabled: true}
	if err := s.CreateAuthProvider(ctx, prov); err != nil {
		t.Fatal(err)
	}
	ch, err := s.SyncIdPUserGroups(ctx, ben.ID, map[int64]bool{team.ID: true, admins.ID: true})
	if err != nil || len(ch) != 1 || ch[0].GroupID != team.ID || !ch[0].Added {
		t.Fatalf("sync add: %+v %v", ch, err)
	}
	ch, err = s.SyncIdPUserGroups(ctx, ben.ID, map[int64]bool{})
	if err != nil || len(ch) != 1 || ch[0].GroupID != team.ID || ch[0].Added {
		t.Fatalf("sync remove (admins is manual): %+v %v", ch, err)
	}
	if gs, _ := s.UserGroupsOf(ctx, ben.ID); len(gs) != 1 || gs[0].ID != admins.ID {
		t.Fatalf("manual membership kept: %+v", gs)
	}
	// Mappings onto local groups round-trip.
	if err := s.ReplaceGroupMappings(ctx, prov.ID, []*GroupMapping{{ExternalGroup: "/devs", UserGroupID: &team.ID}}); err != nil {
		t.Fatal(err)
	}
	ms, err := s.ListGroupMappings(ctx, prov.ID)
	if err != nil || len(ms) != 1 || ms[0].UserGroupID == nil || *ms[0].UserGroupID != team.ID || ms[0].UserGroup != "team-a" {
		t.Fatalf("mapping onto a local group: %+v %v", ms, err)
	}

	// Deleting a group drops its memberships, project memberships and
	// mappings; deleting a user drops the user's group memberships.
	if err := s.DeleteUserGroup(ctx, team.ID); err != nil {
		t.Fatal(err)
	}
	if pgs, _ := s.ListProjectGroupMembers(ctx, proj.ID); len(pgs) != 0 {
		t.Fatalf("project groups after delete: %+v", pgs)
	}
	if ms, _ := s.ListGroupMappings(ctx, prov.ID); len(ms) != 0 {
		t.Fatalf("mappings after group delete: %+v", ms)
	}
	if g, _ := s.ProjectGrants(ctx, proj.ID, ann.ID); len(g) != 0 {
		t.Fatalf("grants after group delete: %+v", g)
	}
	if err := s.DeleteUser(ctx, ann.ID); err != nil {
		t.Fatal(err)
	}
	if g, _ := s.GetUserGroup(ctx, ops.ID); g.MemberCount != 0 {
		t.Fatalf("members after user delete: %d", g.MemberCount)
	}
	// The default role of new users is a setting.
	set, _ := s.OpsSettings(ctx)
	if set.DefaultUserRole != SysNoRole {
		t.Fatalf("default role: %s", set.DefaultUserRole)
	}
	set.DefaultUserRole = SysViewer
	if err := s.SaveOpsSettings(ctx, set); err != nil {
		t.Fatal(err)
	}
	if set, _ = s.OpsSettings(ctx); set.DefaultUserRole != SysViewer {
		t.Fatalf("saved default role: %s", set.DefaultUserRole)
	}
	set.DefaultUserRole = "root"
	if err := s.SaveOpsSettings(ctx, set); err == nil {
		t.Fatal("invalid default role saved")
	}
}
