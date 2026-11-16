package auth

import (
	"context"
	"testing"

	"anchorage/internal/store"
	"anchorage/internal/store/storetest"
)

// Effective rights: own role ∪ group roles, custom system and project
// roles, groups as project members, the Viewer ceiling and the finer
// project actions.
func TestEffectiveRights(t *testing.T) {
	st, err := storetest.Open(t)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	ctx := context.Background()
	s := New(st)
	mkUser := func(name string, role store.SystemRole) *store.User {
		u := &store.User{Username: name, PasswordHash: "x", SystemRole: role}
		if err := st.CreateUser(ctx, u); err != nil {
			t.Fatal(err)
		}
		return u
	}
	mkGroup := func(name string, role store.SystemRole) *store.UserGroup {
		g := &store.UserGroup{Name: name, SystemRole: role}
		if err := st.CreateUserGroup(ctx, g); err != nil {
			t.Fatal(err)
		}
		return g
	}
	resolve := func(u *store.User) *Principal {
		u, err := st.GetUser(ctx, u.ID)
		if err != nil {
			t.Fatal(err)
		}
		p, err := s.ResolveUser(ctx, u)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	priv := &store.Project{Name: "priv"}
	other := &store.Project{Name: "other"}
	for _, p := range []*store.Project{priv, other} {
		if err := st.CreateProject(ctx, p); err != nil {
			t.Fatal(err)
		}
	}

	// A user without a system role: nothing global, no ceiling.
	ann := mkUser("ann", store.SysNoRole)
	p := resolve(ann)
	if p.Has(CapCreateProjects) || p.ReadsAll() || p.IsAdmin || p.Ceiling() != nil {
		t.Fatalf("no_role: caps %v ceiling %v", p.Capabilities(), p.Ceiling())
	}
	if s.Can(ctx, p, priv, ActionRead) {
		t.Fatal("no_role reads a private project without membership")
	}
	// Group with a built-in system role: union with the own role.
	ops := mkGroup("ops", store.SysDevOps)
	if err := st.AddUserGroupMember(ctx, ops.ID, ann.ID); err != nil {
		t.Fatal(err)
	}
	p = resolve(ann)
	if !p.Has(CapGC) || !p.ReadsAll() || p.Has(CapUsers) || !s.Can(ctx, p, priv, ActionManage) || !s.Can(ctx, p, priv, ActionMembers) {
		t.Fatalf("group devops: caps %v", p.Capabilities())
	}
	if got := p.EffectiveRoles(); len(got) != 2 || got[0] != store.SysNoRole || got[1] != store.SysDevOps {
		t.Fatalf("effective roles: %v", got)
	}
	// Admin through a group.
	admins := mkGroup("admins", store.SysAdmin)
	if err := st.AddUserGroupMember(ctx, admins.ID, ann.ID); err != nil {
		t.Fatal(err)
	}
	if p = resolve(ann); !p.IsAdmin || !p.Has(CapUsers) {
		t.Fatal("admin group does not make an administrator")
	}
	_ = st.RemoveUserGroupMember(ctx, admins.ID, ann.ID)
	_ = st.RemoveUserGroupMember(ctx, ops.ID, ann.ID)

	// Custom system role: exactly its capabilities.
	if err := st.CreateCustomRole(ctx, &store.CustomRole{ID: "custom:auditor", Scope: store.ScopeSystem, Title: "Auditor",
		Permissions: []string{"audit", "read_all", "bogus"}}); err != nil {
		t.Fatal(err)
	}
	ben := mkUser("ben", "custom:auditor")
	p = resolve(ben)
	if !p.Has(CapAudit) || !p.ReadsAll() || p.Has(CapGC) || p.Has(CapCreateProjects) {
		t.Fatalf("custom auditor: %v", p.Capabilities())
	}
	if !s.Can(ctx, p, priv, ActionPull) || s.Can(ctx, p, priv, ActionPush) {
		t.Fatal("custom auditor: read_all gives read and pull only")
	}
	// No member_write: the Viewer ceiling applies to project roles.
	if err := st.SetMember(ctx, other.ID, ben.ID, store.RoleProjectAdmin); err != nil {
		t.Fatal(err)
	}
	if p.Ceiling() == nil || s.Can(ctx, p, other, ActionPush) {
		t.Fatal("custom role without member_write must keep the ceiling")
	}
	// Editing the role changes the rights at the next resolution.
	cr, _ := st.GetCustomRole(ctx, "custom:auditor")
	cr.Permissions = append(cr.Permissions, "member_write")
	if err := st.UpdateCustomRole(ctx, cr); err != nil {
		t.Fatal(err)
	}
	if p = resolve(ben); !s.Can(ctx, p, other, ActionPush) || !s.Can(ctx, p, other, ActionManage) {
		t.Fatal("member_write lifts the ceiling")
	}

	// Custom project role through a group membership: its actions only;
	// "robots" without "manage" opens robots but not settings / deletion.
	if err := st.CreateCustomRole(ctx, &store.CustomRole{ID: "custom:ci", Scope: store.ScopeProject, Title: "CI",
		Permissions: []string{"read", "pull", "push", "robots"}}); err != nil {
		t.Fatal(err)
	}
	team := mkGroup("team", "")
	if err := st.AddUserGroupMember(ctx, team.ID, ann.ID); err != nil {
		t.Fatal(err)
	}
	if err := st.SetProjectGroupMember(ctx, priv.ID, team.ID, "custom:ci"); err != nil {
		t.Fatal(err)
	}
	p = resolve(ann)
	want := map[Action]bool{ActionRead: true, ActionPull: true, ActionPush: true, ActionRobots: true}
	for _, a := range ProjectActions {
		if got := s.Can(ctx, p, priv, a); got != want[a] {
			t.Errorf("custom:ci via group: %s = %v, want %v", a, got, want[a])
		}
	}
	// Own membership adds up with the group's.
	if err := st.SetMember(ctx, priv.ID, ann.ID, store.RoleMaintainer); err != nil {
		t.Fatal(err)
	}
	if !s.Can(ctx, p, priv, ActionDelete) || !s.Can(ctx, p, priv, ActionRobots) || s.Can(ctx, p, priv, ActionSettings) {
		t.Fatal("own maintainer ∪ group custom:ci")
	}
	// The same group role under a Viewer own role is capped.
	cat := mkUser("cat", store.SysViewer)
	_ = st.AddUserGroupMember(ctx, team.ID, cat.ID)
	if pc := resolve(cat); s.Can(ctx, pc, priv, ActionPush) || !s.Can(ctx, pc, priv, ActionPull) {
		t.Fatal("viewer ceiling over a group project role")
	}
	// A group with no_role lifts the ceiling of a viewer member.
	lift := mkGroup("lift", store.SysNoRole)
	_ = st.AddUserGroupMember(ctx, lift.ID, cat.ID)
	if pc := resolve(cat); !s.Can(ctx, pc, priv, ActionPush) {
		t.Fatal("no_role group (member_write) lifts the ceiling")
	}

	// Built-in project admin implies the finer actions.
	for _, a := range []Action{ActionMembers, ActionRobots, ActionSettings, ActionPolicy} {
		if !s.Can(ctx, resolve(ben), other, a) {
			t.Errorf("project_admin lacks %s", a)
		}
	}
	// Robots never get the administrative actions, even with "manage".
	rb := &store.Robot{Name: "robot$sys", Permissions: []store.RobotPermission{{Project: "*", Actions: []string{"read", "pull", "manage", "members", "robots", "settings"}}}}
	rp := &Principal{Kind: KindRobot, Name: rb.Name, Robot: rb}
	for _, a := range []Action{ActionMembers, ActionRobots, ActionSettings, ActionManage, ActionPolicy} {
		if s.Can(ctx, rp, priv, a) {
			t.Errorf("robot granted %s", a)
		}
	}
	// Escalation guard helpers.
	pa := resolve(ann)
	defs, err := s.Defs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if pa.CanGrantSystemRole(defs, store.SysAdmin) || pa.CanGrantSystemRole(defs, store.SysDevOps) || !pa.CanGrantSystemRole(defs, store.SysViewer) {
		t.Fatal("CanGrantSystemRole for a user without rights")
	}
	if !defs.SystemRoleExists("custom:auditor") || defs.SystemRoleExists("custom:ci") || !defs.ProjectRoleExists("custom:ci") || defs.ProjectRoleExists("custom:nope") {
		t.Fatal("Defs existence")
	}
}

func TestMergeRolesCustom(t *testing.T) {
	cases := []struct {
		in   []store.SystemRole
		want store.SystemRole
	}{
		{[]store.SystemRole{store.SysNoRole}, store.SysNoRole},
		{[]store.SystemRole{store.SysNoRole, store.SysViewer}, store.SysViewer},
		{[]store.SystemRole{"custom:a", store.SysNoRole}, "custom:a"},
		{[]store.SystemRole{"custom:a", "custom:b"}, "custom:a"},
		{[]store.SystemRole{"custom:a", store.SysDeveloper}, store.SysDeveloper},
		{[]store.SystemRole{"custom:a", store.SysAdmin}, store.SysAdmin},
	}
	for _, c := range cases {
		if got := MergeRoles(c.in...); got != c.want {
			t.Errorf("MergeRoles(%v) = %q, want %q", c.in, got, c.want)
		}
	}
}
