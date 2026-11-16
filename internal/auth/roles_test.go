package auth

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"anchorage/internal/store"
	"anchorage/internal/store/storetest"
)

// TestSystemRoleMatrix checks auth.Can for every system role × project
// visibility × project membership × action.
func TestSystemRoleMatrix(t *testing.T) {
	st, err := storetest.Open(t)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	ctx := context.Background()
	s := New(st)

	priv := &store.Project{Name: "priv"}
	internal := &store.Project{Name: "int", Internal: true}
	pub := &store.Project{Name: "pub", Public: true}
	member := &store.Project{Name: "mine"} // private; every user is a developer member
	owned := &store.Project{Name: "owned"} // private; every user is project admin
	for _, p := range []*store.Project{priv, internal, pub, member, owned} {
		if err := st.CreateProject(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	all := []Action{ActionRead, ActionPull, ActionPush, ActionDelete, ActionScan, ActionManage, ActionPolicy}
	set := func(as ...Action) map[Action]bool {
		m := map[Action]bool{}
		for _, a := range as {
			m[a] = true
		}
		return m
	}
	readPull := set(ActionRead, ActionPull)
	everything := set(all...)
	devMember := set(ActionRead, ActionPull, ActionPush)
	adminMember := everything

	type want struct{ priv, internal, pub, member, owned map[Action]bool }
	cases := map[store.SystemRole]want{
		store.SysAdmin:     {everything, everything, everything, everything, everything},
		store.SysDevOps:    {everything, everything, everything, everything, everything},
		store.SysDevSecOps: {everything, everything, everything, everything, everything},
		store.SysInfoSec: {
			set(ActionRead, ActionPull, ActionScan, ActionPolicy),
			set(ActionRead, ActionPull, ActionScan, ActionPolicy),
			set(ActionRead, ActionPull, ActionScan, ActionPolicy),
			set(ActionRead, ActionPull, ActionPush, ActionScan, ActionPolicy), // + developer membership
			adminMember,
		},
		store.SysDeveloper: {set(), readPull, readPull, devMember, adminMember},
		store.SysViewer:    {set(), readPull, readPull, readPull, readPull}, // ceiling: read + pull
	}
	for role, w := range cases {
		u := &store.User{Username: "u-" + string(role), PasswordHash: "x", SystemRole: role}
		if err := st.CreateUser(ctx, u); err != nil {
			t.Fatal(err)
		}
		if got, _ := st.GetUser(ctx, u.ID); got.IsAdmin != (role == store.SysAdmin) || got.SystemRole != role {
			t.Fatalf("%s: stored is_admin=%v role=%s", role, got.IsAdmin, got.SystemRole)
		}
		if err := st.SetMember(ctx, member.ID, u.ID, store.RoleDeveloper); err != nil {
			t.Fatal(err)
		}
		if err := st.SetMember(ctx, owned.ID, u.ID, store.RoleProjectAdmin); err != nil {
			t.Fatal(err)
		}
		p := UserPrincipal(u)
		for _, pc := range []struct {
			proj *store.Project
			ok   map[Action]bool
		}{{priv, w.priv}, {internal, w.internal}, {pub, w.pub}, {member, w.member}, {owned, w.owned}} {
			for _, a := range all {
				if got := s.Can(ctx, p, pc.proj, a); got != pc.ok[a] {
					t.Errorf("role %s project %s action %s: got %v want %v", role, pc.proj.Name, a, got, pc.ok[a])
				}
			}
		}
	}
	// Anonymous and robots never get policy / manage from roles.
	if s.Can(ctx, Anonymous, pub, ActionPolicy) || !s.Can(ctx, Anonymous, pub, ActionPull) {
		t.Error("anonymous on public project")
	}
	rb := &store.Robot{Name: "robot$sys", Permissions: []store.RobotPermission{{Project: "*", Actions: []string{"read", "pull", "push", "delete", "scan", "manage"}}}}
	rp := &Principal{Kind: KindRobot, Name: rb.Name, Robot: rb}
	if s.Can(ctx, rp, priv, ActionPolicy) || s.Can(ctx, rp, priv, ActionManage) || !s.Can(ctx, rp, priv, ActionPush) {
		t.Error("system robot: policy/manage must be refused, push allowed")
	}
}

func TestCapabilitiesTable(t *testing.T) {
	want := map[store.SystemRole]map[Capability]bool{
		store.SysAdmin:     {CapUsers: true, CapAuthProviders: true, CapStorage: true, CapGC: true, CapAudit: true, CapSystemRobots: true, CapGroups: true, CapCreateProjects: true},
		store.SysDevOps:    {CapUsers: false, CapAuthProviders: false, CapStorage: false, CapGC: true, CapAudit: true, CapSystemRobots: true, CapGroups: true, CapCreateProjects: true, CapManageProjects: true},
		store.SysDevSecOps: {CapUsers: false, CapAuthProviders: false, CapStorage: false, CapGC: true, CapAudit: true, CapSystemRobots: true, CapSecurityPolicy: true, CapReadAll: true},
		store.SysInfoSec:   {CapUsers: false, CapStorage: false, CapGC: false, CapAudit: true, CapReadAll: true, CapScanAll: true, CapSecurityPolicy: true, CapPushAll: false, CapDeleteAll: false, CapCreateProjects: false, CapManageProjects: false},
		store.SysDeveloper: {CapCreateProjects: true, CapMemberWrite: true, CapAudit: false, CapReadAll: false, CapGroups: false},
		store.SysViewer:    {CapCreateProjects: false, CapMemberWrite: false, CapReadAll: false},
	}
	for role, caps := range want {
		for c, ok := range caps {
			if RoleHas(role, c) != ok {
				t.Errorf("%s %s: got %v want %v", role, c, !ok, ok)
			}
		}
	}
	// Every role is described; every capability has a title.
	for _, r := range store.SystemRoles {
		if ri := RoleInfo(r); ri == nil || ri.Title == "" || ri.Description == "" {
			t.Errorf("role %s not described", r)
		}
	}
	for _, c := range Capabilities {
		if c.Title == "" || c.Description == "" {
			t.Errorf("capability %s not described", c.ID)
		}
	}
	// Robots and anonymous callers hold no capability.
	if (&Principal{Kind: KindRobot, IsAdmin: true}).Has(CapGC) || Anonymous.Has(CapAudit) {
		t.Error("non-users must hold no capabilities")
	}
}

func TestMergeRoles(t *testing.T) {
	cases := []struct {
		in   []store.SystemRole
		want store.SystemRole
	}{
		{nil, ""},
		{[]store.SystemRole{store.SysViewer}, store.SysViewer},
		{[]store.SystemRole{store.SysViewer, store.SysDeveloper}, store.SysDeveloper},
		{[]store.SystemRole{store.SysDevOps, store.SysInfoSec}, store.SysDevSecOps},
		{[]store.SystemRole{store.SysInfoSec, store.SysDeveloper}, store.SysInfoSec},
		{[]store.SystemRole{store.SysDevOps, store.SysAdmin}, store.SysAdmin},
		{[]store.SystemRole{"bogus", store.SysViewer}, store.SysViewer},
	}
	for _, c := range cases {
		if got := MergeRoles(c.in...); got != c.want {
			t.Errorf("MergeRoles(%v) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestSessionsAndCLISecret(t *testing.T) {
	st, err := storetest.Open(t)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	ctx := context.Background()
	s := New(st)
	h, _ := HashPassword("secret123")
	u := &store.User{Username: "sam", PasswordHash: h}
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	tok, exp, err := s.NewSession(ctx, u, "password", "127.0.0.1")
	if err != nil || !strings.HasPrefix(tok, SessionPrefix) || time.Until(exp) < 11*time.Hour {
		t.Fatalf("NewSession: %q %v %v", tok, exp, err)
	}
	req := func(path, authz string) (*Principal, error) {
		r := httptest.NewRequest("GET", path, nil)
		r.Header.Set("Authorization", authz)
		return s.Authenticate(r)
	}
	if p, err := req("/api/v1/me", "Bearer "+tok); err != nil || p.Name != "sam" || p.Session == 0 {
		t.Fatalf("session on /api: %v %v", p, err)
	}
	for _, path := range []string{"/v2/", "/repository/pypi/x/simple/"} {
		if _, err := req(path, "Bearer "+tok); err == nil {
			t.Errorf("session token accepted on %s", path)
		}
	}
	if _, err := req("/api/v1/me", "Bearer "+tok+"x"); err == nil {
		t.Error("wrong session token accepted")
	}
	// Stored hashed only.
	var n int
	_ = st.DB.QueryRow(`SELECT COUNT(*) FROM sessions WHERE token_hash=?`, tok).Scan(&n)
	if n != 0 {
		t.Error("session token stored in clear")
	}
	// Expired session.
	if _, err := st.DB.Exec(`UPDATE sessions SET expires_at=?`, time.Now().Add(-time.Minute).UTC()); err != nil {
		t.Fatal(err)
	}
	st.Cache().Flush(ctx) // raw SQL bypasses the Redis cache (ANCHORAGE_TEST_REDIS)
	if _, err := req("/api/v1/me", "Bearer "+tok); err == nil {
		t.Error("expired session accepted")
	}
	// Logout.
	tok2, _, _ := s.NewSession(ctx, u, "password", "")
	if err := s.EndSession(ctx, tok2); err != nil {
		t.Fatal(err)
	}
	if _, err := req("/api/v1/me", "Bearer "+tok2); err == nil {
		t.Error("session valid after logout")
	}
	// CLI secret works as Basic password.
	secret := "cli-secret-value-0123456789abcdefghijklmnopq"
	if err := st.SetCLISecret(ctx, u.ID, HashRobotSecret(secret)); err != nil {
		t.Fatal(err)
	}
	if p := login(t, s, "sam", secret); p.Name != "sam" {
		t.Fatal("cli secret login")
	}
	if p := login(t, s, "sam", "secret123"); p.Name != "sam" {
		t.Fatal("password login")
	}
}

// TestExternalUserProviderGate: a user of a disabled or deleted provider
// cannot authenticate with a CLI secret or a session.
func TestExternalUserProviderGate(t *testing.T) {
	st, err := storetest.Open(t)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	ctx := context.Background()
	s := New(st)
	prov := &store.AuthProvider{Type: "oidc", Preset: "keycloak", Name: "kc", Enabled: true}
	if err := st.CreateAuthProvider(ctx, prov); err != nil {
		t.Fatal(err)
	}
	u := &store.User{Username: "ext", Source: store.SourceOIDC, ProviderID: &prov.ID, ExternalID: "sub-1"}
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	secret := "ext-cli-secret-0123456789"
	_ = st.SetCLISecret(ctx, u.ID, HashRobotSecret(secret))
	tok, _, _ := s.NewSession(ctx, u, "oidc", "")
	check := func(wantOK bool) {
		t.Helper()
		s.InvalidateCache()
		r := httptest.NewRequest("GET", "/api/v1/me", nil)
		r.SetBasicAuth("ext", secret)
		_, err1 := s.Authenticate(r)
		_, err2 := s.SessionPrincipal(ctx, tok)
		if (err1 == nil) != wantOK || (err2 == nil) != wantOK {
			t.Fatalf("want ok=%v: basic err=%v session err=%v", wantOK, err1, err2)
		}
	}
	check(true)
	// Empty password never matches an SSO user without a password.
	if _, err := s.Login(ctx, "ext", ""); err == nil {
		t.Fatal("empty password accepted")
	}
	prov.Enabled = false
	if err := st.UpdateAuthProvider(ctx, prov); err != nil {
		t.Fatal(err)
	}
	check(false)
	prov.Enabled = true
	_ = st.UpdateAuthProvider(ctx, prov)
	check(true)
	if err := st.DeleteAuthProvider(ctx, prov.ID); err != nil {
		t.Fatal(err)
	}
	s.InvalidateCache()
	r := httptest.NewRequest("GET", "/api/v1/me", nil)
	r.SetBasicAuth("ext", secret)
	if _, err := s.Authenticate(r); err == nil {
		t.Fatal("user of a deleted provider authenticated")
	}
}
