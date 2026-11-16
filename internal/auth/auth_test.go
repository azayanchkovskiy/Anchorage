package auth

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"

	"anchorage/internal/store"
	"anchorage/internal/store/storetest"
)

func setup(t *testing.T) (*Service, *store.Project, *store.Project) {
	t.Helper()
	st, err := storetest.Open(t)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	ctx := context.Background()
	priv := &store.Project{Name: "priv"}
	pub := &store.Project{Name: "pub", Public: true}
	for _, p := range []*store.Project{priv, pub} {
		if err := st.CreateProject(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	for _, u := range []struct {
		name  string
		admin bool
		role  store.Role
	}{{"root", true, ""}, {"dev", false, store.RoleDeveloper}, {"guest", false, store.RoleGuest}, {"lg", false, store.RoleLimitedGuest}} {
		h, _ := HashPassword("secret123")
		user := &store.User{Username: u.name, PasswordHash: h, IsAdmin: u.admin}
		if err := st.CreateUser(ctx, user); err != nil {
			t.Fatal(err)
		}
		if u.role != "" {
			if err := st.SetMember(ctx, priv.ID, user.ID, u.role); err != nil {
				t.Fatal(err)
			}
		}
	}
	return New(st), priv, pub
}

func login(t *testing.T, s *Service, user, pass string) *Principal {
	t.Helper()
	r := httptest.NewRequest("GET", "/", nil)
	r.SetBasicAuth(user, pass)
	p, err := s.Authenticate(r)
	if err != nil {
		t.Fatalf("login %s: %v", user, err)
	}
	return p
}

func TestRoles(t *testing.T) {
	s, priv, pub := setup(t)
	ctx := context.Background()
	cases := []struct {
		user   string
		action Action
		want   bool
	}{
		{"root", ActionManage, true},
		{"dev", ActionPush, true},
		{"dev", ActionDelete, false},
		{"dev", ActionManage, false},
		{"guest", ActionPull, true},
		{"guest", ActionPush, false},
		{"lg", ActionPull, true},
		{"lg", ActionRead, false},
	}
	for _, c := range cases {
		p := login(t, s, c.user, "secret123")
		if got := s.Can(ctx, p, priv, c.action); got != c.want {
			t.Errorf("%s %s on priv: got %v want %v", c.user, c.action, got, c.want)
		}
	}
	if s.Can(ctx, Anonymous, priv, ActionPull) {
		t.Error("anonymous must not pull from private project")
	}
	if !s.Can(ctx, Anonymous, pub, ActionPull) || s.Can(ctx, Anonymous, pub, ActionPush) {
		t.Error("anonymous on public project: pull only")
	}
}

func TestBadPassword(t *testing.T) {
	s, _, _ := setup(t)
	r := httptest.NewRequest("GET", "/", nil)
	r.SetBasicAuth("dev", "wrong")
	if _, err := s.Authenticate(r); err != ErrInvalidCredentials {
		t.Fatalf("got %v", err)
	}
	if p, err := s.Authenticate(httptest.NewRequest("GET", "/", nil)); err != nil || p.Authenticated() {
		t.Fatal("no header must be anonymous")
	}
}

func TestRobots(t *testing.T) {
	s, priv, pub := setup(t)
	ctx := context.Background()
	secret, hash := NewRobotSecret()
	rb := &store.Robot{Name: "robot$priv+ci", ProjectID: &priv.ID, SecretHash: hash,
		Permissions: []store.RobotPermission{{Project: "priv", Actions: []string{"pull", "push"}}}}
	if err := s.Store.CreateRobot(ctx, rb); err != nil {
		t.Fatal(err)
	}
	p := login(t, s, rb.Name, secret)
	if p.Kind != KindRobot {
		t.Fatal("expected robot principal")
	}
	if !s.Can(ctx, p, priv, ActionPush) || s.Can(ctx, p, priv, ActionDelete) {
		t.Error("robot permissions not applied")
	}
	if s.Can(ctx, p, pub, ActionPush) {
		t.Error("project robot must not act on other projects")
	}

	// System robot with "*" covers all projects.
	sec2, h2 := NewRobotSecret()
	sys := &store.Robot{Name: "robot$sys", SecretHash: h2, Permissions: []store.RobotPermission{{Project: "*", Actions: []string{"pull"}}}}
	if err := s.Store.CreateRobot(ctx, sys); err != nil {
		t.Fatal(err)
	}
	sp := login(t, s, sys.Name, sec2)
	if !s.Can(ctx, sp, priv, ActionPull) || s.Can(ctx, sp, priv, ActionPush) {
		t.Error("system robot wildcard")
	}

	// Expired robot is rejected.
	past := time.Now().Add(-time.Hour)
	rb.ExpiresAt = &past
	if err := s.Store.UpdateRobot(ctx, rb); err != nil {
		t.Fatal(err)
	}
	s.InvalidateCache()
	if _, err := s.Login(ctx, rb.Name, secret); err == nil {
		t.Error("expired robot accepted")
	}
	// Bearer form.
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Authorization", "Bearer "+sys.Name+":"+sec2)
	if bp, err := s.Authenticate(r); err != nil || bp.Kind != KindRobot {
		t.Errorf("bearer robot: %v", err)
	}
}
