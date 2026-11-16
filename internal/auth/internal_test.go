package auth

import (
	"context"
	"testing"

	"anchorage/internal/store"
)

// Internal projects: any signed-in user reads and pulls; anonymous callers
// and robots without a matching permission get nothing.
func TestInternalVisibility(t *testing.T) {
	s, priv, _ := setup(t)
	ctx := context.Background()
	shared := &store.Project{Name: "shared", Kind: store.KindPackages, Internal: true}
	if err := s.Store.CreateProject(ctx, shared); err != nil {
		t.Fatal(err)
	}
	h, _ := HashPassword("secret123")
	if err := s.Store.CreateUser(ctx, &store.User{Username: "nobody", PasswordHash: h}); err != nil {
		t.Fatal(err)
	}
	nobody := login(t, s, "nobody", "secret123")
	for _, a := range []Action{ActionRead, ActionPull} {
		if !s.Can(ctx, nobody, shared, a) {
			t.Errorf("non-member user must %s internal project", a)
		}
	}
	for _, a := range []Action{ActionPush, ActionDelete, ActionScan, ActionManage} {
		if s.Can(ctx, nobody, shared, a) {
			t.Errorf("non-member user must not %s internal project", a)
		}
	}
	if s.Can(ctx, nobody, priv, ActionPull) {
		t.Error("private project leaked to non-member")
	}
	if s.Can(ctx, Anonymous, shared, ActionPull) || s.Can(ctx, Anonymous, shared, ActionRead) {
		t.Error("anonymous must not reach internal project")
	}
	// Membership still adds rights on top of internal.
	dev := login(t, s, "dev", "secret123")
	if err := s.Store.SetMember(ctx, shared.ID, dev.User.ID, store.RoleDeveloper); err != nil {
		t.Fatal(err)
	}
	if !s.Can(ctx, dev, shared, ActionPush) {
		t.Error("developer member must push to internal project")
	}

	// Project robot of a service project: read+pull only on the internal
	// package repository (see TestServiceRobotSharedPackagesMatrix).
	sec, hash := NewRobotSecret()
	prb := &store.Robot{Name: "robot$priv+ci", ProjectID: &priv.ID, SecretHash: hash,
		Permissions: []store.RobotPermission{{Project: "priv", ProjectID: priv.ID, Actions: []string{"pull", "read"}}}}
	if err := s.Store.CreateRobot(ctx, prb); err != nil {
		t.Fatal(err)
	}
	if rp := login(t, s, prb.Name, sec); !s.Can(ctx, rp, shared, ActionPull) || s.Can(ctx, rp, shared, ActionPush) {
		t.Error("service project robot must pull (only) from an internal package repository")
	}
	// System robot without a permission for it: no access.
	sec2, h2 := NewRobotSecret()
	other := &store.Robot{Name: "robot$other", SecretHash: h2,
		Permissions: []store.RobotPermission{{Project: "priv", Actions: []string{"pull"}}}}
	if err := s.Store.CreateRobot(ctx, other); err != nil {
		t.Fatal(err)
	}
	if rp := login(t, s, other.Name, sec2); s.Can(ctx, rp, shared, ActionPull) {
		t.Error("system robot without permission must not pull internal project")
	}
	// System robot with "*" pulls as before; with the project named too.
	sec3, h3 := NewRobotSecret()
	all := &store.Robot{Name: "robot$all", SecretHash: h3,
		Permissions: []store.RobotPermission{{Project: "*", Actions: []string{"pull"}}}}
	if err := s.Store.CreateRobot(ctx, all); err != nil {
		t.Fatal(err)
	}
	if rp := login(t, s, all.Name, sec3); !s.Can(ctx, rp, shared, ActionPull) || s.Can(ctx, rp, shared, ActionPush) {
		t.Error("system robot with * must pull (only)")
	}
	sec4, h4 := NewRobotSecret()
	named := &store.Robot{Name: "robot$named", SecretHash: h4,
		Permissions: []store.RobotPermission{{Project: "shared", ProjectID: shared.ID, Actions: []string{"pull", "read"}}}}
	if err := s.Store.CreateRobot(ctx, named); err != nil {
		t.Fatal(err)
	}
	if rp := login(t, s, named.Name, sec4); !s.Can(ctx, rp, shared, ActionPull) {
		t.Error("system robot with project permission must pull")
	}
}
