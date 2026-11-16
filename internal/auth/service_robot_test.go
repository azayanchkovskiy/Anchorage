package auth

import (
	"context"
	"testing"

	"anchorage/internal/store"
)

// A project robot of a kind=service project gets read and pull (only) on
// kind=packages projects that are internal; nothing on private package
// repositories, other service projects (internal or not) or anything else.
// Robots of package repositories and system robots are unaffected.
func TestServiceRobotSharedPackagesMatrix(t *testing.T) {
	s, _, _ := setup(t)
	ctx := context.Background()
	mk := func(name, kind string, internal, public bool) *store.Project {
		p := &store.Project{Name: name, Kind: kind, Internal: internal, Public: public}
		if err := s.Store.CreateProject(ctx, p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	svc := mk("svc", store.KindService, false, false)
	svcInternal := mk("svc-internal", store.KindService, true, false)
	pkgInternal := mk("pkg-internal", store.KindPackages, true, false)
	pkgPrivate := mk("pkg-private", store.KindPackages, false, false)
	pkgOther := mk("pkg-other", store.KindPackages, true, false)
	pkgPublic := mk("pkg-public", store.KindPackages, false, true)

	robot := func(name string, own *store.Project, actions ...string) *Principal {
		sec, h := NewRobotSecret()
		rb := &store.Robot{Name: name, SecretHash: h}
		if own != nil {
			rb.ProjectID = &own.ID
			rb.Permissions = []store.RobotPermission{{Project: own.Name, ProjectID: own.ID, Actions: actions}}
		} else {
			rb.Permissions = []store.RobotPermission{{Project: "svc", ProjectID: svc.ID, Actions: actions}}
		}
		if err := s.Store.CreateRobot(ctx, rb); err != nil {
			t.Fatal(err)
		}
		return login(t, s, name, sec)
	}
	svcRobot := robot("robot$svc+ci", svc, "pull", "push")
	scanOnly := robot("robot$svc+scan", svc, "scan")
	pkgRobot := robot("robot$pkg-other+ci", pkgOther, "pull", "push")
	sysRobot := robot("robot$sys", nil, "pull", "read", "push")

	type want map[Action]bool
	ro := want{ActionRead: true, ActionPull: true}
	none := want{}
	cases := []struct {
		who     string
		p       *Principal
		project *store.Project
		want    want
	}{
		{"service robot / internal packages", svcRobot, pkgInternal, ro},
		// R11-6: the grant requires read or pull in the robot's own permissions.
		{"service robot (scan-only) / internal packages", scanOnly, pkgInternal, none},
		{"service robot / private packages", svcRobot, pkgPrivate, none},
		{"service robot / internal service project", svcRobot, svcInternal, none},
		{"service robot / public packages", svcRobot, pkgPublic, ro},
		{"service robot / own project", svcRobot, svc, want{ActionPull: true, ActionPush: true}},
		{"packages robot / other internal packages", pkgRobot, pkgInternal, none},
		{"packages robot / own project", pkgRobot, pkgOther, want{ActionPull: true, ActionPush: true}},
		{"system robot / internal packages", sysRobot, pkgInternal, none},
		{"anonymous / internal packages", Anonymous, pkgInternal, none},
	}
	for _, c := range cases {
		for _, a := range AllActions {
			if got := s.Can(ctx, c.p, c.project, a); got != c.want[a] {
				t.Errorf("%s: %s = %v, want %v", c.who, a, got, c.want[a])
			}
		}
	}

	// The grant follows the robot's project kind: once the service project
	// becomes a package repository it is gone.
	if err := s.Store.SetProjectKind(ctx, svc.ID, store.KindPackages); err != nil {
		t.Fatal(err)
	}
	if s.Can(ctx, svcRobot, pkgInternal, ActionPull) {
		t.Error("robot of a packages project must not read other internal package repositories")
	}
	if err := s.Store.SetProjectKind(ctx, svc.ID, store.KindService); err != nil {
		t.Fatal(err)
	}
	// ... and the target's visibility: a package repository made private is closed.
	pkgInternal.Internal = false
	if err := s.Store.UpdateProject(ctx, pkgInternal); err != nil {
		t.Fatal(err)
	}
	if s.Can(ctx, svcRobot, pkgInternal, ActionPull) || s.Can(ctx, svcRobot, pkgInternal, ActionRead) {
		t.Error("private package repository reached by a service robot")
	}
}
