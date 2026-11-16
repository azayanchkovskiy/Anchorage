package auth

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"anchorage/internal/store"
)

func setRobotTemplate(t *testing.T, s *Service, prefix, sep string) {
	t.Helper()
	ctx := context.Background()
	set, err := s.Store.OpsSettings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	set.RobotNamePrefix, set.RobotNameSeparator = prefix, sep
	if err := s.Store.SaveOpsSettings(ctx, set); err != nil {
		t.Fatal(err)
	}
	s.InvalidateCache()
}

func bearerReq(name, secret string) *http.Request {
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Authorization", "Bearer "+base64.StdEncoding.EncodeToString([]byte(name+":"+secret)))
	return r
}

// Every preset: robots created with the template authenticate with Basic
// and Bearer and get their permissions; robots created with an earlier
// template keep working after the template changes.
func TestRobotNameTemplatesLogin(t *testing.T) {
	s, priv, _ := setup(t)
	ctx := context.Background()
	type made struct {
		name, secret string
	}
	var all []made
	for _, tm := range []store.RobotNameTemplate{{Prefix: "robot$", Separator: "+"}, {Prefix: "robot-", Separator: "-"}, {Prefix: "robot_", Separator: "_"}, {Prefix: "robot.", Separator: "."}} {
		setRobotTemplate(t, s, tm.Prefix, tm.Separator)
		cur := s.Store.RobotNameTemplate(ctx)
		if cur != tm {
			t.Fatalf("template %+v, want %+v", cur, tm)
		}
		short := "ci" + map[string]string{"+": "1", "-": "2", "_": "3", ".": "4"}[tm.Separator]
		sec, h := NewRobotSecret()
		rb := &store.Robot{Name: tm.FullName(priv.Name, short), ShortName: short, ProjectID: &priv.ID, SecretHash: h,
			Permissions: []store.RobotPermission{{Project: priv.Name, ProjectID: priv.ID, Actions: []string{"pull"}}}}
		if err := s.Store.CreateRobot(ctx, rb); err != nil {
			t.Fatal(err)
		}
		all = append(all, made{rb.Name, sec})
		for _, m := range all {
			for _, r := range []*http.Request{basicReq(m.name, m.secret, "10.0.0.1"), bearerReq(m.name, m.secret)} {
				p, err := s.Authenticate(r)
				if err != nil || p.Kind != KindRobot || p.Name != m.name {
					t.Fatalf("template %+v: %s: %+v %v", tm, m.name, p, err)
				}
				if !s.Can(ctx, p, priv, ActionPull) || s.Can(ctx, p, priv, ActionPush) {
					t.Fatalf("%s: permissions", m.name)
				}
			}
			if _, err := s.Login(ctx, m.name, "wrong"); !errors.Is(err, ErrInvalidCredentials) {
				t.Fatalf("%s: wrong secret: %v", m.name, err)
			}
		}
	}
	// Names in the namespace never fall back to a user; others do.
	if _, err := s.Login(ctx, "robot.nobody", "secret123"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatal(err)
	}
	if p, err := s.Login(ctx, "dev", "secret123"); err != nil || p.Kind != KindUser {
		t.Fatalf("user: %+v %v", p, err)
	}
}

// A robot outside the namespace (created with an earlier template) is not
// throttled by name, like any robot.
func TestRobotWithEarlierTemplateNotLockedByName(t *testing.T) {
	fewFailures(t, 1, 1000)
	s, priv, _ := setup(t)
	fakeClock(s)
	ctx := context.Background()
	setRobotTemplate(t, s, "robot-", "-")
	secret, hash := NewRobotSecret()
	rb := &store.Robot{Name: "robot-priv-ci", ShortName: "ci", ProjectID: &priv.ID, SecretHash: hash,
		Permissions: []store.RobotPermission{{Project: "priv", ProjectID: priv.ID, Actions: []string{"pull"}}}}
	if err := s.Store.CreateRobot(ctx, rb); err != nil {
		t.Fatal(err)
	}
	setRobotTemplate(t, s, "ci.", ".")
	for i := 0; i < 10; i++ {
		if _, err := s.Authenticate(basicReq(rb.Name, "wrong", "10.0.0.1")); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	if p, err := s.Authenticate(basicReq(rb.Name, secret, "10.0.0.1")); err != nil || p.Kind != KindRobot {
		t.Fatalf("robot locked by name: %+v %v", p, err)
	}
}
