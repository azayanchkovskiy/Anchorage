package store

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestRobotNameTemplateValidateAndBuild(t *testing.T) {
	for _, c := range []struct {
		prefix, sep, sys, proj string
	}{
		{"robot$", "+", "robot$builder", "robot$team+ci"},
		{"robot-", "-", "robot-builder", "robot-team-ci"},
		{"robot_", "_", "robot_builder", "robot_team_ci"},
		{"robot.", ".", "robot.builder", "robot.team.ci"},
		{"ci-", "--", "ci-builder", "ci-team--ci"},
	} {
		tm := RobotNameTemplate{c.prefix, c.sep}
		if err := tm.Validate(); err != nil {
			t.Errorf("%+v: %v", tm, err)
		}
		if got := tm.FullName("", "builder"); got != c.sys {
			t.Errorf("%+v system: %s", tm, got)
		}
		if got := tm.FullName("team", "ci"); got != c.proj {
			t.Errorf("%+v project: %s", tm, got)
		}
	}
	for _, bad := range []RobotNameTemplate{
		{"", "+"}, {"robot", "-"}, {"Robot-", "-"}, {"1robot-", "-"}, {"ro$bot-", "-"}, {"robot+", "+"},
		{"r", "-"}, {"robot -", "-"}, {strings.Repeat("a", 32) + "-", "-"},
		{"robot-", ""}, {"robot-", "$"}, {"robot-", "++"}, {"robot-", "----"}, {"robot-", "a"}, {"robot-", " "},
	} {
		err := bad.Validate()
		if err == nil {
			t.Errorf("%+v accepted", bad)
			continue
		}
		if !strings.HasPrefix(err.Error(), "robot_name_") {
			t.Errorf("%+v: message %q does not name the field", bad, err)
		}
	}
	if !HasRobotPrefix("ROBOT$x", "robot$") || HasRobotPrefix("rob", "robot$") || HasRobotPrefix("x", "") {
		t.Fatal("HasRobotPrefix")
	}
}

func TestRobotNameSettingsPersist(t *testing.T) {
	ctx := context.Background()
	s := opsStore(t)
	if got := s.RobotNameTemplate(ctx); got != DefaultRobotNameTemplate() {
		t.Fatalf("default: %+v", got)
	}
	set, _ := s.OpsSettings(ctx)
	set.RobotNamePrefix, set.RobotNameSeparator = "Robot", "+"
	if err := s.SaveOpsSettings(ctx, set); err == nil || !strings.Contains(err.Error(), "robot_name_prefix") {
		t.Fatalf("invalid prefix saved: %v", err)
	}
	set.RobotNamePrefix, set.RobotNameSeparator = "robot-", "-"
	if err := s.SaveOpsSettings(ctx, set); err != nil {
		t.Fatal(err)
	}
	if got := s.RobotNameTemplate(ctx); got != (RobotNameTemplate{"robot-", "-"}) {
		t.Fatalf("saved: %+v", got)
	}
	if !s.InRobotNamespace(ctx, "robot-x") || !s.InRobotNamespace(ctx, "robot$x") || !s.InRobotNamespace(ctx, "ROBOT-X") || s.InRobotNamespace(ctx, "robot_x") {
		t.Fatal("namespace: current and legacy prefix")
	}
}

// Robots and users share one login namespace.
func TestRobotUserNameCollisions(t *testing.T) {
	ctx := context.Background()
	s := opsStore(t)
	if err := s.CreateUser(ctx, &User{Username: "Robot-Alice", PasswordHash: "x"}); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateRobot(ctx, &Robot{Name: "robot-alice", SecretHash: "h", ShortName: "alice"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("robot over a user name: %v", err)
	}
	if err := s.CreateRobot(ctx, &Robot{Name: "robot-ci", SecretHash: "h", ShortName: "ci"}); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateUser(ctx, &User{Username: "ROBOT-CI", PasswordHash: "x"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("user over a robot name: %v", err)
	}
	if err := s.CreateRobot(ctx, &Robot{Name: "robot-ci", SecretHash: "h"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate robot: %v", err)
	}
	rb, err := s.GetRobotByName(ctx, "robot-ci")
	if err != nil || rb.ShortName != "ci" || rb.Short("") != "ci" {
		t.Fatalf("short name stored: %+v %v", rb, err)
	}
	got, err := s.UsernamesWithPrefix(ctx, "robot-", 5)
	if err != nil || len(got) != 1 || got[0] != "Robot-Alice" {
		t.Fatalf("users with prefix: %v %v", got, err)
	}
	// "_" is literal (no LIKE wildcard).
	if got, _ := s.UsernamesWithPrefix(ctx, "robot_", 5); len(got) != 0 {
		t.Fatalf("robot_ matched %v", got)
	}
}

func TestRobotShortLegacy(t *testing.T) {
	pid := int64(1)
	for _, c := range []struct {
		rb      Robot
		project string
		want    string
	}{
		{Robot{Name: "robot$builder"}, "", "builder"},
		{Robot{Name: "robot$team+ci", ProjectID: &pid}, "team", "ci"},
		{Robot{Name: "robot$a-b+c-d", ProjectID: &pid}, "a-b", "c-d"},
		{Robot{Name: "robot-team-ci", ShortName: "ci", ProjectID: &pid}, "team", "ci"},
	} {
		if got := c.rb.Short(c.project); got != c.want {
			t.Errorf("%s: %q, want %q", c.rb.Name, got, c.want)
		}
	}
}

func TestRenameRobots(t *testing.T) {
	ctx := context.Background()
	s := opsStore(t)
	mk := func(name string) *Robot {
		rb := &Robot{Name: name, SecretHash: "h-" + name}
		if err := s.CreateRobot(ctx, rb); err != nil {
			t.Fatal(err)
		}
		return rb
	}
	a, b, c := mk("robot$a"), mk("robot$b"), mk("robot$c")
	// Swap a and b, rename c; the secret hash stays.
	if err := s.RenameRobots(ctx, []RobotRename{{a.ID, "robot$b", "b"}, {b.ID, "robot$a", "a"}, {c.ID, "robot-c", "c"}}); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[int64]string{a.ID: "robot$b", b.ID: "robot$a", c.ID: "robot-c"} {
		rb, err := s.GetRobot(ctx, id)
		if err != nil || rb.Name != want {
			t.Fatalf("robot %d: %+v %v", id, rb, err)
		}
	}
	if rb, _ := s.GetRobotByName(ctx, "robot-c"); rb == nil || rb.SecretHash != "h-robot$c" || rb.ShortName != "c" {
		t.Fatalf("renamed robot: %+v", rb)
	}
	if _, err := s.GetRobotByName(ctx, "robot$c"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("old name still resolves: %v", err)
	}
	// A target held by a robot that keeps its name, or by a user: nothing changes.
	if err := s.RenameRobots(ctx, []RobotRename{{c.ID, "robot$a", "a"}}); !errors.Is(err, ErrConflict) {
		t.Fatalf("rename onto a robot: %v", err)
	}
	if err := s.CreateUser(ctx, &User{Username: "robot.c", PasswordHash: "x"}); err != nil {
		t.Fatal(err)
	}
	if err := s.RenameRobots(ctx, []RobotRename{{a.ID, "robot.a", "a"}, {c.ID, "robot.c", "c"}}); !errors.Is(err, ErrConflict) {
		t.Fatalf("rename onto a user: %v", err)
	}
	if rb, _ := s.GetRobot(ctx, a.ID); rb.Name != "robot$b" {
		t.Fatalf("partial rename: %+v", rb)
	}
}
