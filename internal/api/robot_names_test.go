package api

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"anchorage/internal/store"
)

func (e *env) setRobotTemplate(prefix, sep string) {
	e.t.Helper()
	e.expect(admin, "PUT", "/api/v1/admin/settings", map[string]any{"robot_name_prefix": prefix, "robot_name_separator": sep}, 200)
}

// bearer performs GET path with "Authorization: Bearer base64(name:secret)".
func (e *env) bearer(name, secret, path string) int {
	e.t.Helper()
	req, _ := http.NewRequest("GET", e.srv.URL+path, nil)
	req.Header.Set("Authorization", "Bearer "+base64.StdEncoding.EncodeToString([]byte(name+":"+secret)))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func newRobotBody(name string, perms ...map[string]any) map[string]any {
	return map[string]any{"name": name, "duration_days": -1, "permissions": perms}
}

// Every preset: project and system robots get the template's names, sign in
// with Basic and Bearer and keep their permissions; robots of earlier
// templates keep working.
func TestRobotNameTemplatePresets(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.expect(alice, "POST", "/api/v1/projects", map[string]any{"name": "team"}, 201)
	e.expect(bob, "POST", "/api/v1/projects", map[string]any{"name": "other"}, 201)
	e.addArtifact("team", store.FormatDocker, "app", "sha256:abc", false)
	type made struct{ name, secret string }
	var all []made
	for i, c := range []struct{ prefix, sep, proj, sys string }{
		{"robot$", "+", "robot$team+ci0", "robot$builder0"},
		{"robot-", "-", "robot-team-ci1", "robot-builder1"},
		{"robot_", "_", "robot_team_ci2", "robot_builder2"},
		{"robot.", ".", "robot.team.ci3", "robot.builder3"},
	} {
		e.setRobotTemplate(c.prefix, c.sep)
		var info map[string]any
		e.do(alice, "GET", "/api/v1/systeminfo", nil, &info)
		if info["robot_name_prefix"] != c.prefix || info["robot_name_separator"] != c.sep {
			t.Fatalf("systeminfo: %v", info)
		}
		var sec secretResponse
		if code := e.do(alice, "POST", "/api/v1/projects/team/robots", newRobotBody(fmt.Sprintf("ci%d", i),
			map[string]any{"project": "team", "actions": []string{"read", "pull"}}), &sec); code != 201 || sec.Name != c.proj {
			t.Fatalf("project robot %d: %d %+v", i, code, sec)
		}
		all = append(all, made{sec.Name, sec.Secret})
		var sys secretResponse
		if code := e.do(admin, "POST", "/api/v1/robots", newRobotBody(fmt.Sprintf("builder%d", i),
			map[string]any{"project": "team", "actions": []string{"read"}}), &sys); code != 201 || sys.Name != c.sys {
			t.Fatalf("system robot %d: %d %+v", i, code, sys)
		}
		all = append(all, made{sys.Name, sys.Secret})
		var rv robotResponse
		e.do(alice, "GET", fmt.Sprintf("/api/v1/projects/team/robots/%d", sec.ID), nil, &rv)
		if rv.Name != c.proj || rv.Level != "project" {
			t.Fatalf("robot view: %+v", rv)
		}
		for _, m := range all {
			r := cred{m.name, m.secret}
			e.expect(r, "GET", "/api/v1/projects/team/artifacts", nil, 200)
			e.expect(r, "GET", "/api/v1/projects/other/artifacts", nil, 404)
			e.expect(r, "PUT", "/api/v1/projects/team", map[string]any{"public": true}, 403)
			if code := e.bearer(m.name, m.secret, "/api/v1/projects/team/artifacts"); code != 200 {
				t.Fatalf("bearer %s: %d", m.name, code)
			}
			e.expect(cred{m.name, "wrong"}, "GET", "/api/v1/projects/team/artifacts", nil, 401)
			var me map[string]any
			e.do(r, "GET", "/api/v1/me", nil, &me)
			if me["kind"] != "robot" || me["name"] != m.name {
				t.Fatalf("me: %v", me)
			}
		}
	}
}

func TestRobotNameTemplateValidationAndCollisions(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	for _, bad := range []map[string]any{
		{"robot_name_prefix": ""}, {"robot_name_prefix": "Robot-"}, {"robot_name_prefix": "robot"},
		{"robot_name_prefix": "ro bot-"}, {"robot_name_separator": "$"}, {"robot_name_separator": ""},
	} {
		code, body := e.raw(admin, "PUT", "/api/v1/admin/settings", bad)
		if code != 400 || !strings.Contains(body, "robot_name_") {
			t.Errorf("%v: %d %s", bad, code, body)
		}
	}
	e.expect(alice, "PUT", "/api/v1/admin/settings", map[string]any{"robot_name_prefix": "robot-"}, 403)

	// The prefix may not cover existing users.
	e.expect(admin, "POST", "/api/v1/users", map[string]any{"username": "ci-ops", "password": "Secret1234"}, 201)
	if code, body := e.raw(admin, "PUT", "/api/v1/admin/settings", map[string]any{"robot_name_prefix": "ci-"}); code != 409 || !strings.Contains(body, "ci-ops") {
		t.Fatalf("prefix over users: %d %s", code, body)
	}
	e.setRobotTemplate("robot-", "-")
	// Users may not take the current or the legacy prefix.
	for _, n := range []string{"robot-x", "ROBOT-y", "robot$z"} {
		e.expect(admin, "POST", "/api/v1/users", map[string]any{"username": n, "password": "Secret1234"}, 400)
	}
	// …nor the name of a robot created with an earlier template.
	e.expect(alice, "POST", "/api/v1/projects", map[string]any{"name": "ab-cd"}, 201)
	e.expect(alice, "POST", "/api/v1/projects", map[string]any{"name": "ab"}, 201)
	e.setRobotTemplate("ci.", ".")
	var old secretResponse
	e.do(alice, "POST", "/api/v1/projects/ab/robots", newRobotBody("x", map[string]any{"project": "ab", "actions": []string{"read", "pull"}}), &old)
	if old.Name != "ci.ab.x" {
		t.Fatalf("robot: %+v", old)
	}
	e.setRobotTemplate("robot-", "-")
	e.expect(admin, "POST", "/api/v1/users", map[string]any{"username": "ci.ab.x", "password": "Secret1234"}, 409)
	// The old robot still signs in (not in the namespace any more).
	e.expect(cred{old.Name, old.Secret}, "GET", "/api/v1/projects/ab/artifacts", nil, 200)
	// "-" in project names: robot-ab-cd-c can be (ab-cd, c) or (ab, cd-c); the
	// second one is refused.
	perm := func(p string) map[string]any { return map[string]any{"project": p, "actions": []string{"pull"}} }
	var first secretResponse
	e.do(alice, "POST", "/api/v1/projects/ab-cd/robots", newRobotBody("c", perm("ab-cd")), &first)
	if first.Name != "robot-ab-cd-c" {
		t.Fatalf("first: %+v", first)
	}
	code, body := e.raw(alice, "POST", "/api/v1/projects/ab/robots", newRobotBody("cd-c", perm("ab")))
	if code != 409 || !strings.Contains(body, "robot-ab-cd-c") {
		t.Fatalf("ambiguous name: %d %s", code, body)
	}
	// Saving other settings with the current prefix is not a prefix change.
	e.expect(admin, "PUT", "/api/v1/admin/settings", map[string]any{"robot_name_prefix": "robot-", "audit_retention_days": 30}, 200)
}

func TestRobotNameTemplateCollisionUserFirst(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	// A user named like a future robot (allowed before the template change:
	// the 409 on PUT settings only covers the prefix, so simulate an
	// IdP user created directly in the store).
	e.setRobotTemplate("robot-", "-")
	if err := e.d.Store.CreateUser(context.Background(), &store.User{Username: "robot-builder", PasswordHash: "x"}); err != nil {
		t.Fatal(err)
	}
	code, body := e.raw(admin, "POST", "/api/v1/robots", newRobotBody("builder", map[string]any{"project": "*", "actions": []string{"pull"}}))
	if code != 409 || !strings.Contains(body, "robot-builder") {
		t.Fatalf("robot over a user: %d %s", code, body)
	}
}

// The explicit rename: dry run (mapping), conflicts, the run itself (secrets
// kept, old names stop working, audit per robot).
func TestRenameRobotsToTemplate(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	e.expect(alice, "POST", "/api/v1/projects", map[string]any{"name": "team"}, 201)
	var pr, sr secretResponse
	e.do(alice, "POST", "/api/v1/projects/team/robots", newRobotBody("ci", map[string]any{"project": "team", "actions": []string{"read", "pull"}}), &pr)
	e.do(admin, "POST", "/api/v1/robots", newRobotBody("builder", map[string]any{"project": "team", "actions": []string{"read"}}), &sr)
	if pr.Name != "robot$team+ci" || sr.Name != "robot$builder" {
		t.Fatalf("legacy names: %s %s", pr.Name, sr.Name)
	}
	// Robots created before migration 150 have no short_name: derived.
	if _, err := e.d.Store.DB.Exec(`UPDATE robots SET short_name=''`); err != nil {
		t.Fatal(err)
	}

	e.expect(alice, "POST", "/api/v1/admin/robots/rename", nil, 403)
	e.expect(cred{pr.Name, pr.Secret}, "POST", "/api/v1/admin/robots/rename", nil, 403)

	var res robotRenameResult
	e.do(admin, "POST", "/api/v1/admin/robots/rename", nil, &res)
	if !res.DryRun || len(res.Robots) != 0 || res.Unchanged != 2 {
		t.Fatalf("nothing to rename: %+v", res)
	}
	e.setRobotTemplate("robot-", "-")
	// Changing the template renames nothing.
	e.expect(cred{pr.Name, pr.Secret}, "GET", "/api/v1/projects/team/artifacts", nil, 200)

	res = robotRenameResult{}
	if code := e.do(admin, "POST", "/api/v1/admin/robots/rename", map[string]any{"dry_run": true}, &res); code != 200 {
		t.Fatal(code)
	}
	want := map[string]string{pr.Name: "robot-team-ci", sr.Name: "robot-builder"}
	if !res.DryRun || len(res.Robots) != 2 || res.Conflicts != 0 || res.Prefix != "robot-" || res.Separator != "-" {
		t.Fatalf("dry run: %+v", res)
	}
	for _, it := range res.Robots {
		if want[it.OldName] != it.NewName {
			t.Fatalf("mapping: %+v", res.Robots)
		}
	}
	if rb, _ := e.d.Store.GetRobot(ctx, pr.ID); rb.Name != pr.Name {
		t.Fatal("dry run renamed")
	}

	// A user holding a target name blocks the whole run.
	if err := e.d.Store.CreateUser(ctx, &store.User{Username: "robot-builder", PasswordHash: "x"}); err != nil {
		t.Fatal(err)
	}
	res = robotRenameResult{}
	if code := e.do(admin, "POST", "/api/v1/admin/robots/rename", map[string]any{"dry_run": false}, &res); code != 409 || res.Conflicts != 1 {
		t.Fatalf("conflict: %d %+v", code, res)
	}
	if rb, _ := e.d.Store.GetRobot(ctx, pr.ID); rb.Name != pr.Name {
		t.Fatal("partial rename")
	}
	u, _ := e.d.Store.GetUserByName(ctx, "robot-builder")
	if err := e.d.Store.DeleteUser(ctx, u.ID); err != nil {
		t.Fatal(err)
	}

	res = robotRenameResult{}
	if code := e.do(admin, "POST", "/api/v1/admin/robots/rename", map[string]any{"dry_run": false}, &res); code != 200 || res.DryRun || len(res.Robots) != 2 {
		t.Fatalf("rename: %d %+v", code, res)
	}
	for old, nw := range want {
		e.expect(cred{old, map[string]string{pr.Name: pr.Secret, sr.Name: sr.Secret}[old]}, "GET", "/api/v1/projects/team/artifacts", nil, 401)
		e.expect(cred{nw, map[string]string{pr.Name: pr.Secret, sr.Name: sr.Secret}[old]}, "GET", "/api/v1/projects/team/artifacts", nil, 200)
	}
	var rv robotResponse
	e.do(alice, "GET", fmt.Sprintf("/api/v1/projects/team/robots/%d", pr.ID), nil, &rv)
	if rv.Name != "robot-team-ci" || len(rv.Permissions) != 1 || rv.ExpiresAt != nil {
		t.Fatalf("renamed robot: %+v", rv)
	}
	var entries []store.AuditEntry
	e.do(admin, "GET", "/api/v1/audit?legacy=1", nil, &entries)
	got := map[string]string{}
	for _, en := range entries {
		if en.Action == "rename_robot" {
			got[en.Resource] = en.Detail
		}
	}
	if got["robot-team-ci"] != "renamed from robot$team+ci" || got["robot-builder"] != "renamed from robot$builder" {
		t.Fatalf("audit: %v", got)
	}
	// Project audit includes the project robot's rename.
	entries = nil
	e.do(alice, "GET", "/api/v1/audit?legacy=1&project=team", nil, &entries)
	found := false
	for _, en := range entries {
		found = found || en.Action == "rename_robot" && en.Resource == "robot-team-ci"
	}
	if !found {
		t.Fatalf("project audit: %+v", entries)
	}
	// Done: nothing left; back to the Harbor template and rename again.
	res = robotRenameResult{}
	e.do(admin, "POST", "/api/v1/admin/robots/rename", nil, &res)
	if len(res.Robots) != 0 || res.Unchanged != 2 {
		t.Fatalf("after rename: %+v", res)
	}
	e.setRobotTemplate("robot$", "+")
	res = robotRenameResult{}
	e.do(admin, "POST", "/api/v1/admin/robots/rename", map[string]any{"dry_run": false}, &res)
	if len(res.Robots) != 2 {
		t.Fatalf("back: %+v", res)
	}
	e.expect(cred{pr.Name, pr.Secret}, "GET", "/api/v1/projects/team/artifacts", nil, 200)
}
