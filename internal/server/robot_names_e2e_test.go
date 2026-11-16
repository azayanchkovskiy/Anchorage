package server_test

import (
	"bytes"
	"net/http"
	"testing"
)

// Docker /v2 with robots of every name template preset: push and pull with
// HTTP Basic (what docker login sends), the robot of an earlier template
// keeps working, foreign projects stay closed, and the web login refuses a
// robot (it has no session).
func TestRobotNameTemplatesDocker(t *testing.T) {
	e := newR2(t, nil)
	e.expect(e.json("POST", "/api/v1/projects", r2adm, map[string]any{"name": "team"}), 201, "project")
	e.expect(e.json("POST", "/api/v1/projects", r2adm, map[string]any{"name": "other"}), 201, "project other")
	type rbResp struct{ Name, Secret string }
	var made []rbResp
	for i, c := range []struct{ prefix, sep, want string }{
		{"robot$", "+", "robot$team+ci0"},
		{"robot-", "-", "robot-team-ci1"},
		{"robot_", "_", "robot_team_ci2"},
		{"robot.", ".", "robot.team.ci3"},
	} {
		e.expect(e.json("PUT", "/api/v1/admin/settings", r2adm, map[string]any{"robot_name_prefix": c.prefix, "robot_name_separator": c.sep}), 200, "template")
		var rb rbResp
		e.expect(e.json("POST", "/api/v1/projects/team/robots", r2adm, map[string]any{"name": "ci" + string(rune('0'+i)), "permissions": []any{
			map[string]any{"project": "team", "actions": []string{"pull", "push"}}}}), 201, "robot").JSON(t, &rb)
		if rb.Name != c.want {
			t.Fatalf("robot name %q, want %q", rb.Name, c.want)
		}
		made = append(made, rb)
		for _, m := range made {
			creds := m.Name + ":" + m.Secret
			e.expect(e.do("GET", "/v2/", creds, nil), http.StatusOK, "v2 ping "+m.Name)
			e.expect(e.do("GET", "/v2/", m.Name+":wrong", nil), http.StatusUnauthorized, "wrong secret "+m.Name)
			layer := randBytes(256)
			e.expect(e.pushBlobMonolithic("team/app", creds, layer), http.StatusCreated, "push layer "+m.Name)
			cfg := []byte(`{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]},"config":{}}`)
			e.expect(e.pushBlobMonolithic("team/app", creds, cfg), http.StatusCreated, "push config "+m.Name)
			man := imageManifest(cfg, layer)
			e.expect(e.do("PUT", "/v2/team/app/manifests/"+"t"+string(rune('0'+i)), creds, bytes.NewReader(man),
				"Content-Type", "application/vnd.oci.image.manifest.v1+json"), http.StatusCreated, "put manifest "+m.Name)
			r := e.expect(e.do("GET", "/v2/team/app/blobs/"+digestOf(layer), creds, nil), http.StatusOK, "pull "+m.Name)
			if !bytes.Equal(r.Body, layer) {
				t.Fatalf("%s: pulled layer differs", m.Name)
			}
			e.expect(e.do("GET", "/v2/other/app/tags/list", creds, nil), http.StatusForbidden, "foreign project "+m.Name)
			e.expect(e.json("POST", "/api/v1/auth/login", "", map[string]any{"username": m.Name, "password": m.Secret}), http.StatusBadRequest, "web login "+m.Name)
		}
	}
}
