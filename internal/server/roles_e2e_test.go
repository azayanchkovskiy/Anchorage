package server_test

import (
	"bytes"
	"fmt"
	"testing"
)

// Flexible roles end to end: rights from a custom project role and from a
// user group decide docker push / pull over /v2 and package publishing,
// like built-in roles.
func TestFlexibleRolesRegistryAccess(t *testing.T) {
	e := newR2(t, nil)
	const dev, ops = "dev:Devpass12345", "ops:Opspass12345"
	for _, u := range []string{"dev", "ops"} {
		// No system role: rights only from memberships and groups.
		e.expect(e.json("POST", "/api/v1/users", r2adm, map[string]any{"username": u, "password": map[string]string{"dev": "Devpass12345", "ops": "Opspass12345"}[u]}), 201, u)
	}
	e.expect(e.json("POST", "/api/v1/projects", r2adm, map[string]any{"name": "svc"}), 201, "svc")
	e.expect(e.json("POST", "/api/v1/projects", r2adm, map[string]any{"name": "libs", "kind": "packages"}), 201, "libs")

	// Custom project role: pull only (no read of the UI, no push).
	e.expect(e.json("POST", "/api/v1/roles", r2adm, map[string]any{"scope": "project", "name": "puller", "title": "Puller", "permissions": []string{"pull"}}), 201, "role puller")
	e.expect(e.json("POST", "/api/v1/roles", r2adm, map[string]any{"scope": "project", "name": "publisher", "title": "Publisher", "permissions": []string{"read", "pull", "push"}}), 201, "role publisher")
	e.expect(e.json("POST", "/api/v1/projects/svc/members", r2adm, map[string]any{"username": "dev", "role": "custom:puller"}), 201, "dev puller")

	cfg, layer := randBytes(64), randBytes(128)
	e.expect(e.pushBlobMonolithic("svc/app", r2adm, cfg), 201, "config")
	e.expect(e.pushBlobMonolithic("svc/app", r2adm, layer), 201, "layer")
	manifest := imageManifest(cfg, layer)
	e.expect(e.do("PUT", "/v2/svc/app/manifests/v1", r2adm, bytes.NewReader(manifest), "Content-Type", "application/vnd.oci.image.manifest.v1+json"), 201, "manifest")

	e.expect(e.do("GET", "/v2/svc/app/manifests/v1", dev, nil, "Accept", "application/vnd.oci.image.manifest.v1+json"), 200, "custom puller pulls")
	e.expect(e.pushBlobMonolithic("svc/app", dev, randBytes(32)), 403, "custom puller cannot push")

	// The same user gets push through a group that is a project member.
	var g struct{ ID int64 }
	e.expect(e.json("POST", "/api/v1/user-groups", r2adm, map[string]any{"name": "builders"}), 201, "group").JSON(t, &g)
	e.expect(e.json("POST", fmt.Sprintf("/api/v1/user-groups/%d/members", g.ID), r2adm, map[string]any{"username": "dev"}), 201, "dev in builders")
	e.expect(e.json("POST", "/api/v1/projects/svc/group-members", r2adm, map[string]any{"group": "builders", "role": "custom:publisher"}), 201, "builders publish")
	e.expect(e.pushBlobMonolithic("svc/app", dev, randBytes(32)), 201, "push through the group's custom role")
	e.expect(e.do("PUT", "/v2/svc/app/manifests/v2", dev, bytes.NewReader(manifest), "Content-Type", "application/vnd.oci.image.manifest.v1+json"), 201, "manifest through group")
	e.expect(e.do("DELETE", fmt.Sprintf("/api/v1/user-groups/%d/members/%d", g.ID, e.userIDOf(t, "dev")), r2adm, nil), 204, "leave group")
	e.expect(e.pushBlobMonolithic("svc/app", dev, randBytes(32)), 403, "no push after leaving the group")

	// Package publishing: a group with a built-in system role (DevOps:
	// push everywhere) and a group as member of a package repository.
	e.expect(e.do("PUT", "/repository/composer/libs/upload?version=1.0.0", ops, r6Pkg(t, "acme/one")), 404, "ops without rights (private repository hidden)")
	var opsG struct{ ID int64 }
	e.expect(e.json("POST", "/api/v1/user-groups", r2adm, map[string]any{"name": "ops", "system_role": "devops"}), 201, "ops group").JSON(t, &opsG)
	e.expect(e.json("POST", fmt.Sprintf("/api/v1/user-groups/%d/members", opsG.ID), r2adm, map[string]any{"username": "ops"}), 201, "ops member")
	e.expect(e.do("PUT", "/repository/composer/libs/upload?version=1.0.0", ops, r6Pkg(t, "acme/one")), 201, "devops group publishes")
	e.expect(e.do("PUT", "/repository/composer/libs/upload?version=1.0.0", dev, r6Pkg(t, "acme/two")), 404, "dev cannot publish to libs")
	e.expect(e.json("POST", "/api/v1/projects/libs/group-members", r2adm, map[string]any{"group": "builders", "role": "developer"}), 201, "builders in libs")
	e.expect(e.json("POST", fmt.Sprintf("/api/v1/user-groups/%d/members", g.ID), r2adm, map[string]any{"username": "dev"}), 201, "dev back in builders")
	e.expect(e.do("PUT", "/repository/composer/libs/upload?version=1.0.0", dev, r6Pkg(t, "acme/two")), 201, "publish through the group membership")
}

func (e *r2env) userIDOf(t *testing.T, name string) int64 {
	t.Helper()
	var users []struct {
		ID       int64  `json:"id"`
		Username string `json:"username"`
	}
	e.expect(e.do("GET", "/api/v1/users", r2adm, nil), 200, "users").JSON(t, &users)
	for _, u := range users {
		if u.Username == name {
			return u.ID
		}
	}
	t.Fatalf("no user %s", name)
	return 0
}
