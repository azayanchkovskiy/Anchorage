package api

import (
	"fmt"
	"testing"

	"anchorage/internal/store"
)

type kview struct {
	Name          string               `json:"name"`
	Kind          string               `json:"kind"`
	Public        bool                 `json:"public"`
	Internal      bool                 `json:"internal"`
	ArtifactCount int64                `json:"artifact_count"`
	Counts        store.ArtifactCounts `json:"counts"`
}

func listKinds(e *env, c cred, query string) map[string]kview {
	e.t.Helper()
	var ps []kview
	if code := e.do(c, "GET", "/api/v1/projects"+query, nil, &ps); code != 200 {
		e.t.Fatalf("list projects%s as %q: %d", query, c.user, code)
	}
	out := map[string]kview{}
	for _, p := range ps {
		out[p.Name] = p
	}
	return out
}

func TestProjectKindCreateUpdate(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	var v kview
	if code := e.do(alice, "POST", "/api/v1/projects", map[string]any{"name": "svc"}, &v); code != 201 || v.Kind != "service" || v.Internal {
		t.Fatalf("default kind: %d %+v", code, v)
	}
	if code := e.do(alice, "POST", "/api/v1/projects", map[string]any{"name": "shared", "kind": "Packages", "internal": true}, &v); code != 201 || v.Kind != "packages" || !v.Internal {
		t.Fatalf("packages: %d %+v", code, v)
	}
	e.expect(alice, "POST", "/api/v1/projects", map[string]any{"name": "bad", "kind": "maven"}, 400)
	// public wins over internal.
	if code := e.do(alice, "POST", "/api/v1/projects", map[string]any{"name": "pub", "public": true, "internal": true}, &v); code != 201 || v.Internal || !v.Public {
		t.Fatalf("public+internal: %d %+v", code, v)
	}

	// Kind filter.
	all := listKinds(e, alice, "")
	if len(all) != 3 {
		t.Fatalf("all: %v", all)
	}
	pk := listKinds(e, alice, "?kind=packages")
	if len(pk) != 1 || pk["shared"].Kind != "packages" {
		t.Fatalf("kind=packages: %v", pk)
	}
	if sv := listKinds(e, alice, "?kind=service"); len(sv) != 2 {
		t.Fatalf("kind=service: %v", sv)
	}
	e.expect(alice, "GET", "/api/v1/projects?kind=x", nil, 400)

	// service -> packages refused while docker images exist (409).
	e.addArtifact("svc", store.FormatDocker, "app", "sha256:aa", false)
	e.expect(alice, "PUT", "/api/v1/projects/svc", map[string]any{"kind": "packages"}, 409)
	if p, _ := e.d.Store.GetProjectByName(t.Context(), "svc"); p.Kind != store.KindService {
		t.Fatal("kind changed despite 409")
	}
	e.expect(alice, "PUT", "/api/v1/projects/svc", map[string]any{"kind": "nope"}, 400)
	// packages -> service always allowed, and back while there are no images.
	if code := e.do(alice, "PUT", "/api/v1/projects/shared", map[string]any{"kind": "service"}, &v); code != 200 || v.Kind != "service" {
		t.Fatalf("to service: %d %+v", code, v)
	}
	e.addArtifact("shared", store.FormatPyPI, "req", "1.0", false)
	if code := e.do(alice, "PUT", "/api/v1/projects/shared", map[string]any{"kind": "packages"}, &v); code != 200 || v.Kind != "packages" {
		t.Fatalf("to packages: %d %+v", code, v)
	}
	// Other updates keep kind and internal.
	if code := e.do(alice, "PUT", "/api/v1/projects/shared", map[string]any{"description": "x"}, &v); code != 200 || v.Kind != "packages" || !v.Internal {
		t.Fatalf("partial update: %d %+v", code, v)
	}
	// Making it public clears internal.
	if code := e.do(alice, "PUT", "/api/v1/projects/shared", map[string]any{"public": true}, &v); code != 200 || v.Internal {
		t.Fatalf("public clears internal: %d %+v", code, v)
	}
	if n := len(e.auditActions("set_project_kind")); n != 2 {
		t.Fatalf("set_project_kind audit entries: %d", n)
	}
	if n := len(e.auditActions("set_project_visibility")); n != 1 {
		t.Fatalf("set_project_visibility audit entries: %d", n)
	}
}

func TestProjectCountsAndCategory(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.expect(alice, "POST", "/api/v1/projects", map[string]any{"name": "svc"}, 201)
	e.addArtifact("svc", store.FormatDocker, "app", "sha256:aa", false)
	e.addArtifact("svc", store.FormatDocker, "app", "sha256:bb", false)
	e.addArtifact("svc", store.FormatComposer, "acme/lib", "1.0.0", false)
	e.addArtifact("svc", store.FormatPyPI, "req", "1.0", false)
	e.addArtifact("svc", store.FormatGo, "example.com/m", "v1.0.0", false)

	var v kview
	if code := e.do(alice, "GET", "/api/v1/projects/svc", nil, &v); code != 200 {
		t.Fatal(code)
	}
	c := v.Counts
	if v.ArtifactCount != 5 || c.Images != 2 || c.Packages != 3 || c.ByFormat["docker"] != 2 || c.ByFormat["composer"] != 1 ||
		c.ByFormat["pypi"] != 1 || c.ByFormat["go"] != 1 {
		t.Fatalf("counts: %+v", v)
	}
	if l := listKinds(e, alice, ""); l["svc"].Counts.Packages != 3 {
		t.Fatalf("list counts: %+v", l["svc"])
	}

	type page struct {
		Items []struct {
			Format string `json:"format"`
		} `json:"items"`
		Total int `json:"total"`
	}
	var p page
	if code := e.do(alice, "GET", "/api/v1/projects/svc/artifacts?category=packages", nil, &p); code != 200 || p.Total != 3 || len(p.Items) != 3 {
		t.Fatalf("category=packages: %d %+v", code, p)
	}
	for _, it := range p.Items {
		if it.Format == "docker" {
			t.Fatal("docker in packages category")
		}
	}
	if code := e.do(alice, "GET", "/api/v1/projects/svc/artifacts?category=images", nil, &p); code != 200 || p.Total != 2 {
		t.Fatalf("category=images: %d %+v", code, p)
	}
	if code := e.do(alice, "GET", "/api/v1/projects/svc/artifacts?category=packages&format=go", nil, &p); code != 200 || p.Total != 1 {
		t.Fatalf("category+format: %d %+v", code, p)
	}
	if code := e.do(alice, "GET", "/api/v1/projects/svc/artifacts?category=images&format=go", nil, &p); code != 200 || p.Total != 0 || len(p.Items) != 0 {
		t.Fatalf("disjoint category+format: %d %+v", code, p)
	}
	e.expect(alice, "GET", "/api/v1/projects/svc/artifacts?category=helm", nil, 400)

	if code := e.do(alice, "GET", "/api/v1/search?category=packages", nil, &p); code != 200 || p.Total != 3 {
		t.Fatalf("search category: %d %+v", code, p)
	}
	if code := e.do(alice, "GET", "/api/v1/search?category=images&q=app", nil, &p); code != 200 || p.Total != 2 {
		t.Fatalf("search images: %d %+v", code, p)
	}
	e.expect(alice, "GET", "/api/v1/search?category=x", nil, 400)
}

func TestInternalProjectAccess(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.expect(alice, "POST", "/api/v1/projects", map[string]any{"name": "shared", "kind": "packages", "internal": true}, 201)
	e.expect(alice, "POST", "/api/v1/projects", map[string]any{"name": "secret"}, 201)
	e.addArtifact("shared", store.FormatComposer, "acme/lib", "1.0.0", false)

	// bob is no member: sees and reads the internal project, not the private one.
	names := projectNames(e, bob)
	if !contains(names, "shared") || contains(names, "secret") {
		t.Fatalf("bob sees %v", names)
	}
	var v struct {
		Role string `json:"current_user_role"`
	}
	if code := e.do(bob, "GET", "/api/v1/projects/shared", nil, &v); code != 200 || v.Role != "" {
		t.Fatalf("bob get: %d %+v", code, v)
	}
	e.expect(bob, "GET", "/api/v1/projects/shared/artifacts", nil, 200)
	e.expect(bob, "GET", "/api/v1/projects/shared/members", nil, 200)
	e.expect(bob, "PUT", "/api/v1/projects/shared", map[string]any{"description": "x"}, 403)
	e.expect(bob, "DELETE", "/api/v1/projects/shared", nil, 403)
	e.expect(bob, "GET", "/api/v1/projects/secret", nil, 404)
	var sr map[string]any
	e.do(bob, "GET", "/api/v1/search?q=acme", nil, &sr)
	if sr["total"].(float64) != 1 {
		t.Fatalf("bob search: %v", sr)
	}
	arts, _ := e.d.Store.ListArtifacts(t.Context(), store.ArtifactFilter{Name: "acme/lib"})
	e.expect(bob, "GET", fmt.Sprintf("/api/v1/artifacts/%d", arts[0].ID), nil, 200)
	e.expect(bob, "DELETE", fmt.Sprintf("/api/v1/artifacts/%d", arts[0].ID), nil, 403)

	// /me lists internal projects separately from memberships.
	var me struct {
		Projects         []projectRole     `json:"projects"`
		InternalProjects []internalProject `json:"internal_projects"`
	}
	e.do(bob, "GET", "/api/v1/me", nil, &me)
	if len(me.Projects) != 0 || len(me.InternalProjects) != 1 || me.InternalProjects[0].Project != "shared" || me.InternalProjects[0].Kind != "packages" {
		t.Fatalf("bob me: %+v", me)
	}
	e.do(alice, "GET", "/api/v1/me", nil, &me)
	if len(me.InternalProjects) != 0 || len(me.Projects) != 2 {
		t.Fatalf("alice me (member of both): %+v", me)
	}

	// Anonymous: nothing.
	if names := projectNames(e, anon); len(names) != 0 {
		t.Fatalf("anon sees %v", names)
	}
	e.expect(anon, "GET", "/api/v1/projects/shared", nil, 401)
	e.expect(anon, "GET", "/api/v1/projects/shared/artifacts", nil, 401)

	// Robots: a system robot without a permission for the project does not
	// see it; one with "*" does.
	var sec secretResponse
	if code := e.do(admin, "POST", "/api/v1/robots", map[string]any{"name": "ci",
		"permissions": []map[string]any{{"project": "secret", "actions": []string{"read", "pull"}}}}, &sec); code != 201 {
		t.Fatal(code)
	}
	r := cred{sec.Name, sec.Secret}
	e.expect(r, "GET", "/api/v1/projects/shared", nil, 404)
	if names := projectNames(e, r); contains(names, "shared") {
		t.Fatalf("robot sees %v", names)
	}
	if code := e.do(admin, "POST", "/api/v1/robots", map[string]any{"name": "all",
		"permissions": []map[string]any{{"project": "*", "actions": []string{"read", "pull"}}}}, &sec); code != 201 {
		t.Fatal(code)
	}
	e.expect(cred{sec.Name, sec.Secret}, "GET", "/api/v1/projects/shared/artifacts", nil, 200)

	// Turning internal off hides it again.
	e.expect(alice, "PUT", "/api/v1/projects/shared", map[string]any{"internal": false}, 200)
	e.expect(bob, "GET", "/api/v1/projects/shared", nil, 404)
	if contains(projectNames(e, bob), "shared") {
		t.Fatal("bob still lists shared")
	}
}
