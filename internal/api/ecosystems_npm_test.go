package api

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"anchorage/internal/store"
)

func TestNpmEcosystem(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	// npm_proxy_url validation (host from npm_proxy.allowed_hosts, https only).
	for _, u := range []string{"http://registry.npmjs.org", "https://evil.example.com", "https://u:p@registry.npmjs.org", "https://registry.npmjs.org/?x"} {
		e.expect(alice, "POST", "/api/v1/projects", map[string]any{"name": "bad", "kind": "packages", "npm_proxy_url": u}, 400)
	}
	s := e.expect(alice, "POST", "/api/v1/projects", map[string]any{"name": "js", "kind": "packages", "internal": true, "npm_proxy_url": "https://registry.npmjs.org/"}, 201)
	if !strings.Contains(s, `"npm_proxy_url":"https://registry.npmjs.org"`) {
		t.Fatalf("created: %s", s)
	}
	s = e.expect(alice, "PUT", "/api/v1/projects/js", map[string]any{"npm_proxy_url": ""}, 200)
	if !strings.Contains(s, `"npm_proxy_url":""`) {
		t.Fatalf("cleared: %s", s)
	}
	p, _ := e.d.Store.GetProjectByName(ctx, "js")

	add := func(name, version string, md map[string]any, fws ...string) *store.Artifact {
		a := e.addArtifact("js", store.FormatNpm, name, version, false)
		b, _ := json.Marshal(md)
		if err := e.d.Store.SetArtifactMetadata(ctx, a.ID, b); err != nil {
			t.Fatal(err)
		}
		if err := e.d.Store.SetPackageFrameworks(ctx, a.ID, fws); err != nil {
			t.Fatal(err)
		}
		return a
	}
	add("vue", "3.4.0", map[string]any{"description": "Vue", "license": "MIT"}, "vue")
	add("vue", "3.5.0-beta.1", map[string]any{}, "vue")
	add("@acme/ui", "1.0.0", map[string]any{"peer_dependencies": map[string]string{"vue": "^3"}, "dependencies": map[string]string{"lodash": "^4"},
		"locked_dependencies": []map[string]string{{"name": "lodash", "version": "4.17.21"}}, "lock_file": "npm-shrinkwrap.json"}, "vue")
	add("lodash", "4.17.21", map[string]any{"license": "MIT"})
	_ = e.d.Store.SetNpmDistTag(ctx, p.ID, "vue", "latest", "3.4.0")
	_ = e.d.Store.SetNpmDistTag(ctx, p.ID, "vue", "beta", "3.5.0-beta.1")

	var ecos []struct {
		ID         string           `json:"id"`
		Packages   int              `json:"packages"`
		Frameworks map[string]int64 `json:"frameworks"`
	}
	e.do(bob, "GET", "/api/v1/ecosystems", nil, &ecos)
	var node *struct {
		ID         string           `json:"id"`
		Packages   int              `json:"packages"`
		Frameworks map[string]int64 `json:"frameworks"`
	}
	for i := range ecos {
		if ecos[i].ID == "node" {
			node = &ecos[i]
		}
	}
	if node == nil || node.Packages != 3 || node.Frameworks["vue"] != 2 {
		t.Fatalf("node ecosystem: %+v", ecos)
	}
	var page struct {
		Items []struct {
			Name       string   `json:"name"`
			Frameworks []string `json:"frameworks"`
			Latest     struct {
				Version string `json:"version"`
			} `json:"latest"`
		} `json:"items"`
		Total           int              `json:"total"`
		FrameworksTotal map[string]int64 `json:"frameworks_total"`
	}
	e.do(bob, "GET", "/api/v1/ecosystems/node/packages?framework=vue", nil, &page)
	if page.Total != 2 || page.Items[0].Name != "@acme/ui" || page.Items[1].Name != "vue" || page.Items[1].Latest.Version != "3.4.0" ||
		len(page.Items[1].Frameworks) != 1 || page.FrameworksTotal["vue"] != 2 {
		t.Fatalf("vue filter: %+v", page)
	}
	e.expect(bob, "GET", "/api/v1/ecosystems/node/packages?framework=react", nil, 400)
	e.expect(bob, "GET", "/api/v1/ecosystems/php/packages?framework=vue", nil, 400)

	var det struct {
		Name string `json:"name"`
		Npm  *struct {
			Version          string                       `json:"version"`
			License          string                       `json:"license"`
			PeerDependencies map[string]string            `json:"peer_dependencies"`
			Frameworks       []string                     `json:"frameworks"`
			Locked           int                          `json:"locked_dependencies"`
			DistTags         map[string]map[string]string `json:"dist_tags"`
		} `json:"npm"`
	}
	e.do(bob, "GET", "/api/v1/ecosystems/node/packages/@acme/ui", nil, &det)
	if det.Npm == nil || det.Npm.PeerDependencies["vue"] != "^3" || det.Npm.Locked != 1 {
		t.Fatalf("detail: %+v", det)
	}
	e.do(bob, "GET", "/api/v1/ecosystems/node/packages/vue", nil, &det)
	if det.Npm == nil || det.Npm.License != "MIT" || det.Npm.DistTags["js"]["beta"] != "3.5.0-beta.1" {
		t.Fatalf("vue detail: %+v", det.Npm)
	}
}
