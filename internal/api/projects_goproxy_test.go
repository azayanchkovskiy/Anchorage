package api

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"anchorage/internal/config"
)

func TestGoProxyURL(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	var info map[string]any
	e.do(anon, "GET", "/api/v1/systeminfo", nil, &info)
	if fmt.Sprint(info["go_proxy_allowed_hosts"]) != "[proxy.golang.org]" {
		t.Fatalf("systeminfo go_proxy_allowed_hosts: %v", info["go_proxy_allowed_hosts"])
	}
	// Off by default.
	s := e.expect(alice, "POST", "/api/v1/projects", map[string]any{"name": "gomods", "kind": "packages"}, 201)
	if !strings.Contains(s, `"go_proxy_url":""`) {
		t.Fatalf("created: %s", s)
	}
	// Validation: https only, host from go_proxy.allowed_hosts.
	for _, u := range []string{"http://proxy.golang.org", "https://goproxy.io", "https://u:p@proxy.golang.org",
		"https://proxy.golang.org/?x", "proxy.golang.org", "https://127.0.0.1"} {
		e.expect(alice, "PUT", "/api/v1/projects/gomods", map[string]any{"go_proxy_url": u}, 400)
		e.expect(alice, "POST", "/api/v1/projects", map[string]any{"name": "bad", "kind": "packages", "go_proxy_url": u}, 400)
	}
	s = e.expect(alice, "PUT", "/api/v1/projects/gomods", map[string]any{"go_proxy_url": "https://proxy.golang.org/"}, 200)
	if !strings.Contains(s, `"go_proxy_url":"https://proxy.golang.org"`) {
		t.Fatalf("enabled: %s", s)
	}
	p, _ := e.d.Store.GetProjectByName(ctx, "gomods")
	if p.GoProxyURL != "https://proxy.golang.org" {
		t.Fatalf("stored: %q", p.GoProxyURL)
	}
	s = e.expect(alice, "PUT", "/api/v1/projects/gomods", map[string]any{"go_proxy_url": ""}, 200)
	if !strings.Contains(s, `"go_proxy_url":""`) {
		t.Fatalf("cleared: %s", s)
	}
	n := 0
	entries, _ := e.d.Store.ListAudit(ctx, &p.ID, 1000)
	for _, a := range entries {
		if a.Action == "set_go_proxy" {
			n++
		}
	}
	if n != 2 {
		t.Fatalf("set_go_proxy audited %d times", n)
	}

	// A host added to go_proxy.allowed_hosts is accepted.
	e2 := newEnvWith(t, func(c *config.Config) { c.GoProxy.AllowedHosts = []string{"goproxy.corp.example"} })
	e2.expect(alice, "POST", "/api/v1/projects", map[string]any{"name": "gomirror", "kind": "packages", "go_proxy_url": "https://goproxy.corp.example/go"}, 201)
	e2.expect(alice, "POST", "/api/v1/projects", map[string]any{"name": "gomirror2", "kind": "packages", "go_proxy_url": "https://proxy.golang.org"}, 400)
}
