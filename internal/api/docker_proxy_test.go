package api

import "testing"

func TestDockerProxyRegistrySetting(t *testing.T) {
	e := newEnv(t)
	e.expect(alice, "POST", "/api/v1/projects", map[string]any{"name": "svc"}, 201)
	var got map[string]any
	e.do(alice, "GET", "/api/v1/projects/svc", nil, &got)
	if got["docker_proxy_registry"] != "" {
		t.Fatalf("off by default: %v", got["docker_proxy_registry"])
	}
	e.do(alice, "PUT", "/api/v1/projects/svc", map[string]any{"docker_proxy_registry": "registry-1.docker.io"}, &got)
	if got["docker_proxy_registry"] != "docker.io" {
		t.Fatalf("docker hub: %v", got["docker_proxy_registry"])
	}
	e.do(alice, "PUT", "/api/v1/projects/svc", map[string]any{"docker_proxy_registry": "ghcr.io"}, &got)
	if got["docker_proxy_registry"] != "ghcr.io" {
		t.Fatalf("ghcr: %v", got["docker_proxy_registry"])
	}
	for _, bad := range []string{"evil.example.com", "localhost", "docker.io/library", "10.0.0.1"} {
		e.expect(alice, "PUT", "/api/v1/projects/svc", map[string]any{"docker_proxy_registry": bad}, 400)
	}
	e.do(alice, "PUT", "/api/v1/projects/svc", map[string]any{"docker_proxy_registry": ""}, &got)
	if got["docker_proxy_registry"] != "" {
		t.Fatalf("off: %v", got["docker_proxy_registry"])
	}
	e.expect(alice, "POST", "/api/v1/projects", map[string]any{"name": "libs", "kind": "packages"}, 201)
	e.expect(alice, "PUT", "/api/v1/projects/libs", map[string]any{"docker_proxy_registry": "docker.io"}, 400)
}
