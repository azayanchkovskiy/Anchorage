package server_test

import (
	"testing"
	"time"

	"anchorage/internal/auth"
	"anchorage/internal/config"
)

// R2-2: behind a trusted proxy the login limiter keys on the forwarded client
// IP, so an attacker locks only itself; robots are never locked by name.
func TestR2LoginLimiterBehindProxy(t *testing.T) {
	oldFree, oldBase := auth.LoginFreeFailures, auth.LoginBackoffBase
	auth.LoginFreeFailures, auth.LoginBackoffBase = 1, 10*time.Second
	t.Cleanup(func() { auth.LoginFreeFailures, auth.LoginBackoffBase = oldFree, oldBase })

	e := newR2(t, func(c *config.Config) { c.Server.TrustedProxies = []string{"127.0.0.0/8", "::1"} })
	e.expect(e.json("POST", "/api/v1/projects", r2adm, map[string]any{"name": "team"}), 201, "project")
	var rb struct{ Name, Secret string }
	e.expect(e.json("POST", "/api/v1/projects/team/robots", r2adm, map[string]any{"name": "ci", "permissions": []any{
		map[string]any{"project": "team", "actions": []string{"pull"}}}}), 201, "robot").JSON(t, &rb)

	const attacker, victim = "198.51.100.1", "198.51.100.2"
	e.expect(e.do("GET", "/api/v1/projects", "admin:wrong", nil, "X-Forwarded-For", attacker), 401, "free failure")
	r := e.expect(e.do("GET", "/api/v1/projects", "admin:wrong", nil, "X-Forwarded-For", attacker), 429, "backoff starts")
	if r.Header.Get("Retry-After") == "" {
		t.Fatal("no Retry-After")
	}
	e.expect(e.do("GET", "/api/v1/projects", r2adm, nil, "X-Forwarded-For", attacker), 429, "attacker locked")
	e.expect(e.do("GET", "/api/v1/projects", r2adm, nil, "X-Forwarded-For", victim), 200, "victim from other IP")
	// a spoofed left hop does not change the key: the proxy appends the real peer
	e.expect(e.do("GET", "/api/v1/projects", r2adm, nil, "X-Forwarded-For", "203.0.113.9, "+attacker), 429, "spoofed XFF")

	for i := 0; i < 10; i++ {
		e.expect(e.do("GET", "/v2/", rb.Name+":wrong", nil, "X-Forwarded-For", attacker), 401, "robot wrong secret")
	}
	e.expect(e.do("GET", "/v2/", rb.Name+":"+rb.Secret, nil, "X-Forwarded-For", attacker), 200, "robot never locked by name")
}

// Without trusted_proxies, X-Forwarded-For is ignored and cannot be rotated
// to escape the limiter.
func TestR2LoginLimiterIgnoresUntrustedXFF(t *testing.T) {
	oldFree, oldBase := auth.LoginFreeFailures, auth.LoginBackoffBase
	auth.LoginFreeFailures, auth.LoginBackoffBase = 0, 10*time.Second
	t.Cleanup(func() { auth.LoginFreeFailures, auth.LoginBackoffBase = oldFree, oldBase })

	e := newR2(t, nil)
	e.expect(e.do("GET", "/api/v1/projects", "admin:wrong", nil, "X-Forwarded-For", "198.51.100.1"), 429, "locked")
	e.expect(e.do("GET", "/api/v1/projects", "admin:wrong", nil, "X-Forwarded-For", "198.51.100.2"), 429, "rotated XFF")
}
