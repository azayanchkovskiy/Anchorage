package api

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"anchorage/internal/config"
	"anchorage/internal/packages/npm"
)

// normalizeNpmProxyURL validates an npm upstream registry URL; "" disables
// the proxy. Only https is accepted and the host must be in
// npm_proxy.allowed_hosts. A path is allowed (registries served under a
// prefix, e.g. https://mirror.example/npm/).
func (m *Module) normalizeNpmProxyURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	bad := invalidInput("npm_proxy_url must be an absolute https URL without credentials, query or fragment (max 512 chars)")
	if len(raw) > maxProxyURL || strings.ContainsAny(raw, "?#") {
		return "", bad
	}
	u, err := url.Parse(raw)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Host == "" || u.Hostname() == "" ||
		u.User != nil || u.Opaque != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", bad
	}
	cfg := m.d.Config
	if cfg == nil {
		cfg = &config.Config{}
	}
	if !cfg.NpmProxyHostAllowed(u.Hostname()) {
		return "", invalidInput(fmt.Sprintf("npm_proxy_url: host %q is not allowed; allowed hosts: %s (npm_proxy.allowed_hosts)",
			u.Hostname(), strings.Join(cfg.NpmProxyHosts(), ", ")))
	}
	return strings.TrimRight(raw, "/"), nil
}

// purgeNpmProxyCache drops the persisted npm proxy packuments of a project
// (logged only on failure: the cache is an optimisation).
func (m *Module) purgeNpmProxyCache(r *http.Request, project string) {
	if m.d.Blobs == nil {
		return
	}
	if err := npm.PurgeProjectCache(r.Context(), m.d, project); err != nil && m.d.Log != nil {
		m.d.Log.Warn("api: purge npm proxy cache", "project", project, "err", err)
	}
}
