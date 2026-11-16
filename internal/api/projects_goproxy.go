package api

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"anchorage/internal/config"
	"anchorage/internal/packages/goproxy"
)

// normalizeGoProxyURL validates the upstream Go module proxy URL of a
// project; "" disables the proxy. Only https is accepted and the host must
// be in go_proxy.allowed_hosts. A path is allowed (proxies served under a
// prefix, e.g. https://goproxy.corp.example/go).
func (m *Module) normalizeGoProxyURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	bad := invalidInput("go_proxy_url must be an absolute https URL without credentials, query or fragment (max 512 chars)")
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
	if !cfg.GoProxyHostAllowed(u.Hostname()) {
		return "", invalidInput(fmt.Sprintf("go_proxy_url: host %q is not allowed; allowed hosts: %s (go_proxy.allowed_hosts)",
			u.Hostname(), strings.Join(cfg.GoProxyHosts(), ", ")))
	}
	return strings.TrimRight(raw, "/"), nil
}

// purgeGoProxyCache drops the persisted Go proxy metadata (.mod / .info /
// list) of a project (logged only on failure: the cache is an optimisation).
func (m *Module) purgeGoProxyCache(r *http.Request, project string) {
	if m.d.Blobs == nil {
		return
	}
	if err := goproxy.PurgeProjectCache(r.Context(), m.d, project); err != nil && m.d.Log != nil {
		m.d.Log.Warn("api: purge go proxy cache", "project", project, "err", err)
	}
}
