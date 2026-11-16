package config

// DefaultNpmProxyHosts is the default npm_proxy.allowed_hosts.
var DefaultNpmProxyHosts = []string{"registry.npmjs.org", "registry.yarnpkg.com", "registry.npmmirror.com"}

// NpmProxyHostAllowed reports whether host may be used as an npm proxy
// upstream (npm_proxy.allowed_hosts).
func (c *Config) NpmProxyHostAllowed(host string) bool {
	host = normHost(host)
	if host == "" {
		return false
	}
	for _, h := range c.NpmProxyHosts() {
		if h == "*" || h == host {
			return true
		}
	}
	return false
}

// NpmProxyHosts returns the normalized npm allow list (never empty).
func (c *Config) NpmProxyHosts() []string {
	var out []string
	for _, h := range c.NpmProxy.AllowedHosts {
		if h = normHost(h); h != "" {
			out = append(out, h)
		}
	}
	if len(out) == 0 {
		out = append(out, DefaultNpmProxyHosts...)
	}
	return out
}
