package config

// DefaultGoProxyHosts is the default go_proxy.allowed_hosts.
var DefaultGoProxyHosts = []string{"proxy.golang.org"}

// GoProxyHostAllowed reports whether host may be used as a Go module proxy
// upstream (go_proxy.allowed_hosts).
func (c *Config) GoProxyHostAllowed(host string) bool {
	host = normHost(host)
	if host == "" {
		return false
	}
	for _, h := range c.GoProxyHosts() {
		if h == "*" || h == host {
			return true
		}
	}
	return false
}

// GoProxyHosts returns the normalized Go module proxy allow list (never empty).
func (c *Config) GoProxyHosts() []string {
	var out []string
	for _, h := range c.GoProxy.AllowedHosts {
		if h = normHost(h); h != "" {
			out = append(out, h)
		}
	}
	if len(out) == 0 {
		out = append(out, DefaultGoProxyHosts...)
	}
	return out
}
