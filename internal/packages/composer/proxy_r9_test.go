package composer

import (
	"net/url"
	"strings"
	"testing"

	"anchorage/internal/packages/pkgutil/pkgtest"
)

// R9-4: 502/504 responses of the proxy do not reveal the upstream URL or
// the network error; those go to the server log only.
func TestR9ProxyErrorsHideUpstream(t *testing.T) {
	e := newProxyEnv(t)
	// Cache the metadata of acme/lib, then make the upstream unreachable
	// (connection refused).
	e.Expect(e.Do("GET", "/repository/composer/proj/p2/acme/lib.json", pkgtest.Guest, nil), 200, "warm cache")
	u, _ := url.Parse(e.up.srv.URL)
	e.up.srv.Close()

	for _, c := range []struct{ path, what string }{
		{"/repository/composer/proj/proxy-dist/acme/lib/2.0.0.zip", "dist download failed"},
		{"/repository/composer/proj/proxy-dist/acme/other/1.0.0.zip", "metadata unavailable"},
		{"/repository/composer/proj/p2/acme/other.json", "p2 unavailable"},
	} {
		r := e.Do("GET", c.path, pkgtest.Guest, nil)
		if r.StatusCode != 502 && r.StatusCode != 504 {
			t.Fatalf("%s: status %d, body %s", c.what, r.StatusCode, r.Body)
		}
		body := string(r.Body)
		for _, leak := range []string{u.Host, u.Hostname(), "dial", "connection refused", "http://", "Get "} {
			if strings.Contains(body, leak) {
				t.Errorf("%s: response leaks %q: %s", c.what, leak, body)
			}
		}
		if !strings.Contains(body, "upstream") {
			t.Errorf("%s: no generic message: %s", c.what, body)
		}
	}
}
