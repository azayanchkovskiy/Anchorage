// Package upstream talks to public upstream registries for server-side
// image imports and new-version checks: an OCI distribution client
// (Docker Hub, GHCR, Quay, …), version lists of PyPI, Packagist, npm and Go
// module proxies, version ordering and an SSRF-guarded HTTP client.
package upstream

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"time"
)

// SSRF protection (same rules as the Composer / npm proxies and the
// notifier): every connection is checked after DNS resolution, so
// redirects (blob CDNs) and DNS rebinding cannot reach internal hosts.

// ErrForbiddenAddr is returned when a connection would reach a non-public
// address.
var ErrForbiddenAddr = errors.New("address of an internal network is not allowed")

var (
	nonPublic = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("100.64.0.0/10"), // CGNAT
		netip.MustParsePrefix("192.0.0.0/24"),
		netip.MustParsePrefix("198.18.0.0/15"),
		netip.MustParsePrefix("240.0.0.0/4"),
		netip.MustParsePrefix("::/96"),
		netip.MustParsePrefix("fec0::/10"),
		netip.MustParsePrefix("64:ff9b::/96"),
		netip.MustParsePrefix("64:ff9b:1::/48"),
		netip.MustParsePrefix("2002::/16"),
	}
	globalUnicast6 = netip.MustParsePrefix("2000::/3")
)

// PublicAddr reports whether ip is a public unicast address.
func PublicAddr(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	if ip.Is6() && !globalUnicast6.Contains(ip) {
		return false
	}
	for _, p := range nonPublic {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

func checkDial(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return err
	}
	if !PublicAddr(ip) {
		return fmt.Errorf("%w: %s", ErrForbiddenAddr, ip)
	}
	return nil
}

// NewClient returns an HTTP client for upstream requests: it dials public
// addresses only (unless guard is false), ignores proxy environment
// variables (the address check must apply to the real target), follows at
// most 5 redirects and only to https URLs. responseTimeout bounds the wait
// for response headers (0: 30s); bodies are bounded by the caller's context.
func NewClient(guard bool, responseTimeout time.Duration) *http.Client {
	if responseTimeout <= 0 {
		responseTimeout = 30 * time.Second
	}
	dialer := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	if guard {
		dialer.Control = checkDial
	}
	tr := &http.Transport{
		Proxy:                 nil,
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		HTTP2:                 HTTP2Health(), // PING health check: a stalled connection is closed, not reused
		MaxIdleConns:          32,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: responseTimeout,
	}
	return &http.Client{Transport: tr, CheckRedirect: CheckRedirect}
}

// CheckRedirect allows at most 5 redirects, to https URLs only.
func CheckRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 5 {
		return errors.New("too many redirects")
	}
	if req.URL.Scheme != "https" {
		return fmt.Errorf("redirect to a non-https URL refused: %s", req.URL.Redacted())
	}
	return nil
}

// NormHost lowercases a host name and drops a trailing dot and the port.
func NormHost(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	if hp, _, err := net.SplitHostPort(h); err == nil {
		h = hp
	}
	return strings.Trim(strings.TrimSuffix(h, "."), "[]")
}

// HostAllowed reports whether host is in list ("*" allows any host).
func HostAllowed(list []string, host string) bool {
	host = NormHost(host)
	if host == "" {
		return false
	}
	for _, h := range list {
		if h = NormHost(h); h == "*" || h == host {
			return true
		}
	}
	return false
}

// HostLimiter spaces requests to the same host at least Interval apart
// (a polite per-host rate limit for periodic checks).
type HostLimiter struct {
	Interval time.Duration
	mu       sync.Mutex
	next     map[string]time.Time
}

// Wait blocks until a request to host may be sent (or ctx ends).
func (l *HostLimiter) Wait(ctx context.Context, host string) error {
	if l == nil || l.Interval <= 0 {
		return ctx.Err()
	}
	host = NormHost(host)
	l.mu.Lock()
	if l.next == nil {
		l.next = map[string]time.Time{}
	}
	now := time.Now()
	at := l.next[host]
	if at.Before(now) {
		at = now
	}
	l.next[host] = at.Add(l.Interval)
	l.mu.Unlock()
	if d := time.Until(at); d > 0 {
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
	return nil
}

var (
	guardedOnce   sync.Once
	guardedClient *http.Client
)

// guardedDefault is the client used when a caller sets none: the SSRF
// guard applies (fail closed, R15), never http.DefaultClient.
func guardedDefault() *http.Client {
	guardedOnce.Do(func() { guardedClient = NewClient(true, 0) })
	return guardedClient
}
