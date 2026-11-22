package ipban

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

func mustPrefix(t *testing.T, s string) netip.Prefix {
	t.Helper()
	p, err := netip.ParsePrefix(s)
	if err != nil {
		t.Fatalf("parse %q: %v", s, err)
	}
	return p
}

// newTestBanner builds a Banner with a controllable clock and a fixed client
// IP; the returned pointer advances the clock.
func newTestBanner(t *testing.T, o Options, ip string) (*Banner, *time.Time) {
	t.Helper()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	cur := &now
	o.now = func() time.Time { return *cur }
	if o.ClientIP == nil {
		o.ClientIP = func(*http.Request) string { return ip }
	}
	b := New(context.Background(), o)
	if b == nil {
		t.Fatal("New returned nil")
	}
	return b, cur
}

func fire(b *Banner, n int) (banned int) {
	h := b.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
	for i := 0; i < n; i++ {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v2/x/manifests/latest", nil))
		if rec.Code == http.StatusTooManyRequests {
			banned++
		}
	}
	return banned
}

func TestBanTripsAfterFlood(t *testing.T) {
	b, _ := newTestBanner(t, Options{
		Duration: 10 * time.Minute,
		Rules:    []Rule{{Window: time.Minute, Max: 3}},
	}, "1.2.3.4")
	// 3 requests are within budget; the 4th trips the ban, and everything
	// after it is refused while the ban holds.
	refused := fire(b, 10)
	if refused != 7 {
		t.Fatalf("refused = %d, want 7 (requests 4..10)", refused)
	}
	if !b.Banned("1.2.3.4") {
		t.Fatal("ip should be banned")
	}
	if b.Bans() != 1 {
		t.Fatalf("Bans() = %d, want 1", b.Bans())
	}
}

func TestBanRefusalResponse(t *testing.T) {
	b, _ := newTestBanner(t, Options{
		Duration: 5 * time.Minute,
		Rules:    []Rule{{Window: time.Minute, Max: 1}},
	}, "9.9.9.9")
	nextCalls := 0
	h := b.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { nextCalls++ }))
	// max=1 means the 2nd request already exceeds the budget: request 0
	// passes, requests 1 and 2 are refused.
	for i := 0; i < 3; i++ {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v2/", nil))
		if i >= 1 && rec.Code != http.StatusTooManyRequests {
			t.Fatalf("request %d: code %d, want 429", i, rec.Code)
		}
		if rec.Code == http.StatusTooManyRequests {
			if rec.Header().Get("Retry-After") == "" {
				t.Error("missing Retry-After")
			}
			if rec.Header().Get("Connection") != "close" {
				t.Error("missing Connection: close")
			}
		}
	}
	if nextCalls != 1 {
		t.Fatalf("next called %d times, want 1 (before the ban)", nextCalls)
	}
}

func TestWhitelistNeverBanned(t *testing.T) {
	b, _ := newTestBanner(t, Options{
		Duration:  10 * time.Minute,
		Rules:     []Rule{{Window: time.Minute, Max: 2}},
		Whitelist: []netip.Prefix{mustPrefix(t, "1.2.3.0/24")},
	}, "1.2.3.4")
	if refused := fire(b, 50); refused != 0 {
		t.Fatalf("whitelisted IP refused %d times, want 0", refused)
	}
	if b.Banned("1.2.3.4") {
		t.Fatal("whitelisted IP must not be banned")
	}
}

func TestBanExpires(t *testing.T) {
	b, cur := newTestBanner(t, Options{
		Duration: 3 * time.Minute,
		Rules:    []Rule{{Window: time.Minute, Max: 2}},
	}, "5.5.5.5")
	if refused := fire(b, 5); refused == 0 {
		t.Fatal("expected a ban")
	}
	if !b.Banned("5.5.5.5") {
		t.Fatal("should be banned")
	}
	*cur = cur.Add(4 * time.Minute) // past the ban
	if b.Banned("5.5.5.5") {
		t.Fatal("ban should have expired")
	}
	if refused := fire(b, 2); refused != 0 {
		t.Fatalf("after expiry refused %d, want 0", refused)
	}
}

func TestWindowSlides(t *testing.T) {
	b, cur := newTestBanner(t, Options{
		Duration: 10 * time.Minute,
		Rules:    []Rule{{Window: time.Minute, Max: 3}},
	}, "7.7.7.7")
	if refused := fire(b, 3); refused != 0 {
		t.Fatalf("first burst refused %d, want 0", refused)
	}
	*cur = cur.Add(2 * time.Minute) // old requests fall out of the window
	if refused := fire(b, 3); refused != 0 {
		t.Fatalf("second burst refused %d, want 0 (window slid)", refused)
	}
	if b.Banned("7.7.7.7") {
		t.Fatal("should not be banned after the window slid")
	}
}

func TestHealthzNotCounted(t *testing.T) {
	b, _ := newTestBanner(t, Options{
		Duration: 10 * time.Minute,
		Rules:    []Rule{{Window: time.Minute, Max: 2}},
	}, "8.8.8.8")
	h := b.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
	for i := 0; i < 100; i++ {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
		if rec.Code != 200 {
			t.Fatalf("/healthz got %d", rec.Code)
		}
	}
	if b.Banned("8.8.8.8") {
		t.Fatal("/healthz must not trip a ban")
	}
}

func TestNewNilWithoutRules(t *testing.T) {
	if New(context.Background(), Options{ClientIP: func(*http.Request) string { return "1.1.1.1" }}) != nil {
		t.Fatal("New with no rules should return nil")
	}
	if New(context.Background(), Options{Rules: []Rule{{Window: time.Minute, Max: 5}}}) != nil {
		t.Fatal("New without ClientIP should return nil")
	}
}

func TestMultipleRules(t *testing.T) {
	// A long-window rule catches a slow flood the short-window rule misses.
	b, cur := newTestBanner(t, Options{
		Duration: 10 * time.Minute,
		Rules: []Rule{
			{Window: time.Minute, Max: 100},
			{Window: 10 * time.Minute, Max: 5},
		},
	}, "4.3.2.1")
	// 2 requests per minute: never trips the 1-minute rule, but the
	// 10-minute rule (max 5) trips on the 6th.
	banned := false
	for i := 0; i < 8; i++ {
		if fire(b, 1) > 0 {
			banned = true
		}
		*cur = cur.Add(time.Minute)
	}
	if !banned {
		t.Fatal("the 10-minute rule should have tripped")
	}
}
