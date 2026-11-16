package auth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"sync"
	"testing"
	"time"

	"anchorage/internal/store"
)

func basicReq(user, pass, ip string) *http.Request {
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = ip + ":1234"
	r.SetBasicAuth(user, pass)
	return r
}

// fewFailures shortens the limiter thresholds (bcrypt under -race is slow).
// The base backoff is 10s. Tests that depend on lock durations also freeze
// the limiter clock (fakeClock), so slow bcrypt checks under load cannot
// let a lock expire. The auth tests do not run in parallel, so swapping the
// package vars is safe.
func fewFailures(t *testing.T, free, perIP int) {
	oldFree, oldIP, oldBase := LoginFreeFailures, LoginIPMaxFailures, LoginBackoffBase
	LoginFreeFailures, LoginIPMaxFailures, LoginBackoffBase = free, perIP, 10*time.Second
	t.Cleanup(func() { LoginFreeFailures, LoginIPMaxFailures, LoginBackoffBase = oldFree, oldIP, oldBase })
}

func wantLock(t *testing.T, err error) *LockoutError {
	t.Helper()
	var le *LockoutError
	if !errors.As(err, &le) || !errors.Is(err, ErrTooManyAttempts) {
		t.Fatalf("expected lockout, got %v", err)
	}
	return le
}

// fakeClock freezes the limiter (and auth cache) clock of s; the returned
// func advances it.
func fakeClock(s *Service) (advance func(time.Duration)) {
	var mu sync.Mutex
	now := time.Date(2026, 10, 22, 12, 0, 0, 0, time.UTC)
	s.lim.now = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	return func(d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() }
}

// unlockAll expires every (user, IP) lock.
func unlockAll(s *Service) {
	s.lim.mu.Lock()
	for _, f := range s.lim.users {
		f.lockedUntil = s.lim.clock().Add(-time.Second)
	}
	s.lim.mu.Unlock()
}

func TestAttackerIPLockedVictimElsewhereFine(t *testing.T) {
	fewFailures(t, 2, 1000)
	s, _, _ := setup(t)
	advance := fakeClock(s)
	for i := 0; i < LoginFreeFailures; i++ {
		if _, err := s.Authenticate(basicReq("dev", "wrong", "10.0.0.1")); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("free attempt %d: %v", i, err)
		}
	}
	// the next failure starts the backoff
	le := wantLock(t, func() error { _, err := s.Authenticate(basicReq("dev", "wrong", "10.0.0.1")); return err }())
	if le.RetryAfter != LoginBackoffBase {
		t.Fatalf("first backoff = %v", le.RetryAfter)
	}
	// attacker's IP is throttled, even with the right password
	wantLock(t, func() error { _, err := s.Authenticate(basicReq("dev", "secret123", "10.0.0.1")); return err }())
	// the victim on another IP logs in fine: the name is never locked globally
	if _, err := s.Authenticate(basicReq("dev", "secret123", "10.0.0.2")); err != nil {
		t.Fatalf("victim from other ip: %v", err)
	}
	// another user on the attacker's IP is unaffected
	if _, err := s.Authenticate(basicReq("guest", "secret123", "10.0.0.1")); err != nil {
		t.Fatalf("other user: %v", err)
	}
	// middleware answers 429 with the remaining delay
	rec := httptest.NewRecorder()
	s.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("handler reached") })).
		ServeHTTP(rec, basicReq("dev", "secret123", "10.0.0.1"))
	if ra, _ := strconv.Atoi(rec.Header().Get("Retry-After")); rec.Code != http.StatusTooManyRequests || ra < 1 || ra > 10 {
		t.Fatalf("middleware: %d %v", rec.Code, rec.Header())
	}
	// backoff doubles on every further failure and is capped
	unlockAll(s)
	le = wantLock(t, func() error { _, err := s.Authenticate(basicReq("dev", "wrong", "10.0.0.1")); return err }())
	if le.RetryAfter != 2*LoginBackoffBase {
		t.Fatalf("second backoff = %v", le.RetryAfter)
	}
	s.lim.mu.Lock()
	s.lim.users[userKey("dev", "10.0.0.1")].count = 100
	s.lim.mu.Unlock()
	unlockAll(s)
	le = wantLock(t, func() error { _, err := s.Authenticate(basicReq("dev", "wrong", "10.0.0.1")); return err }())
	if le.RetryAfter != LoginBackoffMax {
		t.Fatalf("capped backoff = %v", le.RetryAfter)
	}
	// the lock holds until the delay has fully passed...
	advance(LoginBackoffMax - time.Nanosecond)
	wantLock(t, func() error { _, err := s.Authenticate(basicReq("dev", "secret123", "10.0.0.1")); return err }())
	// ...then the right password works and clears the counter
	advance(time.Nanosecond)
	if _, err := s.Authenticate(basicReq("dev", "secret123", "10.0.0.1")); err != nil {
		t.Fatalf("after backoff: %v", err)
	}
	s.lim.mu.Lock()
	_, left := s.lim.users[userKey("dev", "10.0.0.1")]
	s.lim.mu.Unlock()
	if left {
		t.Fatal("success did not clear the backoff")
	}
}

func TestCachedCredentialNotBlocked(t *testing.T) {
	fewFailures(t, 1, 1000)
	s, _, _ := setup(t)
	fakeClock(s)
	// the victim is logged in (cached) behind a shared IP
	if _, err := s.Authenticate(basicReq("dev", "secret123", "10.0.0.1")); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		_, _ = s.Authenticate(basicReq("dev", "wrong", "10.0.0.1"))
	}
	wantLock(t, func() error { _, err := s.Authenticate(basicReq("dev", "wrong", "10.0.0.1")); return err }())
	if _, err := s.Authenticate(basicReq("dev", "secret123", "10.0.0.1")); err != nil {
		t.Fatalf("cached credential blocked: %v", err)
	}
	// the cache is per client IP: a throttled client elsewhere gets no oracle
	fewFailures(t, 0, 1000)
	_, _ = s.Authenticate(basicReq("dev", "wrong", "10.0.0.9"))
	wantLock(t, func() error { _, err := s.Authenticate(basicReq("dev", "secret123", "10.0.0.9")); return err }())
}

func TestRobotNeverLockedByName(t *testing.T) {
	fewFailures(t, 1, 1000)
	s, priv, _ := setup(t)
	fakeClock(s)
	secret, hash := NewRobotSecret()
	rb := &store.Robot{Name: "robot$priv+ci", ProjectID: &priv.ID, SecretHash: hash,
		Permissions: []store.RobotPermission{{Project: "priv", ProjectID: priv.ID, Actions: []string{"pull"}}}}
	if err := s.Store.CreateRobot(context.Background(), rb); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		if _, err := s.Authenticate(basicReq(rb.Name, "wrong", "10.0.0.1")); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	// CI on the same IP with the right secret is not locked out
	if _, err := s.Authenticate(basicReq(rb.Name, secret, "10.0.0.1")); err != nil {
		t.Fatalf("robot locked by name: %v", err)
	}
}

func TestPerIPLimit(t *testing.T) {
	fewFailures(t, 1000, 3)
	s, priv, _ := setup(t)
	fakeClock(s)
	secret, hash := NewRobotSecret()
	rb := &store.Robot{Name: "robot$priv+ci", ProjectID: &priv.ID, SecretHash: hash,
		Permissions: []store.RobotPermission{{Project: "priv", ProjectID: priv.ID, Actions: []string{"pull"}}}}
	if err := s.Store.CreateRobot(context.Background(), rb); err != nil {
		t.Fatal(err)
	}
	// password spraying across usernames from one IP
	for i, name := range []string{"dev", "guest"} {
		if _, err := s.Authenticate(basicReq(name, "wrong", "10.0.0.1")); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	le := wantLock(t, func() error { _, err := s.Authenticate(basicReq("lg", "wrong", "10.0.0.1")); return err }())
	if le.RetryAfter != LoginIPWindow {
		t.Fatalf("ip block = %v", le.RetryAfter)
	}
	// every user on that IP is throttled now
	wantLock(t, func() error { _, err := s.Authenticate(basicReq("root", "secret123", "10.0.0.1")); return err }())
	// robots are still verified: right secret passes, wrong one gets 429
	if _, err := s.Authenticate(basicReq(rb.Name, secret, "10.0.0.1")); err != nil {
		t.Fatalf("robot with right secret: %v", err)
	}
	wantLock(t, func() error { _, err := s.Authenticate(basicReq(rb.Name, "wrong", "10.0.0.1")); return err }())
	// other IPs are unaffected
	if _, err := s.Authenticate(basicReq("root", "secret123", "10.0.0.2")); err != nil {
		t.Fatalf("other ip: %v", err)
	}
	// a known-good login does not reset the per-IP counter
	fewFailures(t, 1000, 2)
	_, _ = s.Authenticate(basicReq("dev", "wrong", "10.0.0.3"))
	if _, err := s.Authenticate(basicReq("guest", "secret123", "10.0.0.3")); err != nil {
		t.Fatal(err)
	}
	wantLock(t, func() error { _, err := s.Authenticate(basicReq("lg", "wrong", "10.0.0.3")); return err }())
}

func TestClientIP(t *testing.T) {
	s := &Service{TrustedProxies: []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16"), netip.MustParsePrefix("fd00::/8")}}
	req := func(remote string, hdr ...string) *http.Request {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = remote
		for i := 0; i+1 < len(hdr); i += 2 {
			r.Header.Add(hdr[i], hdr[i+1])
		}
		return r
	}
	cases := []struct {
		name string
		r    *http.Request
		want string
	}{
		{"no proxy", req("203.0.113.5:1000"), "203.0.113.5"},
		{"untrusted peer, XFF ignored", req("203.0.113.5:1000", "X-Forwarded-For", "1.2.3.4"), "203.0.113.5"},
		{"untrusted peer, X-Real-IP ignored", req("203.0.113.5:1000", "X-Real-IP", "1.2.3.4"), "203.0.113.5"},
		{"trusted peer, single hop", req("10.1.2.3:1000", "X-Forwarded-For", "198.51.100.7"), "198.51.100.7"},
		{"trusted peer, spoofed left hops skipped", req("10.1.2.3:1000", "X-Forwarded-For", "6.6.6.6, 198.51.100.7"), "198.51.100.7"},
		{"trusted chain of proxies", req("10.1.2.3:1000", "X-Forwarded-For", "6.6.6.6, 198.51.100.7, 10.1.9.9"), "198.51.100.7"},
		{"multiple XFF headers", req("10.1.2.3:1000", "X-Forwarded-For", "6.6.6.6", "X-Forwarded-For", "198.51.100.7"), "198.51.100.7"},
		{"all hops trusted", req("10.1.2.3:1000", "X-Forwarded-For", "10.1.0.1, 10.1.0.2"), "10.1.0.1"},
		{"malformed hop", req("10.1.2.3:1000", "X-Forwarded-For", "junk, 10.1.0.2"), "10.1.0.2"},
		{"X-Real-IP from trusted", req("10.1.2.3:1000", "X-Real-IP", "198.51.100.8"), "198.51.100.8"},
		{"XFF wins over X-Real-IP", req("10.1.2.3:1000", "X-Forwarded-For", "198.51.100.7", "X-Real-IP", "6.6.6.6"), "198.51.100.7"},
		{"trusted, no headers", req("10.1.2.3:1000"), "10.1.2.3"},
		{"ipv6 trusted", req("[fd00::1]:1000", "X-Forwarded-For", "2001:db8::5"), "2001:db8::5"},
		{"ipv4-mapped peer", req("[::ffff:10.1.2.3]:1000", "X-Forwarded-For", "198.51.100.7"), "198.51.100.7"},
	}
	for _, c := range cases {
		if got := s.ClientIP(c.r); got != c.want {
			t.Errorf("%s: got %s, want %s", c.name, got, c.want)
		}
	}
	// no trusted proxies configured: headers never matter
	if got := (&Service{}).ClientIP(req("10.1.2.3:1000", "X-Forwarded-For", "1.2.3.4")); got != "10.1.2.3" {
		t.Errorf("default: %s", got)
	}
}

func TestLockoutUsesForwardedClient(t *testing.T) {
	fewFailures(t, 0, 1000)
	s, _, _ := setup(t)
	fakeClock(s)
	s.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
	viaProxy := func(pass, client string) *http.Request {
		r := basicReq("dev", pass, "127.0.0.1")
		r.Header.Set("X-Forwarded-For", client)
		return r
	}
	wantLock(t, func() error { _, err := s.Authenticate(viaProxy("wrong", "198.51.100.1")); return err }())
	// another client behind the same proxy is not affected
	if _, err := s.Authenticate(viaProxy("secret123", "198.51.100.2")); err != nil {
		t.Fatalf("other client behind proxy: %v", err)
	}
	wantLock(t, func() error { _, err := s.Authenticate(viaProxy("secret123", "198.51.100.1")); return err }())
}

func TestUnknownUserTakesBcryptTime(t *testing.T) {
	s, _, _ := setup(t)
	ctx := context.Background()
	dummyCompare("warm-up") // exclude the one-time dummy hash generation
	t0 := time.Now()
	if _, err := s.Login(ctx, "dev", "wrong"); err == nil {
		t.Fatal("wrong password accepted")
	}
	known := time.Since(t0)
	t0 = time.Now()
	if _, err := s.Login(ctx, "nobody", "wrong"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatal(err)
	}
	unknown := time.Since(t0)
	if unknown < known/10 {
		t.Fatalf("unknown user answered much faster (%v vs %v)", unknown, known)
	}
}

func TestCachedRobotRecheckedForExpiry(t *testing.T) {
	s, priv, _ := setup(t)
	ctx := context.Background()
	secret, hash := NewRobotSecret()
	exp := time.Now().Add(300 * time.Millisecond)
	rb := &store.Robot{Name: "robot$priv+short", ProjectID: &priv.ID, SecretHash: hash, ExpiresAt: &exp,
		Permissions: []store.RobotPermission{{Project: "priv", ProjectID: priv.ID, Actions: []string{"pull"}}}}
	if err := s.Store.CreateRobot(ctx, rb); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Authenticate(basicReq(rb.Name, secret, "10.0.0.1")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Until(exp) + 50*time.Millisecond)
	if _, err := s.Authenticate(basicReq(rb.Name, secret, "10.0.0.1")); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("expired robot served from cache: %v", err)
	}
}

func TestRobotNeverManages(t *testing.T) {
	s, priv, _ := setup(t)
	rb := &store.Robot{Name: "robot$priv+m", ProjectID: &priv.ID,
		Permissions: []store.RobotPermission{{Project: "priv", ProjectID: priv.ID, Actions: []string{"pull", "manage"}}}}
	p := &Principal{Kind: KindRobot, Name: rb.Name, Robot: rb}
	if s.Can(context.Background(), p, priv, ActionManage) {
		t.Fatal("robot granted manage")
	}
	if !s.Can(context.Background(), p, priv, ActionPull) {
		t.Fatal("robot denied pull")
	}
	sys := &store.Robot{Name: "robot$all", Permissions: []store.RobotPermission{{Project: "*", Actions: []string{"manage"}}}}
	if s.Can(context.Background(), &Principal{Kind: KindRobot, Robot: sys}, priv, ActionManage) {
		t.Fatal("wildcard robot granted manage")
	}
}
