package auth

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

// R15: guessing one user's password from many client IPs (botnet) locks
// that user name for unknown IPs after LoginUserMaxFailures failures; the
// IPs the user signed in from before keep working, robots are exempt.
func TestR15LoginLimiterPerUsernameAcrossIPs(t *testing.T) {
	fewFailures(t, 1000, 1000)
	oldMax, oldLock := LoginUserMaxFailures, LoginUserLockout
	LoginUserMaxFailures, LoginUserLockout = 5, time.Minute
	t.Cleanup(func() { LoginUserMaxFailures, LoginUserLockout = oldMax, oldLock })
	s, _, _ := setup(t)
	advance := fakeClock(s)

	// the owner signed in from the office before the attack
	if _, err := s.Authenticate(basicReq("dev", "secret123", "192.0.2.10")); err != nil {
		t.Fatal(err)
	}
	s.InvalidateCache()
	var err error
	for i := 0; i < LoginUserMaxFailures; i++ {
		_, err = s.Authenticate(basicReq("dev", "wrong", fmt.Sprintf("198.51.100.%d", i+1)))
	}
	// the failure that reaches the limit already answers 429
	wantLock(t, err)
	// a fresh attacker IP is refused before the password is checked, even with the right one
	wantLock(t, func() error { _, err := s.Authenticate(basicReq("dev", "secret123", "203.0.113.7")); return err }())
	// the web login path (LoginWithLimits) shares the limit
	wantLock(t, func() error {
		_, err := s.LoginWithLimits(basicReq("dev", "", "203.0.113.8"), "dev", "secret123")
		return err
	}())
	// the owner's known IP still works
	if _, err := s.Authenticate(basicReq("dev", "secret123", "192.0.2.10")); err != nil {
		t.Fatalf("known IP locked out: %v", err)
	}
	// other users are not affected
	if _, err := s.Authenticate(basicReq("guest", "secret123", "203.0.113.7")); err != nil {
		t.Fatalf("other user: %v", err)
	}
	// the user name is case-insensitive
	wantLock(t, func() error { _, err := s.Authenticate(basicReq("DEV", "secret123", "203.0.113.9")); return err }())
	// the lock expires
	advance(LoginUserLockout + time.Second)
	if _, err := s.Authenticate(basicReq("dev", "secret123", "203.0.113.7")); err != nil {
		t.Fatalf("after lockout: %v", err)
	}
}

// R15: robots are never locked by name (192-bit secrets), even after many
// failures from many IPs.
func TestR15PerUsernameLimitSkipsRobotNamespace(t *testing.T) {
	fewFailures(t, 1000, 1000)
	oldMax := LoginUserMaxFailures
	LoginUserMaxFailures = 2
	t.Cleanup(func() { LoginUserMaxFailures = oldMax })
	s, _, _ := setup(t)
	fakeClock(s)
	for i := 0; i < 10; i++ {
		_, err := s.Authenticate(basicReq("robot$priv+ci", "wrong", fmt.Sprintf("198.51.100.%d", i+1)))
		if !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("robot name attempt %d: %v", i, err)
		}
	}
}

// R15: the password change re-check of the old password goes through the
// limiter (VerifyPassword), so a stolen session cannot brute-force it.
func TestR15VerifyPasswordThrottled(t *testing.T) {
	fewFailures(t, 2, 1000)
	s, _, _ := setup(t)
	fakeClock(s)
	u, err := s.Store.GetUserByName(t.Context(), "dev")
	if err != nil {
		t.Fatal(err)
	}
	r := basicReq("", "", "198.51.100.77")
	r.Header.Del("Authorization")
	for i := 0; i < LoginFreeFailures; i++ {
		if err := s.VerifyPassword(r, u, "wrong"); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	wantLock(t, s.VerifyPassword(r, u, "wrong"))
	wantLock(t, s.VerifyPassword(r, u, "secret123"))
}
