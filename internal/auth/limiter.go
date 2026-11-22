package auth

import (
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// ErrTooManyAttempts is matched (errors.Is) by every *LockoutError.
var ErrTooManyAttempts = errors.New("too many failed login attempts")

// LockoutError is returned while a client is throttled after failed logins.
type LockoutError struct{ RetryAfter time.Duration }

func (e *LockoutError) Error() string        { return ErrTooManyAttempts.Error() }
func (e *LockoutError) Is(target error) bool { return target == ErrTooManyAttempts }

func (e *LockoutError) retryAfterSeconds() int {
	s := int((e.RetryAfter + time.Second - 1) / time.Second)
	if s < 1 {
		s = 1
	}
	return s
}

// Failed-login limiter.
//
// Per (username, client IP), users only: the first LoginFreeFailures
// failures are free; every further failure blocks that pair for an
// exponentially growing delay, LoginBackoffBase doubling up to
// LoginBackoffMax. The counter decays after LoginFailureWindow without
// failures and is cleared by a successful login. A username is never locked
// globally: the right password from another IP still works.
//
// Robot accounts (an existing robot's name, or any name with the robot
// prefix, store.InRobotNamespace) are never throttled by name: their
// secrets are 192-bit random values, so guessing is pointless.
//
// Per client IP, all names (users and robots): LoginIPMaxFailures failures
// within LoginIPWindow block password checks from that IP for LoginIPWindow.
// While an IP is blocked, robots are still verified (cheap and unguessable)
// and pass with the right secret; users get 429 unless their credential is
// already in the authentication cache for that IP.
var (
	LoginFreeFailures  = 5
	LoginBackoffBase   = time.Second
	LoginBackoffMax    = 5 * time.Minute
	LoginFailureWindow = 15 * time.Minute

	LoginIPMaxFailures = 50
	LoginIPWindow      = 5 * time.Minute

	// Per username, all client IPs (R15: distributed guessing from many
	// addresses): LoginUserMaxFailures failures within LoginFailureWindow
	// block password checks of that name for LoginUserLockout, except from
	// client IPs where the user signed in successfully within
	// LoginKnownIPTTL, so an attack does not lock the owner out of the
	// places they normally work from. 0 disables the limit. Robots are
	// exempt (unguessable secrets).
	LoginUserMaxFailures = 100
	LoginUserLockout     = 15 * time.Minute
	LoginKnownIPTTL      = 30 * 24 * time.Hour
)

// limiterMaxEntries bounds each limiter map.
const limiterMaxEntries = 100000

type userRec struct {
	count       int
	last        time.Time
	lockedUntil time.Time
}

type ipRec struct {
	count        int
	first        time.Time
	blockedUntil time.Time
}

type limiter struct {
	mu    sync.Mutex
	users map[string]*userRec  // username + "\x00" + client IP
	ips   map[string]*ipRec    // client IP
	names map[string]*ipRec    // lower-case username (all IPs)
	known map[string]time.Time // username + "\x00" + client IP -> last successful login
	now   func() time.Time     // clock; time.Now (tests inject a fake one)
}

func newLimiter() limiter {
	return limiter{users: map[string]*userRec{}, ips: map[string]*ipRec{}, names: map[string]*ipRec{},
		known: map[string]time.Time{}, now: time.Now}
}

// knownIP reports whether name signed in from ip within LoginKnownIPTTL
// (callers hold l.mu).
func (l *limiter) knownIP(name, ip string, now time.Time) bool {
	t, ok := l.known[userKey(name, ip)]
	return ok && now.Sub(t) < LoginKnownIPTTL
}

// clock returns the current time of the limiter's clock.
func (l *limiter) clock() time.Time {
	if l.now != nil {
		return l.now()
	}
	return time.Now()
}

// userKey: user names are case-insensitive (R13-L5), so "Alice" and
// "alice" share one backoff.
func userKey(name, ip string) string { return strings.ToLower(name) + "\x00" + ip }

// wait returns how long the client must wait before its credentials are
// checked (0 when it may proceed).
func (l *limiter) wait(name, ip string, robot bool, now time.Time) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	var d time.Duration
	if f := l.ips[ip]; f != nil && now.Before(f.blockedUntil) {
		d = f.blockedUntil.Sub(now)
	}
	if !robot {
		if f := l.users[userKey(name, ip)]; f != nil && now.Before(f.lockedUntil) {
			d = max(d, f.lockedUntil.Sub(now))
		}
		if f := l.names[strings.ToLower(name)]; f != nil && now.Before(f.blockedUntil) && !l.knownIP(name, ip, now) {
			d = max(d, f.blockedUntil.Sub(now))
		}
	}
	return d
}

// fail records a failed login and returns the resulting wait (0 if none).
func (l *limiter) fail(name, ip string, robot bool, now time.Time) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.prune(now)
	var d time.Duration

	fi := l.ips[ip]
	if fi == nil || now.Sub(fi.first) > LoginIPWindow {
		fi = &ipRec{first: now, blockedUntil: keepBlocked(fi)}
		l.ips[ip] = fi
	}
	fi.count++
	if fi.count >= LoginIPMaxFailures {
		fi.blockedUntil = now.Add(LoginIPWindow)
		fi.count, fi.first = 0, now
	}
	if now.Before(fi.blockedUntil) {
		d = fi.blockedUntil.Sub(now)
	}

	if !robot {
		k := userKey(name, ip)
		fu := l.users[k]
		if fu == nil || now.Sub(fu.last) > LoginFailureWindow {
			fu = &userRec{}
			l.users[k] = fu
		}
		fu.count++
		fu.last = now
		if n := fu.count - LoginFreeFailures - 1; n >= 0 {
			b := LoginBackoffMax
			if n < 30 {
				b = min(LoginBackoffBase<<n, LoginBackoffMax)
			}
			fu.lockedUntil = now.Add(b)
			d = max(d, b)
		}
		if LoginUserMaxFailures > 0 {
			nk := strings.ToLower(name)
			fn := l.names[nk]
			if fn == nil || now.Sub(fn.first) > LoginFailureWindow {
				fn = &ipRec{first: now, blockedUntil: keepBlocked(fn)}
				l.names[nk] = fn
			}
			fn.count++
			if fn.count >= LoginUserMaxFailures {
				fn.blockedUntil = now.Add(LoginUserLockout)
				fn.count, fn.first = 0, now
			}
			if now.Before(fn.blockedUntil) && !l.knownIP(name, ip, now) {
				d = max(d, fn.blockedUntil.Sub(now))
			}
		}
	}
	return d
}

func keepBlocked(f *ipRec) time.Time {
	if f == nil {
		return time.Time{}
	}
	return f.blockedUntil
}

// success clears the (username, IP) backoff. The per-IP failure count is
// kept, so interleaving a known-good login does not reset it.
func (l *limiter) success(name, ip string, robot bool) {
	if robot {
		return
	}
	l.mu.Lock()
	delete(l.users, userKey(name, ip))
	if LoginUserMaxFailures > 0 {
		if len(l.known) > limiterMaxEntries {
			now := l.clock()
			for k, t := range l.known {
				if now.Sub(t) >= LoginKnownIPTTL {
					delete(l.known, k)
				}
			}
			if len(l.known) > limiterMaxEntries {
				l.known = map[string]time.Time{}
			}
		}
		l.known[userKey(name, ip)] = l.clock()
	}
	l.mu.Unlock()
}

// prune bounds memory; callers hold l.mu.
func (l *limiter) prune(now time.Time) {
	if len(l.users) > limiterMaxEntries {
		for k, f := range l.users {
			if !now.Before(f.lockedUntil) && now.Sub(f.last) > LoginFailureWindow {
				delete(l.users, k)
			}
		}
		if len(l.users) > limiterMaxEntries {
			l.users = map[string]*userRec{}
		}
	}
	if len(l.names) > limiterMaxEntries {
		for k, f := range l.names {
			if !now.Before(f.blockedUntil) && now.Sub(f.first) > LoginFailureWindow {
				delete(l.names, k)
			}
		}
		if len(l.names) > limiterMaxEntries {
			l.names = map[string]*ipRec{}
		}
	}
	if len(l.ips) > limiterMaxEntries {
		for k, f := range l.ips {
			if !now.Before(f.blockedUntil) && now.Sub(f.first) > LoginIPWindow {
				delete(l.ips, k)
			}
		}
		if len(l.ips) > limiterMaxEntries {
			l.ips = map[string]*ipRec{}
		}
	}
}

// ---------- client IP ----------

// ClientIP returns the address used for login throttling. It is the TCP
// peer, unless the peer is in TrustedProxies: then the rightmost
// X-Forwarded-For hop that is not a trusted proxy is used (all hops trusted:
// the leftmost one), or X-Real-IP when there is no X-Forwarded-For.
// Forwarding headers from untrusted peers are ignored.
func (s *Service) ClientIP(r *http.Request) string {
	host := r.RemoteAddr
	if h, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		host = h
	}
	peer, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	peer = peer.Unmap().WithZone("")
	if !s.trusted(peer) {
		return peer.String()
	}
	if xff := r.Header.Values("X-Forwarded-For"); len(xff) > 0 {
		var hops []string
		for _, v := range xff {
			hops = append(hops, strings.Split(v, ",")...)
		}
		client := peer
		for i := len(hops) - 1; i >= 0; i-- {
			a, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
			if err != nil {
				break // malformed hop: stop at the last address we could verify
			}
			client = a.Unmap().WithZone("")
			if !s.trusted(client) {
				break
			}
		}
		return client.String()
	}
	if a, err := netip.ParseAddr(strings.TrimSpace(r.Header.Get("X-Real-IP"))); err == nil {
		return a.Unmap().WithZone("").String()
	}
	return peer.String()
}

func (s *Service) trusted(a netip.Addr) bool {
	for _, p := range s.TrustedProxies {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// inTrustedPull reports whether r's resolved client IP is in a trusted-pull
// network (access.trusted_pull_networks).
func (s *Service) inTrustedPull(r *http.Request) bool {
	if len(s.TrustedPullNetworks) == 0 {
		return false
	}
	a, err := netip.ParseAddr(s.ClientIP(r))
	if err != nil {
		return false
	}
	a = a.Unmap().WithZone("")
	for _, p := range s.TrustedPullNetworks {
		if p.Contains(a) {
			return true
		}
	}
	return false
}
