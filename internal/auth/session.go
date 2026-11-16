package auth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"time"

	"anchorage/internal/store"
)

// Web UI sessions.
//
// POST /api/v1/auth/login (and the SSO callbacks) create a session: a random
// 256-bit token "anc_s_<base64url>"; the database keeps only its SHA-256.
// The web UI gets it as the HttpOnly cookie anchorage_session (cookie.go);
// API clients read it from the JSON answer and send it as
// "Authorization: Bearer anc_s_...". Either way it is accepted only on /api/
// and /ui/ paths: registry and package clients keep using Basic credentials
// (password, CLI secret or robot secret).
//
// Expiry is sliding (SessionTTL after the last use, default 12h) with an
// absolute limit of SessionMaxAge since login. The sliding expiry is written
// at most once per sessionTouchEvery (a tenth of SessionTTL, at least a
// minute), so a session ends between 90% and 100% of SessionTTL after its
// last use.
//
// With Redis (redis.url) sessions are written through to Redis (key: the
// token's SHA-256, TTL: until the session expires) and looked up there
// first; the database remains their source of truth, so existing sessions
// keep working, a Redis restart signs nobody out and every revocation
// (logout, «Завершить все сессии», password change, user / provider
// changes) deletes the database rows and invalidates the cached entries
// (see store/cache.go).

// SessionPrefix starts every session token.
const SessionPrefix = "anc_s_"

// DefaultSessionTTL is the default sliding session lifetime.
const DefaultSessionTTL = 12 * time.Hour

// SessionMaxAge bounds a session's total lifetime regardless of activity.
var SessionMaxAge = 7 * 24 * time.Hour

// sessionTouchEvery limits how often the sliding expiry (and with it the
// session cookie) is renewed: once a tenth of the sliding window has
// elapsed since the last renewal, at least a minute apart.
func (s *Service) sessionTouchEvery() time.Duration {
	return max(time.Minute, s.sessionTTL()/10)
}

func (s *Service) sessionTTL() time.Duration {
	if s.SessionTTL > 0 {
		return s.SessionTTL
	}
	return DefaultSessionTTL
}

// NewSession creates a session for u and returns its token and expiry.
// method names how the user signed in ("password", "ldap:<id>", "oidc:<id>").
func (s *Service) NewSession(ctx context.Context, u *store.User, method, ip string) (string, time.Time, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", time.Time{}, err
	}
	tok := SessionPrefix + base64.RawURLEncoding.EncodeToString(b)
	now := time.Now()
	exp := now.Add(s.sessionTTL()).UTC().Truncate(time.Second)
	if hard := now.Add(SessionMaxAge).UTC().Truncate(time.Second); exp.After(hard) {
		exp = hard
	}
	if err := s.Store.CreateSession(ctx, HashRobotSecret(tok), &store.Session{UserID: u.ID, Method: method, IP: ip, ExpiresAt: exp}); err != nil {
		return "", time.Time{}, err
	}
	s.Store.MarkLogin(ctx, u.ID)
	return tok, exp, nil
}

// EndSession deletes the session of token (logout).
func (s *Service) EndSession(ctx context.Context, token string) error {
	if !strings.HasPrefix(token, SessionPrefix) {
		return nil
	}
	err := s.Store.DeleteSession(ctx, HashRobotSecret(token))
	s.InvalidateCache()
	return err
}

// SessionToken returns the session token of the request's Authorization
// header, or "".
func SessionToken(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if strings.HasPrefix(h, "Bearer "+SessionPrefix) {
		return strings.TrimPrefix(h, "Bearer ")
	}
	return ""
}

// sessionPath reports whether session tokens are accepted on path.
func sessionPath(path string) bool {
	return strings.HasPrefix(path, "/api/") || strings.HasPrefix(path, "/ui/")
}

func (s *Service) authenticateSession(r *http.Request, tok string) (*Principal, error) {
	if !sessionPath(r.URL.Path) {
		return nil, ErrInvalidCredentials
	}
	return s.SessionPrincipal(r.Context(), tok)
}

// SessionPrincipal resolves a session token (extending its expiry).
func (s *Service) SessionPrincipal(ctx context.Context, tok string) (*Principal, error) {
	p, _, err := s.resolveSession(ctx, tok)
	return p, err
}

// resolveSession resolves a session token. When it extended the session's
// sliding expiry it also returns the new expiry (zero otherwise).
func (s *Service) resolveSession(ctx context.Context, tok string) (*Principal, time.Time, error) {
	if !strings.HasPrefix(tok, SessionPrefix) || len(tok) > 128 {
		return nil, time.Time{}, ErrInvalidCredentials
	}
	hash := HashRobotSecret(tok)
	ss, err := s.Store.GetSession(ctx, hash)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, time.Time{}, ErrInvalidCredentials
		}
		return nil, time.Time{}, err
	}
	now := time.Now()
	hardLimit := ss.CreatedAt.Add(SessionMaxAge)
	if !now.Before(ss.ExpiresAt) || !now.Before(hardLimit) {
		_ = s.Store.DeleteSession(ctx, hash)
		return nil, time.Time{}, ErrInvalidCredentials
	}
	// The principal's user carries no password / CLI secret hash (it may
	// come from Redis); handlers that check a password reload the user.
	u, err := s.Store.GetUserCached(ctx, ss.UserID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, time.Time{}, ErrInvalidCredentials
		}
		return nil, time.Time{}, err
	}
	if !s.UserActive(ctx, u) {
		return nil, time.Time{}, ErrInvalidCredentials
	}
	var renewed time.Time
	if now.Sub(ss.LastUsedAt) >= s.sessionTouchEvery() {
		exp := now.Add(s.sessionTTL())
		if exp.After(hardLimit) {
			exp = hardLimit
		}
		if err := s.Store.TouchSessionToken(ctx, hash, ss, now, exp); err == nil {
			renewed = exp
		}
	}
	p, err := s.ResolveUser(ctx, u)
	if err != nil {
		return nil, time.Time{}, err
	}
	p.Session = ss.ID
	p.SessionCreated = ss.CreatedAt
	return p, renewed, nil
}

// RecentLoginWindow is how long after signing in a session counts as a
// fresh login (R13-M4: SSO users without a password re-authenticate by
// signing in again before sensitive changes such as a new CLI secret).
var RecentLoginWindow = 10 * time.Minute

// RecentLogin reports whether p is a web session created within
// RecentLoginWindow.
func (p *Principal) RecentLogin() bool {
	return p != nil && p.Session != 0 && !p.SessionCreated.IsZero() && time.Since(p.SessionCreated) < RecentLoginWindow
}

// ErrNoPassword: the account has no password Anchorage can verify (an OIDC
// user); re-authenticate by signing in again.
var ErrNoPassword = errors.New("the account has no password")

// VerifyPassword checks the current password of u (a local password or, for
// LDAP users, the directory password; never the CLI secret) with the
// failed-login limiter. It returns ErrInvalidCredentials, *LockoutError or
// ErrNoPassword.
func (s *Service) VerifyPassword(r *http.Request, u *store.User, password string) error {
	if u.PasswordHash == "" && u.Source != store.SourceLDAP {
		return ErrNoPassword
	}
	now := s.lim.clock()
	ip := s.ClientIP(r)
	if wait := s.lim.wait(u.Username, ip, false, now); wait > 0 {
		return &LockoutError{RetryAfter: wait}
	}
	ok := false
	switch {
	case password == "" || len(password) > 1024:
	case u.PasswordHash != "":
		ok = CheckPassword(u.PasswordHash, password)
	case s.ExternalLogin != nil:
		nu, err := s.ExternalLogin(r.Context(), u.Username, password, u)
		if err != nil && !errors.Is(err, ErrInvalidCredentials) {
			return err
		}
		ok = err == nil && nu != nil && nu.ID == u.ID
	}
	if !ok {
		if d := s.lim.fail(u.Username, ip, false, s.lim.clock()); d > 0 {
			return &LockoutError{RetryAfter: d}
		}
		return ErrInvalidCredentials
	}
	s.lim.success(u.Username, ip, false)
	return nil
}

// LoginWithLimits checks a username/password (local user, CLI secret or
// LDAP) applying the failed-login limiter, like Basic authentication. It
// returns *LockoutError while the client is throttled.
func (s *Service) LoginWithLimits(r *http.Request, name, password string) (*Principal, error) {
	now := s.lim.clock()
	ip := s.ClientIP(r)
	rl := s.resolveRobot(r.Context(), name)
	robot := rl.isRobot()
	if wait := s.lim.wait(name, ip, robot, now); wait > 0 && !robot {
		return nil, &LockoutError{RetryAfter: wait}
	}
	p, err := s.login(r.Context(), name, password, rl)
	if err != nil {
		if errors.Is(err, ErrInvalidCredentials) {
			if d := s.lim.fail(name, ip, robot, s.lim.clock()); d > 0 {
				return nil, &LockoutError{RetryAfter: d}
			}
		}
		return nil, err
	}
	s.lim.success(name, ip, robot)
	return p, nil
}

// Seconds is RetryAfter rounded up to whole seconds (at least 1).
func (e *LockoutError) Seconds() int { return e.retryAfterSeconds() }
