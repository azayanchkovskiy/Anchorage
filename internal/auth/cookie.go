package auth

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

// Web UI session cookie.
//
// The sign-in endpoints (POST /api/v1/auth/login, POST
// /api/v1/auth/sso/exchange) set
//
//	anchorage_session=anc_s_…; Path=/; HttpOnly; SameSite=Strict[; Secure]
//
// so every tab of the browser shares the session and it survives a browser
// restart; JavaScript never sees the token. Secure is set when the request
// arrived over TLS (directly or, from a trusted proxy, with
// X-Forwarded-Proto: https) or external_url is https; plain-http development
// on localhost gets no Secure flag.
//
// The cookie is accepted only on /api/ and /ui/ paths and only when the
// request carries no Authorization header (explicit credentials win). It
// is never accepted by the registry and package endpoints (/v2, /repository,
// ...). Its expiry mirrors the session's: the session's sliding expiry and
// the cookie's Max-Age are both moved when the session is touched, which
// happens at most once per tenth of the sliding window (sessionTouchEvery),
// never beyond the absolute limit SessionMaxAge. Mutating requests that
// authenticate with the cookie must pass the CSRF guard (api.CSRFGuard).

// SessionCookieName is the name of the web UI session cookie.
const SessionCookieName = "anchorage_session"

// SessionCookie returns the session token of the request's cookie, or "".
func SessionCookie(r *http.Request) string {
	for _, c := range r.CookiesNamed(SessionCookieName) {
		if strings.HasPrefix(c.Value, SessionPrefix) && len(c.Value) <= 128 {
			return c.Value
		}
	}
	return ""
}

// HasSessionCookie reports whether the request carries a session cookie
// (well-formed or not).
func HasSessionCookie(r *http.Request) bool {
	_, err := r.Cookie(SessionCookieName)
	return err == nil
}

// CookieAuth reports whether the request would authenticate with the
// session cookie: it carries the cookie and no Authorization header.
func CookieAuth(r *http.Request) bool {
	return r.Header.Get("Authorization") == "" && HasSessionCookie(r)
}

// secureRequest reports whether cookies set in answer to r get the Secure
// attribute.
func (s *Service) secureRequest(r *http.Request) bool {
	if r.TLS != nil || strings.HasPrefix(strings.ToLower(s.ExternalURL), "https://") {
		return true
	}
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https") {
		return s.fromTrustedProxy(r)
	}
	return false
}

// SetSessionCookie sets the session cookie of tok, valid until exp (capped
// at SessionMaxAge from now).
func (s *Service) SetSessionCookie(w http.ResponseWriter, r *http.Request, tok string, exp time.Time) {
	age := time.Until(exp)
	if age > SessionMaxAge {
		age = SessionMaxAge
	}
	if age < time.Second {
		s.ClearSessionCookie(w, r)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: SessionCookieName, Value: tok, Path: "/", MaxAge: int(age / time.Second),
		HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: s.secureRequest(r)})
}

// ClearSessionCookie removes the session cookie from the browser.
func (s *Service) ClearSessionCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{Name: SessionCookieName, Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: s.secureRequest(r)})
}

// errCookieInternal marks a failure to resolve the session cookie that is
// not the client's fault (database error).
var errCookieInternal = errors.New("session lookup failed")

// cookiePrincipal authenticates a request without an Authorization header
// by its session cookie on /api/ and /ui/ paths. It returns nil when the
// request has no usable cookie (an unknown or expired session is removed
// from the browser and the request stays anonymous). When the session's
// expiry moved, the cookie's Max-Age is refreshed.
func (s *Service) cookiePrincipal(w http.ResponseWriter, r *http.Request) (*Principal, error) {
	if r.Header.Get("Authorization") != "" || !sessionPath(r.URL.Path) || !HasSessionCookie(r) {
		return nil, nil
	}
	tok := SessionCookie(r)
	if tok == "" {
		s.ClearSessionCookie(w, r)
		return nil, nil
	}
	p, exp, err := s.resolveSession(r.Context(), tok)
	switch {
	case errors.Is(err, ErrInvalidCredentials):
		s.ClearSessionCookie(w, r)
		return nil, nil
	case err != nil:
		if errors.Is(err, context.Canceled) {
			return nil, err
		}
		return nil, errCookieInternal
	}
	if !exp.IsZero() {
		s.SetSessionCookie(w, r, tok, exp)
	}
	return p, nil
}

// fromTrustedProxy reports whether the TCP peer of r is in TrustedProxies.
func (s *Service) fromTrustedProxy(r *http.Request) bool {
	host := r.RemoteAddr
	if h, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		host = h
	}
	peer, err := netip.ParseAddr(host)
	return err == nil && s.trusted(peer.Unmap().WithZone(""))
}
