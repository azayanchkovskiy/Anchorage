package sso

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"anchorage/internal/auth"
)

// Web UI session cookie (anchorage_session): set by the login and the SSO
// code exchange, shared by all tabs, cleared by logout, CSRF-guarded.

// rawReq sends a request with full control over the headers; hdr holds
// name/value pairs, ck the cookies to send.
func (e *env) rawReq(method, path, body string, hdr []string, ck ...*http.Cookie) (*http.Response, string) {
	e.t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, _ := http.NewRequest(method, e.srv.URL+path, rd)
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	for _, c := range ck {
		if c != nil {
			req.AddCookie(c)
		}
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp, string(raw)
}

var uiHdr = []string{"X-Requested-With", "XMLHttpRequest", "Content-Type", "application/json"}

// sessionCookieOf returns the last session cookie the response sets (the
// one the browser keeps).
func sessionCookieOf(resp *http.Response) *http.Cookie {
	var last *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == auth.SessionCookieName {
			last = c
		}
	}
	return last
}

// cookieLogin signs in through the login form and returns the session
// cookie and the JSON answer.
func (e *env) cookieLogin(c cred, ck ...*http.Cookie) (*http.Cookie, map[string]any) {
	e.t.Helper()
	b, _ := json.Marshal(map[string]string{"username": c.user, "password": c.pass})
	resp, raw := e.rawReq("POST", "/api/v1/auth/login", string(b), uiHdr, ck...)
	if resp.StatusCode != 200 {
		e.t.Fatalf("login: %d %s", resp.StatusCode, raw)
	}
	sc := sessionCookieOf(resp)
	if sc == nil || !strings.HasPrefix(sc.Value, auth.SessionPrefix) {
		e.t.Fatalf("login set no session cookie: %v", resp.Header.Values("Set-Cookie"))
	}
	var out map[string]any
	_ = json.Unmarshal([]byte(raw), &out)
	return sc, out
}

func (e *env) cookieMe(ck *http.Cookie) (int, map[string]any) {
	e.t.Helper()
	resp, raw := e.rawReq("GET", "/api/v1/me", "", []string{"X-Requested-With", "XMLHttpRequest"}, ck)
	var out map[string]any
	_ = json.Unmarshal([]byte(raw), &out)
	return resp.StatusCode, out
}

func TestSessionCookieLogin(t *testing.T) {
	e := newEnv(t)
	sc, out := e.cookieLogin(aliceC)
	if !sc.HttpOnly || sc.SameSite != http.SameSiteStrictMode || sc.Path != "/" || sc.Secure {
		t.Fatalf("cookie attributes: %+v", sc)
	}
	// Max-Age follows the sliding window (default 12h).
	if want := int(auth.DefaultSessionTTL / time.Second); sc.MaxAge < want-5 || sc.MaxAge > want {
		t.Fatalf("Max-Age %d, want ~%d", sc.MaxAge, want)
	}
	// API clients still get the token in the body; it is the cookie's value.
	if out["token"] != sc.Value {
		t.Fatalf("token in body %v differs from the cookie", out["token"])
	}
	// The cookie alone authenticates the web UI (any tab of the browser).
	st, me := e.cookieMe(sc)
	if st != 200 || me["name"] != "alice" || me["session"] != true {
		t.Fatalf("me with cookie: %d %v", st, me)
	}
	// Unknown cookie: anonymous, and the browser is told to drop it.
	bad := &http.Cookie{Name: auth.SessionCookieName, Value: auth.SessionPrefix + strings.Repeat("A", 43)}
	resp, _ := e.rawReq("GET", "/api/v1/me", "", []string{"X-Requested-With", "XMLHttpRequest"}, bad)
	if resp.StatusCode != 401 {
		t.Fatalf("unknown cookie: %d", resp.StatusCode)
	}
	if c := sessionCookieOf(resp); c == nil || c.MaxAge >= 0 {
		t.Fatalf("unknown cookie not cleared: %v", resp.Header.Values("Set-Cookie"))
	}
	// A stale cookie does not block signing in again.
	if sc2, _ := e.cookieLogin(aliceC, bad); sc2.Value == bad.Value {
		t.Fatal("stale cookie kept")
	}
}

func TestSessionCookieSecure(t *testing.T) {
	e := newEnv(t)
	e.d.Auth.ExternalURL = "https://registry.example.com"
	sc, _ := e.cookieLogin(aliceC)
	if !sc.Secure {
		t.Fatalf("https external_url: cookie not Secure: %+v", sc)
	}
}

func TestSessionCookieLogout(t *testing.T) {
	e := newEnv(t)
	sc, _ := e.cookieLogin(aliceC)
	resp, raw := e.rawReq("POST", "/api/v1/auth/logout", "", []string{"X-Requested-With", "XMLHttpRequest"}, sc)
	if resp.StatusCode != 204 {
		t.Fatalf("logout: %d %s", resp.StatusCode, raw)
	}
	if c := sessionCookieOf(resp); c == nil || c.MaxAge >= 0 || c.Value != "" {
		t.Fatalf("logout did not clear the cookie: %v", resp.Header.Values("Set-Cookie"))
	}
	// The server-side session is gone: replaying the cookie fails.
	if st, _ := e.cookieMe(sc); st != 401 {
		t.Fatalf("cookie after logout: %d", st)
	}
	n, _ := e.d.Store.CountUserSessions(context.Background(), userID(t, e, "alice"))
	if n != 0 {
		t.Fatalf("%d sessions left after logout", n)
	}
}

// Signing in again in the same browser ends the session of the old cookie.
func TestSessionCookieReplacedOnLogin(t *testing.T) {
	e := newEnv(t)
	old, _ := e.cookieLogin(aliceC)
	nc, _ := e.cookieLogin(adminC, old)
	if st, _ := e.cookieMe(old); st != 401 {
		t.Fatalf("old cookie still valid: %d", st)
	}
	if st, me := e.cookieMe(nc); st != 200 || me["name"] != "admin" {
		t.Fatalf("new cookie: %d %v", st, me)
	}
}

// CSRF: a cross-site form POST that carries only the cookie is refused; a
// same-origin JSON request from the UI works.
func TestSessionCookieCSRF(t *testing.T) {
	e := newEnv(t)
	sc, _ := e.cookieLogin(aliceC)
	cases := []struct {
		name, method, path, body string
		hdr                      []string
		want                     int
	}{
		{"modern browser, cross-site form", "POST", "/api/v1/auth/logout", "a=1",
			[]string{"Content-Type", "application/x-www-form-urlencoded", "Origin", "https://evil.example", "Sec-Fetch-Site", "cross-site"}, 403},
		{"foreign Origin", "PUT", "/api/v1/me/language", `{"language":"en"}`,
			[]string{"Content-Type", "application/json", "Origin", "https://evil.example", "X-Requested-With", "XMLHttpRequest"}, 403},
		{"old browser, form body", "PUT", "/api/v1/me/language", "language=en",
			[]string{"Content-Type", "application/x-www-form-urlencoded"}, 415},
		{"old browser, text/plain JSON", "PUT", "/api/v1/me/language", `{"language":"en"}`,
			[]string{"Content-Type", "text/plain"}, 415},
		{"empty form POST, no custom header", "POST", "/api/v1/auth/logout", "", nil, 403},
		{"JSON without X-Requested-With", "PUT", "/api/v1/me/language", `{"language":"en"}`,
			[]string{"Content-Type", "application/json"}, 403},
		{"cookie on /ui/ unsafe method", "POST", "/ui/docs", "", nil, 403},
	}
	for _, c := range cases {
		resp, raw := e.rawReq(c.method, c.path, c.body, c.hdr, sc)
		if resp.StatusCode != c.want {
			t.Errorf("%s: %d want %d: %s", c.name, resp.StatusCode, c.want, raw)
		}
	}
	// None of them changed anything: the session is alive, language unset.
	st, me := e.cookieMe(sc)
	if st != 200 || me["language"] != "" {
		t.Fatalf("after forged requests: %d %v", st, me)
	}
	// Same-origin JSON request from the UI.
	resp, raw := e.rawReq("PUT", "/api/v1/me/language", `{"language":"en"}`,
		append([]string{"Origin", e.srv.URL, "Sec-Fetch-Site", "same-origin"}, uiHdr...), sc)
	if resp.StatusCode/100 != 2 {
		t.Fatalf("same-origin JSON: %d %s", resp.StatusCode, raw)
	}
	if _, me := e.cookieMe(sc); me["language"] != "en" {
		t.Fatalf("language not saved: %v", me["language"])
	}
	// Explicit credentials are not cookie requests: CLI clients without
	// X-Requested-With keep working.
	resp, raw = e.rawReq("PUT", "/api/v1/me/language", `{"language":"ru"}`,
		[]string{"Content-Type", "application/json", "Authorization", "Bearer " + sc.Value}, sc)
	if resp.StatusCode/100 != 2 {
		t.Fatalf("bearer without X-Requested-With: %d %s", resp.StatusCode, raw)
	}
}

// Sliding expiry: the cookie is renewed together with the session, at most
// once per tenth of the window, not on every request.
func TestSessionCookieSlidingRefresh(t *testing.T) {
	e := newEnv(t)
	e.d.Auth.SessionTTL = 20 * time.Minute // renewed at most every 2 minutes
	sc, _ := e.cookieLogin(aliceC)
	if sc.MaxAge > 20*60 || sc.MaxAge < 20*60-5 {
		t.Fatalf("Max-Age %d", sc.MaxAge)
	}
	get := func() *http.Cookie {
		t.Helper()
		resp, raw := e.rawReq("GET", "/api/v1/me", "", []string{"X-Requested-With", "XMLHttpRequest"}, sc)
		if resp.StatusCode != 200 {
			t.Fatalf("me: %d %s", resp.StatusCode, raw)
		}
		return sessionCookieOf(resp)
	}
	if c := get(); c != nil {
		t.Fatalf("cookie re-sent right after login: %+v", c)
	}
	// Less than a tenth of the window since the last renewal: no refresh.
	ctx := context.Background()
	ss, err := e.d.Store.GetSession(ctx, auth.HashRobotSecret(sc.Value))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	_ = e.d.Store.TouchSession(ctx, ss.ID, now.Add(-time.Minute), now.Add(19*time.Minute))
	if c := get(); c != nil {
		t.Fatalf("cookie refreshed after 1 of 20 minutes: %+v", c)
	}
	// More than a tenth elapsed: session and cookie move together.
	_ = e.d.Store.TouchSession(ctx, ss.ID, now.Add(-3*time.Minute), now.Add(17*time.Minute))
	c := get()
	if c == nil || c.Value != sc.Value || c.MaxAge < 20*60-5 || c.MaxAge > 20*60 || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode {
		t.Fatalf("cookie not refreshed: %+v", c)
	}
	ss2, _ := e.d.Store.GetSession(ctx, auth.HashRobotSecret(sc.Value))
	if !ss2.ExpiresAt.After(now.Add(19 * time.Minute)) {
		t.Fatalf("session expiry not extended: %v", ss2.ExpiresAt)
	}
	// Bearer requests renew the session but never set a cookie.
	_ = e.d.Store.TouchSession(ctx, ss.ID, now.Add(-3*time.Minute), now.Add(17*time.Minute))
	resp, _ := e.rawReq("GET", "/api/v1/me", "", []string{"Authorization", "Bearer " + sc.Value})
	if sessionCookieOf(resp) != nil {
		t.Fatal("cookie set on a Bearer request")
	}
}

func TestSessionCookieSSOExchange(t *testing.T) {
	e := newEnv(t)
	idp := newIdP(t)
	id := e.createOIDC(idp, PresetKeycloak)
	code := codeFrom(t, e.ssoLogin(idp, id, "sub-kate"))
	b, _ := json.Marshal(map[string]string{"code": code})
	resp, raw := e.rawReq("POST", "/api/v1/auth/sso/exchange", string(b), uiHdr, e.ck)
	if resp.StatusCode != 200 {
		t.Fatalf("exchange: %d %s", resp.StatusCode, raw)
	}
	sc := sessionCookieOf(resp)
	if sc == nil || !sc.HttpOnly || sc.SameSite != http.SameSiteStrictMode || !strings.HasPrefix(sc.Value, auth.SessionPrefix) {
		t.Fatalf("exchange cookie: %v", resp.Header.Values("Set-Cookie"))
	}
	if st, me := e.cookieMe(sc); st != 200 || me["kind"] != "user" {
		t.Fatalf("me after SSO: %d %v", st, me)
	}
}
