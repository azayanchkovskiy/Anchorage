package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
)

// The session cookie authenticates only /api/ and /ui/ requests without an
// Authorization header; registry and package endpoints never accept it.
func TestSessionCookieScope(t *testing.T) {
	s, _, _ := setup(t)
	ctx := context.Background()
	u, err := s.Store.GetUserByName(ctx, "dev")
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := s.NewSession(ctx, u, "password", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	var got *Principal
	h := s.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got = FromContext(r.Context()) }))
	serve := func(path string, hdr ...string) (*Principal, *httptest.ResponseRecorder) {
		got = nil
		r := httptest.NewRequest("GET", path, nil)
		r.AddCookie(&http.Cookie{Name: SessionCookieName, Value: tok})
		for i := 0; i+1 < len(hdr); i += 2 {
			r.Header.Set(hdr[i], hdr[i+1])
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return got, w
	}
	for _, path := range []string{"/api/v1/me", "/api/v1/projects", "/ui/docs"} {
		if p, _ := serve(path); p == nil || p.Name != "dev" || p.Session == 0 {
			t.Errorf("%s: cookie not accepted: %+v", path, p)
		}
	}
	for _, path := range []string{"/v2/", "/v2/priv/app/manifests/latest", "/repository/priv/simple/", "/repository/priv/packages.json", "/", "/healthz"} {
		if p, _ := serve(path); p == nil || p.Authenticated() {
			t.Errorf("%s: cookie accepted outside /api/ and /ui/: %+v", path, p)
		}
	}
	// Explicit credentials win over the cookie.
	if p, _ := serve("/api/v1/me", "Authorization", "Basic Z3Vlc3Q6c2VjcmV0MTIz"); p == nil || p.Name != "guest" {
		t.Errorf("Basic + cookie: %+v", p)
	}
	// Ending the session invalidates the cookie; the browser is told to drop it.
	if err := s.EndSession(ctx, tok); err != nil {
		t.Fatal(err)
	}
	p, w := serve("/api/v1/me")
	if p == nil || p.Authenticated() {
		t.Fatalf("ended session still authenticates: %+v", p)
	}
	if c := w.Result().Cookies(); len(c) != 1 || c[0].Name != SessionCookieName || c[0].MaxAge >= 0 {
		t.Fatalf("stale cookie not cleared: %v", w.Header().Values("Set-Cookie"))
	}
}

func TestSessionCookieSecureFlag(t *testing.T) {
	s := &Service{TrustedProxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}
	req := func(remote, proto string) *http.Request {
		r := httptest.NewRequest("POST", "/api/v1/auth/login", nil)
		r.RemoteAddr = remote + ":1234"
		if proto != "" {
			r.Header.Set("X-Forwarded-Proto", proto)
		}
		return r
	}
	if s.secureRequest(req("127.0.0.1", "")) {
		t.Error("plain http localhost: Secure")
	}
	if s.secureRequest(req("192.0.2.1", "https")) {
		t.Error("X-Forwarded-Proto from an untrusted peer believed")
	}
	if !s.secureRequest(req("10.1.2.3", "https")) {
		t.Error("X-Forwarded-Proto https from a trusted proxy ignored")
	}
	s.ExternalURL = "https://registry.example.com"
	if !s.secureRequest(req("127.0.0.1", "")) {
		t.Error("https external_url: not Secure")
	}
}
