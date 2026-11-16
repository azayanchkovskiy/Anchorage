package sso

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"anchorage/internal/api"
	"anchorage/internal/app"
	"anchorage/internal/auth"
	"anchorage/internal/config"
	"anchorage/internal/secrets"
	"anchorage/internal/store"
	"anchorage/internal/store/storetest"
)

// ---------- test server ----------

type env struct {
	t   *testing.T
	d   *app.Deps
	m   *Module
	srv *httptest.Server
	ck  *http.Cookie // binding cookie of the last startLogin
}

type cred struct{ user, pass, bearer string }

var (
	adminC = cred{user: "admin", pass: "Admin12345"}
	aliceC = cred{user: "alice", pass: "Alice12345"}
	anonC  = cred{}
)

func newEnv(t *testing.T) *env {
	t.Helper()
	st, err := storetest.Open(t)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	box, err := secrets.New("test-secret-key")
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	authSvc := auth.New(st)
	d := &app.Deps{Config: cfg, Store: st, Auth: authSvc, Secrets: box, Scans: app.NoopScans{}, Policy: app.AllowAll{}}
	m := New(d)
	authSvc.ExternalLogin = m.LDAPLogin
	mux := http.NewServeMux()
	m.Register(mux)
	api.New(d).Register(mux)
	srv := httptest.NewUnstartedServer(nil)
	srv.Config.Handler = api.CSRFGuard("", authSvc.Middleware(mux))
	srv.Start()
	t.Cleanup(srv.Close)
	cfg.ExternalURL = srv.URL
	for _, c := range []struct {
		cred
		admin bool
	}{{adminC, true}, {aliceC, false}} {
		h, _ := auth.HashPassword(c.pass)
		if err := st.CreateUser(context.Background(), &store.User{Username: c.user, PasswordHash: h, IsAdmin: c.admin}); err != nil {
			t.Fatal(err)
		}
	}
	return &env{t: t, d: d, m: m, srv: srv}
}

func (e *env) req(c cred, method, path string, body any) (*http.Response, []byte) {
	e.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, e.srv.URL+path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	switch {
	case c.bearer != "":
		req.Header.Set("Authorization", "Bearer "+c.bearer)
	case c.user != "":
		req.SetBasicAuth(c.user, c.pass)
	}
	req.Header.Set("X-Requested-With", "XMLHttpRequest")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp, raw
}

func (e *env) do(c cred, method, path string, body, out any) int {
	e.t.Helper()
	resp, raw := e.req(c, method, path, body)
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			e.t.Fatalf("%s %s: decode %q: %v", method, path, raw, err)
		}
	}
	return resp.StatusCode
}

func (e *env) expect(c cred, method, path string, body any, want int) string {
	e.t.Helper()
	resp, raw := e.req(c, method, path, body)
	if resp.StatusCode != want {
		e.t.Fatalf("%s %s as %q: got %d want %d: %s", method, path, c.user, resp.StatusCode, want, raw)
	}
	return string(raw)
}

func (e *env) me(c cred) map[string]any {
	e.t.Helper()
	var m map[string]any
	if code := e.do(c, "GET", "/api/v1/me", nil, &m); code != 200 {
		e.t.Fatalf("me: %d", code)
	}
	return m
}

func (e *env) audit() []store.AuditEntry {
	e.t.Helper()
	es, err := e.d.Store.ListAudit(context.Background(), nil, 1000)
	if err != nil {
		e.t.Fatal(err)
	}
	out := make([]store.AuditEntry, len(es))
	for i, x := range es {
		out[i] = *x
	}
	return out
}

func (e *env) audited(action, resourcePrefix string) bool {
	for _, a := range e.audit() {
		if a.Action == action && strings.HasPrefix(a.Resource, resourcePrefix) {
			return true
		}
	}
	return false
}

// ---------- fake OpenID provider ----------

type codeInfo struct {
	nonce, challenge, redirect string
	sub                        string
}

type fakeIdP struct {
	t      *testing.T
	srv    *httptest.Server
	issuer string
	rsaKey *rsa.PrivateKey
	ecKey  *ecdsa.PrivateKey
	kid    string
	alg    string // RS256 (default), ES256, none, HS256

	mu       sync.Mutex
	codes    map[string]codeInfo
	claims   map[string]any // extra / overriding ID token claims
	userinfo map[string]any // nil: endpoint returns 404
	tokenHit int
	jwksHit  int
}

func newIdP(t *testing.T) *fakeIdP {
	t.Helper()
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ek, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeIdP{t: t, rsaKey: rk, ecKey: ek, kid: "k1", alg: "RS256", codes: map[string]codeInfo{}, claims: map[string]any{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /realms/main/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": f.issuer, "authorization_endpoint": f.srv.URL + "/auth", "token_endpoint": f.srv.URL + "/token",
			"userinfo_endpoint": f.srv.URL + "/userinfo", "jwks_uri": f.srv.URL + "/jwks",
			"id_token_signing_alg_values_supported": []string{"RS256", "ES256"},
		})
	})
	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.jwksHit++
		kid := f.kid
		f.mu.Unlock()
		e := big.NewInt(int64(f.rsaKey.E)).Bytes()
		enc := base64.RawURLEncoding.EncodeToString
		pad := func(b []byte) []byte { return append(make([]byte, 32-len(b)), b...) }
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{
			map[string]any{"kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256", "n": enc(f.rsaKey.N.Bytes()), "e": enc(e)},
			map[string]any{"kty": "EC", "kid": kid + "-ec", "use": "sig", "crv": "P-256", "x": enc(pad(f.ecKey.X.Bytes())), "y": enc(pad(f.ecKey.Y.Bytes()))},
			map[string]any{"kty": "oct", "kid": "hmac", "k": enc([]byte("shared"))},
		}})
	})
	mux.HandleFunc("POST /token", f.token)
	mux.HandleFunc("GET /userinfo", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		ui := f.userinfo
		f.mu.Unlock()
		if ui == nil || r.Header.Get("Authorization") != "Bearer access-123" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(ui)
	})
	f.srv = httptest.NewTLSServer(mux)
	t.Cleanup(f.srv.Close)
	f.issuer = f.srv.URL + "/realms/main"
	return f
}

func (f *fakeIdP) token(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tokenHit++
	_ = r.ParseForm()
	ci, ok := f.codes[r.PostForm.Get("code")]
	delete(f.codes, r.PostForm.Get("code"))
	sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	switch {
	case !ok, r.PostForm.Get("grant_type") != "authorization_code":
		w.WriteHeader(400)
		_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
		return
	case base64.RawURLEncoding.EncodeToString(sum[:]) != ci.challenge:
		w.WriteHeader(400)
		_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"PKCE"}`))
		return
	case r.PostForm.Get("client_id") != "anchorage" || r.PostForm.Get("client_secret") != "s3cret" || r.PostForm.Get("redirect_uri") != ci.redirect:
		w.WriteHeader(401)
		_, _ = w.Write([]byte(`{"error":"invalid_client"}`))
		return
	}
	now := time.Now().Unix()
	claims := map[string]any{"iss": f.issuer, "aud": "anchorage", "sub": ci.sub, "exp": now + 300, "iat": now, "nonce": ci.nonce,
		"preferred_username": "kate", "email": "kate@example.com", "name": "Kate K", "groups": []string{"/devops", "/team-a"}}
	for k, v := range f.claims {
		if v == nil {
			delete(claims, k)
		} else {
			claims[k] = v
		}
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "access-123", "token_type": "Bearer", "id_token": f.sign(claims)})
}

func (f *fakeIdP) sign(claims map[string]any) string {
	enc := base64.RawURLEncoding.EncodeToString
	hdr := map[string]any{"alg": f.alg, "typ": "JWT", "kid": f.kid}
	if f.alg == "ES256" {
		hdr["kid"] = f.kid + "-ec"
	}
	hb, _ := json.Marshal(hdr)
	cb, _ := json.Marshal(claims)
	signing := enc(hb) + "." + enc(cb)
	digest := sha256.Sum256([]byte(signing))
	var sig []byte
	switch f.alg {
	case "RS256":
		sig, _ = rsa.SignPKCS1v15(rand.Reader, f.rsaKey, crypto.SHA256, digest[:])
	case "ES256":
		r, s, _ := ecdsa.Sign(rand.Reader, f.ecKey, digest[:])
		sig = append(append(make([]byte, 32-len(r.Bytes())), r.Bytes()...), append(make([]byte, 32-len(s.Bytes())), s.Bytes()...)...)
	case "HS256":
		sig = digest[:]
	}
	return signing + "." + enc(sig)
}

// ---------- OIDC browser flow ----------

var noFollow = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

// startLogin runs /start and returns the IdP authorization URL and the
// binding cookie.
func (e *env) startLogin(providerID int64, next string) (*url.URL, *http.Cookie) {
	e.t.Helper()
	path := e.srv.URL + "/api/v1/auth/oidc/" + itoa(providerID) + "/start"
	if next != "" {
		path += "?next=" + url.QueryEscape(next)
	}
	resp, err := noFollow.Get(path)
	if err != nil {
		e.t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		e.t.Fatalf("start: %d", resp.StatusCode)
	}
	loc, _ := url.Parse(resp.Header.Get("Location"))
	var ck *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == ssoCookie && c.Path == ssoCookiePath {
			ck = c
		}
	}
	e.ck = ck
	return loc, ck
}

// callback calls the redirect URI and returns the Location.
func (e *env) callback(providerID int64, query url.Values, ck *http.Cookie) string {
	e.t.Helper()
	req, _ := http.NewRequest("GET", e.srv.URL+"/api/v1/auth/oidc/"+itoa(providerID)+"/callback?"+query.Encode(), nil)
	if ck != nil {
		req.AddCookie(ck)
	}
	resp, err := noFollow.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		e.t.Fatalf("callback: %d", resp.StatusCode)
	}
	return resp.Header.Get("Location")
}

// ssoLogin performs a full sign-in at idp for subject sub and returns the
// final Location of the callback.
func (e *env) ssoLogin(idp *fakeIdP, providerID int64, sub string) string {
	e.t.Helper()
	loc, ck := e.startLogin(providerID, "")
	q := loc.Query()
	if !strings.HasPrefix(loc.String(), idp.srv.URL+"/auth?") || q.Get("code_challenge_method") != "S256" || q.Get("response_type") != "code" ||
		q.Get("client_id") != "anchorage" || q.Get("state") == "" || q.Get("nonce") == "" || !strings.Contains(q.Get("scope"), "openid") {
		e.t.Fatalf("authorization URL: %s", loc)
	}
	if q.Get("redirect_uri") != e.srv.URL+"/api/v1/auth/oidc/"+itoa(providerID)+"/callback" {
		e.t.Fatalf("redirect_uri: %s", q.Get("redirect_uri"))
	}
	if ck == nil || !ck.HttpOnly || ck.SameSite != http.SameSiteLaxMode {
		e.t.Fatalf("binding cookie: %+v", ck)
	}
	idp.mu.Lock()
	idp.codes["code-"+sub] = codeInfo{nonce: q.Get("nonce"), challenge: q.Get("code_challenge"), redirect: q.Get("redirect_uri"), sub: sub}
	idp.mu.Unlock()
	return e.callback(providerID, url.Values{"code": {"code-" + sub}, "state": {q.Get("state")}}, ck)
}

// codeFrom extracts the one-time code from "/#/sso?code=...".
func codeFrom(t *testing.T, loc string) string {
	t.Helper()
	if !strings.HasPrefix(loc, "/#/sso?") {
		t.Fatalf("expected /#/sso redirect, got %q", loc)
	}
	q, _ := url.ParseQuery(strings.TrimPrefix(loc, "/#/sso?"))
	if q.Get("token") != "" || strings.Contains(loc, auth.SessionPrefix) {
		t.Fatalf("session token in the redirect URL: %q", loc)
	}
	code := q.Get("code")
	if len(code) < 40 {
		t.Fatalf("no one-time code in %q", loc)
	}
	return code
}

// exchange redeems a one-time code with the binding cookie ck (nil: none)
// and returns the status and the response.
func (e *env) exchange(code string, ck *http.Cookie) (int, map[string]any) {
	e.t.Helper()
	b, _ := json.Marshal(map[string]string{"code": code})
	req, _ := http.NewRequest("POST", e.srv.URL+"/api/v1/auth/sso/exchange", bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Requested-With", "XMLHttpRequest")
	if ck != nil {
		req.AddCookie(ck)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

// tokenFrom redeems the code of a /#/sso redirect with the binding cookie
// of the last startLogin and returns the session token.
func (e *env) tokenFrom(loc string) string {
	e.t.Helper()
	code := codeFrom(e.t, loc)
	st, out := e.exchange(code, e.ck)
	tok, _ := out["token"].(string)
	if st != 200 || !strings.HasPrefix(tok, auth.SessionPrefix) {
		e.t.Fatalf("exchange: %d %v", st, out)
	}
	return tok
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

// trustIdP makes the OIDC client trust the fake IdP's TLS certificate.
func (e *env) trustIdP(idp *fakeIdP) {
	c := idp.srv.Client()
	c.Timeout = 15 * time.Second
	e.m.oidc.http = c
}
