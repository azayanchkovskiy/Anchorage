package sso

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"anchorage/internal/auth"
	"anchorage/internal/store"
)

// Regression tests of round 14 (findings of the round 13 review).

// R13-M1: anonymous /start requests keep nothing on the server; 20 000 of
// them do not block a real user's sign-in.
func TestR14StartIsStateless(t *testing.T) {
	e := newEnv(t)
	idp := newIdP(t)
	id := e.createOIDC(idp, PresetKeycloak)
	path := "/api/v1/auth/oidc/" + itoa(id) + "/start"
	h := e.srv.Config.Handler
	for i := 0; i < 20000; i++ {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		if rec.Code != http.StatusFound || !strings.HasPrefix(rec.Header().Get("Location"), idp.srv.URL+"/auth?") {
			t.Fatalf("start %d: %d %s", i, rec.Code, rec.Header().Get("Location"))
		}
	}
	e.m.oidc.used.mu.Lock()
	used := len(e.m.oidc.used.m)
	e.m.oidc.used.mu.Unlock()
	e.m.grants.mu.Lock()
	gs := len(e.m.grants.m)
	e.m.grants.mu.Unlock()
	if used != 0 || gs != 0 {
		t.Fatalf("anonymous starts stored state: used=%d grants=%d", used, gs)
	}
	// A real user still signs in.
	tok := e.tokenFrom(e.ssoLogin(idp, id, "sub-real"))
	if e.me(cred{bearer: tok})["name"] != "kate" {
		t.Fatal("real sign-in after the flood")
	}
	// A forged / tampered state is refused.
	loc, ck := e.startLogin(id, "")
	st := loc.Query().Get("state")
	tampered := st[:len(st)-2] + "AA"
	if got := e.callback(id, url.Values{"code": {"x"}, "state": {tampered}}, ck); got != "/#/login?sso_error=state" {
		t.Fatalf("tampered state: %s", got)
	}
	// A state of another provider is refused.
	if got := e.callback(id+1, url.Values{"code": {"x"}, "state": {st}}, ck); got != "/#/login?sso_error=state" {
		t.Fatalf("state of another provider: %s", got)
	}
	// An expired state is refused.
	e.m.oidc.now = func() time.Time { return time.Now().Add(pendingTTL + time.Minute) }
	if got := e.callback(id, url.Values{"code": {"x"}, "state": {st}}, ck); got != "/#/login?sso_error=state" {
		t.Fatalf("expired state: %s", got)
	}
}

// R13-M2: required_groups and default_role "none".
func TestR14RequiredGroupsAndDefaultNone(t *testing.T) {
	e := newEnv(t)
	idp := newIdP(t)
	id := e.createOIDC(idp, PresetKeycloak)
	path := "/api/v1/admin/auth/providers/" + itoa(id)
	cfg := map[string]any{"issuer_url": idp.issuer, "client_id": "anchorage", "required_groups": []string{" staff ", "", "/ops"}}
	var pv providerView
	if code := e.do(adminC, "PUT", path, map[string]any{"config": cfg}, &pv); code != 200 {
		t.Fatalf("set required_groups: %d", code)
	}
	if strings.Join(pv.Config.RequiredGroups, ",") != "staff,/ops" {
		t.Fatalf("required_groups: %v", pv.Config.RequiredGroups)
	}
	// kate has /devops and /team-a: refused.
	if got := e.ssoLogin(idp, id, "sub-kate"); got != "/#/login?sso_error=forbidden" {
		t.Fatalf("login outside required groups: %s", got)
	}
	if _, err := e.d.Store.GetUserByName(context.Background(), "kate"); err == nil {
		t.Fatal("user created although refused")
	}
	// In a required group ("ops" matches "/ops"): admitted.
	idp.claims["groups"] = []string{"/ops"}
	tok := e.tokenFrom(e.ssoLogin(idp, id, "sub-kate"))
	if me := e.me(cred{bearer: tok}); me["system_role"] != "viewer" {
		t.Fatalf("admitted user: %v", me)
	}
	// Leaving the group: refused, and the old session and CLI secret end.
	if err := e.d.Store.SetCLISecret(context.Background(), userID(t, e, "kate"), auth.HashRobotSecret("cli")); err != nil {
		t.Fatal(err)
	}
	idp.claims["groups"] = []string{"/other"}
	if got := e.ssoLogin(idp, id, "sub-kate"); got != "/#/login?sso_error=forbidden" {
		t.Fatalf("login after leaving the group: %s", got)
	}
	e.expect(cred{bearer: tok}, "GET", "/api/v1/me", nil, 401)
	e.expect(cred{user: "kate", pass: "cli"}, "GET", "/api/v1/me", nil, 401)

	// default_role none: no mapping matched -> refused; a mapped group -> in.
	cfg = map[string]any{"issuer_url": idp.issuer, "client_id": "anchorage", "default_role": "none"}
	if code := e.do(adminC, "PUT", path, map[string]any{"config": cfg}, &pv); code != 200 || pv.Config.DefaultRole != DefaultRoleNone {
		t.Fatalf("default_role none: %d %+v", code, pv.Config)
	}
	idp.claims["groups"] = []string{"/strangers"}
	if got := e.ssoLogin(idp, id, "sub-x"); got != "/#/login?sso_error=forbidden" {
		t.Fatalf("unmapped user with default none: %s", got)
	}
	idp.claims["groups"] = []string{"/team-a"} // project mapping only
	tok = e.tokenFrom(e.ssoLogin(idp, id, "sub-kate"))
	// Only a project mapping matched: no system role (rights come from the
	// mapping; no Viewer ceiling on the mapped project role).
	if me := e.me(cred{bearer: tok}); me["system_role"] != "no_role" {
		t.Fatalf("project-only mapping with default none: %v", me["system_role"])
	}
	e.expect(adminC, "PUT", path, map[string]any{"config": map[string]any{"issuer_url": idp.issuer, "client_id": "anchorage", "default_role": "root"}}, 400)
	if !e.audited("sso_login_failed", "provider:") {
		t.Fatal("refusal not audited")
	}
}

// R13-M3: LDAP memberOf short names match only below group_base_dn; DNs
// are compared canonically.
func TestR14LDAPLookAlikeGroup(t *testing.T) {
	e := newEnv(t)
	dir := newDir()
	dir.entries[0].attrs["memberOf"] = []string{"cn=admins,ou=evil,dc=corp", "CN=Team-A, OU=Groups,DC=corp"}
	e.useDir(dir)
	id := e.createLDAP(GroupsMemberOf)
	e.expect(adminC, "PUT", "/api/v1/admin/auth/providers/"+itoa(id)+"/mappings", map[string]any{"mappings": []any{
		map[string]any{"external_group": "admins", "system_role": "admin"},
		map[string]any{"external_group": "cn=team-a,ou=groups,dc=corp", "system_role": "devops"},
	}}, 200)
	code, out := e.login("ivan", "ivan-pass")
	if code != 200 {
		t.Fatalf("login: %d", code)
	}
	if me := e.me(cred{bearer: out["token"].(string)}); me["system_role"] != "devops" {
		t.Fatalf("look-alike group granted %v (want devops from the full DN)", me["system_role"])
	}
	// The same group below group_base_dn matches by its short name.
	dir.entries[0].attrs["memberOf"] = []string{"cn=Admins,ou=groups,dc=corp"}
	e.d.Auth.InvalidateCache()
	if _, out = e.login("ivan", "ivan-pass"); out["token"] == nil {
		t.Fatal("login")
	}
	if me := e.me(cred{bearer: out["token"].(string)}); me["system_role"] != "admin" {
		t.Fatalf("short name below the base: %v", me["system_role"])
	}
	// Helpers.
	if !dnUnder("CN=x, OU=Groups ,DC=Corp", "ou=groups,dc=corp") || dnUnder("cn=x,ou=evil,dc=corp", "ou=groups,dc=corp") ||
		dnUnder("ou=groups,dc=corp", "ou=groups,dc=corp") || dnUnder("cn=x,ou=groups,dc=corp,dc=evil", "ou=groups,dc=corp") {
		t.Fatal("dnUnder")
	}
	if a, _ := canonDN("CN=Team A, OU=Groups,DC=corp"); a != "cn=team a,ou=groups,dc=corp" {
		t.Fatalf("canonDN: %q", a)
	}
	// GitLab paths: a mapping "admins" never matches "org/admins".
	if len(matchMappings(TypeOIDC, []*store.GroupMapping{{ExternalGroup: "admins"}}, []string{"org/admins"})) != 0 {
		t.Fatal("bare name matched a subgroup path")
	}
}

// R13-M4: a CLI secret needs the current password (or a fresh SSO login);
// password resets end sessions and the CLI secret; admin actions.
func TestR14CLISecretReauthAndSessions(t *testing.T) {
	e := newEnv(t)
	_, out := e.login("alice", aliceC.pass)
	tok := out["token"].(string)
	_, out2 := e.login("alice", aliceC.pass)
	tok2 := out2["token"].(string)
	body := e.expect(cred{bearer: tok}, "POST", "/api/v1/me/cli-secret", nil, 403)
	if !strings.Contains(body, "password_required") {
		t.Fatalf("no password: %s", body)
	}
	if body := e.expect(cred{bearer: tok}, "POST", "/api/v1/me/cli-secret", map[string]any{"password": "wrong-pass1"}, 403); !strings.Contains(body, "password_incorrect") {
		t.Fatalf("wrong password: %s", body)
	}
	var s map[string]string
	if code := e.do(cred{bearer: tok}, "POST", "/api/v1/me/cli-secret", map[string]any{"password": aliceC.pass}, &s); code != 200 {
		t.Fatalf("with password: %d", code)
	}
	// The CLI secret itself is not accepted as the "current password".
	e.expect(cred{bearer: tok}, "POST", "/api/v1/me/cli-secret", map[string]any{"password": s["secret"]}, 403)

	// Own password change: other sessions end, the current one stays.
	e.expect(cred{bearer: tok}, "POST", "/api/v1/me/password", map[string]any{"old_password": aliceC.pass, "new_password": "Changed123"}, 204)
	e.me(cred{bearer: tok})
	e.expect(cred{bearer: tok2}, "GET", "/api/v1/me", nil, 401)

	// Admin password reset: every session and the CLI secret end.
	e.me(cred{user: "alice", pass: s["secret"]})
	e.expect(adminC, "PUT", "/api/v1/users/"+itoa(userID(t, e, "alice")), map[string]any{"password": "Reset12345"}, 200)
	e.expect(cred{bearer: tok}, "GET", "/api/v1/me", nil, 401)
	e.d.Auth.InvalidateCache()
	e.expect(cred{user: "alice", pass: s["secret"]}, "GET", "/api/v1/me", nil, 401)

	// Admin actions: end sessions, revoke the CLI secret.
	_, out = e.login("alice", "Reset12345")
	tok = out["token"].(string)
	e.do(cred{bearer: tok}, "POST", "/api/v1/me/cli-secret", map[string]any{"password": "Reset12345"}, &s)
	aid := itoa(userID(t, e, "alice"))
	e.expect(cred{bearer: tok}, "DELETE", "/api/v1/users/"+aid+"/sessions", nil, 403)
	e.expect(adminC, "DELETE", "/api/v1/users/"+aid+"/cli-secret", nil, 204)
	e.expect(cred{user: "alice", pass: s["secret"]}, "GET", "/api/v1/me", nil, 401)
	e.expect(adminC, "DELETE", "/api/v1/users/"+aid+"/sessions", nil, 204)
	e.expect(cred{bearer: tok}, "GET", "/api/v1/me", nil, 401)
	e.expect(adminC, "DELETE", "/api/v1/users/99999/sessions", nil, 404)
	if !e.audited("end_user_sessions", "user:alice") {
		t.Fatal("end sessions not audited")
	}

	// OIDC user: no password; a fresh sign-in is required.
	idp := newIdP(t)
	id := e.createOIDC(idp, PresetKeycloak)
	ktok := e.tokenFrom(e.ssoLogin(idp, id, "sub-kate"))
	if code := e.do(cred{bearer: ktok}, "POST", "/api/v1/me/cli-secret", nil, &s); code != 200 {
		t.Fatalf("fresh sso login: %d", code)
	}
	if _, err := e.d.Store.DB.Exec(`UPDATE sessions SET created_at=? WHERE user_id=?`, time.Now().Add(-11*time.Minute).UTC(), userID(t, e, "kate")); err != nil {
		t.Fatal(err)
	}
	e.d.Store.Cache().Flush(context.Background()) // raw SQL bypasses the Redis cache (ANCHORAGE_TEST_REDIS)
	if body := e.expect(cred{bearer: ktok}, "POST", "/api/v1/me/cli-secret", nil, 403); !strings.Contains(body, "reauth_required") {
		t.Fatalf("stale sso session: %s", body)
	}
	// The CLI secret cannot mint another one either.
	e.expect(cred{user: "kate", pass: s["secret"]}, "POST", "/api/v1/me/cli-secret", nil, 403)

	// An administrator cannot set a password on an SSO user (unless converting).
	kid := itoa(userID(t, e, "kate"))
	e.expect(adminC, "PUT", "/api/v1/users/"+kid, map[string]any{"password": "Local12345"}, 400)
	e.expect(adminC, "PUT", "/api/v1/users/"+kid, map[string]any{"email": "k@x", "convert_to_local": true}, 400)
	e.expect(adminC, "PUT", "/api/v1/users/"+kid, map[string]any{"password": "Local12345", "convert_to_local": true}, 200)
	u, _ := e.d.Store.GetUserByName(context.Background(), "kate")
	if u.Source != store.SourceLocal || u.ProviderID != nil || u.CLISecretSet {
		t.Fatalf("converted user: %+v", u)
	}
	members, _ := e.d.Store.ListMembers(context.Background(), mustProject(t, e, "alpha").ID)
	if !hasMember(members, "kate", store.RoleDeveloper, "manual") {
		t.Fatalf("idp memberships not kept as manual: %+v", members)
	}
	if code, _ := e.login("kate", "Local12345"); code != 200 {
		t.Fatalf("converted user login: %d", code)
	}
}

// R13-L5: user names are case-insensitive.
func TestR14UsernameCaseInsensitive(t *testing.T) {
	e := newEnv(t)
	e.expect(adminC, "POST", "/api/v1/users", map[string]any{"username": "ALICE", "password": "Passw0rd123"}, 409)
	if code, out := e.login("Alice", aliceC.pass); code != 200 || out["user"].(map[string]any)["name"] != "alice" {
		t.Fatalf("login with another case: %d %v", code, out)
	}
	// The failed-login backoff is shared between spellings.
	old := auth.LoginFreeFailures
	t.Cleanup(func() { auth.LoginFreeFailures = old })
	auth.LoginFreeFailures = 1
	e.login("ALICE", "bad-pass-1")
	e.login("Alice", "bad-pass-2")
	if code, _ := e.login("alice", aliceC.pass); code != 429 {
		t.Fatalf("backoff by another spelling: %d", code)
	}
	// An IdP user named "Alice" does not take over the local alice.
	idp := newIdP(t)
	id := e.createOIDC(idp, PresetKeycloak)
	idp.claims["preferred_username"] = "Alice"
	if got := e.ssoLogin(idp, id, "sub-A"); got != "/#/login?sso_error=conflict" {
		t.Fatalf("case variant of a local user: %s", got)
	}
}

// R13-L6: no external_url -> no OIDC sign-in (never a Host-derived
// redirect_uri).
func TestR14NoExternalURL(t *testing.T) {
	e := newEnv(t)
	idp := newIdP(t)
	id := e.createOIDC(idp, PresetKeycloak)
	loc, ck := e.startLogin(id, "")
	e.d.Config.ExternalURL = ""
	req, _ := http.NewRequest("GET", e.srv.URL+"/api/v1/auth/oidc/"+itoa(id)+"/start", nil)
	req.Host = "evil.example"
	resp, err := noFollow.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if got := resp.Header.Get("Location"); got != "/#/login?sso_error=config" {
		t.Fatalf("start without external_url: %s", got)
	}
	if got := e.callback(id, url.Values{"code": {"c"}, "state": {loc.Query().Get("state")}}, ck); got != "/#/login?sso_error=config" {
		t.Fatalf("callback without external_url: %s", got)
	}
	var pv providerView
	e.do(adminC, "GET", "/api/v1/admin/auth/providers/"+itoa(id), nil, &pv)
	if pv.RedirectURL != "" {
		t.Fatalf("redirect url derived from the request: %s", pv.RedirectURL)
	}
}

// R13-L7: the callback hands out a one-time code bound to the browser.
func TestR14ExchangeCode(t *testing.T) {
	e := newEnv(t)
	idp := newIdP(t)
	id := e.createOIDC(idp, PresetKeycloak)
	loc := e.ssoLogin(idp, id, "sub-kate")
	code := codeFrom(t, loc)
	victim := &http.Cookie{Name: ssoCookie, Value: randToken(32)}
	if st, _ := e.exchange(code, victim); st != 401 {
		t.Fatalf("code with another browser's cookie: %d", st)
	}
	// The failed attempt consumed the code.
	if st, _ := e.exchange(code, e.ck); st != 401 {
		t.Fatalf("code reused: %d", st)
	}
	// No cookie at all.
	code = codeFrom(t, e.ssoLogin(idp, id, "sub-kate"))
	if st, _ := e.exchange(code, nil); st != 401 {
		t.Fatalf("code without cookie: %d", st)
	}
	// Valid once.
	code = codeFrom(t, e.ssoLogin(idp, id, "sub-kate"))
	if st, out := e.exchange(code, e.ck); st != 200 || !strings.HasPrefix(out["token"].(string), auth.SessionPrefix) {
		t.Fatalf("exchange: %d %v", st, out)
	}
	if st, _ := e.exchange(code, e.ck); st != 401 {
		t.Fatalf("second exchange: %d", st)
	}
	// Expired.
	code = codeFrom(t, e.ssoLogin(idp, id, "sub-kate"))
	e.m.grants.mu.Lock()
	for _, g := range e.m.grants.m {
		g.expires = time.Now().Add(-time.Second)
	}
	e.m.grants.mu.Unlock()
	if st, _ := e.exchange(code, e.ck); st != 401 {
		t.Fatalf("expired code: %d", st)
	}
	// Cross-site POSTs are refused by the CSRF guard.
	code = codeFrom(t, e.ssoLogin(idp, id, "sub-kate"))
	req, _ := http.NewRequest("POST", e.srv.URL+"/api/v1/auth/sso/exchange", strings.NewReader(`{"code":"`+code+`"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "https://evil.example")
	req.AddCookie(e.ck)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("cross-origin exchange: %d", resp.StatusCode)
	}
	// A binding cookie of the pre-round-14 path is accepted next to the new one.
	loc2, ck := e.startLogin(id, "")
	q := loc2.Query()
	idp.mu.Lock()
	idp.codes["c2"] = codeInfo{nonce: q.Get("nonce"), challenge: q.Get("code_challenge"), redirect: q.Get("redirect_uri"), sub: "sub-kate"}
	idp.mu.Unlock()
	creq, _ := http.NewRequest("GET", e.srv.URL+"/api/v1/auth/oidc/"+itoa(id)+"/callback?"+url.Values{"code": {"c2"}, "state": {q.Get("state")}}.Encode(), nil)
	creq.AddCookie(&http.Cookie{Name: ssoCookie, Value: randToken(32)}) // stale legacy cookie first
	creq.AddCookie(ck)
	cresp, err := noFollow.Do(creq)
	if err != nil {
		t.Fatal(err)
	}
	cresp.Body.Close()
	codeFrom(t, cresp.Header.Get("Location"))
}

// R13-L8: plain-text transports need allow_insecure.
func TestR14InsecureTransports(t *testing.T) {
	e := newEnv(t)
	create := func(preset string, cfg map[string]any) int {
		return e.do(adminC, "POST", "/api/v1/admin/auth/providers", map[string]any{"preset": preset, "name": "p" + randToken(4), "config": cfg}, nil)
	}
	if c := create("keycloak", map[string]any{"issuer_url": "http://kc.example/realms/a", "client_id": "a"}); c != 400 {
		t.Fatalf("http issuer: %d", c)
	}
	if c := create("keycloak", map[string]any{"issuer_url": "http://kc.example/realms/a", "client_id": "a", "allow_insecure": true}); c != 201 {
		t.Fatalf("http issuer with allow_insecure: %d", c)
	}
	ldapCfg := func(extra map[string]any) map[string]any {
		c := map[string]any{"url": "ldap://ldap.corp:389", "user_base_dn": "dc=corp"}
		for k, v := range extra {
			c[k] = v
		}
		return c
	}
	if c := create("ldap", ldapCfg(nil)); c != 400 {
		t.Fatalf("plain ldap: %d", c)
	}
	if c := create("ldap", ldapCfg(map[string]any{"start_tls": true})); c != 201 {
		t.Fatalf("ldap with StartTLS: %d", c)
	}
	if c := create("ldap", ldapCfg(map[string]any{"allow_insecure": true})); c != 201 {
		t.Fatalf("ldap with allow_insecure: %d", c)
	}
	// Discovery pointing to http:// endpoints is refused for an https issuer.
	idp := newIdP(t)
	e.trustIdP(idp)
	mux := http.NewServeMux()
	var plain *httptest.Server
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"issuer": "https://" + r.Host, "authorization_endpoint": plain.URL + "/auth",
			"token_endpoint": plain.URL + "/token", "jwks_uri": plain.URL + "/jwks"})
	})
	ts := httptest.NewTLSServer(mux)
	t.Cleanup(ts.Close)
	plain = httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(plain.Close)
	e.m.oidc.http = ts.Client()
	if _, err := e.m.oidc.discover(context.Background(), ts.URL, false, true); err == nil || !strings.Contains(err.Error(), "http://") {
		t.Fatalf("http endpoints accepted: %v", err)
	}
	if _, err := e.m.oidc.discover(context.Background(), ts.URL, true, true); err != nil {
		t.Fatalf("http endpoints with allow_insecure: %v", err)
	}
	// A stored plain ldap:// configuration (saved before round 14) is refused at dial time.
	if _, err := e.m.ldapDial(context.Background(), &Config{URL: "ldap://h:389"}); err == nil {
		t.Fatal("plain ldap dialed")
	}
}

// R13-L9: failed discovery is cached briefly; concurrent fetches are shared.
func TestR14DiscoveryFailureCacheAndSingleflight(t *testing.T) {
	var mu sync.Mutex
	hits := 0
	release := make(chan struct{})
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits++
		mu.Unlock()
		<-release
		http.Error(w, "down", http.StatusServiceUnavailable)
	})
	ts := httptest.NewTLSServer(mux)
	t.Cleanup(ts.Close)
	c := newOIDCClient()
	c.http = ts.Client()
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = c.discover(context.Background(), ts.URL, false, false)
		}()
	}
	// Let the goroutines pile up on the single flight, then fail it.
	deadline := time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		h := hits
		mu.Unlock()
		if h >= 1 || time.Now().After(deadline) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	close(release)
	wg.Wait()
	// Callers that arrived after the failure got the cached error.
	for i := 0; i < 5; i++ {
		if _, err := c.discover(context.Background(), ts.URL, false, false); err == nil {
			t.Fatal("discovery succeeded")
		}
	}
	mu.Lock()
	got := hits
	mu.Unlock()
	if got != 1 {
		t.Fatalf("discovery fetched %d times, want 1", got)
	}
	// After fetchFailTTL it is retried.
	c.now = func() time.Time { return time.Now().Add(fetchFailTTL + time.Second) }
	_, _ = c.discover(context.Background(), ts.URL, false, false)
	mu.Lock()
	got = hits
	mu.Unlock()
	if got != 2 {
		t.Fatalf("no retry after the failure TTL: %d", got)
	}
}

// R13-INFO: secrets must be re-entered when the server address changes;
// the last administrator is never demoted by a mapping; LDAPLogin tries the
// next provider; issuers with a trailing slash.
func TestR14ProviderInfoFixes(t *testing.T) {
	e := newEnv(t)
	idp := newIdP(t)
	id := e.createOIDC(idp, PresetKeycloak)
	path := "/api/v1/admin/auth/providers/" + itoa(id)
	e.expect(adminC, "PUT", path, map[string]any{"config": map[string]any{"issuer_url": "https://other.example/realms/main", "client_id": "anchorage"}}, 400)
	e.expect(adminC, "PUT", path, map[string]any{"config": map[string]any{"issuer_url": "https://other.example/realms/main", "client_id": "anchorage", "client_secret": "new"}}, 200)
	e.expect(adminC, "PUT", path, map[string]any{"config": map[string]any{"issuer_url": idp.issuer + "/", "client_id": "anchorage", "client_secret": "s3cret"}}, 200)

	dir := newDir()
	e.useDir(dir)
	lid := e.createLDAP(GroupsMemberOf)
	lpath := "/api/v1/admin/auth/providers/" + itoa(lid)
	base := map[string]any{"url": "ldaps://ldap.corp:636", "bind_dn": "cn=svc,dc=corp", "user_base_dn": "ou=people,dc=corp"}
	e.expect(adminC, "PUT", lpath, map[string]any{"config": base}, 200)
	moved := map[string]any{"url": "ldaps://evil.example:636", "bind_dn": "cn=svc,dc=corp", "user_base_dn": "ou=people,dc=corp"}
	e.expect(adminC, "PUT", lpath, map[string]any{"config": moved}, 400)
	rebound := map[string]any{"url": "ldaps://ldap.corp:636", "bind_dn": "cn=other,dc=corp", "user_base_dn": "ou=people,dc=corp"}
	e.expect(adminC, "PUT", lpath, map[string]any{"config": rebound}, 400)

	// LDAPLogin: a provider that refuses the user (required groups) does
	// not stop the next one.
	e.expect(adminC, "PUT", lpath, map[string]any{"config": map[string]any{"url": "ldaps://ldap.corp:636", "bind_dn": "cn=svc,dc=corp",
		"user_base_dn": "ou=people,dc=corp", "required_groups": []string{"cn=nobody,dc=corp"}}}, 200)
	var pv providerView
	if code := e.do(adminC, "POST", "/api/v1/admin/auth/providers", map[string]any{"preset": "ldap", "name": "Z second directory", "enabled": true,
		"config": map[string]any{"url": "ldaps://ldap.corp:636", "bind_dn": "cn=svc,dc=corp", "bind_password": "svc-pass", "user_base_dn": "ou=people,dc=corp"}}, &pv); code != 201 {
		t.Fatalf("second ldap: %d", code)
	}
	if code, _ := e.login("ivan", "ivan-pass"); code != 200 {
		t.Fatalf("login through the second directory: %d", code)
	}
	if u, _ := e.d.Store.GetUserByName(context.Background(), "ivan"); u.ProviderID == nil || *u.ProviderID != pv.ID {
		t.Fatalf("ivan provisioned by %v, want %d", u.ProviderID, pv.ID)
	}

	// Last administrator: an IdP mapping never demotes them.
	e.expect(adminC, "PUT", path+"/mappings", map[string]any{"mappings": []any{map[string]any{"external_group": "admins", "system_role": "admin"}}}, 200)
	idp.claims["groups"] = []string{"admins"}
	e.tokenFrom(e.ssoLogin(idp, id, "sub-boss"))
	if err := e.d.Store.SetUserSystemRole(context.Background(), userID(t, e, "admin"), store.SysDeveloper); err != nil {
		t.Fatal(err)
	}
	idp.claims["groups"] = []string{"nothing"}
	tok := e.tokenFrom(e.ssoLogin(idp, id, "sub-boss"))
	if me := e.me(cred{bearer: tok}); me["system_role"] != "admin" {
		t.Fatalf("last admin demoted: %v", me["system_role"])
	}
	if !e.audited("idp_demotion_blocked", "user:kate") {
		t.Fatal("blocked demotion not audited")
	}
}

// R13-INFO: an issuer whose discovery document ends with "/" (and whose
// tokens carry that exact iss) works with the configured issuer without it.
func TestR14IssuerTrailingSlash(t *testing.T) {
	e := newEnv(t)
	idp := newIdP(t)
	plainIssuer := idp.issuer
	idp.issuer = plainIssuer + "/"
	e.trustIdP(idp)
	var pv providerView
	if code := e.do(adminC, "POST", "/api/v1/admin/auth/providers", map[string]any{"preset": "keycloak", "name": "slash", "enabled": true,
		"config": map[string]any{"issuer_url": plainIssuer, "client_id": "anchorage", "client_secret": "s3cret"}}, &pv); code != 201 {
		t.Fatalf("create: %d", code)
	}
	tok := e.tokenFrom(e.ssoLogin(idp, pv.ID, "sub-slash"))
	if e.me(cred{bearer: tok})["name"] != "kate" {
		t.Fatal("login with trailing-slash issuer")
	}
	// A token whose iss differs from discovery (no slash) is refused.
	idp.claims["iss"] = plainIssuer
	if got := e.ssoLogin(idp, pv.ID, "sub-slash"); got != "/#/login?sso_error=token" {
		t.Fatalf("iss without the discovered slash: %s", got)
	}
}
