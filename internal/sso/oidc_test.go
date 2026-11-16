package sso

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"anchorage/internal/store"
)

// createOIDC creates an enabled Keycloak provider for idp with mappings:
// devops -> DevOps, team-a -> project "alpha" developer.
func (e *env) createOIDC(idp *fakeIdP, preset string) int64 {
	e.t.Helper()
	e.trustIdP(idp)
	var pv providerView
	if code := e.do(adminC, "POST", "/api/v1/admin/auth/providers", map[string]any{
		"preset": preset, "name": "Keycloak " + preset, "enabled": true,
		"config": map[string]any{"issuer_url": idp.issuer + "/", "client_id": "anchorage", "client_secret": "s3cret"},
	}, &pv); code != 201 {
		e.t.Fatalf("create provider: %d", code)
	}
	if pv.Type != TypeOIDC || !pv.ClientSecretSet || pv.Config.ClientSecret != "" || pv.Config.IssuerURL != idp.issuer {
		e.t.Fatalf("provider view: %+v", pv)
	}
	if pv.RedirectURL != e.srv.URL+"/api/v1/auth/oidc/"+itoa(pv.ID)+"/callback" {
		e.t.Fatalf("redirect url: %s", pv.RedirectURL)
	}
	if _, err := e.d.Store.GetProjectByName(context.Background(), "alpha"); err != nil {
		e.expect(adminC, "POST", "/api/v1/projects", map[string]any{"name": "alpha"}, 201)
	}
	e.expect(adminC, "PUT", "/api/v1/admin/auth/providers/"+itoa(pv.ID)+"/mappings", map[string]any{"mappings": []any{
		map[string]any{"external_group": "devops", "system_role": "devops"},
		map[string]any{"external_group": "team-a", "project": "alpha", "project_role": "developer"},
	}}, 200)
	return pv.ID
}

func TestOIDCLoginFlow(t *testing.T) {
	e := newEnv(t)
	idp := newIdP(t)
	id := e.createOIDC(idp, PresetKeycloak)

	// The secret is encrypted at rest.
	p, _ := e.d.Store.GetAuthProvider(context.Background(), id)
	if strings.Contains(string(p.Config), "s3cret") || !strings.Contains(string(p.Config), "enc:v1:") {
		t.Fatalf("client secret stored in clear: %s", p.Config)
	}
	// Public list for the login page.
	var pub []map[string]any
	e.do(anonC, "GET", "/api/v1/auth/providers", nil, &pub)
	if len(pub) != 1 || pub[0]["login_url"] != "/api/v1/auth/oidc/"+itoa(id)+"/start" || pub[0]["config"] != nil {
		t.Fatalf("public providers: %v", pub)
	}

	tok := e.tokenFrom(e.ssoLogin(idp, id, "sub-kate"))
	me := e.me(cred{bearer: tok})
	if me["name"] != "kate" || me["system_role"] != "devops" {
		t.Fatalf("me: %v", me)
	}
	u, err := e.d.Store.GetUserByName(context.Background(), "kate")
	if err != nil || u.Source != store.SourceOIDC || u.PasswordHash != "" || u.Email != "kate@example.com" || u.ExternalID != "sub-kate" {
		t.Fatalf("provisioned user: %+v %v", u, err)
	}
	members, _ := e.d.Store.ListMembers(context.Background(), mustProject(t, e, "alpha").ID)
	if !hasMember(members, "kate", store.RoleDeveloper, "idp") {
		t.Fatalf("idp membership missing: %+v", members)
	}
	if !e.audited("sso_login", "user:kate") || !e.audited("create_user", "user:kate") || !e.audited("add_member", "project:alpha/member:kate") {
		t.Fatal("sso login not audited")
	}

	// Groups change at the IdP: the role and membership follow on the next login.
	idp.claims["groups"] = []string{"viewers"}
	tok2 := e.tokenFrom(e.ssoLogin(idp, id, "sub-kate"))
	if me := e.me(cred{bearer: tok2}); me["system_role"] != "viewer" { // default role
		t.Fatalf("role after group change: %v", me["system_role"])
	}
	members, _ = e.d.Store.ListMembers(context.Background(), mustProject(t, e, "alpha").ID)
	if hasMember(members, "kate", "", "") {
		t.Fatalf("idp membership not removed: %+v", members)
	}
	// A manual membership is never removed by the IdP.
	e.expect(adminC, "POST", "/api/v1/projects/alpha/members", map[string]any{"username": "kate", "role": "guest"}, 201)
	e.tokenFrom(e.ssoLogin(idp, id, "sub-kate"))
	members, _ = e.d.Store.ListMembers(context.Background(), mustProject(t, e, "alpha").ID)
	if !hasMember(members, "kate", store.RoleGuest, "manual") {
		t.Fatalf("manual membership touched: %+v", members)
	}

	// Logout ends the session.
	e.expect(cred{bearer: tok2}, "POST", "/api/v1/auth/logout", nil, 204)
	e.expect(cred{bearer: tok2}, "GET", "/api/v1/me", nil, 401)
	if e.me(cred{bearer: tok})["name"] != "kate" {
		t.Fatal("other session ended too")
	}

	// Disabling the provider locks its users out at once.
	e.expect(adminC, "PUT", "/api/v1/admin/auth/providers/"+itoa(id), map[string]any{"enabled": false}, 200)
	e.expect(cred{bearer: tok}, "GET", "/api/v1/me", nil, 401)
	loc, _ := e.startLogin(id, "")
	if loc.String() != "/#/login?sso_error=provider" {
		t.Fatalf("start on disabled provider: %s", loc)
	}
	if !e.audited("disable_auth_provider", "auth_provider:") {
		t.Fatal("provider disable not audited")
	}
}

func TestOIDCNextAndES256(t *testing.T) {
	e := newEnv(t)
	idp := newIdP(t)
	idp.alg = "ES256"
	id := e.createOIDC(idp, PresetKeycloak)
	loc, ck := e.startLogin(id, "#/projects/alpha")
	q := loc.Query()
	idp.codes["c"] = codeInfo{nonce: q.Get("nonce"), challenge: q.Get("code_challenge"), redirect: q.Get("redirect_uri"), sub: "s-es"}
	final := e.callback(id, url.Values{"code": {"c"}, "state": {q.Get("state")}}, ck)
	e.tokenFrom(final)
	if !strings.HasSuffix(final, "&next="+url.QueryEscape("#/projects/alpha")) {
		t.Fatalf("next not kept: %s", final)
	}
	// An off-site next is dropped.
	if safeNext("https://evil.example/") != "" || safeNext("#/login") != "" || safeNext("#/x\\y") != "" || safeNext("#/ok") != "#/ok" {
		t.Fatal("safeNext")
	}
}

func TestOIDCRejections(t *testing.T) {
	e := newEnv(t)
	idp := newIdP(t)
	id := e.createOIDC(idp, PresetKeycloak)

	// Prepare an authorization; the mutator spoils one aspect.
	run := func(name string, mutate func(q url.Values, ck **http.Cookie), want string) {
		t.Helper()
		loc, ck := e.startLogin(id, "")
		q := loc.Query()
		idp.mu.Lock()
		idp.codes["code"] = codeInfo{nonce: q.Get("nonce"), challenge: q.Get("code_challenge"), redirect: q.Get("redirect_uri"), sub: "s-" + name}
		idp.mu.Unlock()
		cq := url.Values{"code": {"code"}, "state": {q.Get("state")}}
		c := ck
		if mutate != nil {
			mutate(cq, &c)
		}
		got := e.callback(id, cq, c)
		if got != "/#/login?sso_error="+want {
			t.Errorf("%s: got %q want sso_error=%s", name, got, want)
		}
	}
	run("no cookie", func(q url.Values, c **http.Cookie) { *c = nil }, "state")
	run("foreign cookie", func(q url.Values, c **http.Cookie) { *c = &http.Cookie{Name: ssoCookie, Value: randToken(32)} }, "state")
	run("unknown state", func(q url.Values, c **http.Cookie) { q.Set("state", "nope") }, "state")
	run("idp error", func(q url.Values, c **http.Cookie) { q.Set("error", "access_denied") }, "denied")
	run("bad code", func(q url.Values, c **http.Cookie) { q.Set("code", "other") }, "token")

	claimCase := func(name string, claims map[string]any, alg string) {
		t.Helper()
		idp.mu.Lock()
		idp.claims, idp.alg = claims, alg
		idp.mu.Unlock()
		run(name, nil, "token")
		idp.mu.Lock()
		idp.claims, idp.alg = map[string]any{}, "RS256"
		idp.mu.Unlock()
	}
	now := time.Now().Unix()
	claimCase("wrong nonce", map[string]any{"nonce": "evil"}, "RS256")
	claimCase("no nonce", map[string]any{"nonce": nil}, "RS256")
	claimCase("wrong audience", map[string]any{"aud": "other-client"}, "RS256")
	claimCase("azp mismatch", map[string]any{"aud": []string{"anchorage", "x"}, "azp": "x"}, "RS256")
	claimCase("wrong issuer", map[string]any{"iss": "https://evil.example/realms/main"}, "RS256")
	claimCase("expired", map[string]any{"exp": now - 120}, "RS256")
	claimCase("no exp", map[string]any{"exp": nil}, "RS256")
	claimCase("not yet valid", map[string]any{"nbf": now + 600}, "RS256")
	claimCase("future iat", map[string]any{"iat": now + 600}, "RS256")
	claimCase("alg none", nil, "none")
	claimCase("alg HS256", nil, "HS256")
	// Within the 60 s skew: accepted.
	idp.claims = map[string]any{"exp": now - 30, "preferred_username": "skewed"}
	loc, ck := e.startLogin(id, "")
	q := loc.Query()
	idp.codes["code"] = codeInfo{nonce: q.Get("nonce"), challenge: q.Get("code_challenge"), redirect: q.Get("redirect_uri"), sub: "s-skew"}
	e.tokenFrom(e.callback(id, url.Values{"code": {"code"}, "state": {q.Get("state")}}, ck))
	idp.claims = map[string]any{}

	// A state works once.
	loc, ck = e.startLogin(id, "")
	q = loc.Query()
	idp.codes["code"] = codeInfo{nonce: q.Get("nonce"), challenge: q.Get("code_challenge"), redirect: q.Get("redirect_uri"), sub: "s-once"}
	e.tokenFrom(e.callback(id, url.Values{"code": {"code"}, "state": {q.Get("state")}}, ck))
	if got := e.callback(id, url.Values{"code": {"code"}, "state": {q.Get("state")}}, ck); got != "/#/login?sso_error=state" {
		t.Fatalf("replayed state: %s", got)
	}
	// A local account is never taken over by an IdP user of the same name.
	idp.claims = map[string]any{"preferred_username": "alice"}
	loc, ck = e.startLogin(id, "")
	q = loc.Query()
	idp.codes["code"] = codeInfo{nonce: q.Get("nonce"), challenge: q.Get("code_challenge"), redirect: q.Get("redirect_uri"), sub: "s-alice"}
	if got := e.callback(id, url.Values{"code": {"code"}, "state": {q.Get("state")}}, ck); got != "/#/login?sso_error=conflict" {
		t.Fatalf("takeover of local user: %s", got)
	}
	// An invalid username is refused.
	idp.claims = map[string]any{"preferred_username": "bad name/"}
	loc, ck = e.startLogin(id, "")
	q = loc.Query()
	idp.codes["code"] = codeInfo{nonce: q.Get("nonce"), challenge: q.Get("code_challenge"), redirect: q.Get("redirect_uri"), sub: "s-bad"}
	if got := e.callback(id, url.Values{"code": {"code"}, "state": {q.Get("state")}}, ck); got != "/#/login?sso_error=username" {
		t.Fatalf("bad username: %s", got)
	}
	if !e.audited("sso_login_failed", "provider:") {
		t.Fatal("failed sso login not audited")
	}
}

func TestOIDCKeyRotation(t *testing.T) {
	e := newEnv(t)
	idp := newIdP(t)
	id := e.createOIDC(idp, PresetKeycloak)
	e.tokenFrom(e.ssoLogin(idp, id, "s1"))
	hits := idp.jwksHit
	e.tokenFrom(e.ssoLogin(idp, id, "s1"))
	if idp.jwksHit != hits {
		t.Fatal("JWKS not cached")
	}
	// The IdP rotates its key id: the unknown kid triggers one refetch
	// (allowed once a minute; move the cache back in time).
	idp.mu.Lock()
	idp.kid = "k2"
	idp.mu.Unlock()
	e.m.oidc.mu.Lock()
	for k, v := range e.m.oidc.jwks {
		v.fetched = v.fetched.Add(-2 * time.Minute)
		e.m.oidc.jwks[k] = v
	}
	e.m.oidc.mu.Unlock()
	e.tokenFrom(e.ssoLogin(idp, id, "s1"))
	if idp.jwksHit != hits+1 {
		t.Fatalf("JWKS refetch count: %d -> %d", hits, idp.jwksHit)
	}
}

func TestOIDCGitLabUserinfoGroups(t *testing.T) {
	e := newEnv(t)
	idp := newIdP(t)
	id := e.createOIDC(idp, PresetGitLab)
	// GitLab: username in "nickname", groups only in UserInfo.
	idp.claims = map[string]any{"groups": nil, "nickname": "gl-user", "preferred_username": nil}
	idp.userinfo = map[string]any{"sub": "gl-1", "groups": []string{"devops", "team-a"}}
	tok := e.tokenFrom(e.ssoLogin(idp, id, "gl-1"))
	me := e.me(cred{bearer: tok})
	if me["name"] != "gl-user" || me["system_role"] != "devops" {
		t.Fatalf("gitlab user: %v", me)
	}
	// UserInfo of another subject is ignored (no groups -> default role).
	idp.userinfo = map[string]any{"sub": "someone-else", "groups": []string{"devops"}}
	tok = e.tokenFrom(e.ssoLogin(idp, id, "gl-1"))
	if me := e.me(cred{bearer: tok}); me["system_role"] != "viewer" {
		t.Fatalf("userinfo with foreign sub used: %v", me["system_role"])
	}
}

func TestProviderAdminAPI(t *testing.T) {
	e := newEnv(t)
	idp := newIdP(t)
	// Only administrators manage providers.
	e.expect(aliceC, "GET", "/api/v1/admin/auth/providers", nil, 403)
	e.expect(anonC, "GET", "/api/v1/admin/auth/providers", nil, 401)
	e.expect(aliceC, "POST", "/api/v1/admin/auth/providers", map[string]any{"preset": "keycloak", "name": "x", "config": map[string]any{}}, 403)
	// Validation.
	e.expect(adminC, "POST", "/api/v1/admin/auth/providers", map[string]any{"preset": "keycloak", "name": "x", "config": map[string]any{"issuer_url": "ftp://x"}}, 400)
	e.expect(adminC, "POST", "/api/v1/admin/auth/providers", map[string]any{"preset": "keycloak", "name": "x", "config": map[string]any{"issuer_url": "https://kc/realms/a"}}, 400) // client_id
	e.expect(adminC, "POST", "/api/v1/admin/auth/providers", map[string]any{"type": "ldap", "preset": "keycloak", "name": "x", "config": map[string]any{}}, 400)
	e.expect(adminC, "POST", "/api/v1/admin/auth/providers", map[string]any{"preset": "ldap", "name": "x", "config": map[string]any{"url": "ldap://h", "user_base_dn": "dc=x", "user_filter": "(uid=*)"}}, 400)
	id := e.createOIDC(idp, PresetKeycloak)
	path := "/api/v1/admin/auth/providers/" + itoa(id)
	e.expect(adminC, "POST", "/api/v1/admin/auth/providers", map[string]any{"preset": "keycloak", "name": "keycloak KEYCLOAK", "config": map[string]any{"issuer_url": idp.issuer, "client_id": "a"}}, 409)

	// Update without a secret keeps the stored one.
	var pv providerView
	if code := e.do(adminC, "PUT", path, map[string]any{"config": map[string]any{"issuer_url": idp.issuer, "client_id": "anchorage", "groups_claim": "roles"}}, &pv); code != 200 {
		t.Fatal(code)
	}
	if !pv.ClientSecretSet || pv.Config.GroupsClaim != "roles" || pv.Config.UsernameClaim != "preferred_username" {
		t.Fatalf("update: %+v", pv)
	}
	e.expect(adminC, "PUT", path, map[string]any{"type": "ldap"}, 400)

	// Connection test.
	var res map[string]any
	e.do(adminC, "POST", path+"/test", nil, &res)
	if res["ok"] != true || res["signing_keys"] != float64(2) || res["issuer"] != idp.issuer {
		t.Fatalf("test: %v", res)
	}
	idp.srv.Close()
	e.do(adminC, "POST", path+"/test", nil, &res)
	if res["ok"] != false || res["error"] == "" {
		t.Fatalf("test with IdP down: %v", res)
	}

	// Mappings validation.
	mp := path + "/mappings"
	for _, bad := range []map[string]any{
		{"external_group": "", "system_role": "devops"},
		{"external_group": "g", "system_role": "root"},
		{"external_group": "g"},
		{"external_group": "g", "project": "missing", "project_role": "developer"},
		{"external_group": "g", "project": "alpha"},
		{"external_group": "g", "project_role": "developer"},
	} {
		e.expect(adminC, "PUT", mp, map[string]any{"mappings": []any{bad}}, 400)
	}
	var ms []store.GroupMapping
	e.do(adminC, "GET", mp, nil, &ms)
	if len(ms) != 2 || ms[1].Project != "alpha" || ms[1].ProjectRole != store.RoleDeveloper || ms[0].SystemRole != store.SysDevOps {
		t.Fatalf("mappings: %+v", ms)
	}
	if !e.audited("update_auth_mappings", "auth_provider:") || !e.audited("create_auth_provider", "auth_provider:") || !e.audited("update_auth_provider", "auth_provider:") {
		t.Fatal("provider changes not audited")
	}
	// Audit details never contain secrets.
	for _, a := range e.audit() {
		if strings.Contains(a.Detail, "s3cret") {
			t.Fatalf("secret in audit: %+v", a)
		}
	}
	// Delete.
	e.expect(adminC, "DELETE", path, nil, 204)
	e.expect(adminC, "GET", path, nil, 404)
	if !e.audited("delete_auth_provider", "auth_provider:") {
		t.Fatal("delete not audited")
	}
}

func mustProject(t *testing.T, e *env, name string) *store.Project {
	t.Helper()
	p, err := e.d.Store.GetProjectByName(context.Background(), name)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// hasMember: role "" matches any role, source "" any source.
func hasMember(ms []*store.Member, user string, role store.Role, source string) bool {
	for _, m := range ms {
		if m.Username == user && (role == "" || m.Role == role) && (source == "" || m.Source == source) {
			return true
		}
	}
	return false
}
