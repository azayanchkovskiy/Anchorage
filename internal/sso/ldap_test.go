package sso

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"anchorage/internal/auth"
	"anchorage/internal/store"
)

// ---------- fake directory ----------

type ldapEntry struct {
	dn       string
	password string
	attrs    map[string][]string
}

type fakeDir struct {
	mu       sync.Mutex
	entries  []*ldapEntry
	groups   []*ldapEntry // group entries (for group search)
	filters  []string     // every search filter seen
	binds    []string
	down     bool
	bindDN   string
	bindPass string
}

type fakeConn struct {
	d     *fakeDir
	bound string
}

func (c *fakeConn) Close() error { return nil }

func (c *fakeConn) Bind(dn, pw string) error {
	c.d.mu.Lock()
	defer c.d.mu.Unlock()
	c.d.binds = append(c.d.binds, dn)
	if pw == "" {
		return ldap.NewError(ldap.LDAPResultUnwillingToPerform, errors.New("empty password"))
	}
	if dn == c.d.bindDN && pw == c.d.bindPass {
		c.bound = dn
		return nil
	}
	for _, e := range c.d.entries {
		if e.dn == dn && e.password == pw {
			c.bound = dn
			return nil
		}
	}
	return ldap.NewError(ldap.LDAPResultInvalidCredentials, errors.New("invalid credentials"))
}

// Search matches the filter textually: a user entry matches when the
// filter equals the configured filter with its uid substituted (escaped);
// a group matches when its member list holds the DN in the filter.
func (c *fakeConn) Search(req *ldap.SearchRequest) (*ldap.SearchResult, error) {
	c.d.mu.Lock()
	defer c.d.mu.Unlock()
	c.d.filters = append(c.d.filters, req.Filter)
	if c.bound == "" {
		return nil, ldap.NewError(ldap.LDAPResultInsufficientAccessRights, errors.New("bind first"))
	}
	res := &ldap.SearchResult{}
	if strings.Contains(req.Filter, "member=") {
		for _, g := range c.d.groups {
			for _, m := range g.attrs["member"] {
				if strings.Contains(req.Filter, "(member="+ldap.EscapeFilter(m)+")") {
					res.Entries = append(res.Entries, ldap.NewEntry(g.dn, g.attrs))
				}
			}
		}
		return res, nil
	}
	for _, e := range c.d.entries {
		if req.Filter == strings.ReplaceAll(DefaultLDAPUserFilter, "{username}", ldap.EscapeFilter(e.attrs["uid"][0])) {
			res.Entries = append(res.Entries, ldap.NewEntry(e.dn, e.attrs))
		}
	}
	return res, nil
}

func (e *env) useDir(d *fakeDir) {
	e.m.dialLDAP = func(ctx context.Context, cfg *Config) (ldapConn, error) {
		d.mu.Lock()
		down := d.down
		d.mu.Unlock()
		if down {
			return nil, errors.New("dial tcp: connection refused")
		}
		return &fakeConn{d: d}, nil
	}
}

func newDir() *fakeDir {
	return &fakeDir{
		bindDN: "cn=svc,dc=corp", bindPass: "svc-pass",
		entries: []*ldapEntry{
			{dn: "uid=ivan,ou=people,dc=corp", password: "ivan-pass", attrs: map[string][]string{
				"uid": {"ivan"}, "mail": {"ivan@corp"}, "cn": {"Ivan P"},
				"memberOf": {"cn=infosec,ou=groups,dc=corp", "cn=team-a,ou=groups,dc=corp"}}},
			{dn: "uid=alice,ou=people,dc=corp", password: "ldap-alice", attrs: map[string][]string{"uid": {"alice"}}},
		},
		groups: []*ldapEntry{
			{dn: "cn=devops,ou=groups,dc=corp", attrs: map[string][]string{"cn": {"devops"}, "member": {"uid=ivan,ou=people,dc=corp"}}},
		},
	}
}

func (e *env) createLDAP(groupSource string) int64 {
	e.t.Helper()
	cfg := map[string]any{"url": "ldaps://ldap.corp:636", "bind_dn": "cn=svc,dc=corp", "bind_password": "svc-pass",
		"user_base_dn": "ou=people,dc=corp", "group_source": groupSource, "default_role": "developer"}
	cfg["group_base_dn"] = "ou=groups,dc=corp" // short names only for groups below it (R13-M3)
	var pv providerView
	if code := e.do(adminC, "POST", "/api/v1/admin/auth/providers", map[string]any{"preset": "ldap", "name": "Corp LDAP " + groupSource, "enabled": true, "config": cfg}, &pv); code != 201 {
		e.t.Fatalf("create ldap: %d", code)
	}
	if !pv.BindPasswordSet || pv.Config.BindPassword != "" || pv.Config.UserFilter != DefaultLDAPUserFilter || pv.RedirectURL != "" {
		e.t.Fatalf("ldap view: %+v", pv)
	}
	if _, err := e.d.Store.GetProjectByName(context.Background(), "alpha"); err != nil {
		e.expect(adminC, "POST", "/api/v1/projects", map[string]any{"name": "alpha"}, 201)
	}
	e.expect(adminC, "PUT", "/api/v1/admin/auth/providers/"+itoa(pv.ID)+"/mappings", map[string]any{"mappings": []any{
		map[string]any{"external_group": "infosec", "system_role": "infosec"},
		map[string]any{"external_group": "devops", "system_role": "devops"},
		map[string]any{"external_group": "team-a", "project": "alpha", "project_role": "maintainer"},
	}}, 200)
	return pv.ID
}

func (e *env) login(user, pass string) (int, map[string]any) {
	e.t.Helper()
	var out map[string]any
	code := e.do(anonC, "POST", "/api/v1/auth/login", map[string]any{"username": user, "password": pass}, &out)
	return code, out
}

func TestLDAPLoginMemberOf(t *testing.T) {
	e := newEnv(t)
	dir := newDir()
	e.useDir(dir)
	id := e.createLDAP(GroupsMemberOf)
	stored, _ := e.d.Store.GetAuthProvider(context.Background(), id)
	if strings.Contains(string(stored.Config), "svc-pass") {
		t.Fatal("bind password stored in clear")
	}

	code, out := e.login("ivan", "ivan-pass")
	if code != 200 {
		t.Fatalf("ldap login: %d %v", code, out)
	}
	tok, _ := out["token"].(string)
	me := e.me(cred{bearer: tok})
	if me["name"] != "ivan" || me["system_role"] != "infosec" {
		t.Fatalf("me: %v", me)
	}
	u, _ := e.d.Store.GetUserByName(context.Background(), "ivan")
	if u.Source != store.SourceLDAP || u.ExternalID != "uid=ivan,ou=people,dc=corp" || u.Email != "ivan@corp" || u.DisplayName != "Ivan P" {
		t.Fatalf("ldap user: %+v", u)
	}
	members, _ := e.d.Store.ListMembers(context.Background(), mustProject(t, e, "alpha").ID)
	if !hasMember(members, "ivan", store.RoleMaintainer, "idp") {
		t.Fatalf("membership: %+v", members)
	}
	// The LDAP password also works for CLI clients (Basic).
	if m := e.me(cred{user: "ivan", pass: "ivan-pass"}); m["name"] != "ivan" {
		t.Fatal("basic with ldap password")
	}
	// Wrong password / unknown user.
	if code, _ := e.login("ivan", "wrong"); code != 401 {
		t.Fatalf("wrong ldap password: %d", code)
	}
	if code, _ := e.login("nobody", "x"); code != 401 {
		t.Fatalf("unknown user: %d", code)
	}
	// Filter injection is escaped.
	dir.mu.Lock()
	dir.filters = nil
	dir.mu.Unlock()
	if code, _ := e.login("*)(uid=*", "x"); code != 401 {
		t.Fatalf("injection login: %d", code)
	}
	dir.mu.Lock()
	if len(dir.filters) == 0 {
		t.Fatal("no LDAP search for the injection attempt")
	}
	for _, f := range dir.filters {
		if strings.Contains(f, "(uid=*)") || !strings.Contains(f, `\2a\29\28uid=\2a`) {
			t.Fatalf("unescaped filter: %s", f)
		}
	}
	dir.mu.Unlock()
	// Local users first: alice's LDAP password does not open the local alice.
	if code, _ := e.login("alice", "ldap-alice"); code != 401 {
		t.Fatalf("ldap password accepted for local user: %d", code)
	}
	if code, _ := e.login("alice", aliceC.pass); code != 200 {
		t.Fatalf("local login: %d", code)
	}
	// Directory down: login fails, cleanly.
	dir.mu.Lock()
	dir.down = true
	dir.mu.Unlock()
	e.d.Auth.InvalidateCache()
	if code, _ := e.login("ivan", "ivan-pass"); code != 401 {
		t.Fatalf("login with directory down: %d", code)
	}
	dir.mu.Lock()
	dir.down = false
	dir.mu.Unlock()
	// Disabled provider: its users cannot log in.
	e.expect(adminC, "PUT", "/api/v1/admin/auth/providers/"+itoa(id), map[string]any{"enabled": false}, 200)
	if code, _ := e.login("ivan", "ivan-pass"); code != 401 {
		t.Fatalf("login via disabled provider: %d", code)
	}
	e.expect(cred{bearer: tok}, "GET", "/api/v1/me", nil, 401)
	if !e.audited("ldap_login", "user:ivan") {
		t.Fatal("ldap login not audited")
	}
}

func TestLDAPGroupSearchAndTest(t *testing.T) {
	e := newEnv(t)
	dir := newDir()
	e.useDir(dir)
	id := e.createLDAP(GroupsSearch)
	code, out := e.login("ivan", "ivan-pass")
	if code != 200 {
		t.Fatalf("login: %d %v", code, out)
	}
	if me := e.me(cred{bearer: out["token"].(string)}); me["system_role"] != "devops" {
		t.Fatalf("role from group search: %v", me["system_role"])
	}
	// Connection test with a user.
	var res map[string]any
	e.do(adminC, "POST", "/api/v1/admin/auth/providers/"+itoa(id)+"/test", map[string]any{"username": "ivan"}, &res)
	if res["ok"] != true || res["user_dn"] != "uid=ivan,ou=people,dc=corp" {
		t.Fatalf("test: %v", res)
	}
	if gs, _ := res["groups"].([]any); len(gs) == 0 {
		t.Fatalf("test groups: %v", res)
	}
	e.do(adminC, "POST", "/api/v1/admin/auth/providers/"+itoa(id)+"/test", map[string]any{"username": "ghost"}, &res)
	if res["ok"] != false {
		t.Fatalf("test unknown user: %v", res)
	}
	dir.bindPass = "changed"
	e.do(adminC, "POST", "/api/v1/admin/auth/providers/"+itoa(id)+"/test", nil, &res)
	if res["ok"] != false {
		t.Fatalf("test with bad bind: %v", res)
	}
}

func TestLoginEndpointAndCLISecret(t *testing.T) {
	e := newEnv(t)
	code, out := e.login("alice", aliceC.pass)
	if code != 200 {
		t.Fatalf("login: %d", code)
	}
	tok := out["token"].(string)
	if user, _ := out["user"].(map[string]any); user["name"] != "alice" || user["system_role"] != "developer" {
		t.Fatalf("login user: %v", out)
	}
	if exp, err := time.Parse(time.RFC3339, out["expires_at"].(string)); err != nil || time.Until(exp) < 11*time.Hour {
		t.Fatalf("expires_at: %v", out["expires_at"])
	}
	if m := e.me(cred{bearer: tok}); m["session"] != true {
		t.Fatalf("me via session: %v", m)
	}
	// Session tokens are not accepted by registry endpoints.
	req, _ := http.NewRequest("GET", e.srv.URL+"/v2/", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("session on /v2/: %d", resp.StatusCode)
	}
	// Robots use Basic.
	e.expect(anonC, "POST", "/api/v1/auth/login", map[string]any{"username": "robot$x", "password": "y"}, 400)
	e.expect(anonC, "POST", "/api/v1/auth/login", map[string]any{"username": "alice"}, 400)

	// CLI secret: generated, shown once, usable as Basic password; a new one
	// replaces the old.
	var s1, s2 map[string]string
	e.do(cred{bearer: tok}, "POST", "/api/v1/me/cli-secret", map[string]any{"password": aliceC.pass}, &s1)
	if len(s1["secret"]) < 40 || s1["username"] != "alice" {
		t.Fatalf("cli secret: %v", s1)
	}
	if m := e.me(cred{user: "alice", pass: s1["secret"]}); m["name"] != "alice" {
		t.Fatal("cli secret as basic password")
	}
	e.do(cred{bearer: tok}, "POST", "/api/v1/me/cli-secret", map[string]any{"password": aliceC.pass}, &s2)
	e.expect(cred{user: "alice", pass: s1["secret"]}, "GET", "/api/v1/me", nil, 401)
	e.me(cred{user: "alice", pass: s2["secret"]})
	e.expect(cred{bearer: tok}, "DELETE", "/api/v1/me/cli-secret", nil, 204)
	e.expect(cred{user: "alice", pass: s2["secret"]}, "GET", "/api/v1/me", nil, 401)
	e.expect(anonC, "POST", "/api/v1/me/cli-secret", nil, 401)
	if !e.audited("regenerate_cli_secret", "user:alice") || !e.audited("revoke_cli_secret", "user:alice") {
		t.Fatal("cli secret not audited")
	}

	// A password change ends the user's sessions.
	e.expect(adminC, "PUT", "/api/v1/users/"+itoa(userID(t, e, "alice")), map[string]any{"password": "NewPass123"}, 200)
	e.expect(cred{bearer: tok}, "GET", "/api/v1/me", nil, 401)

	// Lockout through the login endpoint.
	old := auth.LoginFreeFailures
	t.Cleanup(func() { auth.LoginFreeFailures = old })
	auth.LoginFreeFailures = 2
	var last int
	for i := 0; i < 4; i++ {
		last, _ = e.login("alice", "wrong-password")
	}
	resp2, _ := e.req(anonC, "POST", "/api/v1/auth/login", map[string]any{"username": "alice", "password": "NewPass123"})
	if last != 429 || resp2.StatusCode != 429 || resp2.Header.Get("Retry-After") == "" {
		t.Fatalf("lockout: last=%d then %d", last, resp2.StatusCode)
	}
}

func userID(t *testing.T, e *env, name string) int64 {
	t.Helper()
	u, err := e.d.Store.GetUserByName(context.Background(), name)
	if err != nil {
		t.Fatal(err)
	}
	return u.ID
}
