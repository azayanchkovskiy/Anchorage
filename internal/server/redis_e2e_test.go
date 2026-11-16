package server_test

// Redis (redis.url): web sessions and the record cache through the fully
// assembled server, and the number of database reads a typical web UI page
// load needs with and without the cache.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/alicebob/miniredis/v2"

	"anchorage/internal/config"
	"anchorage/internal/store"
)

// redisEnv is a server over a query-counting store, with Redis when mr is
// not nil.
func redisEnv(t *testing.T, mr *miniredis.Miniredis) (*r2env, *store.QueryCounter) {
	t.Helper()
	st, qc, err := store.OpenCounting()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	e := newR2Store(t, st, func(c *config.Config) {
		if mr != nil {
			c.Redis.URL = "redis://" + mr.Addr() + "/0"
		}
	})
	if mr != nil {
		t.Cleanup(func() { e.srv.Cache.Close() })
	}
	return e, qc
}

// browser sends requests with a session cookie, like a browser tab.
type browser struct {
	e      *r2env
	cookie string
}

func (b *browser) do(method, path string, body any) (int, []byte) {
	b.e.t.Helper()
	var rd *bytes.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rd = bytes.NewReader(raw)
	} else {
		rd = bytes.NewReader(nil)
	}
	req, _ := http.NewRequest(method, b.e.base+path, rd)
	req.Header.Set("Origin", b.e.base)
	req.Header.Set("X-Requested-With", "XMLHttpRequest")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if b.cookie != "" {
		req.AddCookie(&http.Cookie{Name: "anchorage_session", Value: b.cookie})
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		b.e.t.Fatal(err)
	}
	defer res.Body.Close()
	var buf bytes.Buffer
	buf.ReadFrom(res.Body)
	for _, c := range res.Cookies() {
		if c.Name == "anchorage_session" && c.Value != "" {
			b.cookie = c.Value
		}
	}
	return res.StatusCode, buf.Bytes()
}

func login(t *testing.T, e *r2env, user, pass string) *browser {
	t.Helper()
	b := &browser{e: e}
	if code, body := b.do("POST", "/api/v1/auth/login", map[string]string{"username": user, "password": pass}); code != 200 || b.cookie == "" {
		t.Fatalf("login %s: %d %s", user, code, body)
	}
	return b
}

// seed creates groups, projects and a developer who is a member of some.
func seedPageData(t *testing.T, e *r2env) {
	t.Helper()
	var g struct{ ID int64 }
	e.expect(e.json("POST", "/api/v1/groups", r2adm, map[string]any{"name": "Backend"}), 201, "group").JSON(t, &g)
	e.expect(e.json("POST", "/api/v1/groups", r2adm, map[string]any{"name": "Frontend"}), 201, "group")
	for i := 1; i <= 6; i++ {
		body := map[string]any{"name": fmt.Sprintf("svc%d", i), "group_id": g.ID}
		if i%2 == 0 {
			body["visibility"] = "internal"
		}
		e.expect(e.json("POST", "/api/v1/projects", r2adm, body), 201, "project")
	}
	e.expect(e.json("POST", "/api/v1/users", r2adm, map[string]any{"username": "dev", "password": "Devpass12345", "system_role": "developer"}), 201, "user")
	for _, p := range []string{"svc1", "svc3"} {
		e.expect(e.json("POST", "/api/v1/projects/"+p+"/members", r2adm, map[string]any{"username": "dev", "role": "developer"}), 201, "member")
	}
}

// pageLoad is what the web UI requests when a signed-in user opens a
// project page (boot: systeminfo, me, projects, groups, ecosystems; then
// the project and its members).
var pageLoad = []string{
	"/api/v1/systeminfo",
	"/api/v1/me",
	"/api/v1/projects",
	"/api/v1/groups",
	"/api/v1/ecosystems",
	"/api/v1/projects/svc1",
	"/api/v1/projects/svc1/members",
}

func loadPage(t *testing.T, b *browser) {
	t.Helper()
	for _, p := range pageLoad {
		if code, body := b.do("GET", p, nil); code != 200 {
			t.Fatalf("GET %s: %d %s", p, code, body)
		}
	}
}

func TestRedisPageLoadDatabaseReads(t *testing.T) {
	measure := func(withRedis bool) (cold, warm, warmExec int64) {
		var mr *miniredis.Miniredis
		if withRedis {
			mr = miniredis.RunT(t)
		}
		e, qc := redisEnv(t, mr)
		seedPageData(t, e)
		b := login(t, e, "dev", "Devpass12345")
		qc.Reset()
		loadPage(t, b)
		cold = qc.Queries()
		qc.Reset()
		loadPage(t, b)
		return cold, qc.Queries(), qc.Execs()
	}
	dbCold, dbWarm, dbExec := measure(false)
	rCold, rWarm, rExec := measure(true)
	t.Logf("DB reads per page load (%d requests): without Redis %d (repeat %d, writes %d); with Redis first %d, repeat %d (writes %d): -%d%%",
		len(pageLoad), dbCold, dbWarm, dbExec, rCold, rWarm, rExec, 100*(dbWarm-rWarm)/max(dbWarm, 1))
	if rWarm >= dbWarm {
		t.Fatalf("the cache saved nothing: %d vs %d reads", rWarm, dbWarm)
	}
	if rWarm*2 > dbWarm {
		t.Errorf("expected at least half of the reads saved: %d vs %d", rWarm, dbWarm)
	}
}

func TestRedisSessionsEndToEnd(t *testing.T) {
	mr := miniredis.RunT(t)
	e, qc := redisEnv(t, mr)
	seedPageData(t, e)
	tab1 := login(t, e, "dev", "Devpass12345")
	// A new tab shares the cookie: no new sign-in.
	tab2 := &browser{e: e, cookie: tab1.cookie}
	if code, _ := tab2.do("GET", "/api/v1/me", nil); code != 200 {
		t.Fatalf("new tab: %d", code)
	}
	// The session is answered from Redis: no sessions query at all.
	tab2.do("GET", "/api/v1/me", nil)
	qc.Reset()
	if code, _ := tab2.do("GET", "/api/v1/me", nil); code != 200 {
		t.Fatal("me")
	}
	if n := qc.Queries(); n != 0 {
		t.Errorf("GET /api/v1/me with a warm cache read the database %d times", n)
	}
	// Redis loses everything (restart without persistence): the database
	// still knows the session.
	mr.FlushAll()
	if code, _ := tab1.do("GET", "/api/v1/me", nil); code != 200 {
		t.Fatalf("after Redis flush: %d", code)
	}
	// No password hash ever reaches Redis.
	for _, k := range mr.Keys() {
		if v, err := mr.Get(k); err == nil && strings.Contains(v, "$2a$") {
			t.Fatalf("bcrypt hash in Redis key %s", k)
		}
	}
	// Logout ends the session for every tab.
	if code, _ := tab1.do("POST", "/api/v1/auth/logout", nil); code != 204 && code != 200 {
		t.Fatalf("logout: %d", code)
	}
	if code, _ := tab2.do("GET", "/api/v1/me", nil); code != 401 {
		t.Fatalf("tab after logout: %d", code)
	}
	// «Завершить все сессии» (administrator).
	a, b := login(t, e, "dev", "Devpass12345"), login(t, e, "dev", "Devpass12345")
	loadPage(t, a)
	loadPage(t, b)
	var users []struct {
		ID       int64
		Username string
	}
	e.expect(e.do("GET", "/api/v1/users", r2adm, nil), 200, "users").JSON(t, &users)
	var id int64
	for _, u := range users {
		if u.Username == "dev" {
			id = u.ID
		}
	}
	e.expect(e.do("DELETE", fmt.Sprintf("/api/v1/users/%d/sessions", id), r2adm, nil), 204, "end sessions")
	for _, br := range []*browser{a, b} {
		if code, _ := br.do("GET", "/api/v1/me", nil); code != 401 {
			t.Fatalf("revoked session: %d", code)
		}
	}
	// Password change ends the other sessions, keeps this one.
	a, b = login(t, e, "dev", "Devpass12345"), login(t, e, "dev", "Devpass12345")
	loadPage(t, b)
	if code, body := a.do("POST", "/api/v1/me/password", map[string]string{"old_password": "Devpass12345", "new_password": "Newpass12345"}); code != 204 {
		t.Fatalf("password change: %d %s", code, body)
	}
	if code, _ := b.do("GET", "/api/v1/me", nil); code != 401 {
		t.Fatalf("other session after password change: %d", code)
	}
	if code, _ := a.do("GET", "/api/v1/me", nil); code != 200 {
		t.Fatalf("own session after password change: %d", code)
	}
	// Membership changes are visible at once.
	e.expect(e.json("POST", "/api/v1/projects/svc5/members", r2adm, map[string]any{"username": "dev", "role": "developer"}), 201, "member")
	if code, _ := a.do("GET", "/api/v1/projects/svc5", nil); code != 200 {
		t.Fatalf("new membership not visible: %d", code)
	}
	// Redis down: everything keeps working from the database.
	mr.Close()
	loadPage(t, a)
}
