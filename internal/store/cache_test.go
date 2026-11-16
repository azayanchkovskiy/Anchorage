package store

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"

	"anchorage/internal/cache"
)

func attachRedis(t *testing.T, s *Store, mr *miniredis.Miniredis, records bool) *cache.Cache {
	t.Helper()
	c, err := cache.New(context.Background(), cache.Options{URL: "redis://" + mr.Addr() + "/0", RetryAfter: 20 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	s.SetCache(context.Background(), c, records)
	return c
}

func cachedTestStore(t *testing.T) (*Store, *miniredis.Miniredis) {
	t.Helper()
	s, err := openTestStore(t)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	mr := miniredis.RunT(t)
	attachRedis(t, s, mr, true)
	return s, mr
}

type cacheFixture struct {
	s                  *Store
	alice, bob         *User
	proj, other        *Project
	group              *Group
	sysRobot, projRbt  *Robot
	provider           *AuthProvider
	aliceHash, cliHash string
}

func newCacheFixture(t *testing.T, s *Store) *cacheFixture {
	t.Helper()
	ctx := context.Background()
	f := &cacheFixture{s: s, aliceHash: "$2a$10$aliceAliceAliceAliceAliceAliceAliceAliceAliceAlice", cliHash: strings.Repeat("c", 64)}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	f.provider = &AuthProvider{Type: SourceOIDC, Preset: "generic", Name: "idp", Enabled: true}
	must(s.CreateAuthProvider(ctx, f.provider))
	f.alice = &User{Username: "alice", Email: "a@x", PasswordHash: f.aliceHash}
	must(s.CreateUser(ctx, f.alice))
	must(s.SetCLISecret(ctx, f.alice.ID, f.cliHash))
	f.bob = &User{Username: "bob", Source: SourceOIDC, ProviderID: &f.provider.ID, ExternalID: "sub-bob"}
	must(s.CreateUser(ctx, f.bob))
	f.group = &Group{Name: "Team"}
	must(s.CreateGroup(ctx, f.group))
	f.proj = &Project{Name: "p1", Description: "one", GroupID: &f.group.ID}
	must(s.CreateProject(ctx, f.proj))
	f.other = &Project{Name: "p2"}
	must(s.CreateProject(ctx, f.other))
	must(s.SetMember(ctx, f.proj.ID, f.alice.ID, RoleDeveloper))
	f.sysRobot = &Robot{Name: "robot$ci", SecretHash: strings.Repeat("s", 64), Permissions: []RobotPermission{{Project: "p1", ProjectID: f.proj.ID, Actions: []string{"pull"}}}}
	must(s.CreateRobot(ctx, f.sysRobot))
	f.projRbt = &Robot{Name: "robot$p1+push", ProjectID: &f.proj.ID, SecretHash: strings.Repeat("r", 64), Permissions: []RobotPermission{{Project: "p1", ProjectID: f.proj.ID, Actions: []string{"push"}}}}
	must(s.CreateRobot(ctx, f.projRbt))
	return f
}

// view renders everything the cache serves, so a test can compare it with
// what the database says.
func (f *cacheFixture) view(t *testing.T) string {
	t.Helper()
	ctx := context.Background()
	s := f.s
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	for _, id := range []int64{f.alice.ID, f.bob.ID} {
		u, err := s.GetUserCached(ctx, id)
		if err != nil {
			w("user %d: %v", id, err)
			continue
		}
		w("user %d: %s %s %s role=%s src=%s prov=%v ext=%s cli=%v lang=%s login=%v", id, u.Username, u.Email, u.DisplayName, u.SystemRole, u.Source, u.ProviderID != nil, u.ExternalID, u.CLISecretSet, u.Language, u.LastLoginAt != nil)
	}
	for _, n := range []string{"alice", "bob", "carol"} {
		u, err := s.GetUserByNameCached(ctx, n)
		if err != nil {
			w("user %s: %v", n, err)
		} else {
			w("user %s: %d %s", n, u.ID, u.Email)
		}
	}
	for _, id := range []int64{f.proj.ID, f.other.ID} {
		p, err := s.GetProject(ctx, id)
		if err != nil {
			w("project %d: %v", id, err)
			continue
		}
		w("project %d: %s %q kind=%s public=%v internal=%v group=%v", id, p.Name, p.Description, p.Kind, p.Public, p.Internal, p.GroupID != nil)
	}
	for _, n := range []string{"p1", "p2", "p3"} {
		p, err := s.GetProjectByName(ctx, n)
		if err != nil {
			w("project %s: %v", n, err)
		} else {
			w("project %s: %d %q %s", n, p.ID, p.Description, p.Kind)
		}
	}
	ps, err := s.ListProjects(ctx)
	w("projects: %d %v", len(ps), err)
	for _, p := range ps {
		w("  %s %q %s", p.Name, p.Description, p.Kind)
	}
	gs, err := s.ListGroups(ctx)
	w("groups: %d %v", len(gs), err)
	for _, g := range gs {
		w("  %s %q", g.Name, g.Description)
	}
	if g, err := s.GetGroup(ctx, f.group.ID); err != nil {
		w("group: %v", err)
	} else {
		w("group: %s %q", g.Name, g.Description)
	}
	counts, err := s.GroupProjectCounts(ctx)
	w("group counts: %v %v", counts, err)
	for _, pid := range []int64{f.proj.ID, f.other.ID} {
		for _, uid := range []int64{f.alice.ID, f.bob.ID} {
			r, err := s.MemberRole(ctx, pid, uid)
			w("role %d/%d: %s %v", pid, uid, r, err)
		}
		ms, err := s.ListMembers(ctx, pid)
		w("members %d: %v", pid, err)
		for _, m := range ms {
			w("  %s %s %s", m.Username, m.Role, m.Source)
		}
	}
	for _, uid := range []int64{f.alice.ID, f.bob.ID} {
		ids, err := s.ListUserProjectIDs(ctx, uid)
		w("user projects %d: %v %v", uid, ids, err)
	}
	for _, n := range []string{f.sysRobot.Name, f.projRbt.Name, "robot$new"} {
		r, err := s.GetRobotByName(ctx, n)
		if err != nil {
			w("robot %s: %v", n, err)
			continue
		}
		w("robot %s: %q %s disabled=%v perms=%v", n, r.Description, r.SecretHash, r.Disabled, r.Permissions)
		r2, err := s.GetRobot(ctx, r.ID)
		w("robot id %d: %v %v", r.ID, r2 != nil && r2.Name == r.Name && r2.SecretHash == r.SecretHash && fmt.Sprint(r2.Permissions) == fmt.Sprint(r.Permissions), err)
	}
	for _, pid := range []*int64{nil, &f.proj.ID} {
		rs, err := s.ListRobots(ctx, pid)
		w("robots %v: %d %v", pid != nil, len(rs), err)
		for _, r := range rs {
			w("  %s %s %v %v", r.Name, r.SecretHash, r.Disabled, r.Permissions)
		}
	}
	set, err := s.OpsSettings(ctx)
	w("settings: %+v %v", set, err)
	en, err := s.ProviderEnabled(ctx, f.provider.ID)
	w("provider: %v %v", en, err)
	return b.String()
}

// fresh is the view straight from the database.
func (f *cacheFixture) fresh(t *testing.T) string {
	t.Helper()
	c, rec := f.s.cache, f.s.cacheRecords
	f.s.cache, f.s.cacheRecords = nil, false
	defer func() { f.s.cache, f.s.cacheRecords = c, rec }()
	return f.view(t)
}

// Every write path: after the write, what the cache serves equals the
// database (the cached view was primed before the write).
func TestCacheInvalidationOnEveryWrite(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name  string
		write func(t *testing.T, f *cacheFixture) error
	}{
		{"CreateUser", func(t *testing.T, f *cacheFixture) error {
			return f.s.CreateUser(ctx, &User{Username: "carol", Email: "c@x"})
		}},
		{"UpdateUser", func(t *testing.T, f *cacheFixture) error {
			u, _ := f.s.GetUser(ctx, f.alice.ID)
			u.Email, u.DisplayName = "new@x", "Alice A."
			return f.s.UpdateUser(ctx, u)
		}},
		{"DeleteUser", func(t *testing.T, f *cacheFixture) error { return f.s.DeleteUser(ctx, f.alice.ID) }},
		{"SetUserSystemRole", func(t *testing.T, f *cacheFixture) error { return f.s.SetUserSystemRole(ctx, f.alice.ID, SysDevOps) }},
		{"SetCLISecret", func(t *testing.T, f *cacheFixture) error { return f.s.SetCLISecret(ctx, f.alice.ID, "") }},
		{"SetUserLanguage", func(t *testing.T, f *cacheFixture) error { return f.s.SetUserLanguage(ctx, f.alice.ID, LangEN) }},
		{"MarkLogin", func(t *testing.T, f *cacheFixture) error { f.s.MarkLogin(ctx, f.alice.ID); return nil }},
		{"UpdateExternalUser", func(t *testing.T, f *cacheFixture) error {
			u, _ := f.s.GetUser(ctx, f.bob.ID)
			u.DisplayName, u.SystemRole = "Bob B.", SysViewer
			return f.s.UpdateExternalUser(ctx, u)
		}},
		{"ConvertUserToLocal", func(t *testing.T, f *cacheFixture) error {
			if _, err := f.s.SyncIdPMemberships(ctx, f.bob.ID, map[int64]Role{f.other.ID: RoleGuest}); err != nil {
				return err
			}
			f.view(t) // prime again with the idp membership
			return f.s.ConvertUserToLocal(ctx, f.bob.ID, "$2a$10$x")
		}},
		{"CreateProject", func(t *testing.T, f *cacheFixture) error { return f.s.CreateProject(ctx, &Project{Name: "p3"}) }},
		{"UpdateProject", func(t *testing.T, f *cacheFixture) error {
			p, _ := f.s.GetProject(ctx, f.proj.ID)
			p.Description, p.Internal, p.GroupID = "changed", true, nil
			return f.s.UpdateProject(ctx, p)
		}},
		{"SetProjectKind", func(t *testing.T, f *cacheFixture) error { return f.s.SetProjectKind(ctx, f.other.ID, KindPackages) }},
		{"DeleteProject", func(t *testing.T, f *cacheFixture) error { return f.s.DeleteProject(ctx, f.proj.ID) }},
		{"CreateGroup", func(t *testing.T, f *cacheFixture) error { return f.s.CreateGroup(ctx, &Group{Name: "Second"}) }},
		{"UpdateGroup", func(t *testing.T, f *cacheFixture) error {
			return f.s.UpdateGroup(ctx, &Group{ID: f.group.ID, Name: "Renamed", Description: "d"})
		}},
		{"DeleteGroup", func(t *testing.T, f *cacheFixture) error { return f.s.DeleteGroup(ctx, f.group.ID) }},
		{"SetMember", func(t *testing.T, f *cacheFixture) error {
			return f.s.SetMember(ctx, f.other.ID, f.alice.ID, RoleMaintainer)
		}},
		{"SetMemberRole", func(t *testing.T, f *cacheFixture) error { return f.s.SetMember(ctx, f.proj.ID, f.alice.ID, RoleGuest) }},
		{"RemoveMember", func(t *testing.T, f *cacheFixture) error { return f.s.RemoveMember(ctx, f.proj.ID, f.alice.ID) }},
		{"SyncIdPMemberships", func(t *testing.T, f *cacheFixture) error {
			_, err := f.s.SyncIdPMemberships(ctx, f.bob.ID, map[int64]Role{f.proj.ID: RoleMaintainer})
			return err
		}},
		{"CreateRobot", func(t *testing.T, f *cacheFixture) error {
			return f.s.CreateRobot(ctx, &Robot{Name: "robot$new", SecretHash: strings.Repeat("n", 64), Permissions: []RobotPermission{}})
		}},
		{"UpdateRobot", func(t *testing.T, f *cacheFixture) error {
			r, _ := f.s.GetRobot(ctx, f.sysRobot.ID)
			r.Disabled, r.Description, r.SecretHash = true, "off", strings.Repeat("z", 64)
			return f.s.UpdateRobot(ctx, r)
		}},
		{"DeleteRobot", func(t *testing.T, f *cacheFixture) error { return f.s.DeleteRobot(ctx, f.projRbt.ID) }},
		{"NormalizeRobotPermissions", func(t *testing.T, f *cacheFixture) error {
			if _, err := f.s.DB.ExecContext(ctx, `UPDATE robots SET permissions='[{"project":"p2","actions":["pull"]},{"project":"gone","actions":["pull"]}]' WHERE id=?`, f.sysRobot.ID); err != nil {
				return err
			}
			f.s.cache.Flush(ctx) // raw SQL above bypasses the cache
			f.view(t)
			return f.s.NormalizeRobotPermissions(ctx)
		}},
		{"SaveOpsSettings", func(t *testing.T, f *cacheFixture) error {
			v := DefaultOpsSettings()
			v.UILanguage, v.AuditRetentionDays = LangEN, 7
			return f.s.SaveOpsSettings(ctx, v)
		}},
		{"SetSetting", func(t *testing.T, f *cacheFixture) error { return f.s.SetSetting(ctx, "ui_language", LangEN) }},
		{"UpdateAuthProvider", func(t *testing.T, f *cacheFixture) error {
			p, _ := f.s.GetAuthProvider(ctx, f.provider.ID)
			p.Enabled = false
			return f.s.UpdateAuthProvider(ctx, p)
		}},
		{"DeleteAuthProvider", func(t *testing.T, f *cacheFixture) error {
			if _, err := f.s.SyncIdPMemberships(ctx, f.bob.ID, map[int64]Role{f.proj.ID: RoleGuest}); err != nil {
				return err
			}
			f.view(t)
			return f.s.DeleteAuthProvider(ctx, f.provider.ID)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := cachedTestStore(t)
			f := newCacheFixture(t, s)
			before := f.view(t) // primes the cache
			if again := f.view(t); again != before {
				t.Fatalf("second read differs:\n%s\nvs\n%s", before, again)
			}
			if err := tc.write(t, f); err != nil {
				t.Fatal(err)
			}
			got, want := f.view(t), f.fresh(t)
			if got != want {
				t.Fatalf("stale cache after %s:\ncached:\n%s\ndatabase:\n%s", tc.name, got, want)
			}
			if got == before && tc.name != "MarkLogin" {
				t.Fatalf("%s changed nothing visible; the case tests nothing", tc.name)
			}
		})
	}
}

func TestCacheServesRepeatedReadsWithoutDB(t *testing.T) {
	if testDialect != dialectSQLite {
		t.Skip("query counting uses SQLite")
	}
	ctx := context.Background()
	s, qc, err := OpenCounting()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	mr := miniredis.RunT(t)
	attachRedis(t, s, mr, true)
	f := newCacheFixture(t, s)
	f.view(t)
	qc.Reset()
	f.view(t)
	// Only the three lookups of names that do not exist (carol, p3,
	// robot$new) reach the database: misses are not cached.
	if n := qc.Queries(); n != 3 {
		t.Fatalf("warm reads queried the database %d times, want 3", n)
	}
	// Without the record cache every read goes to the database.
	s.SetCache(ctx, s.cache, false)
	qc.Reset()
	f.view(t)
	if qc.Queries() < 20 {
		t.Fatalf("uncached reads: only %d queries?", qc.Queries())
	}
}

func TestCacheKeepsPasswordHashesOutOfRedis(t *testing.T) {
	ctx := context.Background()
	s, mr := cachedTestStore(t)
	f := newCacheFixture(t, s)
	f.view(t)
	ss := &Session{UserID: f.alice.ID, ExpiresAt: time.Now().Add(time.Hour)}
	if err := s.CreateSession(ctx, strings.Repeat("h", 64), ss); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetSession(ctx, strings.Repeat("h", 64)); err != nil {
		t.Fatal(err)
	}
	u, err := s.GetUserCached(ctx, f.alice.ID)
	if err != nil {
		t.Fatal(err)
	}
	if u.PasswordHash != "" || u.CLISecretHash != "" || !u.CLISecretSet {
		t.Fatalf("cached user: hash %q cli %q set %v", u.PasswordHash, u.CLISecretHash, u.CLISecretSet)
	}
	// The authoritative read still has the hashes.
	if full, _ := s.GetUser(ctx, f.alice.ID); full.PasswordHash != f.aliceHash || full.CLISecretHash != f.cliHash {
		t.Fatal("GetUser lost the hashes")
	}
	n := 0
	for _, k := range mr.Keys() {
		v, err := mr.Get(k)
		if err != nil {
			continue
		}
		n++
		if strings.Contains(v, f.aliceHash) || strings.Contains(v, f.cliHash) || strings.Contains(v, "$2a$") {
			t.Fatalf("password / CLI secret hash in Redis key %s: %s", k, v)
		}
	}
	if n < 10 {
		t.Fatalf("only %d keys in Redis; was anything cached?", n)
	}
}

func TestSessionsInRedis(t *testing.T) {
	ctx := context.Background()
	s, mr := cachedTestStore(t)
	f := newCacheFixture(t, s)
	newSess := func(hash string, uid int64, ttl time.Duration) *Session {
		t.Helper()
		ss := &Session{UserID: uid, Method: "password", ExpiresAt: time.Now().Add(ttl).Truncate(time.Second)}
		if err := s.CreateSession(ctx, hash, ss); err != nil {
			t.Fatal(err)
		}
		return ss
	}
	alive := func(hash string) bool {
		t.Helper()
		_, err := s.GetSession(ctx, hash)
		if err != nil && !errors.Is(err, ErrNotFound) {
			t.Fatal(err)
		}
		return err == nil
	}
	sessKey := func(hash string) string {
		for _, k := range mr.Keys() {
			if strings.HasSuffix(k, ":sessions:"+mustGet(t, mr, "anchorage:ns:sessions")+":"+hash) {
				return k
			}
		}
		return ""
	}
	h1, h2, h3 := strings.Repeat("1", 64), strings.Repeat("2", 64), strings.Repeat("3", 64)
	newSess(h1, f.alice.ID, 2*time.Hour)
	// Written through: the entry exists with TTL = until expiry.
	k := sessKey(h1)
	if k == "" {
		t.Fatalf("session not written to Redis: %v", mr.Keys())
	}
	if ttl := mr.TTL(k); ttl <= time.Hour || ttl > 2*time.Hour {
		t.Fatalf("session TTL %v, want ≈2h", ttl)
	}
	// Served from Redis: deleting the row behind the cache's back does not
	// matter for a read (the database is still the source for revocations,
	// which go through the store).
	if _, err := s.DB.ExecContext(ctx, `UPDATE sessions SET method='db' WHERE token_hash=?`, h1); err != nil {
		t.Fatal(err)
	}
	if ss, _ := s.GetSession(ctx, h1); ss == nil || ss.Method != "password" {
		t.Fatalf("session not read from Redis: %+v", ss)
	}
	// A session created before Redis (only in the database) still works and
	// is cached on first use.
	if _, err := s.DB.ExecContext(ctx, `INSERT INTO sessions(token_hash,user_id,method,ip,created_at,last_used_at,expires_at) VALUES(?,?,?,?,?,?,?)`,
		h3, f.alice.ID, "legacy", "", time.Now().UTC(), time.Now().UTC(), time.Now().Add(time.Hour).UTC()); err != nil {
		t.Fatal(err)
	}
	if !alive(h3) || sessKey(h3) == "" {
		t.Fatal("database-only session not found / not cached")
	}

	// Sliding expiry: the touch moves expiry in the database and Redis.
	ss, _ := s.GetSession(ctx, h1)
	newExp := time.Now().Add(5 * time.Hour).UTC().Truncate(time.Second)
	if err := s.TouchSessionToken(ctx, h1, ss, time.Now(), newExp); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.GetSession(ctx, h1); !got.ExpiresAt.Equal(newExp) {
		t.Fatalf("cached expiry %v, want %v", got.ExpiresAt, newExp)
	}
	if ttl := mr.TTL(sessKey(h1)); ttl <= 4*time.Hour {
		t.Fatalf("TTL not extended: %v", ttl)
	}
	if db, _ := s.getSessionDB(ctx, h1); !db.ExpiresAt.Equal(newExp) {
		t.Fatalf("db expiry %v", db.ExpiresAt)
	}

	// Expiry: the Redis entry dies with the session.
	newSess(h2, f.alice.ID, time.Minute)
	mr.FastForward(2 * time.Minute)
	if sessKey(h2) != "" {
		t.Fatal("expired session still in Redis")
	}

	// Logout.
	if err := s.DeleteSession(ctx, h1); err != nil {
		t.Fatal(err)
	}
	if alive(h1) {
		t.Fatal("logged out session still valid")
	}
	// «Завершить все сессии» / password change / admin revoke.
	for _, tc := range []struct {
		name   string
		revoke func(keep int64) error
		kept   bool
	}{
		{"DeleteUserSessions", func(int64) error { return s.DeleteUserSessions(ctx, f.alice.ID) }, false},
		{"DeleteUserSessionsExcept", func(keep int64) error { return s.DeleteUserSessionsExcept(ctx, f.alice.ID, keep) }, true},
		{"DeleteUser", func(int64) error { return s.DeleteUser(ctx, f.alice.ID) }, false},
	} {
		a := newSess(strings.Repeat("a", 64), f.alice.ID, time.Hour)
		newSess(strings.Repeat("b", 64), f.alice.ID, time.Hour)
		if !alive(strings.Repeat("a", 64)) || !alive(strings.Repeat("b", 64)) {
			t.Fatal("new sessions not alive")
		}
		if err := tc.revoke(a.ID); err != nil {
			t.Fatal(tc.name, err)
		}
		if alive(strings.Repeat("b", 64)) {
			t.Fatalf("%s: revoked session still valid", tc.name)
		}
		if alive(strings.Repeat("a", 64)) != tc.kept {
			t.Fatalf("%s: kept session alive=%v, want %v", tc.name, !tc.kept, tc.kept)
		}
		_ = s.DeleteSession(ctx, strings.Repeat("a", 64))
	}
	// Provider removal / conversion end the sessions of its users.
	hb := strings.Repeat("b", 64)
	newSess(hb, f.bob.ID, time.Hour)
	if !alive(hb) {
		t.Fatal("bob's session")
	}
	if err := s.ConvertUserToLocal(ctx, f.bob.ID, "$2a$10$y"); err != nil {
		t.Fatal(err)
	}
	if alive(hb) {
		t.Fatal("session survived ConvertUserToLocal")
	}
}

func mustGet(t *testing.T, mr *miniredis.Miniredis, k string) string {
	t.Helper()
	v, err := mr.Get(k)
	if err != nil {
		t.Fatalf("%s: %v", k, err)
	}
	return v
}

// A revocation that commits between a reader's miss and its cache fill must
// not resurrect the session.
func TestSessionRevokeRaceIsSafe(t *testing.T) {
	ctx := context.Background()
	s, _ := cachedTestStore(t)
	f := newCacheFixture(t, s)
	h := strings.Repeat("r", 64)
	if err := s.CreateSession(ctx, h, &Session{UserID: f.alice.ID, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	s.cache.Flush(ctx) // the next read misses
	_, snap, _ := s.cache.Get(ctx, nsSessions, h)
	ss, _ := s.getSessionDB(ctx, h) // the reader loaded the row …
	if err := s.DeleteUserSessions(ctx, f.alice.ID); err != nil {
		t.Fatal(err)
	}
	cache.SetJSON(ctx, s.cache, snap, h, ss, time.Hour) // … and stores it late
	if _, err := s.GetSession(ctx, h); !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoked session resurrected: %v", err)
	}
}

func TestCacheRedisDownFallsBackToDB(t *testing.T) {
	ctx := context.Background()
	s, mr := cachedTestStore(t)
	f := newCacheFixture(t, s)
	f.view(t)
	addr := mr.Addr()
	mr.Close()
	// Reads and writes keep working.
	p, err := s.GetProjectByName(ctx, "p1")
	if err != nil {
		t.Fatal(err)
	}
	p.Description = "while redis was down"
	if err := s.UpdateProject(ctx, p); err != nil {
		t.Fatal(err)
	}
	if got, err := s.GetProjectByName(ctx, "p1"); err != nil || got.Description != p.Description {
		t.Fatalf("read while down: %+v %v", got, err)
	}
	h := strings.Repeat("d", 64)
	if err := s.CreateSession(ctx, h, &Session{UserID: f.alice.ID, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetSession(ctx, h); err != nil {
		t.Fatalf("session while redis down: %v", err)
	}
	// Redis comes back with the entries cached before the write: the lost
	// invalidation must not let them through.
	if err := mr.StartAddr(addr); err != nil {
		t.Fatal(err)
	}
	time.Sleep(30 * time.Millisecond)
	if got, want := f.view(t), f.fresh(t); got != want {
		t.Fatalf("stale after Redis recovery:\n%s\nwant\n%s", got, want)
	}
	if _, err := s.GetSession(ctx, h); err != nil {
		t.Fatalf("session after recovery: %v", err)
	}
}

// Two instances on one database share the cache: a write on one is seen by
// the other at once.
func TestCacheInvalidationAcrossInstances(t *testing.T) {
	if testDialect != dialectSQLite {
		t.Skip("uses a shared SQLite file")
	}
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "a.db")
	a, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	mr := miniredis.RunT(t)
	attachRedis(t, a, mr, true)
	attachRedis(t, b, mr, true)
	fa := newCacheFixture(t, a)
	fb := &cacheFixture{s: b, alice: fa.alice, bob: fa.bob, proj: fa.proj, other: fa.other, group: fa.group, sysRobot: fa.sysRobot, projRbt: fa.projRbt, provider: fa.provider}
	fa.view(t)
	fb.view(t)
	p, _ := b.GetProject(ctx, fa.proj.ID)
	p.Description = "from b"
	if err := b.UpdateProject(ctx, p); err != nil {
		t.Fatal(err)
	}
	if err := b.RemoveMember(ctx, fa.proj.ID, fa.alice.ID); err != nil {
		t.Fatal(err)
	}
	h := strings.Repeat("x", 64)
	if err := b.CreateSession(ctx, h, &Session{UserID: fa.alice.ID, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.GetSession(ctx, h); err != nil {
		t.Fatal(err)
	}
	if err := b.DeleteSession(ctx, h); err != nil {
		t.Fatal(err)
	}
	if got, want := fa.view(t), fa.fresh(t); got != want {
		t.Fatalf("instance a is stale:\n%s\nwant\n%s", got, want)
	}
	if _, err := a.GetSession(ctx, h); !errors.Is(err, ErrNotFound) {
		t.Fatalf("session revoked on b still valid on a: %v", err)
	}
}

// Without records (cache.enabled=false) only sessions use Redis.
func TestCacheSessionsOnly(t *testing.T) {
	ctx := context.Background()
	s, err := openTestStore(t)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	mr := miniredis.RunT(t)
	attachRedis(t, s, mr, false)
	f := newCacheFixture(t, s)
	f.view(t)
	h := strings.Repeat("o", 64)
	if err := s.CreateSession(ctx, h, &Session{UserID: f.alice.ID, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	for _, k := range mr.Keys() {
		if strings.Contains(k, ":c1:") && !strings.Contains(k, ":sessions:") {
			t.Fatalf("record cached with records disabled: %s", k)
		}
	}
	if _, err := s.GetSession(ctx, h); err != nil {
		t.Fatal(err)
	}
}
