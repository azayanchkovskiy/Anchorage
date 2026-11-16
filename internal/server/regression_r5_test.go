package server_test

// Round-5 review regression tests (project groups, Composer proxy, docs),
// exercised through the assembled server. See docs/REVIEW.md, "Раунд 5".

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"anchorage/internal/config"
	"anchorage/internal/store"
)

// The proxy never dials loopback upstreams (SSRF guard) even when
// composer_proxy.allowed_hosts is "*", the API refuses plain http (R5-7) and
// permissions are checked before contacting the upstream.
func TestR5ProxySSRFAndPermissions(t *testing.T) {
	var hits atomic.Int64
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"packages":{"acme/lib":[{"version":"1.0.0","dist":{"type":"zip","url":"https://127.0.0.1/x.zip"}}]}}`))
	}))
	defer up.Close()
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer plain.Close()

	e := newR2(t, func(c *config.Config) { c.ComposerProxy.AllowedHosts = []string{"*"} })
	e.expect(e.json("POST", "/api/v1/users", r2adm, map[string]any{"username": "outsider", "password": "Outsider123", "system_role": "developer"}), 201, "user")
	e.expect(e.json("POST", "/api/v1/projects", r2adm, map[string]any{"name": "px", "composer_proxy_url": up.URL}), 201, "project")
	for _, p := range []string{"/repository/composer/px/p2/acme/lib.json", "/repository/composer/px/proxy-dist/acme/lib/1.0.0.zip"} {
		e.expect(e.do("GET", p, "", nil), 401, "anonymous "+p)
		e.expect(e.do("GET", p, "outsider:Outsider123", nil), 404, "outsider "+p)
		e.expect(e.do("GET", p, r2adm, nil), 502, "loopback upstream "+p)
	}
	// Plain http upstream: rejected by the API (the proxy only speaks https).
	e.expect(e.json("PUT", "/api/v1/projects/px", r2adm, map[string]any{"composer_proxy_url": plain.URL}), 400, "http upstream")
	for _, bad := range []string{"ftp://x", "https://u:p@example.com", "https://example.com/?q=1", "file:///etc/passwd"} {
		e.expect(e.json("PUT", "/api/v1/projects/px", r2adm, map[string]any{"composer_proxy_url": bad}), 400, bad)
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("upstream reached %d times", n)
	}
}

// Only the listed documentation pages are served; internal notes are not.
func TestR5DocsDoNotServeInternalNotes(t *testing.T) {
	e := newR2(t, nil)
	list := e.expect(e.do("GET", "/ui/docs", "", nil), 200, "list")
	var pages []struct{ Slug, File string }
	list.JSON(t, &pages)
	for _, p := range pages {
		if strings.Contains(strings.ToUpper(p.File), "REVIEW") || strings.Contains(strings.ToUpper(p.File), "PLAN") {
			t.Fatalf("internal page listed: %+v", p)
		}
	}
	for _, slug := range []string{"review", "REVIEW.md", "plan", "PLAN.md", "..%2FREVIEW.md", "GUIDE.md"} {
		e.expect(e.do("GET", "/ui/docs/"+slug, "", nil), 404, slug)
	}
	r := e.expect(e.do("GET", "/ui/docs/guide", "", nil), 200, "guide")
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/markdown") {
		t.Fatalf("guide content type %q", ct)
	}
	if csp := r.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "sandbox") {
		t.Fatalf("guide CSP %q", csp)
	}
	if csp := e.expect(e.do("GET", "/", "", nil), 200, "index").Header.Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'self'") {
		t.Fatalf("index CSP %q", csp)
	}
}

// Groups that contain only projects hidden from the caller are not listed.
func TestR5GroupVisibility(t *testing.T) {
	e := newR2(t, nil)
	e.expect(e.json("POST", "/api/v1/users", r2adm, map[string]any{"username": "bob", "password": "Bobpass1234", "system_role": "developer"}), 201, "user")
	var g struct{ ID int64 }
	e.expect(e.json("POST", "/api/v1/groups", r2adm, map[string]any{"name": "Secret-Ops"}), 201, "group").JSON(t, &g)
	e.expect(e.json("POST", "/api/v1/projects", r2adm, map[string]any{"name": "hidden", "group_id": g.ID}), 201, "project")
	for _, creds := range []string{"", "bob:Bobpass1234"} {
		r := e.expect(e.do("GET", "/api/v1/groups", creds, nil), 200, "list")
		if strings.Contains(string(r.Body), "Secret-Ops") {
			t.Fatalf("hidden group listed for %q: %s", creds, r.Body)
		}
	}
	e.expect(e.do("GET", "/api/v1/groups/1", "bob:Bobpass1234", nil), 404, "hidden group")
	e.expect(e.json("POST", "/api/v1/groups", "bob:Bobpass1234", map[string]any{"name": "x"}), 403, "non-admin create")
	e.expect(e.json("DELETE", "/api/v1/groups/1", "bob:Bobpass1234", nil), 403, "non-admin delete")
}

// R5-2 (fixed): a user cannot put a project into a group they cannot see,
// so hidden group names do not leak; hidden and missing groups answer alike.
func TestR5GroupIDLeak(t *testing.T) {
	e := newR2(t, nil)
	e.expect(e.json("POST", "/api/v1/users", r2adm, map[string]any{"username": "bob", "password": "Bobpass1234", "system_role": "developer"}), 201, "user")
	e.expect(e.json("POST", "/api/v1/groups", r2adm, map[string]any{"name": "Secret-Ops", "description": "classified"}), 201, "group")
	var bodies []string
	for _, id := range []int{1, 9999} {
		r := e.json("POST", "/api/v1/projects", "bob:Bobpass1234", map[string]any{"name": "bobjunk", "group_id": id})
		if r.Status != 400 || strings.Contains(string(r.Body), "Secret-Ops") {
			t.Fatalf("group %d: %d %s", id, r.Status, r.Body)
		}
		bodies = append(bodies, string(r.Body))
	}
	if bodies[0] != bodies[1] {
		t.Fatalf("hidden and missing groups distinguishable: %q vs %q", bodies[0], bodies[1])
	}
	e.expect(e.json("POST", "/api/v1/projects", "bob:Bobpass1234", map[string]any{"name": "bobjunk"}), 201, "project")
	e.expect(e.json("PUT", "/api/v1/projects/bobjunk", "bob:Bobpass1234", map[string]any{"group_id": 1}), 400, "move into hidden group")
	if r := e.expect(e.do("GET", "/api/v1/groups", "bob:Bobpass1234", nil), 200, "groups"); strings.Contains(string(r.Body), "Secret-Ops") {
		t.Fatalf("hidden group listed: %s", r.Body)
	}
}

// R5-14: migration 102 makes group names unique case-insensitively; groups
// that already differ only in case are renamed (ID appended) instead of
// breaking the start-up.
func TestR5Migration102CaseDuplicates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	for _, q := range []string{
		`DROP INDEX project_groups_name_nocase`,
		`DELETE FROM schema_migrations WHERE version=102`,
		`INSERT INTO project_groups(name,description,created_at) VALUES('Ops','',CURRENT_TIMESTAMP),('OPS','',CURRENT_TIMESTAMP),('ops','',CURRENT_TIMESTAMP),('Dev','',CURRENT_TIMESTAMP)`,
	} {
		if _, err := st.DB.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	st.Close()
	if st, err = store.Open(path); err != nil {
		t.Fatalf("reopen (migration 102): %v", err)
	}
	defer st.Close()
	gs, err := st.ListGroups(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, g := range gs {
		names = append(names, g.Name)
	}
	if got := strings.Join(names, ","); got != "Dev,Ops,OPS (2),ops (3)" {
		t.Fatalf("groups after migration: %s", got)
	}
	if err := st.CreateGroup(ctx, &store.Group{Name: "dev"}); err != store.ErrConflict {
		t.Fatalf("case duplicate after migration: %v", err)
	}
}

// Migration 101 applies to a database created before project groups existed.
func TestR5Migration101OnOldDB(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	if _, err := st.DB.ExecContext(ctx, `INSERT INTO projects(name,description,public,auto_scan,prevent_vulnerable,severity_threshold,quota_bytes,created_at) VALUES('legacy','',1,0,0,'HIGH',0,CURRENT_TIMESTAMP)`); err != nil {
		t.Fatal(err)
	}
	// Downgrade the schema to "before 101".
	for _, q := range []string{
		`PRAGMA foreign_keys=OFF`,
		`CREATE TABLE projects_old (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE, description TEXT NOT NULL DEFAULT '', public INTEGER NOT NULL DEFAULT 0, auto_scan INTEGER NOT NULL DEFAULT 0, prevent_vulnerable INTEGER NOT NULL DEFAULT 0, severity_threshold TEXT NOT NULL DEFAULT 'HIGH', quota_bytes INTEGER NOT NULL DEFAULT 0, created_at TIMESTAMP NOT NULL)`,
		`INSERT INTO projects_old SELECT id,name,description,public,auto_scan,prevent_vulnerable,severity_threshold,quota_bytes,created_at FROM projects`,
		`DROP TABLE projects`,
		`ALTER TABLE projects_old RENAME TO projects`,
		`DROP TABLE project_groups`,
		`DELETE FROM schema_migrations WHERE version=101`,
		`DELETE FROM schema_migrations WHERE version=110`, // projects.kind/internal are re-added too
		`DELETE FROM schema_migrations WHERE version=305`, // projects.npm_proxy_url too
		`DELETE FROM schema_migrations WHERE version=306`, // projects.go_proxy_url too
		`DELETE FROM schema_migrations WHERE version=206`, // projects.docker_proxy_registry too
	} {
		if _, err := st.DB.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	st.Close()

	st, err = store.Open(path)
	if err != nil {
		t.Fatalf("reopen (migration 101): %v", err)
	}
	defer st.Close()
	p, err := st.GetProjectByName(ctx, "legacy")
	if err != nil {
		t.Fatal(err)
	}
	if p.GroupID != nil || p.ComposerProxyURL != "" || !p.Public {
		t.Fatalf("migrated project: %+v", p)
	}
	g := &store.Group{Name: "G"}
	if err := st.CreateGroup(ctx, g); err != nil {
		t.Fatal(err)
	}
	p.GroupID = &g.ID
	if err := st.UpdateProject(ctx, p); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteGroup(ctx, g.ID); err != nil {
		t.Fatal(err)
	}
	p, _ = st.GetProjectByName(ctx, "legacy")
	if p.GroupID != nil {
		b, _ := json.Marshal(p)
		t.Fatalf("group not cleared on delete: %s", b)
	}
}
