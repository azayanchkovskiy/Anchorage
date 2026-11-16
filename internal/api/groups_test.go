package api

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"anchorage/internal/auth"
	"anchorage/internal/config"
	"anchorage/internal/store"
)

type gview struct {
	ID           int64  `json:"id"`
	Name         string `json:"name"`
	Description  string `json:"description"`
	ProjectCount int    `json:"project_count"`
	CreatedAt    string `json:"created_at"`
}

type pview struct {
	Name             string  `json:"name"`
	GroupID          *int64  `json:"group_id"`
	GroupName        *string `json:"group_name"`
	ComposerProxyURL *string `json:"composer_proxy_url"`
}

func (e *env) createGroup(name string) gview {
	e.t.Helper()
	var g gview
	if code := e.do(admin, "POST", "/api/v1/groups", map[string]any{"name": name, "description": "d-" + name}, &g); code != 201 {
		e.t.Fatalf("create group %s: %d", name, code)
	}
	return g
}

func groupList(e *env, c cred) map[string]gview {
	e.t.Helper()
	var gs []gview
	if code := e.do(c, "GET", "/api/v1/groups", nil, &gs); code != 200 {
		e.t.Fatalf("list groups as %q: %d", c.user, code)
	}
	out := map[string]gview{}
	for _, g := range gs {
		out[g.Name] = g
	}
	return out
}

func (e *env) auditActions(action string) []*store.AuditEntry {
	e.t.Helper()
	all, err := e.d.Store.ListAudit(context.Background(), nil, 1000)
	if err != nil {
		e.t.Fatal(err)
	}
	var out []*store.AuditEntry
	for _, a := range all {
		if a.Action == action {
			out = append(out, a)
		}
	}
	return out
}

func TestGroupsCRUDAdminOnly(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	body := map[string]any{"name": "Backend"}
	e.expect(anon, "POST", "/api/v1/groups", body, 401)
	e.expect(alice, "POST", "/api/v1/groups", body, 403)

	// validation
	e.expect(admin, "POST", "/api/v1/groups", map[string]any{"name": "   "}, 400)
	e.expect(admin, "POST", "/api/v1/groups", map[string]any{"description": "x"}, 400)
	e.expect(admin, "POST", "/api/v1/groups", map[string]any{"name": strings.Repeat("я", 65)}, 400)
	e.expect(admin, "POST", "/api/v1/groups", map[string]any{"name": strings.Repeat("я", 64)}, 201)

	var g gview
	if code := e.do(admin, "POST", "/api/v1/groups", map[string]any{"name": "  Backend  ", "description": "Сервисы"}, &g); code != 201 {
		t.Fatal(code)
	}
	if g.ID == 0 || g.Name != "Backend" || g.Description != "Сервисы" || g.ProjectCount != 0 || g.CreatedAt == "" {
		t.Fatalf("created group: %+v", g)
	}
	e.expect(admin, "POST", "/api/v1/groups", map[string]any{"name": "Backend"}, 409)

	path := fmt.Sprintf("/api/v1/groups/%d", g.ID)
	e.expect(admin, "GET", path, nil, 200)
	e.expect(admin, "GET", "/api/v1/groups/99999", nil, 404)
	e.expect(admin, "GET", "/api/v1/groups/abc", nil, 400)

	e.expect(anon, "PUT", path, map[string]any{"name": "X"}, 401)
	e.expect(alice, "PUT", path, map[string]any{"name": "X"}, 403)
	e.expect(admin, "PUT", path, map[string]any{"name": ""}, 400)
	e.expect(admin, "PUT", path, map[string]any{"name": strings.Repeat("я", 64)}, 409)
	e.expect(admin, "PUT", "/api/v1/groups/99999", map[string]any{"name": "X"}, 404)
	// partial update keeps description
	if code := e.do(admin, "PUT", path, map[string]any{"name": "Platform"}, &g); code != 200 || g.Name != "Platform" || g.Description != "Сервисы" {
		t.Fatalf("update: %d %+v", code, g)
	}
	if code := e.do(admin, "PUT", path, map[string]any{"description": ""}, &g); code != 200 || g.Name != "Platform" || g.Description != "" {
		t.Fatalf("update desc: %d %+v", code, g)
	}

	e.expect(alice, "DELETE", path, nil, 403)
	e.expect(anon, "DELETE", path, nil, 401)
	e.expect(admin, "DELETE", path, nil, 204)
	e.expect(admin, "DELETE", path, nil, 404)
	e.expect(admin, "GET", path, nil, 404)

	if n := len(e.auditActions("create_group")); n != 2 {
		t.Fatalf("create_group audit entries: %d", n)
	}
	upd := e.auditActions("update_group")
	if len(upd) != 2 || upd[1].Detail != "renamed from Backend" || upd[1].Resource != "group:Platform" {
		t.Fatalf("update_group audit: %+v", upd)
	}
	del := e.auditActions("delete_group")
	if len(del) != 1 || del[0].Resource != "group:Platform" || del[0].Username != "admin" {
		t.Fatalf("delete_group audit: %+v", del)
	}
}

func TestGroupsVisibility(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	pub := e.createGroup("public-stuff")
	priv := e.createGroup("private-stuff")
	empty := e.createGroup("empty")
	mixed := e.createGroup("mixed")

	e.expect(admin, "POST", "/api/v1/projects", map[string]any{"name": "pub1", "public": true, "group_id": pub.ID}, 201)
	e.expect(admin, "POST", "/api/v1/projects", map[string]any{"name": "priv1", "group_id": priv.ID}, 201)
	e.expect(admin, "POST", "/api/v1/projects", map[string]any{"name": "priv2", "group_id": priv.ID}, 201)
	e.expect(admin, "POST", "/api/v1/projects", map[string]any{"name": "mixpub", "public": true, "group_id": mixed.ID}, 201)
	e.expect(admin, "POST", "/api/v1/projects", map[string]any{"name": "mixpriv", "group_id": mixed.ID}, 201)
	// alice is a member of priv1 only
	e.expect(admin, "POST", "/api/v1/projects/priv1/members", map[string]any{"username": "alice", "role": "guest"}, 201)

	// admin sees everything, including empty groups, with full counts
	ga := groupList(e, admin)
	if len(ga) != 4 || ga["private-stuff"].ProjectCount != 2 || ga["mixed"].ProjectCount != 2 || ga["empty"].ProjectCount != 0 {
		t.Fatalf("admin groups: %+v", ga)
	}

	// anonymous: only groups with public projects, counting public ones
	gn := groupList(e, anon)
	if len(gn) != 2 || gn["public-stuff"].ProjectCount != 1 || gn["mixed"].ProjectCount != 1 {
		t.Fatalf("anon groups: %+v", gn)
	}
	e.expect(anon, "GET", fmt.Sprintf("/api/v1/groups/%d", pub.ID), nil, 200)
	e.expect(anon, "GET", fmt.Sprintf("/api/v1/groups/%d", priv.ID), nil, 404)
	e.expect(anon, "GET", fmt.Sprintf("/api/v1/groups/%d", empty.ID), nil, 404)

	// alice: public + her membership; count only visible projects
	gl := groupList(e, alice)
	if len(gl) != 3 || gl["private-stuff"].ProjectCount != 1 || gl["mixed"].ProjectCount != 1 {
		t.Fatalf("alice groups: %+v", gl)
	}
	var one gview
	if code := e.do(alice, "GET", fmt.Sprintf("/api/v1/groups/%d", priv.ID), nil, &one); code != 200 || one.ProjectCount != 1 {
		t.Fatalf("alice get priv group: %d %+v", code, one)
	}
	e.expect(alice, "GET", fmt.Sprintf("/api/v1/groups/%d", empty.ID), nil, 404)

	// bob: public only
	if gb := groupList(e, bob); len(gb) != 2 {
		t.Fatalf("bob groups: %+v", gb)
	}
	e.expect(bob, "GET", fmt.Sprintf("/api/v1/groups/%d", priv.ID), nil, 404)

	// project-scoped robot sees groups of its project
	ctx := context.Background()
	p2, _ := e.d.Store.GetProjectByName(ctx, "priv2")
	secret, hash := auth.NewRobotSecret()
	rb := &store.Robot{Name: "robot$priv2+ci", ProjectID: &p2.ID, SecretHash: hash,
		Permissions: []store.RobotPermission{{Project: "priv2", ProjectID: p2.ID, Actions: []string{"pull"}}}}
	if err := e.d.Store.CreateRobot(ctx, rb); err != nil {
		t.Fatal(err)
	}
	gr := groupList(e, cred{rb.Name, secret})
	if gr["private-stuff"].ProjectCount != 1 {
		t.Fatalf("robot groups: %+v", gr)
	}
}

// seedInGroup creates a public project in group g directly in the store (no
// audit entries), which makes g visible (and assignable) to every user.
func (e *env) seedInGroup(name string, g gview) {
	e.t.Helper()
	if err := e.d.Store.CreateProject(context.Background(), &store.Project{Name: name, Public: true, SeverityThreshold: "HIGH", GroupID: &g.ID}); err != nil {
		e.t.Fatal(err)
	}
}

func TestProjectGroupAndProxyFields(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	g := e.createGroup("team-a")
	g2 := e.createGroup("team-b")
	e.seedInGroup("seed-a", g)
	e.seedInGroup("seed-b", g2)

	// defaults: group_id null, group_name "", composer_proxy_url ""
	s := e.expect(alice, "POST", "/api/v1/projects", map[string]any{"name": "plain"}, 201)
	if !strings.Contains(s, `"group_id":null`) || !strings.Contains(s, `"group_name":""`) || !strings.Contains(s, `"composer_proxy_url":""`) {
		t.Fatalf("project view lacks group/proxy keys: %s", s)
	}

	// validation on create
	for _, b := range []map[string]any{
		{"name": "x1", "group_id": 99999},
		{"name": "x1", "group_id": "1"},
		{"name": "x1", "group_id": 1.5},
		{"name": "x1", "composer_proxy_url": "ftp://repo.packagist.org"},
		{"name": "x1", "composer_proxy_url": "http://repo.packagist.org"},
		{"name": "x1", "composer_proxy_url": "https://evil.example.com"},
		{"name": "x1", "composer_proxy_url": "repo.packagist.org"},
		{"name": "x1", "composer_proxy_url": "/relative"},
		{"name": "x1", "composer_proxy_url": "https://user:pw@repo.packagist.org"},
		{"name": "x1", "composer_proxy_url": "https://repo.packagist.org/?a=b"},
		{"name": "x1", "composer_proxy_url": "https://repo.packagist.org/?"},
		{"name": "x1", "composer_proxy_url": "https://repo.packagist.org/#frag"},
		{"name": "x1", "composer_proxy_url": "https://"},
		{"name": "x1", "composer_proxy_url": "https://repo.packagist.org/" + strings.Repeat("a", 512)},
	} {
		e.expect(alice, "POST", "/api/v1/projects", b, 400)
	}
	if _, err := e.d.Store.GetProjectByName(context.Background(), "x1"); err == nil {
		t.Fatal("invalid project was created")
	}

	var v pview
	if code := e.do(alice, "POST", "/api/v1/projects", map[string]any{"name": "php", "group_id": g.ID, "composer_proxy_url": "https://repo.packagist.org/"}, &v); code != 201 {
		t.Fatal(code)
	}
	if v.GroupID == nil || *v.GroupID != g.ID || v.GroupName == nil || *v.GroupName != "team-a" || *v.ComposerProxyURL != "https://repo.packagist.org" {
		t.Fatalf("created: %+v", v)
	}
	ga := e.auditActions("set_project_group")
	gp := e.auditActions("set_composer_proxy")
	if len(ga) != 1 || ga[0].Detail != "none -> team-a" || len(gp) != 1 || gp[0].Detail != "disabled -> https://repo.packagist.org" {
		t.Fatalf("create audit: %+v %+v", ga, gp)
	}

	// GET and list include group name
	e.do(alice, "GET", "/api/v1/projects/php", nil, &v)
	if v.GroupName == nil || *v.GroupName != "team-a" {
		t.Fatalf("get: %+v", v)
	}
	var list []pview
	e.do(alice, "GET", "/api/v1/projects", nil, &list)
	found := false
	for _, p := range list {
		if p.Name == "php" {
			found = p.GroupID != nil && *p.GroupID == g.ID && *p.GroupName == "team-a"
		}
	}
	if !found {
		t.Fatalf("list: %+v", list)
	}

	// partial update: absent fields keep their values
	e.do(alice, "PUT", "/api/v1/projects/php", map[string]any{"description": "PHP"}, &v)
	if v.GroupID == nil || *v.GroupID != g.ID || *v.ComposerProxyURL != "https://repo.packagist.org" {
		t.Fatalf("partial update lost fields: %+v", v)
	}
	if n := len(e.auditActions("set_project_group")) + len(e.auditActions("set_composer_proxy")); n != 2 {
		t.Fatalf("no-op update produced link audit entries: %d", n)
	}

	// non-managers cannot change them
	e.expect(admin, "POST", "/api/v1/projects/php/members", map[string]any{"username": "bob", "role": "maintainer"}, 201)
	e.expect(bob, "PUT", "/api/v1/projects/php", map[string]any{"group_id": nil}, 403)

	// invalid values on update are rejected and nothing changes
	e.expect(alice, "PUT", "/api/v1/projects/php", map[string]any{"group_id": 99999}, 400)
	e.expect(alice, "PUT", "/api/v1/projects/php", map[string]any{"composer_proxy_url": "javascript:alert(1)"}, 400)

	// move to another group, change proxy
	e.do(alice, "PUT", "/api/v1/projects/php", map[string]any{"group_id": g2.ID, "composer_proxy_url": " https://Mirrors.Tencent.com/composer// "}, &v)
	if *v.GroupID != g2.ID || *v.GroupName != "team-b" || *v.ComposerProxyURL != "https://Mirrors.Tencent.com/composer" {
		t.Fatalf("move: %+v", v)
	}
	if ga := e.auditActions("set_project_group"); ga[0].Detail != "team-a -> team-b" {
		t.Fatalf("move audit: %+v", ga[0])
	}

	// null clears group, "" disables proxy
	s = e.expect(alice, "PUT", "/api/v1/projects/php", map[string]any{"group_id": nil, "composer_proxy_url": ""}, 200)
	if !strings.Contains(s, `"group_id":null`) || !strings.Contains(s, `"group_name":""`) || !strings.Contains(s, `"composer_proxy_url":""`) {
		t.Fatalf("clear: %s", s)
	}
	p, _ := e.d.Store.GetProjectByName(context.Background(), "php")
	if p.GroupID != nil || p.ComposerProxyURL != "" {
		t.Fatalf("stored after clear: %+v", p)
	}
	if ga := e.auditActions("set_project_group"); ga[0].Detail != "team-b -> none" {
		t.Fatalf("clear audit: %+v", ga[0])
	}
	if gp := e.auditActions("set_composer_proxy"); gp[0].Detail != "https://Mirrors.Tencent.com/composer -> disabled" {
		t.Fatalf("clear proxy audit: %+v", gp[0])
	}
}

func TestDeleteGroupKeepsProjects(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	g := e.createGroup("doomed")
	e.expect(admin, "POST", "/api/v1/projects", map[string]any{"name": "keeper", "group_id": g.ID}, 201)
	e.expect(admin, "POST", "/api/v1/projects/keeper/members", map[string]any{"username": "alice", "role": "project_admin"}, 201)
	e.expect(admin, "DELETE", fmt.Sprintf("/api/v1/groups/%d", g.ID), nil, 204)
	var v pview
	if code := e.do(alice, "GET", "/api/v1/projects/keeper", nil, &v); code != 200 || v.GroupID != nil || *v.GroupName != "" {
		t.Fatalf("after group delete: %d %+v", code, v)
	}
	// store-level checks
	ctx := context.Background()
	if err := e.d.Store.CreateGroup(ctx, &store.Group{Name: ""}); err != store.ErrInvalidGroupName {
		t.Fatalf("empty name: %v", err)
	}
	if err := e.d.Store.DeleteGroup(ctx, g.ID); err != store.ErrNotFound {
		t.Fatalf("delete missing: %v", err)
	}
	if err := e.d.Store.UpdateGroup(ctx, &store.Group{ID: g.ID, Name: "x"}); err != store.ErrNotFound {
		t.Fatalf("update missing: %v", err)
	}
}

// R5-2: non-admins may only use groups they can see; hidden and nonexistent
// groups give the same 400, and the group name is never revealed.
func TestGroupAssignmentRequiresVisibility(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	secret := e.createGroup("Secret-Ops")
	empty := e.createGroup("Empty-G")
	shared := e.createGroup("Shared")
	e.expect(admin, "POST", "/api/v1/projects", map[string]any{"name": "hidden", "group_id": secret.ID}, 201)
	e.seedInGroup("pub", shared)

	const notFound = `"group_id: group not found"`
	for _, id := range []int64{secret.ID, empty.ID, 99999} {
		s := e.expect(bob, "POST", "/api/v1/projects", map[string]any{"name": "bobjunk", "group_id": id}, 400)
		if !strings.Contains(s, notFound) || strings.Contains(s, "Secret") || strings.Contains(s, "Empty") {
			t.Fatalf("create with group %d: %s", id, s)
		}
	}
	// a visible group is fine
	var v pview
	if code := e.do(bob, "POST", "/api/v1/projects", map[string]any{"name": "bobjunk", "group_id": shared.ID}, &v); code != 201 || *v.GroupName != "Shared" {
		t.Fatalf("visible group: %d %+v", code, v)
	}
	// update: moving into hidden groups fails the same way, nothing changes
	for _, id := range []int64{secret.ID, empty.ID, 99999} {
		s := e.expect(bob, "PUT", "/api/v1/projects/bobjunk", map[string]any{"group_id": id}, 400)
		if !strings.Contains(s, notFound) {
			t.Fatalf("update with group %d: %s", id, s)
		}
	}
	p, _ := e.d.Store.GetProjectByName(context.Background(), "bobjunk")
	if p.GroupID == nil || *p.GroupID != shared.ID {
		t.Fatalf("group changed: %+v", p.GroupID)
	}
	if gl := groupList(e, bob); len(gl) != 1 || gl["Shared"].ID != shared.ID {
		t.Fatalf("bob sees groups: %+v", gl)
	}
	// resending the current group (settings form) is fine
	e.expect(admin, "PUT", "/api/v1/projects/hidden", map[string]any{"public": false}, 200)
	e.expect(admin, "POST", "/api/v1/projects/hidden/members", map[string]any{"username": "alice", "role": "project_admin"}, 201)
	e.expect(alice, "PUT", "/api/v1/projects/hidden", map[string]any{"group_id": secret.ID, "description": "x"}, 200)
	// admins may use any group, including empty ones
	e.expect(admin, "PUT", "/api/v1/projects/bobjunk", map[string]any{"group_id": empty.ID}, 200)
}

// R5-14: group names are unique case-insensitively (also for non-ASCII).
func TestGroupNamesCaseInsensitive(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	g := e.createGroup("Secret-Ops")
	ru := e.createGroup("Группа")
	e.expect(admin, "POST", "/api/v1/groups", map[string]any{"name": "secret-ops"}, 409)
	e.expect(admin, "POST", "/api/v1/groups", map[string]any{"name": "ГРУППА"}, 409)
	other := e.createGroup("Other")
	e.expect(admin, "PUT", fmt.Sprintf("/api/v1/groups/%d", other.ID), map[string]any{"name": "SECRET-OPS"}, 409)
	e.expect(admin, "PUT", fmt.Sprintf("/api/v1/groups/%d", other.ID), map[string]any{"name": "группа"}, 409)
	// changing the case of its own name is fine
	var out gview
	if code := e.do(admin, "PUT", fmt.Sprintf("/api/v1/groups/%d", g.ID), map[string]any{"name": "SECRET-OPS"}, &out); code != 200 || out.Name != "SECRET-OPS" {
		t.Fatalf("own rename: %d %+v", code, out)
	}
	ctx := context.Background()
	if err := e.d.Store.CreateGroup(ctx, &store.Group{Name: "secret-ops"}); err != store.ErrConflict {
		t.Fatalf("store create: %v", err)
	}
	if err := e.d.Store.UpdateGroup(ctx, &store.Group{ID: ru.ID, Name: "other"}); err != store.ErrConflict {
		t.Fatalf("store update: %v", err)
	}
	// the unique index also catches ASCII duplicates written around the store
	if _, err := e.d.Store.DB.ExecContext(ctx, `INSERT INTO project_groups(name,description,created_at) VALUES('OTHER','',CURRENT_TIMESTAMP)`); err == nil {
		t.Fatal("unique index on name COLLATE NOCASE missing")
	}
}

// R5-7 / R5-10: composer_proxy_url must be https and its host allowed by
// composer_proxy.allowed_hosts; systeminfo publishes the list.
func TestComposerProxyAllowedHosts(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	var info struct {
		Hosts []string `json:"composer_proxy_allowed_hosts"`
	}
	if code := e.do(anon, "GET", "/api/v1/systeminfo", nil, &info); code != 200 || strings.Join(info.Hosts, ",") != "repo.packagist.org,packagist.org,mirrors.tencent.com" {
		t.Fatalf("systeminfo: %d %+v", code, info)
	}
	e.expect(alice, "POST", "/api/v1/projects", map[string]any{"name": "php"}, 201)
	s := e.expect(alice, "PUT", "/api/v1/projects/php", map[string]any{"composer_proxy_url": "https://mirror.corp.example"}, 400)
	if !strings.Contains(s, "repo.packagist.org, packagist.org, mirrors.tencent.com") {
		t.Fatalf("message lacks allowed hosts: %s", s)
	}
	e.expect(alice, "PUT", "/api/v1/projects/php", map[string]any{"composer_proxy_url": "http://repo.packagist.org"}, 400)
	e.expect(alice, "PUT", "/api/v1/projects/php", map[string]any{"composer_proxy_url": "https://repo.packagist.org:443"}, 200)

	e = newEnvWith(t, func(c *config.Config) { c.ComposerProxy.AllowedHosts = []string{"mirror.corp.example"} })
	e.expect(alice, "POST", "/api/v1/projects", map[string]any{"name": "php"}, 201)
	e.expect(alice, "PUT", "/api/v1/projects/php", map[string]any{"composer_proxy_url": "https://MIRROR.corp.example/p"}, 200)
	e.expect(alice, "PUT", "/api/v1/projects/php", map[string]any{"composer_proxy_url": "https://repo.packagist.org"}, 400)
	e = newEnvWith(t, func(c *config.Config) { c.ComposerProxy.AllowedHosts = []string{"*"} })
	e.expect(alice, "POST", "/api/v1/projects", map[string]any{"name": "php"}, 201)
	e.expect(alice, "PUT", "/api/v1/projects/php", map[string]any{"composer_proxy_url": "https://anything.example"}, 200)
	e.expect(alice, "PUT", "/api/v1/projects/php", map[string]any{"composer_proxy_url": "http://anything.example"}, 400)
}

// R5-5: deleting a project, or turning its proxy off, removes the persisted
// proxy metadata cache (proxy/composer/<project>/); other projects keep theirs.
func TestProjectDeletePurgesProxyCache(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	put := func(key string) {
		t.Helper()
		if err := e.d.Blobs.Put(ctx, key, strings.NewReader("{}"), 2); err != nil {
			t.Fatal(err)
		}
	}
	exists := func(key string) bool {
		_, err := e.d.Blobs.Stat(ctx, key)
		return err == nil
	}
	for _, n := range []string{"php", "php2", "other"} {
		e.expect(alice, "POST", "/api/v1/projects", map[string]any{"name": n, "composer_proxy_url": "https://repo.packagist.org"}, 201)
		put("proxy/composer/" + n + "/p2/psr/log.json")
	}
	e.expect(alice, "DELETE", "/api/v1/projects/php", nil, 204)
	if exists("proxy/composer/php/p2/psr/log.json") {
		t.Fatal("cache of deleted project kept")
	}
	// unrelated update keeps the cache, disabling the proxy drops it
	e.expect(alice, "PUT", "/api/v1/projects/php2", map[string]any{"description": "x"}, 200)
	if !exists("proxy/composer/php2/p2/psr/log.json") {
		t.Fatal("cache dropped on unrelated update")
	}
	e.expect(alice, "PUT", "/api/v1/projects/php2", map[string]any{"composer_proxy_url": ""}, 200)
	if exists("proxy/composer/php2/p2/psr/log.json") {
		t.Fatal("cache kept after disabling the proxy")
	}
	if !exists("proxy/composer/other/p2/psr/log.json") {
		t.Fatal("cache of another project removed")
	}
}
