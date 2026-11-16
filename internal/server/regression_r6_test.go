package server_test

// Round-6 review regression tests (verification of the round-5 fixes), see
// docs/REVIEW.md, "Раунд 6". The findings R6-1, R6-2, R6-5 and R6-6 were
// fixed in round 7.

import (
	"bytes"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"anchorage/internal/store"
	"anchorage/internal/store/storetest"
)

func r6Pkg(t *testing.T, name string) *bytes.Reader {
	return bytes.NewReader(zipOf(t, map[string]string{"composer.json": `{"name":"` + name + `"}`}))
}

// R5-1 and R6-1: a hosted name is canonical. p2, proxy-dist and /dist/ hide
// versions cached from the upstream before the first hosted upload, and the
// name stays reserved after its last hosted version is deleted until it is
// released explicitly.
func TestR6HostedNameHidesCachedUpstreamVersions(t *testing.T) {
	e := newR2(t, nil)
	e.expect(e.json("POST", "/api/v1/projects", r2adm, map[string]any{"name": "px", "public": true}), 201, "project")
	e.expect(e.do("PUT", "/repository/composer/px/upload?version=9.0.0", r2adm, r6Pkg(t, "acme/x")), 201, "9.0.0")
	e.expect(e.do("PUT", "/repository/composer/px/upload?version=1.0.0", r2adm, r6Pkg(t, "acme/x")), 201, "1.0.0")
	// 9.0.0 plays the version that was cached from the upstream earlier.
	setProxied := `UPDATE artifacts SET metadata=json_set(metadata,'$.proxied',json('true')) WHERE name='acme/x' AND version='9.0.0'`
	if storetest.Postgres() {
		setProxied = `UPDATE artifacts SET metadata=(metadata::jsonb || '{"proxied":true}')::text WHERE name='acme/x' AND version='9.0.0'`
	}
	if _, err := e.st.DB.ExecContext(t.Context(), setProxied); err != nil {
		t.Fatal(err)
	}
	p2 := e.expect(e.do("GET", "/repository/composer/px/p2/acme/x.json", "", nil), 200, "p2")
	if strings.Contains(string(p2.Body), "9.0.0") || !strings.Contains(string(p2.Body), "1.0.0") {
		t.Fatalf("p2 of a hosted name lists cached upstream versions: %s", p2.Body)
	}
	e.expect(e.do("GET", "/repository/composer/px/proxy-dist/acme/x/9.0.0.zip", "", nil), 404, "proxy-dist of cached upstream version")
	e.expect(e.do("GET", "/repository/composer/px/dist/acme/x/1.0.0.zip", "", nil), 200, "hosted dist")
	e.expect(e.do("GET", "/repository/composer/px/dist/acme/x/9.0.0.zip", "", nil), 404, "dist of cached upstream version")

	// Deleting the last hosted version keeps the name reserved.
	e.expect(e.do("DELETE", "/repository/composer/px/reservations/acme/x", r2adm, nil), 409, "release while hosted versions exist")
	e.expect(e.do("DELETE", "/repository/composer/px/packages/acme/x/1.0.0", r2adm, nil), 204, "delete last hosted version")
	e.expect(e.do("GET", "/repository/composer/px/dist/acme/x/9.0.0.zip", "", nil), 404, "dist after last hosted version deleted")
	e.expect(e.do("GET", "/repository/composer/px/proxy-dist/acme/x/9.0.0.zip", "", nil), 404, "proxy-dist after last hosted version deleted")
	e.expect(e.do("GET", "/repository/composer/px/p2/acme/x.json", "", nil), 404, "p2 of a reserved name without hosted versions")

	// An explicit release (delete permission) makes the cached version
	// visible again.
	e.expect(e.do("DELETE", "/repository/composer/px/reservations/acme/x", "", nil), 401, "anonymous release")
	e.expect(e.do("DELETE", "/repository/composer/px/reservations/acme/x", r2adm, nil), 204, "release")
	e.expect(e.do("DELETE", "/repository/composer/px/reservations/acme/x", r2adm, nil), 404, "release twice")
	e.expect(e.do("GET", "/repository/composer/px/dist/acme/x/9.0.0.zip", "", nil), 200, "dist after release")
	if p2 := e.expect(e.do("GET", "/repository/composer/px/p2/acme/x.json", "", nil), 200, "p2 after release"); !strings.Contains(string(p2.Body), "9.0.0") {
		t.Fatalf("p2 after release: %s", p2.Body)
	}
}

// R6-2: Last-Modified of p2 must not go back when a version is deleted;
// Composer revalidates p2 with If-Modified-Since only.
func TestR6P2LastModifiedAfterDelete(t *testing.T) {
	e := newR2(t, nil)
	e.expect(e.json("POST", "/api/v1/projects", r2adm, map[string]any{"name": "hp", "public": true}), 201, "project")
	e.expect(e.do("PUT", "/repository/composer/hp/upload?version=1.0.0", r2adm, r6Pkg(t, "acme/y")), 201, "1.0.0")
	time.Sleep(1100 * time.Millisecond) // Last-Modified has one-second resolution
	e.expect(e.do("PUT", "/repository/composer/hp/upload?version=1.1.0", r2adm, r6Pkg(t, "acme/y")), 201, "1.1.0")
	time.Sleep(1100 * time.Millisecond) // a Last-Modified of the current second is not sent
	first := e.expect(e.do("GET", "/repository/composer/hp/p2/acme/y.json", "", nil), 200, "p2")
	lm, etag := first.Header.Get("Last-Modified"), first.Header.Get("ETag")
	if lm == "" || etag == "" {
		t.Fatalf("p2 without validators: %v", first.Header)
	}
	e.expect(e.do("GET", "/repository/composer/hp/p2/acme/y.json", "", nil, "If-None-Match", etag), 304, "unchanged INM")
	e.expect(e.do("DELETE", "/repository/composer/hp/packages/acme/y/1.1.0", r2adm, nil), 204, "delete 1.1.0")
	e.expect(e.do("GET", "/repository/composer/hp/p2/acme/y.json", "", nil, "If-None-Match", etag), 200, "INM after delete")
	r := e.do("GET", "/repository/composer/hp/p2/acme/y.json", "", nil, "If-Modified-Since", lm)
	if r.Status != http.StatusOK || strings.Contains(string(r.Body), "1.1.0") || !strings.Contains(string(r.Body), "1.0.0") {
		t.Fatalf("p2 after delete: %d %s", r.Status, r.Body)
	}
	if lm2 := r.Header.Get("Last-Modified"); lm2 != "" {
		t1, _ := http.ParseTime(lm)
		t2, _ := http.ParseTime(lm2)
		if !t2.After(t1) {
			t.Fatalf("Last-Modified went back or stayed: %s -> %s", lm, lm2)
		}
	}
	// Two changes within one second: a Last-Modified of the current second
	// is not sent, so a client cannot miss the second change.
	e.expect(e.do("PUT", "/repository/composer/hp/upload?version=2.0.0", r2adm, r6Pkg(t, "acme/y")), 201, "2.0.0")
	r = e.expect(e.do("GET", "/repository/composer/hp/p2/acme/y.json", "", nil), 200, "p2 right after upload")
	if lm3 := r.Header.Get("Last-Modified"); lm3 != "" {
		e.expect(e.do("PUT", "/repository/composer/hp/upload?version=2.0.1", r2adm, r6Pkg(t, "acme/y")), 201, "2.0.1")
		r = e.do("GET", "/repository/composer/hp/p2/acme/y.json", "", nil, "If-Modified-Since", lm3)
		if r.Status != http.StatusOK || !strings.Contains(string(r.Body), "2.0.1") {
			t.Fatalf("p2 after a second upload: %d %s", r.Status, r.Body)
		}
	}
}

// composer_proxy_url host normalisation against composer_proxy.allowed_hosts
// (defaults): case, trailing dot and port are tolerated, look-alikes and
// userinfo / fragment tricks are refused (R5-7, R5-10).
func TestR6ProxyURLAllowedHosts(t *testing.T) {
	e := newR2(t, nil)
	e.expect(e.json("POST", "/api/v1/projects", r2adm, map[string]any{"name": "pu"}), 201, "project")
	for _, ok := range []string{"https://repo.packagist.org", "HTTPS://REPO.PACKAGIST.ORG/", "https://repo.packagist.org.", "https://repo.packagist.org:443", " https://packagist.org ", ""} {
		e.expect(e.json("PUT", "/api/v1/projects/pu", r2adm, map[string]any{"composer_proxy_url": ok}), 200, ok)
	}
	for _, bad := range []string{
		"http://repo.packagist.org", "https://evil.com", "https://repo.packagist.org.evil.com",
		"https://repo.packagist.org@evil.com", "https://evil.com#@repo.packagist.org", "https://evil.com\\@repo.packagist.org",
		"https://rеpo.packagist.org", "https://xn--rpo-packagist.org", "https://127.0.0.1", "https://[::1]",
		"https:repo.packagist.org", "https:///repo.packagist.org",
	} {
		e.expect(e.json("PUT", "/api/v1/projects/pu", r2adm, map[string]any{"composer_proxy_url": bad}), 400, bad)
	}
}

// R6-5: migration 102 renames case duplicates to "<name> (<id>)"; if such a
// name already exists a free suffix is picked instead of failing.
func TestR6Migration102SuffixCollision(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	for _, q := range []string{
		`DROP INDEX project_groups_name_nocase`,
		`DELETE FROM schema_migrations WHERE version=102`,
		`INSERT INTO project_groups(id,name,description,created_at) VALUES(1,'Ops','',CURRENT_TIMESTAMP),(2,'OPS','',CURRENT_TIMESTAMP),(3,'OPS (2)','',CURRENT_TIMESTAMP),(4,'ops (2-2)','',CURRENT_TIMESTAMP),(5,'ops (2)','',CURRENT_TIMESTAMP)`,
	} {
		if _, err := st.DB.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	st.Close()
	st, err = store.Open(path)
	if err != nil {
		t.Fatalf("migration 102 with an existing \"<name> (<id>)\" group: %v", err)
	}
	defer st.Close()
	gs, err := st.ListGroups(ctx)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, g := range gs {
		k := strings.ToLower(g.Name)
		if seen[k] {
			t.Fatalf("case duplicate after migration: %q", g.Name)
		}
		seen[k] = true
	}
	if len(gs) != 5 {
		t.Fatalf("groups after migration: %+v", gs)
	}
	if g, err := st.GetGroup(ctx, 1); err != nil || g.Name != "Ops" {
		t.Fatalf("oldest group renamed: %+v %v", g, err)
	}
}

// R6-6: group names with control, zero-width and bidi characters are
// refused (400); names are NFC-normalized.
func TestR6GroupNameInvisibleChars(t *testing.T) {
	e := newR2(t, nil)
	e.expect(e.json("POST", "/api/v1/groups", r2adm, map[string]any{"name": "Secret-Ops"}), 201, "plain")
	for _, bad := range []string{"Secret-Ops\u200b", "Secret\u200dOps", "\ufeffOps", "Ops\nX", "Ops\tX", "\u202eSpO", "Ops\u2066x\u2069", "Ops\u2028x", "Ops\x00", "Ops\u00ad"} {
		e.expect(e.json("POST", "/api/v1/groups", r2adm, map[string]any{"name": bad}), 400, strconv.Quote(bad))
	}
	g := e.expect(e.json("POST", "/api/v1/groups", r2adm, map[string]any{"name": "Cafe\u0301"}), 201, "NFD name")
	if !strings.Contains(string(g.Body), `"Caf\u00e9"`) && !strings.Contains(string(g.Body), "Café") {
		t.Fatalf("name not NFC-normalized: %s", g.Body)
	}
	e.expect(e.json("POST", "/api/v1/groups", r2adm, map[string]any{"name": "Café"}), 409, "NFC duplicate")
	if _, err := store.NormalizeGroupName("Ops\u200b"); err != store.ErrInvalidGroupName {
		t.Fatalf("store accepts zero-width name: %v", err)
	}
}
