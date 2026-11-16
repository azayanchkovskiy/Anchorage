package api

import (
	"context"
	"strings"
	"testing"
	"time"

	"anchorage/internal/store"
	"anchorage/internal/store/storetest"
)

// R11-10: /api/v1/ecosystems counts vulnerable packages (latest version's
// newest successful scan has findings), per caller visibility.
func TestEcosystemsVulnerableCount(t *testing.T) {
	t.Parallel()
	e, _ := ecoFixture(t)
	vuln := func(c cred) map[string]int {
		var list []struct {
			ID         string `json:"id"`
			Vulnerable *int   `json:"vulnerable"`
		}
		e.do(c, "GET", "/api/v1/ecosystems", nil, &list)
		out := map[string]int{}
		for _, x := range list {
			if x.Vulnerable == nil {
				t.Fatalf("vulnerable missing: %+v", list)
			}
			out[x.ID] = *x.Vulnerable
		}
		return out
	}
	// bob: acme/log latest is 1.10.0 (HIGH) -> 1; alice: latest 9.0.0 unscanned -> 0.
	if b, a := vuln(bob), vuln(alice); b["php"] != 1 || a["php"] != 0 || b["python"] != 0 {
		t.Fatalf("vulnerable bob=%v alice=%v", b, a)
	}
}

// R11-4 / R11-5: latest is the newest stable version per ecosystem rules;
// usages carry version_normalized and outdated computed on the server.
func TestEcosystemLatestStableAndOutdated(t *testing.T) {
	t.Parallel()
	e, arts := ecoFixture(t)
	e.addArtifact("shared", store.FormatComposer, "acme/log", "2.0.0-dev", false)
	e.addArtifact("shared", store.FormatComposer, "acme/log", "dev-main", false)
	e.addArtifact("shared", store.FormatComposer, "acme/log", "1.11.0-RC1", false)
	e.addArtifact("shared", store.FormatPyPI, "requests", "3.0.dev1", false)
	e.addArtifact("shared", store.FormatGo, "example.com/m", "v1.0.2-0.20240101000000-abcdefabcdef", false)
	_ = arts

	var pg ecoPage
	e.do(bob, "GET", "/api/v1/ecosystems/php/packages", nil, &pg)
	log := pg.Items[0]
	if log.Latest.Version != "1.10.0" || log.Latest.Normalized != "1.10.0.0" || log.LatestAny == nil || log.LatestAny.Version != "2.0.0-dev" {
		t.Fatalf("php latest %+v latest_any %+v", log.Latest, log.LatestAny)
	}
	// Images: v1.10.0 is the latest (normalized match), 1.2.0 is outdated.
	got := map[string]bool{}
	for _, im := range log.UsedBy.Images {
		got[im.Version+"="+im.Normalized] = im.Outdated
	}
	if len(got) != 2 || got["v1.10.0=1.10.0.0"] || !got["1.2.0=1.2.0.0"] {
		t.Fatalf("image usages: %v", got)
	}
	// Project svcb downloaded 1.2.0: outdated, per version and as a project.
	if p := log.UsedBy.Projects[0]; p.Name != "svcb" || !p.Outdated || len(p.Versions) != 1 || !p.Versions[0].Outdated || p.Versions[0].VersionNormalized != "1.2.0.0" {
		t.Fatalf("project usage: %+v", p)
	}

	pg = ecoPage{}
	e.do(bob, "GET", "/api/v1/ecosystems/python/packages?q=requests", nil, &pg)
	if it := pg.Items[0]; it.Latest.Version != "2.10" || it.LatestAny == nil || it.LatestAny.Version != "3.0.dev1" {
		t.Fatalf("python latest: %+v / %+v", it.Latest, it.LatestAny)
	}
	// Image holds 2.10.0 == 2.10 (PEP 440): not outdated, same normalized form.
	if im := pg.Items[0].UsedBy.Images[0]; im.Outdated || im.Normalized != "2.10" || pg.Items[0].Latest.Normalized != "2.10" {
		t.Fatalf("python image usage: %+v", im)
	}

	pg = ecoPage{}
	e.do(bob, "GET", "/api/v1/ecosystems/go/packages", nil, &pg)
	if it := pg.Items[0]; it.Latest.Version != "v1.0.1" || it.LatestAny == nil || it.LatestAny.Version != "v1.1.0-rc.1" {
		t.Fatalf("go latest: %+v / %+v", it.Latest, it.LatestAny)
	}

	// No stable version at all: the newest overall, no latest_any.
	e.addArtifact("shared", store.FormatPyPI, "betaonly", "1.0b1", false)
	e.addArtifact("shared", store.FormatPyPI, "betaonly", "1.0a1", false)
	pg = ecoPage{}
	e.do(bob, "GET", "/api/v1/ecosystems/python/packages?q=betaonly", nil, &pg)
	if it := pg.Items[0]; it.Latest.Version != "1.0b1" || it.LatestAny != nil || len(it.Older) != 1 {
		t.Fatalf("pre-release only: %+v", it)
	}
}

func TestStableVersionRules(t *testing.T) {
	cases := []struct {
		eco, v string
		stable bool
	}{
		{"python", "1.0", true}, {"python", "1.0.post1", true}, {"python", "1.0+local", true},
		{"python", "1.0rc1", false}, {"python", "1.0.dev1", false}, {"python", "1.0b2", false}, {"python", "junk!", false},
		{"php", "1.0.0", true}, {"php", "v6.4.1", true}, {"php", "1.0.0-patch1", true},
		{"php", "1.0.0-RC1", false}, {"php", "1.0.0-beta", false}, {"php", "1.0.0-alpha2", false},
		{"php", "1.x-dev", false}, {"php", "2.0.0-dev", false}, {"php", "dev-main", false},
		{"go", "v1.2.3", true}, {"go", "v2.0.0+incompatible", true}, {"go", "v1.2.3-rc.1", false},
		{"go", "v0.0.0-20240101000000-abcdefabcdef", false}, {"go", "v1.0.1-0.20240101000000-abcdefabcdef", false},
	}
	for _, c := range cases {
		if got := stableVersion(c.eco, c.v); got != c.stable {
			t.Errorf("stableVersion(%s, %s) = %v", c.eco, c.v, got)
		}
	}
	for _, c := range []struct{ eco, a, b string }{
		{"python", "1.0", "1.0.0"}, {"python", "V1.0RC1", "1.0rc1"}, {"php", "v6.4.1", "6.4.1"}, {"php", "1.2", "1.2.0.0"},
	} {
		if !sameVersion(c.eco, c.a, c.b) || normalizeVersion(c.eco, c.a) == "" {
			t.Errorf("sameVersion(%s, %s, %s) false", c.eco, c.a, c.b)
		}
	}
}

// R11-1: recent_downloads names only to admins, the principal itself and
// readers of a project robot's project; anonymous callers get none.
func TestRecentDownloadsPrincipalVisibility(t *testing.T) {
	t.Parallel()
	e, arts := ecoFixture(t)
	ctx := context.Background()
	flask := e.addArtifact("pubpkg", store.FormatPyPI, "flask", "3.0.0", false)
	if err := e.d.Store.RecordUsage(ctx, []store.UsageEvent{
		{ArtifactID: flask.ID, PrincipalKind: store.PrincipalUser, Principal: "alice"},
		{ArtifactID: flask.ID, PrincipalKind: store.PrincipalUser, Principal: "carol"},
		{ArtifactID: flask.ID, PrincipalKind: store.PrincipalRobot, Principal: "robot$deployer"},
		{ArtifactID: flask.ID, PrincipalKind: store.PrincipalAnonymous, Principal: "anonymous"},
		{ArtifactID: flask.ID, PrincipalKind: store.PrincipalUser, Principal: "anonymous"},
	}); err != nil {
		t.Fatal(err)
	}
	_ = arts
	type dl struct {
		Principal     string  `json:"principal"`
		PrincipalKind string  `json:"principal_kind"`
		Aggregated    bool    `json:"aggregated"`
		Project       *string `json:"project"`
		Downloads     int64   `json:"downloads"`
	}
	get := func(c cred) []dl {
		var d struct {
			RecentDownloads []dl `json:"recent_downloads"`
		}
		if code := e.do(c, "GET", "/api/v1/ecosystems/python/packages/flask", nil, &d); code != 200 {
			t.Fatalf("detail as %q: %d", c.user, code)
		}
		return d.RecentDownloads
	}
	if d := get(anon); len(d) != 0 {
		t.Fatalf("anonymous gets downloads: %+v", d)
	}
	names := func(ds []dl) map[string]int64 {
		out := map[string]int64{}
		for _, d := range ds {
			out[d.PrincipalKind+":"+d.Principal] += d.Downloads
		}
		return out
	}
	// alice: her own name; others folded per kind.
	a := names(get(alice))
	if a["user:alice"] != 1 || a["user:—"] != 2 || a["robot:—"] != 1 || a["anonymous:—"] != 1 || len(a) != 4 {
		t.Fatalf("alice: %v", a)
	}
	for _, d := range get(alice) {
		if d.Principal == "—" && !d.Aggregated {
			t.Fatalf("aggregate not flagged: %+v", d)
		}
	}
	// admin: every name, anonymous apart from a user named "anonymous".
	ad := names(get(admin))
	if ad["user:carol"] != 1 || ad["robot:robot$deployer"] != 1 || ad["anonymous:anonymous"] != 1 || ad["user:anonymous"] != 1 {
		t.Fatalf("admin: %v", ad)
	}
}

// R11-8: reserved usernames.
func TestReservedUsernames(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	for _, n := range []string{"anonymous", "Anonymous"} {
		e.expect(admin, "POST", "/api/v1/users", map[string]any{"username": n, "password": "Passw0rd123"}, 400)
	}
	e.expect(admin, "POST", "/api/v1/users", map[string]any{"username": "robot$x", "password": "Passw0rd123"}, 400)
	e.expect(admin, "POST", "/api/v1/users", map[string]any{"username": "anonymous2", "password": "Passw0rd123"}, 201)
}

// R11-2: sort=usage filters and aggregates in SQL. 200 000 inventory rows of
// private images must not slow down an anonymous caller who can read none
// of them (before the fix: every row was read into Go, ~5.6 s).
func TestSortUsageScalesWithVisibleRowsOnly(t *testing.T) {
	if testing.Short() {
		t.Skip("bulk data")
	}
	t.Parallel()
	e, _ := ecoFixture(t)
	ctx := context.Background()
	const path = "/api/v1/ecosystems/python/packages?sort=usage"
	measure := func() time.Duration {
		best := time.Hour
		for i := 0; i < 3; i++ {
			start := time.Now()
			e.expect(anon, "GET", path, nil, 200)
			if d := time.Since(start); d < best {
				best = d
			}
		}
		return best
	}
	base := measure()

	svcb, _ := e.d.Store.GetProjectByName(ctx, "svcb")
	db := e.d.Store.DB
	now := time.Now().UTC()
	pad := `printf('%064d', i)`
	if storetest.Postgres() {
		pad = `lpad(i::text, 64, '0')`
	}
	if _, err := db.ExecContext(ctx, `WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i < 1000)
		INSERT INTO artifacts(project_id, format, name, version, digest, created_at, updated_at)
		SELECT ?, 'docker', 'bulk' || (i % 10), 'sha256:' || `+pad+`, 'sha256:' || `+pad+`, ?, ? FROM n`,
		svcb.ID, now, now); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i+1 FROM n WHERE i < 199)
		INSERT INTO image_packages(image_artifact_id, ecosystem, name, version)
		SELECT a.id, 'python', 'pkg' || n.i, '1.0' FROM artifacts a, n WHERE a.name LIKE 'bulk%'`); err != nil {
		t.Fatal(err)
	}
	var rows int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM image_packages`).Scan(&rows); err != nil || rows < 200000 {
		t.Fatalf("rows %d %v", rows, err)
	}
	after := measure()
	t.Logf("anonymous sort=usage: %v with no private rows, %v with %d", base, after, rows)
	if limit := 20*base + time.Second; after > limit {
		t.Fatalf("anonymous sort=usage took %v with %d invisible rows (baseline %v, limit %v)", after, rows, base, limit)
	}
	// The admin sees them all and gets them counted.
	start := time.Now()
	e.expect(admin, "GET", path, nil, 200)
	t.Logf("admin sort=usage over all %d rows: %v", rows, time.Since(start))
	var pg ecoPage
	e.do(admin, "GET", path+"&q=requests", nil, &pg)
	if len(pg.Items) != 1 || strings.Contains(e.expect(anon, "GET", path, nil, 200), "bulk") {
		t.Fatalf("admin page: %+v", pg.Items)
	}
}
