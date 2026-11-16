package store

import (
	"context"
	"strconv"
	"strings"
	"testing"
)

// R11-2: the usage score queries are driven by the caller's readable
// projects: image inventories are reached through an index from the
// visible images, never scanned as a whole.
func TestUsageScoreQueryPlans(t *testing.T) {
	sqliteOnly(t)
	st, err := openTestStore(t)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	plan := func(q string, args ...any) string {
		rows, err := st.DB.QueryContext(ctx, "EXPLAIN QUERY PLAN "+q, args...)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var b strings.Builder
		for rows.Next() {
			var id, parent, notused int
			var detail string
			if err := rows.Scan(&id, &parent, &notused, &detail); err != nil {
				t.Fatal(err)
			}
			b.WriteString(detail + "\n")
		}
		return b.String()
	}
	for _, n := range []int{0, 3} {
		q, args := imageUseScoresSQL(dialectSQLite, EcosystemPython, n, ProjectSet{})
		for i := 0; i < n; i++ {
			args = append(args, "x")
		}
		p := plan(q, args...)
		t.Logf("image score plan (n=%d):\n%s", n, p)
		if strings.Contains(p, "SCAN ip") || !strings.Contains(p, "SEARCH ip USING") {
			t.Fatalf("image score plan (n=%d) scans image_packages:\n%s", n, p)
		}
		if strings.Contains(p, "SCAN a\n") {
			t.Fatalf("image score plan (n=%d) scans artifacts:\n%s", n, p)
		}
	}
	cond, args := usageFilter(dialectSQLite, ProjectSet{1, 2})
	p := plan(`SELECT a.name, COUNT(DISTINCT u.consumer_project_id) FROM package_usage u JOIN artifacts a ON a.id = u.artifact_id
		WHERE a.format = ? AND u.consumer_project_id IS NOT NULL AND `+cond+` GROUP BY a.name`, append([]any{FormatPyPI}, args...)...)
	if strings.Contains(p, "SCAN a\n") {
		t.Fatalf("usage score plan scans artifacts:\n%s", p)
	}
	t.Logf("usage score plan:\n%s", p)
}

// Migrations 103 / 303 / 402 apply to a database at the round-11 schema
// with existing usage rows (principal kinds classified by name).
func TestRound12MigrationsOnOldSchema(t *testing.T) {
	open := testDBOpener(t)
	st, err := open()
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	p := &Project{Name: "svc"}
	if err := st.CreateProject(ctx, p); err != nil {
		t.Fatal(err)
	}
	a := &Artifact{ProjectID: p.ID, Format: FormatPyPI, Name: "x", Version: "1.0"}
	if err := st.UpsertArtifact(ctx, a); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`DROP INDEX package_usage_key`, `DROP INDEX package_usage_artifact_consumer`,
		`ALTER TABLE package_usage DROP COLUMN principal_kind`,
		`CREATE UNIQUE INDEX package_usage_key ON package_usage(artifact_id, IFNULL(consumer_project_id, 0), principal)`,
		`DROP TABLE image_inventories`, `DROP INDEX image_packages_name`,
		`CREATE INDEX image_packages_name ON image_packages(ecosystem, name)`,
		`DROP INDEX artifacts_format_name`,
		`DELETE FROM schema_migrations WHERE version IN (103, 303, 402)`,
	} {
		if _, err := st.DB.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	for _, r := range []struct {
		consumer  any
		principal string
	}{{p.ID, "robot$svc+ci"}, {nil, "robot$sys"}, {nil, "anonymous"}, {nil, "carol"}} {
		if _, err := st.DB.ExecContext(ctx, `INSERT INTO package_usage(artifact_id,consumer_project_id,principal,first_seen,last_seen,downloads) VALUES(?,?,?,?,?,1)`,
			a.ID, r.consumer, r.principal, now(), now()); err != nil {
			t.Fatal(err)
		}
	}
	st.Close()
	if st, err = open(); err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	rows, err := st.ListPackageUsage(ctx, FormatPyPI, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, r := range rows {
		got[r.Principal] = r.PrincipalKind
	}
	want := map[string]string{"robot$svc+ci": "robot", "robot$sys": "robot", "anonymous": "anonymous", "carol": "user"}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("kinds after migration: %v", got)
		}
	}
	// A user named "anonymous" now gets its own row.
	if err := st.RecordUsage(ctx, []UsageEvent{{ArtifactID: a.ID, PrincipalKind: PrincipalUser, Principal: "anonymous"}}); err != nil {
		t.Fatal(err)
	}
	if rows, _ = st.ListPackageUsage(ctx, FormatPyPI, nil, nil); len(rows) != 5 {
		t.Fatalf("rows: %d", len(rows))
	}
	if err := st.ReplaceImagePackages(ctx, a.ID, []ImagePackage{{Ecosystem: "python", Name: "y", Version: "1"}}); err != nil {
		t.Fatal(err)
	}
}

// ReplaceImageInventory caps the stored inventory and batches inserts.
func TestReplaceImageInventoryCapAndChunks(t *testing.T) {
	st, err := openTestStore(t)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	p := &Project{Name: "svc"}
	if err := st.CreateProject(ctx, p); err != nil {
		t.Fatal(err)
	}
	a := &Artifact{ProjectID: p.ID, Format: FormatDocker, Name: "app", Version: "sha256:1"}
	if err := st.UpsertArtifact(ctx, a); err != nil {
		t.Fatal(err)
	}
	pkgs := make([]ImagePackage, MaxImagePackages+10)
	for i := range pkgs {
		pkgs[i] = ImagePackage{Ecosystem: "python", Name: "p" + strconv.Itoa(i), Version: "1"}
	}
	if err := st.ReplaceImageInventory(ctx, a.ID, ImageInventory{Packages: pkgs}); err != nil {
		t.Fatal(err)
	}
	var n, stored int
	var truncated bool
	if err := st.DB.QueryRow(`SELECT COUNT(*) FROM image_packages`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if err := st.DB.QueryRow(`SELECT packages, truncated FROM image_inventories WHERE image_artifact_id=?`, a.ID).Scan(&stored, &truncated); err != nil {
		t.Fatal(err)
	}
	if n != MaxImagePackages || n != stored || !truncated {
		t.Fatalf("stored %d (meta %d) truncated %v", n, stored, truncated)
	}
	if err := st.ReplaceImagePackages(ctx, a.ID, pkgs[:3]); err != nil {
		t.Fatal(err)
	}
	if err := st.DB.QueryRow(`SELECT packages, truncated FROM image_inventories WHERE image_artifact_id=?`, a.ID).Scan(&stored, &truncated); err != nil || stored != 3 || truncated {
		t.Fatalf("replaced: %d %v %v", stored, truncated, err)
	}
}
