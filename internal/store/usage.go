package store

import (
	"context"
	"encoding/json"
	"strings"
	"time"
)

// Package usage (migration 302): who downloaded which package version.
//
// One row per (artifact, consumer project, principal). consumer_project_id is
// the project of the project robot that downloaded the file; it is NULL for
// users, system robots and anonymous callers (only the principal name is
// kept). SQLite treats NULLs in a UNIQUE constraint as distinct, so
// uniqueness is enforced by an index over IFNULL(consumer_project_id, 0).
func init() {
	RegisterMigration(302, "package_usage", `
CREATE TABLE package_usage (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  artifact_id INTEGER NOT NULL REFERENCES artifacts(id) ON DELETE CASCADE,
  consumer_project_id INTEGER REFERENCES projects(id) ON DELETE CASCADE,
  principal TEXT NOT NULL,
  first_seen TIMESTAMP NOT NULL,
  last_seen TIMESTAMP NOT NULL,
  downloads INTEGER NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX package_usage_key ON package_usage(artifact_id, IFNULL(consumer_project_id, 0), principal);
CREATE INDEX package_usage_consumer ON package_usage(consumer_project_id);
`)
}

// Migration 303 (R11-8, R11-10): the principal kind is part of the row key,
// so an anonymous download never merges with a user named "anonymous";
// rows of older databases are classified by name. Plus an index for the
// per-artifact usage lookups.
func init() {
	RegisterMigration(303, "package_usage_principal_kind", `
ALTER TABLE package_usage ADD COLUMN principal_kind TEXT NOT NULL DEFAULT 'user';
UPDATE package_usage SET principal_kind = CASE
  WHEN consumer_project_id IS NOT NULL OR substr(principal, 1, 6) = 'robot$' THEN 'robot'
  WHEN principal = 'anonymous' THEN 'anonymous'
  ELSE 'user' END;
DROP INDEX package_usage_key;
CREATE UNIQUE INDEX package_usage_key ON package_usage(artifact_id, IFNULL(consumer_project_id, 0), principal_kind, principal);
CREATE INDEX package_usage_artifact_consumer ON package_usage(artifact_id, consumer_project_id);
`)
}

// Principal kinds stored in package_usage.principal_kind.
const (
	PrincipalUser      = "user"
	PrincipalRobot     = "robot"
	PrincipalAnonymous = "anonymous"
)

// UsageEvent is one package file download.
type UsageEvent struct {
	ArtifactID        int64
	ConsumerProjectID int64  // 0 = none (user, system robot, anonymous)
	PrincipalKind     string // PrincipalUser / PrincipalRobot / PrincipalAnonymous ("" = derived from the name)
	Principal         string
	At                time.Time
}

func (e UsageEvent) kind() string {
	switch {
	case e.PrincipalKind != "":
		return e.PrincipalKind
	case e.ConsumerProjectID != 0 || strings.HasPrefix(e.Principal, "robot$"):
		return PrincipalRobot
	}
	return PrincipalUser
}

type usageKey struct {
	artifact, consumer int64
	kind, principal    string
}

type usageAgg struct {
	first, last time.Time
	n           int64
}

// RecordUsage aggregates events and upserts them into package_usage in one
// transaction. Events of artifacts or consumer projects deleted meanwhile
// are skipped.
func (s *Store) RecordUsage(ctx context.Context, events []UsageEvent) error {
	if len(events) == 0 {
		return nil
	}
	agg := map[usageKey]*usageAgg{}
	var order []usageKey
	for _, e := range events {
		at := e.At.UTC().Truncate(time.Second)
		if e.At.IsZero() {
			at = now()
		}
		k := usageKey{e.ArtifactID, e.ConsumerProjectID, e.kind(), e.Principal}
		a := agg[k]
		if a == nil {
			a = &usageAgg{first: at, last: at}
			agg[k] = a
			order = append(order, k)
		}
		if at.Before(a.first) {
			a.first = at
		}
		if at.After(a.last) {
			a.last = at
		}
		a.n++
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, k := range order {
		a := agg[k]
		var consumer any
		if k.consumer != 0 {
			consumer = k.consumer
		}
		res, err := tx.ExecContext(ctx, `UPDATE package_usage SET downloads=downloads+?,
			last_seen=CASE WHEN last_seen < ? THEN ? ELSE last_seen END
			WHERE artifact_id=? AND IFNULL(consumer_project_id, 0)=? AND principal_kind=? AND principal=?`,
			a.n, a.last, a.last, k.artifact, k.consumer, k.kind, k.principal)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			continue
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO package_usage(artifact_id,consumer_project_id,principal_kind,principal,first_seen,last_seen,downloads)
			SELECT ?1,?2,?3,?4,?5,?6,?7 WHERE EXISTS (SELECT 1 FROM artifacts WHERE id=?1)
			  AND (CAST(?2 AS BIGINT) IS NULL OR EXISTS (SELECT 1 FROM projects WHERE id=?2))`,
			k.artifact, consumer, k.kind, k.principal, a.first, a.last, a.n); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ProjectSet restricts a usage query to projects the caller may read. A nil
// set means "no restriction" (administrators); an empty non-nil set matches
// nothing. The IDs are passed as one JSON array parameter and read with
// json_each, so any number of projects needs neither chunking nor a
// temporary table.
type ProjectSet []int64

// in returns an SQL condition "col is in the set" and its arguments.
func (ps ProjectSet) in(d dialect, col string) (string, []any) {
	if ps == nil {
		return "1=1", nil
	}
	b, _ := json.Marshal([]int64(ps)) // non-nil: "[]" when empty
	return col + d.pick(" IN (SELECT value FROM json_each(?))",
		" IN (SELECT CAST(value AS BIGINT) FROM jsonb_array_elements_text(CAST(? AS jsonb)))"), []any{string(b)}
}

// usageFilter is the visibility condition of package_usage u joined with
// artifacts a: the artifact's project and the consumer project (if any)
// are in readable.
func usageFilter(d dialect, readable ProjectSet) (string, []any) {
	art, a1 := readable.in(d, "a.project_id")
	cons, a2 := readable.in(d, "u.consumer_project_id")
	return "(" + art + ") AND (u.consumer_project_id IS NULL OR " + cons + ")", append(a1, a2...)
}

// PackageUsage is one package_usage row joined with its artifact.
type PackageUsage struct {
	ArtifactID        int64
	ProjectID         int64 // project holding the artifact
	Name              string
	Version           string
	ConsumerProjectID int64 // 0 = none
	PrincipalKind     string
	Principal         string
	FirstSeen         time.Time
	LastSeen          time.Time
	Downloads         int64
}

// ListPackageUsage returns the usage rows of artifacts of format whose name
// is in names (all names when names is nil), newest first, restricted to
// rows whose artifact project and consumer project are in readable.
func (s *Store) ListPackageUsage(ctx context.Context, format string, names []string, readable ProjectSet) ([]*PackageUsage, error) {
	cond, cargs := usageFilter(s.dialect, readable)
	q := `SELECT u.artifact_id, a.project_id, a.name, a.version, IFNULL(u.consumer_project_id, 0), u.principal_kind, u.principal, u.first_seen, u.last_seen, u.downloads
		FROM package_usage u JOIN artifacts a ON a.id = u.artifact_id WHERE a.format = ? AND ` + cond
	args := append([]any{format}, cargs...)
	var out []*PackageUsage
	err := inChunks(names, func(chunk []string) error {
		qq, aa := q, append([]any(nil), args...)
		if chunk != nil {
			qq += ` AND a.name IN (` + scanPlaceholders(len(chunk)) + `)`
			for _, n := range chunk {
				aa = append(aa, n)
			}
		}
		qq += ` ORDER BY u.last_seen DESC, u.id DESC`
		rows, err := s.DB.QueryContext(ctx, qq, aa...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			u := &PackageUsage{}
			if err := rows.Scan(&u.ArtifactID, &u.ProjectID, &u.Name, &u.Version, &u.ConsumerProjectID, &u.PrincipalKind, &u.Principal, &u.FirstSeen, &u.LastSeen, &u.Downloads); err != nil {
				return err
			}
			out = append(out, u)
		}
		return rows.Err()
	})
	return out, err
}

// PackageUsageScores returns, per package name of format, the number of
// distinct consumer projects (project robots' downloads) among visible rows
// (see ListPackageUsage). names nil = all names. Aggregated in SQL.
func (s *Store) PackageUsageScores(ctx context.Context, format string, names []string, readable ProjectSet) (map[string]int, error) {
	cond, cargs := usageFilter(s.dialect, readable)
	q := `SELECT a.name, COUNT(DISTINCT u.consumer_project_id)
		FROM package_usage u JOIN artifacts a ON a.id = u.artifact_id
		WHERE a.format = ? AND u.consumer_project_id IS NOT NULL AND ` + cond
	args := append([]any{format}, cargs...)
	out := map[string]int{}
	err := inChunks(names, func(chunk []string) error {
		qq, aa := q, append([]any(nil), args...)
		if chunk != nil {
			qq += ` AND a.name IN (` + scanPlaceholders(len(chunk)) + `)`
			for _, n := range chunk {
				aa = append(aa, n)
			}
		}
		rows, err := s.DB.QueryContext(ctx, qq+` GROUP BY a.name`, aa...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var name string
			var n int
			if err := rows.Scan(&name, &n); err != nil {
				return err
			}
			out[name] += n
		}
		return rows.Err()
	})
	return out, err
}

// DownloadViewer says whose principal names a recent-downloads listing may
// show: every name (All, administrators), the viewer's own rows (Kind and
// Name) and the rows of project robots (their consumer project is readable
// by the filter). Every other row is folded into one anonymized row per
// (artifact, principal kind) with Principal "".
type DownloadViewer struct {
	All  bool
	Kind string
	Name string
}

// DownloadSummary is one row of RecentDownloads.
type DownloadSummary struct {
	ArtifactID        int64
	Version           string
	ConsumerProjectID int64
	PrincipalKind     string
	Principal         string // "" = anonymized aggregate
	LastSeen          time.Time
	Downloads         int64
}

// RecentDownloads returns the most recent download rows of the package
// format/name visible under readable (see ListPackageUsage), newest first,
// at most limit rows, with principal names hidden as described in
// DownloadViewer (aggregated in SQL).
func (s *Store) RecentDownloads(ctx context.Context, format, name string, readable ProjectSet, viewer DownloadViewer, limit int) ([]*DownloadSummary, error) {
	cond, cargs := usageFilter(s.dialect, readable)
	all := 0
	if viewer.All {
		all = 1
	}
	args := []any{all, viewer.Kind, viewer.Name, format, name}
	args = append(args, cargs...)
	args = append(args, limit)
	rows, err := s.DB.QueryContext(ctx, `SELECT artifact_id, version, consumer, principal_kind, shown, MAX(last_seen) AS last, SUM(downloads)
		FROM (SELECT u.artifact_id, a.version, IFNULL(u.consumer_project_id, 0) AS consumer, u.principal_kind,
		        CASE WHEN ? = 1 OR u.consumer_project_id IS NOT NULL OR (u.principal_kind = ? AND u.principal = ?)
		             THEN u.principal ELSE '' END AS shown, u.last_seen, u.downloads
		      FROM package_usage u JOIN artifacts a ON a.id = u.artifact_id
		      WHERE a.format = ? AND a.name = ? AND `+cond+`) d
		GROUP BY artifact_id, version, consumer, principal_kind, shown
		ORDER BY last DESC, artifact_id DESC, shown
		LIMIT ?`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*DownloadSummary
	for rows.Next() {
		d := &DownloadSummary{}
		var last any
		if err := rows.Scan(&d.ArtifactID, &d.Version, &d.ConsumerProjectID, &d.PrincipalKind, &d.Principal, &last, &d.Downloads); err != nil {
			return nil, err
		}
		d.LastSeen = parseDBTime(last)
		out = append(out, d)
	}
	return out, rows.Err()
}

// parseDBTime converts a TIMESTAMP value read without a declared column
// type (aggregates) to time.Time.
func parseDBTime(v any) time.Time {
	switch t := v.(type) {
	case time.Time:
		return t
	case []byte:
		return parseDBTime(string(t))
	case string:
		for _, layout := range []string{"2006-01-02 15:04:05.999999999 -0700 MST", "2006-01-02 15:04:05.999999999-07:00",
			time.RFC3339Nano, "2006-01-02T15:04:05.999999999", "2006-01-02 15:04:05.999999999", "2006-01-02 15:04:05"} {
			if p, err := time.Parse(layout, t); err == nil {
				return p.UTC()
			}
		}
	case int64:
		return time.Unix(t, 0).UTC()
	}
	return time.Time{}
}

// inChunks calls fn with names split into chunks of at most 500 (SQLite
// variable limits). A nil names calls fn once with nil ("no filter"); an
// empty non-nil slice does not call fn.
func inChunks(names []string, fn func([]string) error) error {
	if names == nil {
		return fn(nil)
	}
	for len(names) > 0 {
		n := len(names)
		if n > 500 {
			n = 500
		}
		if err := fn(names[:n]); err != nil {
			return err
		}
		names = names[n:]
	}
	return nil
}
