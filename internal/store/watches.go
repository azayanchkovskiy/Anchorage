package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// Migration 204: upstream watches — "tell us when a newer version of this
// image / package is published" (internal/watch). Migration 205: the
// project's responsible person (owner), mentioned in its notifications.
func init() {
	RegisterMigration(204, "upstream_watches", `
CREATE TABLE upstream_watches (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  kind TEXT NOT NULL,
  format TEXT NOT NULL,
  name TEXT NOT NULL,
  upstream TEXT NOT NULL DEFAULT '',
  policy TEXT NOT NULL,
  current TEXT NOT NULL DEFAULT '',
  current_digest TEXT NOT NULL DEFAULT '',
  latest TEXT NOT NULL DEFAULT '',
  latest_digest TEXT NOT NULL DEFAULT '',
  latest_link TEXT NOT NULL DEFAULT '',
  last_notified TEXT NOT NULL DEFAULT '',
  last_checked TIMESTAMP,
  last_error TEXT NOT NULL DEFAULT '',
  enabled INTEGER NOT NULL DEFAULT 1,
  auto_import INTEGER NOT NULL DEFAULT 0,
  created_by TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMP NOT NULL,
  updated_at TIMESTAMP NOT NULL,
  UNIQUE (project_id, kind, format, name, upstream)
);
CREATE INDEX upstream_watches_due ON upstream_watches(enabled, last_checked);
`)
	RegisterMigration(205, "project_owners", `
CREATE TABLE project_owners (
  project_id INTEGER PRIMARY KEY REFERENCES projects(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE
);
`)
}

// Watch kinds, sources and policies.
const (
	WatchImage   = "image"
	WatchPackage = "package"

	// PolicySemver: a tag / version newer than Current (same tag shape for
	// images; pre-releases only when Current is one).
	PolicySemver = "semver"
	// PolicyDigest: the digest of tag Current changed upstream (latest,
	// stable, …).
	PolicyDigest = "digest"
)

// UpstreamWatch watches an upstream image repository or package for new
// versions. For images Name is the repository in the project and Upstream
// the upstream repository ("docker.io/library/nginx"); for packages Name
// is the package and Upstream the upstream base URL, or "" for a package
// hosted in Anchorage itself (newer versions published in Anchorage).
type UpstreamWatch struct {
	ID            int64      `json:"id"`
	ProjectID     int64      `json:"project_id"`
	Kind          string     `json:"kind"`
	Format        string     `json:"format"`
	Name          string     `json:"name"`
	Upstream      string     `json:"upstream"`
	Policy        string     `json:"policy"`
	Current       string     `json:"current"`
	CurrentDigest string     `json:"current_digest"`
	Latest        string     `json:"latest"`
	LatestDigest  string     `json:"latest_digest"`
	LatestLink    string     `json:"latest_link"`
	LastNotified  string     `json:"last_notified"`
	LastChecked   *time.Time `json:"last_checked,omitempty"`
	LastError     string     `json:"last_error"`
	Enabled       bool       `json:"enabled"`
	AutoImport    bool       `json:"auto_import"`
	CreatedBy     string     `json:"created_by"`
	CreatedAt     time.Time  `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
}

const watchCols = `id, project_id, kind, format, name, upstream, policy, current, current_digest, latest, latest_digest, latest_link,
 last_notified, last_checked, last_error, enabled, auto_import, created_by, created_at, updated_at`

func scanWatch(row interface{ Scan(...any) error }) (*UpstreamWatch, error) {
	w := &UpstreamWatch{}
	var checked sql.NullTime
	if err := row.Scan(&w.ID, &w.ProjectID, &w.Kind, &w.Format, &w.Name, &w.Upstream, &w.Policy, &w.Current, &w.CurrentDigest,
		&w.Latest, &w.LatestDigest, &w.LatestLink, &w.LastNotified, &checked, &w.LastError, &w.Enabled, &w.AutoImport,
		&w.CreatedBy, &w.CreatedAt, &w.UpdatedAt); err != nil {
		return nil, notFound(err)
	}
	if checked.Valid {
		t := checked.Time
		w.LastChecked = &t
	}
	return w, nil
}

func (s *Store) listWatches(ctx context.Context, q string, args ...any) ([]*UpstreamWatch, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+watchCols+` FROM upstream_watches `+q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*UpstreamWatch{}
	for rows.Next() {
		w, err := scanWatch(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

// CreateWatch stores a watch; ErrConflict if the project already watches
// the same name and upstream.
func (s *Store) CreateWatch(ctx context.Context, w *UpstreamWatch) error {
	w.CreatedAt = now()
	w.UpdatedAt = w.CreatedAt
	err := s.DB.QueryRowContext(ctx, `INSERT INTO upstream_watches(project_id, kind, format, name, upstream, policy, current, current_digest,
		enabled, auto_import, created_by, created_at, updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?) RETURNING id`,
		w.ProjectID, w.Kind, w.Format, w.Name, w.Upstream, w.Policy, w.Current, w.CurrentDigest, w.Enabled, w.AutoImport,
		w.CreatedBy, w.CreatedAt, w.UpdatedAt).Scan(&w.ID)
	if isUnique(err) {
		return ErrConflict
	}
	return err
}

// GetWatch returns a watch.
func (s *Store) GetWatch(ctx context.Context, id int64) (*UpstreamWatch, error) {
	return scanWatch(s.DB.QueryRowContext(ctx, `SELECT `+watchCols+` FROM upstream_watches WHERE id = ?`, id))
}

// FindWatch returns the watch of a project for kind/format/name/upstream.
func (s *Store) FindWatch(ctx context.Context, projectID int64, kind, format, name, upstream string) (*UpstreamWatch, error) {
	return scanWatch(s.DB.QueryRowContext(ctx, `SELECT `+watchCols+` FROM upstream_watches
		WHERE project_id = ? AND kind = ? AND format = ? AND name = ? AND upstream = ?`, projectID, kind, format, name, upstream))
}

// ListWatches returns the watches of a project.
func (s *Store) ListWatches(ctx context.Context, projectID int64) ([]*UpstreamWatch, error) {
	return s.listWatches(ctx, `WHERE project_id = ? ORDER BY kind, name, id`, projectID)
}

// ListWatchesFor returns the watches of every project for format/name
// (package pages).
func (s *Store) ListWatchesFor(ctx context.Context, kind, format, name string) ([]*UpstreamWatch, error) {
	return s.listWatches(ctx, `WHERE kind = ? AND format = ? AND name = ? ORDER BY project_id, id`, kind, format, name)
}

// DueWatches returns enabled watches not checked since before (never
// checked first), at most limit.
func (s *Store) DueWatches(ctx context.Context, before time.Time, limit int) ([]*UpstreamWatch, error) {
	return s.listWatches(ctx, `WHERE enabled = 1 AND (last_checked IS NULL OR last_checked < ?)
		ORDER BY last_checked IS NOT NULL, last_checked, id LIMIT ?`, before.UTC().Truncate(time.Second), limit)
}

// UpdateWatchSettings writes the user-editable fields.
func (s *Store) UpdateWatchSettings(ctx context.Context, w *UpstreamWatch) error {
	w.UpdatedAt = now()
	res, err := s.DB.ExecContext(ctx, `UPDATE upstream_watches SET policy = ?, current = ?, current_digest = ?, enabled = ?, auto_import = ?,
		updated_at = ? WHERE id = ?`, w.Policy, w.Current, w.CurrentDigest, w.Enabled, w.AutoImport, w.UpdatedAt, w.ID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// RecordWatchCheck stores the outcome of a check (latest seen version,
// current version if it advanced, error).
func (s *Store) RecordWatchCheck(ctx context.Context, w *UpstreamWatch) error {
	t := now()
	w.LastChecked = &t
	_, err := s.DB.ExecContext(ctx, `UPDATE upstream_watches SET current = ?, current_digest = ?, latest = ?, latest_digest = ?, latest_link = ?,
		last_checked = ?, last_error = ? WHERE id = ?`, w.Current, w.CurrentDigest, w.Latest, w.LatestDigest, w.LatestLink, t,
		clipText(w.LastError, 1000), w.ID)
	return err
}

// ClaimWatchNotification marks version as notified for the watch and
// reports whether this call did it (false: already notified, possibly by
// another replica). Notifications are sent only after a successful claim.
func (s *Store) ClaimWatchNotification(ctx context.Context, id int64, version string) (bool, error) {
	res, err := s.DB.ExecContext(ctx, `UPDATE upstream_watches SET last_notified = ? WHERE id = ? AND last_notified <> ?`, version, id, version)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// DeleteWatch removes a watch.
func (s *Store) DeleteWatch(ctx context.Context, id int64) error {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM upstream_watches WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// PackageVersionsInProject lists the stored versions of a package in a
// project.
func (s *Store) PackageVersionsInProject(ctx context.Context, projectID int64, format, name string) ([]string, error) {
	return s.watchStrings(ctx, `SELECT version FROM artifacts WHERE project_id = ? AND format = ? AND name = ?`, projectID, format, name)
}

// SharedPackageVersions lists the versions of a package published in
// public or internal projects or in project self (hosted packages a
// project may consume).
func (s *Store) SharedPackageVersions(ctx context.Context, self int64, format, name string) ([]string, error) {
	return s.watchStrings(ctx, `SELECT DISTINCT a.version FROM artifacts a JOIN projects p ON p.id = a.project_id
		WHERE a.format = ? AND a.name = ? AND (p.public = 1 OR p.internal = 1 OR p.id = ?)`, format, name, self)
}

// PackageVersionsUsedBy lists the versions of a package the robots of
// consumer project downloaded (package_usage).
func (s *Store) PackageVersionsUsedBy(ctx context.Context, consumer int64, format, name string) ([]string, error) {
	return s.watchStrings(ctx, `SELECT DISTINCT a.version FROM package_usage u JOIN artifacts a ON a.id = u.artifact_id
		WHERE u.consumer_project_id = ? AND a.format = ? AND a.name = ?`, consumer, format, name)
}

func (s *Store) watchStrings(ctx context.Context, q string, args ...any) ([]string, error) {
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// ProjectOwner returns the user responsible for a project (nil if none).
func (s *Store) ProjectOwner(ctx context.Context, projectID int64) (*User, error) {
	var uid int64
	err := s.DB.QueryRowContext(ctx, `SELECT user_id FROM project_owners WHERE project_id = ?`, projectID).Scan(&uid)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	u, err := s.GetUser(ctx, uid)
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	}
	return u, err
}

// SetProjectOwner sets (userID > 0) or clears (0) the project's owner.
func (s *Store) SetProjectOwner(ctx context.Context, projectID, userID int64) error {
	if userID <= 0 {
		_, err := s.DB.ExecContext(ctx, `DELETE FROM project_owners WHERE project_id = ?`, projectID)
		return err
	}
	_, err := s.DB.ExecContext(ctx, `INSERT INTO project_owners(project_id, user_id) VALUES(?, ?)
		ON CONFLICT(project_id) DO UPDATE SET user_id = excluded.user_id`, projectID, userID)
	return err
}
