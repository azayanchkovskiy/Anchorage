package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"time"
)

// Migration 203: server-side image import jobs (internal/imports). Jobs
// are written by single statements outside transactions; a running job
// refreshes heartbeat_at, so jobs of a stopped process are detected and
// failed (FailStaleImageImports).
// Migration 206: projects.docker_proxy_registry, the upstream registry of a
// project's Docker pull-through cache ("" = off, the default).
func init() {
	RegisterMigration(206, "docker_proxy_registry", `
ALTER TABLE projects ADD COLUMN docker_proxy_registry TEXT NOT NULL DEFAULT '';
`)
}

func init() {
	RegisterMigration(203, "image_imports", `
CREATE TABLE image_imports (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  source TEXT NOT NULL,
  target_repository TEXT NOT NULL,
  target_tag TEXT NOT NULL DEFAULT '',
  platforms TEXT NOT NULL DEFAULT '[]',
  watch INTEGER NOT NULL DEFAULT 0,
  watch_id INTEGER,
  status TEXT NOT NULL,
  error TEXT NOT NULL DEFAULT '',
  bytes_total INTEGER NOT NULL DEFAULT 0,
  bytes_done INTEGER NOT NULL DEFAULT 0,
  blobs_total INTEGER NOT NULL DEFAULT 0,
  blobs_done INTEGER NOT NULL DEFAULT 0,
  blobs_skipped INTEGER NOT NULL DEFAULT 0,
  manifest_digest TEXT NOT NULL DEFAULT '',
  source_digest TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMP NOT NULL,
  started_at TIMESTAMP,
  finished_at TIMESTAMP,
  heartbeat_at TIMESTAMP NOT NULL
);
CREATE INDEX image_imports_project ON image_imports(project_id, id);
CREATE INDEX image_imports_status ON image_imports(status, heartbeat_at);
`)
}

// Import job states.
const (
	ImportQueued  = "queued"
	ImportRunning = "running"
	ImportDone    = "done"
	ImportFailed  = "failed"
)

// ImageImport is one import job.
type ImageImport struct {
	ID               int64      `json:"id"`
	ProjectID        int64      `json:"project_id"`
	Source           string     `json:"source"`
	TargetRepository string     `json:"target_repository"`
	TargetTag        string     `json:"target_tag"`
	Platforms        []string   `json:"platforms"` // empty: all
	Watch            bool       `json:"watch"`
	WatchID          *int64     `json:"watch_id,omitempty"`
	Status           string     `json:"status"`
	Error            string     `json:"error"`
	BytesTotal       int64      `json:"bytes_total"`
	BytesDone        int64      `json:"bytes_done"`
	BlobsTotal       int        `json:"blobs_total"`
	BlobsDone        int        `json:"blobs_done"`
	BlobsSkipped     int        `json:"blobs_skipped"` // already present, not transferred
	ManifestDigest   string     `json:"manifest_digest"`
	SourceDigest     string     `json:"source_digest"`
	CreatedBy        string     `json:"created_by"`
	CreatedAt        time.Time  `json:"created_at"`
	StartedAt        *time.Time `json:"started_at,omitempty"`
	FinishedAt       *time.Time `json:"finished_at,omitempty"`
	HeartbeatAt      time.Time  `json:"-"`
}

const imageImportCols = `id, project_id, source, target_repository, target_tag, platforms, watch, watch_id, status, error,
 bytes_total, bytes_done, blobs_total, blobs_done, blobs_skipped, manifest_digest, source_digest, created_by,
 created_at, started_at, finished_at, heartbeat_at`

func scanImageImport(row interface{ Scan(...any) error }) (*ImageImport, error) {
	j := &ImageImport{}
	var plat string
	var watchID sql.NullInt64
	var started, finished sql.NullTime
	if err := row.Scan(&j.ID, &j.ProjectID, &j.Source, &j.TargetRepository, &j.TargetTag, &plat, &j.Watch, &watchID, &j.Status, &j.Error,
		&j.BytesTotal, &j.BytesDone, &j.BlobsTotal, &j.BlobsDone, &j.BlobsSkipped, &j.ManifestDigest, &j.SourceDigest, &j.CreatedBy,
		&j.CreatedAt, &started, &finished, &j.HeartbeatAt); err != nil {
		return nil, notFound(err)
	}
	if json.Unmarshal([]byte(plat), &j.Platforms) != nil || j.Platforms == nil {
		j.Platforms = []string{}
	}
	if watchID.Valid {
		j.WatchID = &watchID.Int64
	}
	if started.Valid {
		t := started.Time
		j.StartedAt = &t
	}
	if finished.Valid {
		t := finished.Time
		j.FinishedAt = &t
	}
	return j, nil
}

// CreateImageImport stores a new queued job.
func (s *Store) CreateImageImport(ctx context.Context, j *ImageImport) error {
	j.CreatedAt = now()
	j.HeartbeatAt = j.CreatedAt
	if j.Status == "" {
		j.Status = ImportQueued
	}
	if j.Platforms == nil {
		j.Platforms = []string{}
	}
	plat, _ := json.Marshal(j.Platforms)
	return s.DB.QueryRowContext(ctx, `INSERT INTO image_imports(project_id, source, target_repository, target_tag, platforms, watch, watch_id,
		status, error, created_by, created_at, heartbeat_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?) RETURNING id`,
		j.ProjectID, j.Source, j.TargetRepository, j.TargetTag, string(plat), j.Watch, j.WatchID, j.Status, j.Error, j.CreatedBy,
		j.CreatedAt, j.HeartbeatAt).Scan(&j.ID)
}

// GetImageImport returns a job.
func (s *Store) GetImageImport(ctx context.Context, id int64) (*ImageImport, error) {
	return scanImageImport(s.DB.QueryRowContext(ctx, `SELECT `+imageImportCols+` FROM image_imports WHERE id = ?`, id))
}

// ListImageImports returns the newest jobs of a project (at most limit).
func (s *Store) ListImageImports(ctx context.Context, projectID int64, limit int) ([]*ImageImport, error) {
	if limit <= 0 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT `+imageImportCols+` FROM image_imports WHERE project_id = ? ORDER BY id DESC LIMIT ?`, projectID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*ImageImport{}
	for rows.Next() {
		j, err := scanImageImport(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

// StartImageImport moves a queued job to running; false if it is no
// longer queued (failed meanwhile).
func (s *Store) StartImageImport(ctx context.Context, id int64) (bool, error) {
	t := now()
	res, err := s.DB.ExecContext(ctx, `UPDATE image_imports SET status = ?, started_at = ?, heartbeat_at = ? WHERE id = ? AND status = ?`,
		ImportRunning, t, t, id, ImportQueued)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// UpdateImageImportProgress records the progress of a running job (and
// refreshes its heartbeat).
func (s *Store) UpdateImageImportProgress(ctx context.Context, j *ImageImport) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE image_imports SET bytes_total = ?, bytes_done = ?, blobs_total = ?, blobs_done = ?, blobs_skipped = ?,
		source_digest = ?, heartbeat_at = ? WHERE id = ? AND status = ?`,
		j.BytesTotal, j.BytesDone, j.BlobsTotal, j.BlobsDone, j.BlobsSkipped, j.SourceDigest, now(), j.ID, ImportRunning)
	return err
}

// FinishImageImport ends a job as done or failed. A job already failed
// (e.g. as stale) stays failed.
func (s *Store) FinishImageImport(ctx context.Context, j *ImageImport) error {
	t := now()
	j.FinishedAt = &t
	_, err := s.DB.ExecContext(ctx, `UPDATE image_imports SET status = ?, error = ?, manifest_digest = ?, source_digest = ?, watch_id = ?,
		bytes_total = ?, bytes_done = ?, blobs_total = ?, blobs_done = ?, blobs_skipped = ?, finished_at = ?, heartbeat_at = ?
		WHERE id = ? AND status IN (?, ?)`,
		j.Status, clipText(j.Error, 2000), j.ManifestDigest, j.SourceDigest, j.WatchID, j.BytesTotal, j.BytesDone, j.BlobsTotal, j.BlobsDone,
		j.BlobsSkipped, t, t, j.ID, ImportQueued, ImportRunning)
	return err
}

// TouchImageImports refreshes the heartbeat of the given unfinished jobs.
func (s *Store) TouchImageImports(ctx context.Context, ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	ph := strings.TrimSuffix(strings.Repeat("?,", len(ids)), ",")
	args := []any{now()}
	for _, id := range ids {
		args = append(args, id)
	}
	args = append(args, ImportQueued, ImportRunning)
	_, err := s.DB.ExecContext(ctx, `UPDATE image_imports SET heartbeat_at = ? WHERE id IN (`+ph+`) AND status IN (?, ?)`, args...)
	return err
}

// FailStaleImageImports fails unfinished jobs whose heartbeat is older
// than before (their process stopped) and returns how many.
func (s *Store) FailStaleImageImports(ctx context.Context, before time.Time, msg string) (int64, error) {
	t := now()
	res, err := s.DB.ExecContext(ctx, `UPDATE image_imports SET status = ?, error = ?, finished_at = ? WHERE status IN (?, ?) AND heartbeat_at < ?`,
		ImportFailed, msg, t, ImportQueued, ImportRunning, before.UTC().Truncate(time.Second))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// CountUnfinishedImageImports counts queued and running jobs of a
// project.
func (s *Store) CountUnfinishedImageImports(ctx context.Context, projectID int64) (int, error) {
	var n int
	err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM image_imports WHERE project_id = ? AND status IN (?, ?)`,
		projectID, ImportQueued, ImportRunning).Scan(&n)
	return n, err
}

func clipText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}
