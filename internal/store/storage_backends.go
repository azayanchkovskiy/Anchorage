package store

import (
	"context"
	"database/sql"
	"time"
)

// Blob storage backends configured at runtime (internal/storagecfg),
// migrations 700-799.
//
//   - storage_backends: S3 / SMB / NFS / filesystem locations. config is the
//     backend's JSON settings with secrets already encrypted by the caller.
//     At most one row is active: the backend the server reads and writes.
//   - storage_migrations: background copy jobs from the active backend to
//     another one (state running | done | failed | cancelled). A running row
//     survives a restart and is resumed.
func init() {
	RegisterMigration(700, "storage_backends", `
CREATE TABLE storage_backends (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  kind TEXT NOT NULL CHECK (kind IN ('s3','smb','nfs','filesystem')),
  name TEXT NOT NULL UNIQUE,
  config TEXT NOT NULL DEFAULT '{}',
  active INTEGER NOT NULL DEFAULT 0,
  created_at TIMESTAMP NOT NULL,
  updated_at TIMESTAMP NOT NULL
);
CREATE UNIQUE INDEX storage_backends_one_active ON storage_backends(active) WHERE active = 1;
CREATE TABLE storage_migrations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  source_id INTEGER NOT NULL,
  target_id INTEGER NOT NULL,
  state TEXT NOT NULL,
  copy_data INTEGER NOT NULL DEFAULT 1,
  total INTEGER NOT NULL DEFAULT 0,
  copied INTEGER NOT NULL DEFAULT 0,
  skipped INTEGER NOT NULL DEFAULT 0,
  failed INTEGER NOT NULL DEFAULT 0,
  bytes INTEGER NOT NULL DEFAULT 0,
  error TEXT NOT NULL DEFAULT '',
  started_by TEXT NOT NULL DEFAULT '',
  started_at TIMESTAMP NOT NULL,
  updated_at TIMESTAMP NOT NULL,
  finished_at TIMESTAMP
);
CREATE INDEX storage_migrations_state ON storage_migrations(state);
`)
}

// Storage migration states.
const (
	MigrationRunning   = "running"
	MigrationDone      = "done"
	MigrationFailed    = "failed"
	MigrationCancelled = "cancelled"
)

type StorageBackend struct {
	ID        int64
	Kind      string
	Name      string
	Config    string // JSON, secrets encrypted
	Active    bool
	CreatedAt time.Time
	UpdatedAt time.Time
}

type StorageMigration struct {
	ID         int64      `json:"id"`
	SourceID   int64      `json:"source_id"`
	TargetID   int64      `json:"target_id"`
	State      string     `json:"state"`
	CopyData   bool       `json:"copy_data"`
	Total      int64      `json:"total"`
	Copied     int64      `json:"copied"`
	Skipped    int64      `json:"skipped"`
	Failed     int64      `json:"failed"`
	Bytes      int64      `json:"bytes"`
	Error      string     `json:"error,omitempty"`
	StartedBy  string     `json:"started_by"`
	StartedAt  time.Time  `json:"started_at"`
	UpdatedAt  time.Time  `json:"updated_at"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
}

const storageBackendCols = `id, kind, name, config, active, created_at, updated_at`

func scanStorageBackend(row interface{ Scan(...any) error }) (*StorageBackend, error) {
	b := &StorageBackend{}
	if err := row.Scan(&b.ID, &b.Kind, &b.Name, &b.Config, &b.Active, &b.CreatedAt, &b.UpdatedAt); err != nil {
		return nil, notFound(err)
	}
	return b, nil
}

func (s *Store) ListStorageBackends(ctx context.Context) ([]*StorageBackend, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+storageBackendCols+` FROM storage_backends ORDER BY active DESC, name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*StorageBackend
	for rows.Next() {
		b, err := scanStorageBackend(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

func (s *Store) GetStorageBackend(ctx context.Context, id int64) (*StorageBackend, error) {
	return scanStorageBackend(s.DB.QueryRowContext(ctx, `SELECT `+storageBackendCols+` FROM storage_backends WHERE id=?`, id))
}

// ActiveStorageBackend returns the active backend (ErrNotFound if none).
func (s *Store) ActiveStorageBackend(ctx context.Context) (*StorageBackend, error) {
	return scanStorageBackend(s.DB.QueryRowContext(ctx, `SELECT `+storageBackendCols+` FROM storage_backends WHERE active=1`))
}

// CreateStorageBackend inserts b (ErrConflict on a duplicate name). An
// active backend may only be created while no other one is active.
func (s *Store) CreateStorageBackend(ctx context.Context, b *StorageBackend) error {
	t := now()
	err := s.DB.QueryRowContext(ctx, `INSERT INTO storage_backends(kind,name,config,active,created_at,updated_at) VALUES(?,?,?,?,?,?) RETURNING id`,
		b.Kind, b.Name, b.Config, b.Active, t, t).Scan(&b.ID)
	if isUnique(err) {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	b.CreatedAt, b.UpdatedAt = t, t
	return nil
}

// UpdateStorageBackend changes name and config (kind and active are fixed).
func (s *Store) UpdateStorageBackend(ctx context.Context, b *StorageBackend) error {
	t := now()
	res, err := s.DB.ExecContext(ctx, `UPDATE storage_backends SET name=?, config=?, updated_at=? WHERE id=?`, b.Name, b.Config, t, b.ID)
	if isUnique(err) {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	b.UpdatedAt = t
	return nil
}

// DeleteStorageBackend removes an inactive backend.
func (s *Store) DeleteStorageBackend(ctx context.Context, id int64) error {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM storage_backends WHERE id=? AND active=0`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func activateStorageBackend(ctx context.Context, tx *sql.Tx, id int64) error {
	t := now()
	if _, err := tx.ExecContext(ctx, `UPDATE storage_backends SET active=0, updated_at=? WHERE active=1 AND id<>?`, t, id); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `UPDATE storage_backends SET active=1, updated_at=? WHERE id=?`, t, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ActivateStorageBackend makes id the only active backend.
func (s *Store) ActivateStorageBackend(ctx context.Context, id int64) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := activateStorageBackend(ctx, tx, id); err != nil {
		return err
	}
	return tx.Commit()
}

const storageMigrationCols = `id, source_id, target_id, state, copy_data, total, copied, skipped, failed, bytes, error, started_by, started_at, updated_at, finished_at`

func scanStorageMigration(row interface{ Scan(...any) error }) (*StorageMigration, error) {
	m := &StorageMigration{}
	var fin sql.NullTime
	if err := row.Scan(&m.ID, &m.SourceID, &m.TargetID, &m.State, &m.CopyData, &m.Total, &m.Copied, &m.Skipped, &m.Failed,
		&m.Bytes, &m.Error, &m.StartedBy, &m.StartedAt, &m.UpdatedAt, &fin); err != nil {
		return nil, notFound(err)
	}
	if fin.Valid {
		t := fin.Time
		m.FinishedAt = &t
	}
	return m, nil
}

// CreateStorageMigration records a new job (ID is set).
func (s *Store) CreateStorageMigration(ctx context.Context, m *StorageMigration) error {
	t := now()
	m.StartedAt, m.UpdatedAt = t, t
	err := s.DB.QueryRowContext(ctx, `INSERT INTO storage_migrations(source_id,target_id,state,copy_data,total,copied,skipped,failed,bytes,error,started_by,started_at,updated_at,finished_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?) RETURNING id`,
		m.SourceID, m.TargetID, m.State, m.CopyData, m.Total, m.Copied, m.Skipped, m.Failed, m.Bytes, m.Error, m.StartedBy, t, t, m.FinishedAt).Scan(&m.ID)
	if err != nil {
		return err
	}
	return nil
}

// UpdateStorageMigration stores the counters, state and error of m; a
// finished state also sets finished_at.
func (s *Store) UpdateStorageMigration(ctx context.Context, m *StorageMigration) error {
	t := now()
	m.UpdatedAt = t
	var fin any
	if m.State != MigrationRunning {
		if m.FinishedAt == nil {
			m.FinishedAt = &t
		}
		fin = *m.FinishedAt
	}
	_, err := s.DB.ExecContext(ctx, `UPDATE storage_migrations SET state=?, total=?, copied=?, skipped=?, failed=?, bytes=?, error=?, updated_at=?, finished_at=? WHERE id=?`,
		m.State, m.Total, m.Copied, m.Skipped, m.Failed, m.Bytes, m.Error, t, fin, m.ID)
	return err
}

// CompleteStorageMigration marks m done and activates its target in one
// transaction.
func (s *Store) CompleteStorageMigration(ctx context.Context, m *StorageMigration) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := activateStorageBackend(ctx, tx, m.TargetID); err != nil {
		return err
	}
	t := now()
	m.State, m.UpdatedAt, m.FinishedAt, m.Error = MigrationDone, t, &t, ""
	if _, err := tx.ExecContext(ctx, `UPDATE storage_migrations SET state=?, total=?, copied=?, skipped=?, failed=?, bytes=?, error='', updated_at=?, finished_at=? WHERE id=?`,
		m.State, m.Total, m.Copied, m.Skipped, m.Failed, m.Bytes, t, t, m.ID); err != nil {
		return err
	}
	return tx.Commit()
}

// LatestStorageMigration returns the newest job (ErrNotFound if none).
func (s *Store) LatestStorageMigration(ctx context.Context) (*StorageMigration, error) {
	return scanStorageMigration(s.DB.QueryRowContext(ctx, `SELECT `+storageMigrationCols+` FROM storage_migrations ORDER BY id DESC LIMIT 1`))
}

// RunningStorageMigration returns the job in state running (ErrNotFound if none).
func (s *Store) RunningStorageMigration(ctx context.Context) (*StorageMigration, error) {
	return scanStorageMigration(s.DB.QueryRowContext(ctx, `SELECT `+storageMigrationCols+` FROM storage_migrations WHERE state=? ORDER BY id DESC LIMIT 1`, MigrationRunning))
}

// StorageUsage estimates what the blob storage holds from metadata (no
// listing): distinct Docker blobs and manifests plus package files.
func (s *Store) StorageUsage(ctx context.Context) (objects, bytes int64, err error) {
	err = s.DB.QueryRowContext(ctx, `
SELECT COUNT(*), IFNULL(SUM(size), 0) FROM (
  SELECT digest, MAX(size) AS size FROM docker_blob_links GROUP BY digest
  UNION
  SELECT digest, MAX(size) FROM artifacts WHERE format = 'docker' GROUP BY digest
  UNION ALL
  SELECT blob_key, size FROM artifact_files
) b`).Scan(&objects, &bytes)
	return objects, bytes, err
}
