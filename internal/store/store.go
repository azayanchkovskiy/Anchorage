// Package store holds Anchorage metadata in SQLite or PostgreSQL.
//
// Each domain (core, docker, packages, scan) lives in its own file and
// registers its schema with RegisterMigration from an init() function.
// Version ranges: core 100-199, docker 200-299, packages 300-399, scan 400-499.
//
// Migration SQL is written for SQLite; on PostgreSQL it is translated by
// pgDDL and pgRebind (see dialect), or replaced by SQL registered with
// PostgresMigration where SQLite-only constructs (triggers, json_each,
// COLLATE NOCASE, …) are used. Both must produce an equivalent schema.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	_ "modernc.org/sqlite"

	"anchorage/internal/cache"
)

var (
	ErrNotFound = errors.New("not found")
	ErrConflict = errors.New("already exists")
)

type migration struct {
	version int
	name    string
	sql     string
	pgsql   string                               // PostgreSQL replacement for sql (PostgresMigration)
	fn      func(context.Context, *sql.Tx) error // runs before sql, if set
}

var (
	migMu        sync.Mutex
	migrations   []migration
	pgMigrations = map[int]string{} // version → PostgreSQL SQL
)

// RegisterMigration registers a schema migration. Call it from init().
func RegisterMigration(version int, name, sqlText string) {
	migMu.Lock()
	defer migMu.Unlock()
	for _, m := range migrations {
		if m.version == version {
			panic(fmt.Sprintf("store: duplicate migration version %d (%s vs %s)", version, m.name, name))
		}
	}
	migrations = append(migrations, migration{version: version, name: name, sql: sqlText})
}

// RegisterMigrationFunc registers a schema migration that needs Go code: fn
// runs first, then sqlText (may be empty), in one transaction.
func RegisterMigrationFunc(version int, name string, fn func(context.Context, *sql.Tx) error, sqlText string) {
	RegisterMigration(version, name, sqlText)
	migMu.Lock()
	defer migMu.Unlock()
	migrations[len(migrations)-1].fn = fn
}

// PostgresMigration sets the PostgreSQL SQL of migration version, used
// instead of translating its SQLite SQL. Call it from init().
func PostgresMigration(version int, sqlText string) {
	migMu.Lock()
	defer migMu.Unlock()
	if _, dup := pgMigrations[version]; dup {
		panic(fmt.Sprintf("store: duplicate PostgresMigration %d", version))
	}
	pgMigrations[version] = sqlText
}

var overviewReaders string

func (s *Store) PackageRevision() uint64 { return s.packageRevision.Load() }

type Store struct {
	packageRevision atomic.Uint64
	DB              *sql.DB
	versionReaders  *sql.DB
	// Path is the database path given to Open (":memory:" for tests); empty
	// for PostgreSQL.
	Path string
	// Ephemeral marks a throwaway database (tests): the server encrypts its
	// secrets with a temporary key instead of requiring or creating one.
	Ephemeral bool

	dialect dialect

	// Optional Redis cache (cache.go): sessions whenever it is set, records
	// only with cacheRecords. Set before serving requests.
	cache        *cache.Cache
	cacheRecords bool
}

// OpenDriver opens the metadata database: driver "sqlite" (or "") with
// dsn the file path (see Open), or "postgres" with dsn a PostgreSQL
// connection string (URL or key=value). Migrations are applied.
func OpenDriver(driver, dsn string) (*Store, error) {
	switch driver {
	case "", DriverSQLite:
		return Open(dsn)
	case DriverPostgres:
		if strings.TrimSpace(dsn) == "" {
			return nil, errors.New("postgres: empty dsn")
		}
		db, err := openPostgres(dsn)
		if err != nil {
			return nil, err
		}
		db.SetMaxOpenConns(25)
		db.SetMaxIdleConns(5)
		s := &Store{DB: db, dialect: dialectPostgres}
		if err := db.PingContext(context.Background()); err != nil {
			db.Close()
			return nil, fmt.Errorf("postgres: %w", err)
		}
		if err := s.migrate(context.Background()); err != nil {
			db.Close()
			return nil, err
		}
		return s, nil
	default:
		return nil, fmt.Errorf("unknown database driver %q (want sqlite or postgres)", driver)
	}
}

// Open opens (creating if needed) the SQLite database and applies migrations.
// Use ":memory:" for tests.
//
// A directory created here is 0700; the database and its -wal/-shm files
// are made 0600 whatever the umask (they hold password hashes, tokens and
// encrypted secrets). An existing directory keeps its permissions.
func Open(path string) (*Store, error) {
	return openWithOverviewReaders(path, overviewReaders == "4")
}

func openWithOverviewReaders(path string, split bool) (*Store, error) {
	s, err := openSQLite(path, func(dsn string) (*sql.DB, error) { return sql.Open("sqlite", dsn) })
	if err != nil || !split || path == "" || path == ":memory:" || strings.HasPrefix(path, "file:") || strings.ContainsAny(path, "?#%") {
		return s, err
	}
	readers, err := sql.Open("sqlite", "file:"+path+"?mode=ro&_pragma=query_only(1)&_pragma=busy_timeout(10000)")
	if err == nil {
		readers.SetMaxOpenConns(4)
		readers.SetMaxIdleConns(4)
		err = readers.Ping()
		if err != nil {
			readers.Close()
		}
	}
	if err != nil {
		s.Close()
		return nil, fmt.Errorf("sqlite overview readers: %w", err)
	}
	s.versionReaders = readers
	return s, nil
}

func openSQLite(path string, openDB func(dsn string) (*sql.DB, error)) (*Store, error) {
	dsn := path
	if path != ":memory:" {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, err
		}
		// Create the file ourselves so it never exists with umask-derived
		// permissions; SQLite gives -wal/-shm the mode of the main file.
		if f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600); err == nil {
			f.Close()
		}
		restrictDBFiles(path)
		dsn = "file:" + path
	}
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	dsn += sep + "_pragma=foreign_keys(1)&_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)"
	db, err := openDB(dsn)
	if err != nil {
		return nil, err
	}
	// SQLite allows a single writer; one connection avoids SQLITE_BUSY and
	// keeps ":memory:" databases consistent.
	db.SetMaxOpenConns(1)
	s := &Store{DB: db, Path: path, Ephemeral: path == ":memory:", dialect: dialectSQLite}
	if err := s.migrate(context.Background()); err != nil {
		db.Close()
		return nil, err
	}
	if path != ":memory:" {
		restrictDBFiles(path)
	}
	return s, nil
}

// restrictDBFiles chmods the database and its WAL/shared-memory files to
// 0600 (missing files are skipped).
func restrictDBFiles(path string) {
	for _, p := range []string{path, path + "-wal", path + "-shm", path + "-journal"} {
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() && st.Mode().Perm() != 0o600 {
			_ = os.Chmod(p, 0o600)
		}
	}
}

func (s *Store) Close() error {
	if s.versionReaders != nil {
		return errors.Join(s.versionReaders.Close(), s.DB.Close())
	}
	return s.DB.Close()
}

func (s *Store) migrate(ctx context.Context) error {
	if _, err := s.DB.ExecContext(ctx, s.ddl(`CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL)`)); err != nil {
		return err
	}
	migMu.Lock()
	ms := append([]migration(nil), migrations...)
	for i := range ms {
		ms[i].pgsql = pgMigrations[ms[i].version]
	}
	for v := range pgMigrations {
		if !slices.ContainsFunc(ms, func(m migration) bool { return m.version == v }) {
			migMu.Unlock()
			return fmt.Errorf("store: PostgresMigration %d has no migration", v)
		}
	}
	migMu.Unlock()
	sort.Slice(ms, func(i, j int) bool { return ms[i].version < ms[j].version })
	for _, m := range ms {
		if err := s.applyMigration(ctx, m); err != nil {
			return err
		}
	}
	return nil
}

// ddl returns migration SQL for the open dialect.
func (s *Store) ddl(q string) string {
	if s.dialect == dialectPostgres {
		return pgDDL(q)
	}
	return q
}

// applyMigration applies m unless it is recorded already. The check runs
// inside the migration's transaction, so concurrently starting replicas
// (PostgreSQL: transactions are serialized) apply it once.
func (s *Store) applyMigration(ctx context.Context, m migration) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations WHERE version=?`, m.version).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	if m.fn != nil {
		if err := m.fn(ctx, tx); err != nil {
			return fmt.Errorf("migration %d %s: %w", m.version, m.name, err)
		}
	}
	q := s.ddl(m.sql)
	if s.dialect == dialectPostgres && m.pgsql != "" {
		q = m.pgsql
	}
	if strings.TrimSpace(q) != "" {
		if _, err := tx.ExecContext(ctx, q); err != nil {
			return fmt.Errorf("migration %d %s: %w", m.version, m.name, err)
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations(version,name) VALUES(?,?)`, m.version, m.name); err != nil {
		return err
	}
	return tx.Commit()
}

func notFound(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	return err
}
