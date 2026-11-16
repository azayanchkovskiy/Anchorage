// Package storetest opens metadata stores for tests of other packages.
//
// By default a store is an in-memory SQLite database. With
// ANCHORAGE_TEST_DIALECT=postgres and ANCHORAGE_TEST_PG_DSN set, every
// store is a fresh schema in that PostgreSQL database (dropped when the
// test ends), so the whole suite can run against PostgreSQL:
//
//	ANCHORAGE_TEST_DIALECT=postgres ANCHORAGE_TEST_PG_DSN=postgres://… go test ./...
//
// With ANCHORAGE_TEST_REDIS=miniredis every store also gets the Redis cache
// (sessions and records) backed by an in-process miniredis, so the whole
// suite checks that every write path invalidates what it changes:
//
//	ANCHORAGE_TEST_REDIS=miniredis go test ./...
package storetest

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"

	"anchorage/internal/cache"
	"anchorage/internal/store"
)

// Environment variables selecting the test database.
const (
	DialectEnv = "ANCHORAGE_TEST_DIALECT"
	PGDSNEnv   = "ANCHORAGE_TEST_PG_DSN"
)

// Postgres reports whether tests run against PostgreSQL.
func Postgres() bool { return os.Getenv(DialectEnv) == store.DriverPostgres }

// RedisEnv selects the cache of test stores ("miniredis" or unset).
const RedisEnv = "ANCHORAGE_TEST_REDIS"

// Open opens an empty store for t (see the package comment). The caller
// closes it.
func Open(t testing.TB) (*store.Store, error) {
	t.Helper()
	st, err := open(t)
	if err != nil || os.Getenv(RedisEnv) != "miniredis" {
		return st, err
	}
	AttachMiniredis(t, st)
	return st, nil
}

// AttachMiniredis gives st a record and session cache backed by a fresh
// miniredis (closed when the test ends) and returns the server.
func AttachMiniredis(t testing.TB, st *store.Store) *miniredis.Miniredis {
	t.Helper()
	mr := miniredis.NewMiniRedis()
	if err := mr.Start(); err != nil {
		t.Fatalf("miniredis: %v", err)
	}
	c, err := cache.New(context.Background(), cache.Options{URL: "redis://" + mr.Addr() + "/0", RetryAfter: 50 * time.Millisecond})
	if err != nil {
		t.Fatalf("cache: %v", err)
	}
	st.SetCache(context.Background(), c, true)
	t.Cleanup(func() { c.Close(); mr.Close() })
	return mr
}

func open(t testing.TB) (*store.Store, error) {
	if !Postgres() {
		return store.Open(":memory:")
	}
	dsn := os.Getenv(PGDSNEnv)
	if dsn == "" {
		t.Fatalf("%s=postgres needs %s", DialectEnv, PGDSNEnv)
	}
	admin, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, err
	}
	b := make([]byte, 6)
	rand.Read(b)
	schema := "t_" + hex.EncodeToString(b)
	if _, err := admin.Exec(`CREATE SCHEMA ` + schema); err != nil {
		admin.Close()
		return nil, err
	}
	t.Cleanup(func() {
		if _, err := admin.Exec(`DROP SCHEMA ` + schema + ` CASCADE`); err != nil {
			t.Logf("drop schema %s: %v", schema, err)
		}
		admin.Close()
	})
	st, err := store.OpenDriver(store.DriverPostgres, WithSearchPath(dsn, schema))
	if err != nil {
		return nil, err
	}
	st.Ephemeral = true
	return st, nil
}

// WithSearchPath adds search_path=schema to a URL or key=value DSN.
func WithSearchPath(dsn, schema string) string {
	if strings.Contains(dsn, "://") {
		sep := "?"
		if strings.Contains(dsn, "?") {
			sep = "&"
		}
		return dsn + sep + "search_path=" + schema
	}
	return dsn + " search_path=" + schema
}
