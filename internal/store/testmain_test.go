package store

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The store tests run against SQLite and, when ANCHORAGE_TEST_PG_DSN names
// a PostgreSQL database, once more against PostgreSQL: TestMain re-runs the
// test binary with ANCHORAGE_TEST_DIALECT=postgres. Every test gets its own
// schema in that database (dropped afterwards), so the DSN may point at a
// shared scratch database, e.g.
//
//	docker run --rm -e POSTGRES_PASSWORD=test -p 55432:5432 postgres:17
//	ANCHORAGE_TEST_PG_DSN=postgres://postgres:test@localhost:55432/postgres?sslmode=disable go test ./internal/store
const (
	testPGDSNEnv   = "ANCHORAGE_TEST_PG_DSN"
	testDialectEnv = "ANCHORAGE_TEST_DIALECT"
)

// testDialect is the dialect of this test run.
var testDialect = dialectSQLite

func TestMain(m *testing.M) {
	if os.Getenv(testDialectEnv) == DriverPostgres {
		testDialect = dialectPostgres
		if os.Getenv(testPGDSNEnv) == "" {
			fmt.Fprintln(os.Stderr, testDialectEnv+"=postgres needs "+testPGDSNEnv)
			os.Exit(2)
		}
		os.Exit(m.Run())
	}
	code := m.Run()
	if os.Getenv(testPGDSNEnv) == "" {
		fmt.Println("store: PostgreSQL pass skipped (" + testPGDSNEnv + " not set)")
		os.Exit(code)
	}
	fmt.Println("store: PostgreSQL pass")
	cmd := exec.Command(os.Args[0], os.Args[1:]...)
	cmd.Env = append(os.Environ(), testDialectEnv+"="+DriverPostgres)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil && code == 0 {
		code = 1
	}
	os.Exit(code)
}

// openTestStore opens an empty store of the dialect under test (SQLite:
// in memory).
func openTestStore(t testing.TB) (*Store, error) {
	t.Helper()
	if testDialect == dialectSQLite {
		return Open(":memory:")
	}
	return testDBOpener(t)()
}

// testDBOpener returns a function that opens the same, initially empty,
// database each time it is called (SQLite: a file in t.TempDir()), for
// tests that close and reopen the store.
func testDBOpener(t testing.TB) func() (*Store, error) {
	t.Helper()
	if testDialect == dialectSQLite {
		path := filepath.Join(t.TempDir(), "meta.db")
		return func() (*Store, error) { return Open(path) }
	}
	dsn := os.Getenv(testPGDSNEnv)
	admin, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 6)
	rand.Read(b)
	schema := "t_" + hex.EncodeToString(b)
	if _, err := admin.Exec(`CREATE SCHEMA ` + schema); err != nil {
		admin.Close()
		t.Fatalf("postgres test schema: %v", err)
	}
	t.Cleanup(func() {
		if _, err := admin.Exec(`DROP SCHEMA ` + schema + ` CASCADE`); err != nil {
			t.Logf("drop schema %s: %v", schema, err)
		}
		admin.Close()
	})
	sdsn := withSearchPath(dsn, schema)
	return func() (*Store, error) { return OpenDriver(DriverPostgres, sdsn) }
}

// withSearchPath adds search_path=schema to a URL or key=value DSN.
func withSearchPath(dsn, schema string) string {
	if strings.Contains(dsn, "://") {
		sep := "?"
		if strings.Contains(dsn, "?") {
			sep = "&"
		}
		return dsn + sep + "search_path=" + schema
	}
	return dsn + " search_path=" + schema
}

// sqliteOnly skips a test that inspects SQLite internals (query plans,
// files) in the PostgreSQL pass.
func sqliteOnly(t testing.TB) {
	t.Helper()
	if testDialect != dialectSQLite {
		t.Skip("SQLite-specific")
	}
}
