package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"anchorage/internal/store"
)

const migrateDBUsage = `usage: anchorage migrate-db --from DRIVER:DSN --to DRIVER:DSN

Copies all metadata from one database into another, e.g. from SQLite to
PostgreSQL:

  anchorage migrate-db --from sqlite:/data/anchorage.db \
      --to 'postgres:postgres://anchorage:secret@db:5432/anchorage?sslmode=disable'

DRIVER is "sqlite" (DSN = file path) or "postgres" (DSN = connection URL or
key=value string). Stop Anchorage and back up the source first: pending
migrations of this version are applied to both databases. The target must be
empty (freshly created). Blob storage is not touched.

Secrets in the database (SSO, LDAP, storage credentials) are encrypted with
the key in secret.key next to the SQLite file unless secret_key was set:
start the PostgreSQL deployment with ANCHORAGE_SECRET_KEY set to the content
of that file.
`

// migrateDB runs "anchorage migrate-db" and returns the exit code.
func migrateDB(args []string) int {
	fs := flag.NewFlagSet("migrate-db", flag.ContinueOnError)
	fs.Usage = func() { fmt.Fprint(os.Stderr, migrateDBUsage) }
	from := fs.String("from", "", "source DRIVER:DSN")
	to := fs.String("to", "", "target DRIVER:DSN")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *from == "" || *to == "" || fs.NArg() > 0 {
		fs.Usage()
		return 2
	}
	if err := runMigrateDB(*from, *to); err != nil {
		fmt.Fprintln(os.Stderr, "migrate-db:", err)
		return 1
	}
	return 0
}

func runMigrateDB(from, to string) error {
	open := func(spec, role string) (*store.Store, error) {
		driver, dsn, ok := strings.Cut(spec, ":")
		if !ok || (driver != store.DriverSQLite && driver != store.DriverPostgres) || dsn == "" {
			return nil, fmt.Errorf("--%s %q: want sqlite:PATH or postgres:DSN", role, spec)
		}
		if driver == store.DriverSQLite {
			if _, err := os.Stat(dsn); err != nil && role == "from" {
				return nil, fmt.Errorf("--from: %w", err)
			}
		}
		st, err := store.OpenDriver(driver, dsn)
		if err != nil {
			return nil, fmt.Errorf("open %s database: %w", role, err)
		}
		return st, nil
	}
	src, err := open(from, "from")
	if err != nil {
		return err
	}
	defer src.Close()
	dst, err := open(to, "to")
	if err != nil {
		return err
	}
	defer dst.Close()
	start := time.Now()
	var total int64
	err = store.CopyDatabase(context.Background(), src, dst, func(table string, rows int64) {
		total += rows
		fmt.Printf("  %-24s %8d rows\n", table, rows)
	})
	if err != nil {
		return err
	}
	fmt.Printf("copied %d rows in %s (%s → %s)\n", total, time.Since(start).Round(time.Millisecond), src.Dialect(), dst.Dialect())
	if src.Dialect() == store.DriverSQLite && dst.Dialect() == store.DriverPostgres {
		fmt.Println("next: set ANCHORAGE_SECRET_KEY to the content of secret.key next to the SQLite file (unless secret_key was configured),")
		fmt.Println("      ANCHORAGE_DB_DRIVER=postgres and ANCHORAGE_DB_DSN, then start Anchorage")
	}
	return nil
}
