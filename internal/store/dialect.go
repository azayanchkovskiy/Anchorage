package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
)

// Database drivers accepted by OpenDriver.
const (
	DriverSQLite   = "sqlite"
	DriverPostgres = "postgres"
)

// dialect is the SQL flavour of the open database.
//
// The store's queries are written for SQLite with `?` placeholders. On
// PostgreSQL every statement passes through the pgx wrapper below, which
// rewrites, outside string literals, quoted identifiers, comments and
// dollar-quoted bodies:
//
//   - `?` → `$n` (the next number) and `?NNN` → `$NNN` (SQLite numbering);
//   - IFNULL → COALESCE;
//   - LIKE → ILIKE (SQLite LIKE ignores ASCII case; with the "C" collation
//     every PostgreSQL text column uses, ILIKE folds ASCII only as well).
//
// Constructs without a mechanical equivalent (json_each, strftime, scalar
// MAX, COLLATE NOCASE, triggers) are written per dialect where they occur
// (Store.dialect, Postgres-specific migration SQL).
type dialect int

const (
	dialectSQLite dialect = iota
	dialectPostgres
)

func (d dialect) String() string {
	if d == dialectPostgres {
		return DriverPostgres
	}
	return DriverSQLite
}

// pick returns sqlite or pg depending on the dialect.
func (d dialect) pick(sqlite, pg string) string {
	if d == dialectPostgres {
		return pg
	}
	return sqlite
}

// unixNow is the current time in Unix seconds as an integer expression.
func (d dialect) unixNow() string {
	return d.pick(`CAST(strftime('%s', 'now') AS INTEGER)`, `CAST(floor(EXTRACT(EPOCH FROM now())) AS BIGINT)`)
}

// greatest is the scalar maximum of two expressions.
func (d dialect) greatest(a, b string) string {
	return d.pick("MAX("+a+", "+b+")", "GREATEST("+a+", "+b+")")
}

// noCase is col compared/ordered ASCII case-insensitively (SQLite NOCASE;
// lower() under the "C" collation folds ASCII only).
func (d dialect) noCase(col string) string {
	return d.pick(col+" COLLATE NOCASE", "lower("+col+")")
}

// Dialect returns the driver name of the open database ("sqlite" or
// "postgres").
func (s *Store) Dialect() string { return s.dialect.String() }

// pgLockKey is the advisory lock every PostgreSQL transaction takes first
// (see pgConn.BeginTx).
const pgLockKey int64 = 0x616e63686f72 // "anchor"

// openPostgres opens a connection pool to dsn whose statements are rewritten
// for PostgreSQL (see dialect).
func openPostgres(dsn string) (*sql.DB, error) {
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("postgres dsn: %w", err)
	}
	return sql.OpenDB(pgConnector{stdlib.GetConnector(*cfg)}), nil
}

type pgConnector struct{ base driver.Connector }

func (c pgConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.base.Connect(ctx)
	if err != nil {
		return nil, err
	}
	sc, ok := conn.(*stdlib.Conn)
	if !ok {
		conn.Close()
		return nil, fmt.Errorf("postgres: unexpected driver connection %T", conn)
	}
	return &pgConn{Conn: sc}, nil
}

func (c pgConnector) Driver() driver.Driver { return c.base.Driver() }

// pgConn rewrites statements (pgRebind) and arguments (bool → 0/1, the
// schema stores flags as integers like SQLite) and serializes transactions.
type pgConn struct{ *stdlib.Conn }

func (c *pgConn) Prepare(query string) (driver.Stmt, error) {
	return c.Conn.Prepare(pgRebind(query))
}

func (c *pgConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	return c.Conn.PrepareContext(ctx, pgRebind(query))
}

func (c *pgConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	return c.Conn.ExecContext(ctx, pgRebind(query), args)
}

func (c *pgConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	return c.Conn.QueryContext(ctx, pgRebind(query), args)
}

func (c *pgConn) CheckNamedValue(nv *driver.NamedValue) error {
	v := nv.Value
	if vr, ok := v.(driver.Valuer); ok {
		var err error
		if v, err = vr.Value(); err != nil {
			return err
		}
	}
	if b, ok := v.(bool); ok {
		if b {
			v = int64(1)
		} else {
			v = int64(0)
		}
	}
	nv.Value = v
	return nil
}

func (c *pgConn) Begin() (driver.Tx, error) {
	return c.BeginTx(context.Background(), driver.TxOptions{})
}

// BeginTx starts a transaction and takes the global transaction lock.
//
// With SQLite the store runs on a single connection, so a transaction
// excludes every other statement and the store's check-then-write
// transactions (unique names, publish, tag moves, migrations) rely on that.
// On PostgreSQL (READ COMMITTED, a pool, possibly several replicas) the same
// guarantee for transactions comes from one transaction-scoped advisory
// lock: transactions run one at a time, and every statement in them sees
// all transactions committed before. Single statements outside a
// transaction are atomic and do not wait.
func (c *pgConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	tx, err := c.Conn.BeginTx(ctx, opts)
	if err != nil {
		return nil, err
	}
	if opts.ReadOnly {
		return tx, nil
	}
	if _, err := c.Conn.Conn().Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, pgLockKey); err != nil {
		tx.Rollback()
		return nil, err
	}
	return tx, nil
}

var pgRebindCache sync.Map // string → string

// pgRebind rewrites an SQLite-flavoured statement for PostgreSQL (see
// dialect).
func pgRebind(q string) string {
	if v, ok := pgRebindCache.Load(q); ok {
		return v.(string)
	}
	out := pgRewrite(q)
	pgRebindCache.Store(q, out)
	return out
}

func isIdentStart(c byte) bool {
	return c == '_' || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z'
}

func isIdentChar(c byte) bool { return isIdentStart(c) || '0' <= c && c <= '9' }

func pgRewrite(q string) string {
	var b strings.Builder
	b.Grow(len(q) + 16)
	maxParam := 0
	for i := 0; i < len(q); {
		c := q[i]
		switch {
		case c == '\'' || c == '"':
			j := i + 1
			for j < len(q) {
				if q[j] == c {
					if j+1 < len(q) && q[j+1] == c { // doubled quote
						j += 2
						continue
					}
					break
				}
				j++
			}
			j = min(j+1, len(q))
			b.WriteString(q[i:j])
			i = j
		case c == '-' && i+1 < len(q) && q[i+1] == '-':
			j := strings.IndexByte(q[i:], '\n')
			if j < 0 {
				j = len(q) - i
			}
			b.WriteString(q[i : i+j])
			i += j
		case c == '/' && i+1 < len(q) && q[i+1] == '*':
			j := strings.Index(q[i+2:], "*/")
			end := len(q)
			if j >= 0 {
				end = i + 2 + j + 2
			}
			b.WriteString(q[i:end])
			i = end
		case c == '$' && i+1 < len(q) && (q[i+1] == '$' || isIdentStart(q[i+1])):
			// Dollar-quoted body $tag$ … $tag$ (function definitions).
			j := i + 1
			for j < len(q) && isIdentChar(q[j]) {
				j++
			}
			if j >= len(q) || q[j] != '$' {
				b.WriteByte(c)
				i++
				continue
			}
			tag := q[i : j+1]
			end := strings.Index(q[j+1:], tag)
			if end < 0 {
				end = len(q)
			} else {
				end = j + 1 + end + len(tag)
			}
			b.WriteString(q[i:end])
			i = end
		case c == '?':
			j := i + 1
			for j < len(q) && '0' <= q[j] && q[j] <= '9' {
				j++
			}
			n := maxParam + 1
			if j > i+1 {
				fmt.Sscan(q[i+1:j], &n)
			}
			maxParam = max(maxParam, n)
			fmt.Fprintf(&b, "$%d", n)
			i = j
		case isIdentStart(c):
			j := i + 1
			for j < len(q) && isIdentChar(q[j]) {
				j++
			}
			w := q[i:j]
			switch strings.ToUpper(w) {
			case "IFNULL":
				w = "COALESCE"
			case "LIKE":
				w = "ILIKE"
			}
			b.WriteString(w)
			i = j
		default:
			b.WriteByte(c)
			i++
		}
	}
	return b.String()
}

// pgDDL translates SQLite migration DDL for PostgreSQL: integers are
// 64-bit, AUTOINCREMENT keys become identity columns, text columns use the
// byte-wise "C" collation (SQLite BINARY), TIMESTAMP becomes TIMESTAMPTZ.
// The result then goes through pgRebind like every statement.
func pgDDL(q string) string {
	r := strings.NewReplacer(
		"INTEGER PRIMARY KEY AUTOINCREMENT", "BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY",
	)
	q = r.Replace(q)
	var b strings.Builder
	for i := 0; i < len(q); {
		c := q[i]
		switch {
		case c == '\'':
			j := i + 1
			for j < len(q) && !(q[j] == '\'' && (j+1 >= len(q) || q[j+1] != '\'')) {
				if q[j] == '\'' {
					j++
				}
				j++
			}
			j = min(j+1, len(q))
			b.WriteString(q[i:j])
			i = j
		case isIdentStart(c):
			j := i + 1
			for j < len(q) && isIdentChar(q[j]) {
				j++
			}
			w := q[i:j]
			switch w {
			case "INTEGER":
				w = "BIGINT"
			case "REAL":
				w = "DOUBLE PRECISION"
			case "BLOB":
				w = "BYTEA"
			case "TIMESTAMP":
				w = "TIMESTAMPTZ"
			case "TEXT":
				w = `TEXT COLLATE "C"`
			}
			b.WriteString(w)
			i = j
		default:
			b.WriteByte(c)
			i++
		}
	}
	return b.String()
}

// isUnique reports whether err is a UNIQUE/PRIMARY KEY violation.
func isUnique(err error) bool {
	if err == nil {
		return false
	}
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		return pe.Code == "23505"
	}
	return strings.Contains(err.Error(), "UNIQUE constraint failed")
}
