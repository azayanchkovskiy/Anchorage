package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"sync"
	"sync/atomic"
)

// QueryCounter counts the statements a store sends to its database
// (OpenCounting). Tests use it to measure how many reads the cache saves.
type QueryCounter struct {
	queries, execs atomic.Int64
}

// Queries is the number of statements that return rows (SELECT, INSERT …
// RETURNING).
func (q *QueryCounter) Queries() int64 { return q.queries.Load() }

// Execs is the number of statements without rows.
func (q *QueryCounter) Execs() int64 { return q.execs.Load() }

// Reset zeroes both counters.
func (q *QueryCounter) Reset() { q.queries.Store(0); q.execs.Store(0) }

var (
	sqliteDriverOnce sync.Once
	sqliteDriver     driver.Driver
)

// OpenCounting opens an in-memory SQLite store like Open(":memory:") whose
// statements are counted.
func OpenCounting() (*Store, *QueryCounter, error) {
	sqliteDriverOnce.Do(func() {
		db, _ := sql.Open("sqlite", ":memory:")
		sqliteDriver = db.Driver()
		db.Close()
	})
	qc := &QueryCounter{}
	s, err := openSQLite(":memory:", func(dsn string) (*sql.DB, error) {
		return sql.OpenDB(countingConnector{dsn: dsn, qc: qc}), nil
	})
	if err != nil {
		return nil, nil, err
	}
	return s, qc, nil
}

type countingConnector struct {
	dsn string
	qc  *QueryCounter
}

func (c countingConnector) Connect(context.Context) (driver.Conn, error) {
	conn, err := sqliteDriver.Open(c.dsn)
	if err != nil {
		return nil, err
	}
	return &countingConn{conn, c.qc}, nil
}

func (c countingConnector) Driver() driver.Driver { return sqliteDriver }

type countingConn struct {
	driver.Conn
	qc *QueryCounter
}

func (c *countingConn) QueryContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	c.qc.queries.Add(1)
	return c.Conn.(driver.QueryerContext).QueryContext(ctx, q, args)
}

func (c *countingConn) ExecContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Result, error) {
	c.qc.execs.Add(1)
	return c.Conn.(driver.ExecerContext).ExecContext(ctx, q, args)
}

func (c *countingConn) PrepareContext(ctx context.Context, q string) (driver.Stmt, error) {
	return c.Conn.(driver.ConnPrepareContext).PrepareContext(ctx, q)
}

func (c *countingConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	return c.Conn.(driver.ConnBeginTx).BeginTx(ctx, opts)
}

func (c *countingConn) ResetSession(ctx context.Context) error {
	if r, ok := c.Conn.(driver.SessionResetter); ok {
		return r.ResetSession(ctx)
	}
	return nil
}
