package store

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"strings"
)

// CopyDatabase copies every row of src into dst (e.g. SQLite → PostgreSQL)
// in one transaction of dst. Both stores must be open (their migrations
// applied by this binary, so the schemas match) and dst must hold no data.
//
// Tables are copied parents first (foreign keys). Triggers of dst do not
// run: on PostgreSQL user triggers are disabled for the copy (the copying
// role must own the tables, which it does when it ran the migrations); on
// SQLite derived tables are copied after their sources and overwrite what
// the triggers wrote. Identity sequences are advanced past the copied IDs.
// progress, if not nil, is called after each table.
func CopyDatabase(ctx context.Context, src, dst *Store, progress func(table string, rows int64)) error {
	tables, err := src.tables(ctx)
	if err != nil {
		return fmt.Errorf("source tables: %w", err)
	}
	dtables, err := dst.tables(ctx)
	if err != nil {
		return fmt.Errorf("target tables: %w", err)
	}
	if err := sameMigrations(ctx, src, dst); err != nil {
		return err
	}
	for _, t := range tables {
		if !slices.Contains(dtables, t) {
			return fmt.Errorf("table %s is missing in the target database", t)
		}
		var n int64
		if err := dst.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+t).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return fmt.Errorf("target table %s is not empty (%d rows): copy into a freshly created database", t, n)
		}
	}
	order, err := src.copyOrder(ctx, tables)
	if err != nil {
		return err
	}

	tx, err := dst.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if dst.dialect == dialectPostgres {
		for _, t := range order {
			if _, err := tx.ExecContext(ctx, `ALTER TABLE `+t+` DISABLE TRIGGER USER`); err != nil {
				return fmt.Errorf("disable triggers on %s: %w", t, err)
			}
		}
	}
	for _, t := range order {
		if dst.dialect == dialectSQLite {
			// Rows written by triggers of tables copied before.
			if _, err := tx.ExecContext(ctx, `DELETE FROM `+t); err != nil {
				return err
			}
		}
		n, err := copyTable(ctx, src, tx, dst.dialect, t)
		if err != nil {
			return fmt.Errorf("copy %s: %w", t, err)
		}
		if progress != nil {
			progress(t, n)
		}
	}
	if dst.dialect == dialectPostgres {
		for _, t := range order {
			if _, err := tx.ExecContext(ctx, `ALTER TABLE `+t+` ENABLE TRIGGER USER`); err != nil {
				return fmt.Errorf("enable triggers on %s: %w", t, err)
			}
		}
		// Identity columns: continue after the largest copied ID.
		rows, err := tx.QueryContext(ctx, `SELECT table_name, column_name FROM information_schema.columns
			WHERE table_schema = current_schema() AND is_identity = 'YES'`)
		if err != nil {
			return err
		}
		var ids [][2]string
		for rows.Next() {
			var t, c string
			if err := rows.Scan(&t, &c); err != nil {
				rows.Close()
				return err
			}
			ids = append(ids, [2]string{t, c})
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, tc := range ids {
			if _, err := tx.ExecContext(ctx, fmt.Sprintf(`SELECT setval(pg_get_serial_sequence('%s', '%s'), COALESCE(MAX(%s), 0) + 1, false) FROM %s`,
				tc[0], tc[1], tc[1], tc[0])); err != nil {
				return fmt.Errorf("sequence of %s.%s: %w", tc[0], tc[1], err)
			}
		}
	}
	// Verify row counts before committing.
	for _, t := range order {
		var a, b int64
		if err := src.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+t).Scan(&a); err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+t).Scan(&b); err != nil {
			return err
		}
		if a != b {
			return fmt.Errorf("table %s: %d rows in the source, %d copied", t, a, b)
		}
	}
	return tx.Commit()
}

// sameMigrations checks that src and dst have applied the same migrations.
func sameMigrations(ctx context.Context, src, dst *Store) error {
	versions := func(s *Store) ([]int, error) {
		rows, err := s.DB.QueryContext(ctx, `SELECT version FROM schema_migrations ORDER BY version`)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var vs []int
		for rows.Next() {
			var v int
			if err := rows.Scan(&v); err != nil {
				return nil, err
			}
			vs = append(vs, v)
		}
		return vs, rows.Err()
	}
	a, err := versions(src)
	if err != nil {
		return err
	}
	b, err := versions(dst)
	if err != nil {
		return err
	}
	if !slices.Equal(a, b) {
		return fmt.Errorf("source and target schemas differ (migrations %v vs %v): open both with the same Anchorage version", a, b)
	}
	return nil
}

// tables lists the store's data tables (without schema_migrations and
// SQLite internals), sorted by name.
func (s *Store) tables(ctx context.Context) ([]string, error) {
	q := s.dialect.pick(`SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'`,
		`SELECT table_name FROM information_schema.tables WHERE table_schema = current_schema() AND table_type = 'BASE TABLE'`)
	rows, err := s.DB.QueryContext(ctx, q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var t string
		if err := rows.Scan(&t); err != nil {
			return nil, err
		}
		if t != "schema_migrations" {
			out = append(out, t)
		}
	}
	slices.Sort(out)
	return out, rows.Err()
}

// copyOrder sorts tables so that every table comes after the tables its
// foreign keys reference, and trigger-maintained tables (composer_names)
// after their sources.
func (s *Store) copyOrder(ctx context.Context, tables []string) ([]string, error) {
	deps := map[string][]string{"composer_names": {"artifacts"}}
	for _, t := range tables {
		var q string
		if s.dialect == dialectSQLite {
			q = `SELECT "table" FROM pragma_foreign_key_list('` + t + `')`
		} else {
			q = `SELECT DISTINCT ft.relname FROM pg_constraint c
				JOIN pg_class rt ON rt.oid = c.conrelid JOIN pg_class ft ON ft.oid = c.confrelid
				JOIN pg_namespace n ON n.oid = rt.relnamespace
				WHERE c.contype = 'f' AND n.nspname = current_schema() AND rt.relname = '` + t + `'`
		}
		rows, err := s.DB.QueryContext(ctx, q)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var p string
			if err := rows.Scan(&p); err != nil {
				rows.Close()
				return nil, err
			}
			if p != t {
				deps[t] = append(deps[t], p)
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	var order []string
	state := map[string]int{} // 1 visiting, 2 done
	var visit func(string) error
	visit = func(t string) error {
		switch state[t] {
		case 1:
			return fmt.Errorf("foreign key cycle at table %s", t)
		case 2:
			return nil
		}
		state[t] = 1
		for _, p := range deps[t] {
			if slices.Contains(tables, p) {
				if err := visit(p); err != nil {
					return err
				}
			}
		}
		state[t] = 2
		order = append(order, t)
		return nil
	}
	for _, t := range tables {
		if err := visit(t); err != nil {
			return nil, err
		}
	}
	return order, nil
}

// copyTable copies all rows of table t from src into tx (a transaction of
// a store of dialect d) in multi-row INSERTs and returns the row count.
func copyTable(ctx context.Context, src *Store, tx *sql.Tx, d dialect, t string) (int64, error) {
	rows, err := src.DB.QueryContext(ctx, `SELECT * FROM `+t)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		return 0, err
	}
	quoted := make([]string, len(cols))
	for i, c := range cols {
		quoted[i] = `"` + c + `"`
	}
	binary := map[string]bool{}
	if d == dialectPostgres {
		br, err := tx.QueryContext(ctx, `SELECT column_name FROM information_schema.columns
			WHERE table_schema = current_schema() AND table_name = ? AND data_type = 'bytea'`, t)
		if err != nil {
			return 0, err
		}
		for br.Next() {
			var c string
			if err := br.Scan(&c); err != nil {
				br.Close()
				return 0, err
			}
			binary[c] = true
		}
		br.Close()
		if err := br.Err(); err != nil {
			return 0, err
		}
	}
	head := `INSERT INTO ` + t + ` (` + strings.Join(quoted, ",") + `) VALUES `
	tuple := `(` + strings.TrimSuffix(strings.Repeat("?,", len(cols)), ",") + `)`
	batch := max(1, min(500, 30000/len(cols))) // PostgreSQL: at most 65535 parameters
	var (
		total int64
		args  []any
		n     int
	)
	flush := func() error {
		if n == 0 {
			return nil
		}
		q := head + strings.TrimSuffix(strings.Repeat(tuple+",", n), ",")
		if _, err := tx.ExecContext(ctx, q, args...); err != nil {
			return err
		}
		total += int64(n)
		args, n = args[:0], 0
		return nil
	}
	for rows.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return total, err
		}
		for i, v := range vals {
			// SQLite returns TEXT written from []byte (json.RawMessage) as
			// BLOB; PostgreSQL text columns take it as a string.
			if b, ok := v.([]byte); ok && d == dialectPostgres && !binary[cols[i]] {
				vals[i] = string(b)
			}
		}
		args = append(args, vals...)
		n++
		if n == batch {
			if err := flush(); err != nil {
				return total, err
			}
		}
	}
	if err := rows.Err(); err != nil {
		return total, err
	}
	return total, flush()
}
