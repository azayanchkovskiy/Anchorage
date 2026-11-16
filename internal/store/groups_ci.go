package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
)

func init() {
	// R5-14: group names are unique case-insensitively. Names that already
	// differ only in case (created before this migration) are kept but get
	// the group ID appended, the oldest group keeps its name; otherwise the
	// unique index could not be created and the server would not start.
	// If "<name> (<id>)" is itself taken, "<name> (<id>-2)", "-3", … is used
	// (R6-5). The index folds ASCII only (SQLite NOCASE); the store
	// additionally compares with Unicode case folding (groupNameTaken).
	RegisterMigrationFunc(102, "project_groups_name_nocase", renameCaseDuplicateGroups, `
CREATE UNIQUE INDEX project_groups_name_nocase ON project_groups(name COLLATE NOCASE);
`)
	// lower() under the "C" collation folds ASCII only, like NOCASE.
	PostgresMigration(102, `CREATE UNIQUE INDEX project_groups_name_nocase ON project_groups(lower(name));`)
}

// renameCaseDuplicateGroups gives every group whose name equals (ASCII case
// folded, like NOCASE) the name of an older group a free suffixed name.
func renameCaseDuplicateGroups(ctx context.Context, tx *sql.Tx) error {
	type group struct {
		id   int64
		name string
	}
	rows, err := tx.QueryContext(ctx, `SELECT id, name FROM project_groups ORDER BY id`)
	if err != nil {
		return err
	}
	var gs []group
	taken := map[string]bool{} // every name present or assigned, folded
	for rows.Next() {
		var g group
		if err := rows.Scan(&g.id, &g.name); err != nil {
			rows.Close()
			return err
		}
		gs = append(gs, g)
		taken[asciiFold(g.name)] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	kept := map[string]bool{}
	for _, g := range gs {
		k := asciiFold(g.name)
		if !kept[k] {
			kept[k] = true
			continue
		}
		name := fmt.Sprintf("%s (%d)", g.name, g.id)
		for i := 2; taken[asciiFold(name)]; i++ {
			name = fmt.Sprintf("%s (%d-%d)", g.name, g.id, i)
		}
		taken[asciiFold(name)] = true
		kept[asciiFold(name)] = true
		if _, err := tx.ExecContext(ctx, `UPDATE project_groups SET name=? WHERE id=?`, name, g.id); err != nil {
			return err
		}
	}
	return nil
}

// asciiFold lower-cases ASCII letters only, like SQLite NOCASE.
func asciiFold(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// groupNameTaken reports whether another group (ID != exceptID) has a name
// equal to name under Unicode case folding ("Группа" == "группа").
func groupNameTaken(ctx context.Context, tx *sql.Tx, name string, exceptID int64) (bool, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id, name FROM project_groups`)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var n string
		if err := rows.Scan(&id, &n); err != nil {
			return false, err
		}
		if id != exceptID && strings.EqualFold(n, name) {
			return true, nil
		}
	}
	return false, rows.Err()
}
