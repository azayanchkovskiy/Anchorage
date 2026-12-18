package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
)

var likeEscaper = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)

// LikeEscape escapes the LIKE wildcards % and _ and the escape character
// itself, for use with `LIKE ? ESCAPE '\'`.
func LikeEscape(s string) string {
	return likeEscaper.Replace(s)
}

type execQueryer interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// rewriteSystemRobotPermissions loads every system robot's permissions, lets
// fn rewrite them and stores the ones that changed. Rows are fully read before
// any update (SQLite runs with a single connection).
func rewriteSystemRobotPermissions(ctx context.Context, db execQueryer, fn func([]RobotPermission) ([]RobotPermission, bool)) error {
	rows, err := db.QueryContext(ctx, `SELECT id, permissions FROM robots WHERE project_id IS NULL`)
	if err != nil {
		return err
	}
	type rec struct {
		id    int64
		perms []RobotPermission
	}
	var recs []rec
	for rows.Next() {
		var r rec
		var raw string
		if err := rows.Scan(&r.id, &raw); err != nil {
			rows.Close()
			return err
		}
		if err := json.Unmarshal([]byte(raw), &r.perms); err != nil {
			rows.Close()
			return err
		}
		recs = append(recs, r)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, r := range recs {
		out, changed := fn(r.perms)
		if !changed {
			continue
		}
		if out == nil {
			out = []RobotPermission{}
		}
		b, _ := json.Marshal(out)
		if _, err := db.ExecContext(ctx, `UPDATE robots SET permissions=? WHERE id=?`, string(b), r.id); err != nil {
			return err
		}
	}
	return nil
}

// stripRobotPermissions removes the permissions matching drop from all system robots.
func stripRobotPermissions(ctx context.Context, db execQueryer, drop func(RobotPermission) bool) error {
	return rewriteSystemRobotPermissions(ctx, db, func(perms []RobotPermission) ([]RobotPermission, bool) {
		var out []RobotPermission
		changed := false
		for _, p := range perms {
			if p.Project != "*" && drop(p) {
				changed = true
				continue
			}
			out = append(out, p)
		}
		return out, changed
	})
}

// NormalizeRobotPermissions repairs system robot permissions written before
// permissions were bound to project IDs: entries naming a project that no
// longer exists are dropped (they would otherwise apply to a future project
// with the same name), and entries naming an existing project get its ID.
// Entries whose ID no longer exists are dropped too. Safe to run at every start.
func (s *Store) NormalizeRobotPermissions(ctx context.Context) error {
	defer s.invalidate(ctx, nsRobots)
	projects, err := s.ListProjects(ctx)
	if err != nil {
		return err
	}
	byName := map[string]int64{}
	byID := map[int64]bool{}
	for _, p := range projects {
		byName[p.Name] = p.ID
		byID[p.ID] = true
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	err = rewriteSystemRobotPermissions(ctx, tx, func(perms []RobotPermission) ([]RobotPermission, bool) {
		var out []RobotPermission
		changed := false
		for _, p := range perms {
			switch {
			case p.Project == "*":
			case p.ProjectID != 0:
				if !byID[p.ProjectID] {
					changed = true
					continue
				}
			default:
				id, ok := byName[p.Project]
				if !ok {
					changed = true
					continue
				}
				p.ProjectID = id
				changed = true
			}
			out = append(out, p)
		}
		return out, changed
	})
	if err != nil {
		return err
	}
	return tx.Commit()
}
