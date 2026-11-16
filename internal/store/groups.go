package store

import (
	"context"
	"errors"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"

	"anchorage/internal/cache"
)

func init() {
	// Project groups (UI navigation) and per-project Composer proxy upstream.
	RegisterMigration(101, "project_groups_and_proxy", `
CREATE TABLE project_groups (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL UNIQUE,
  description TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMP NOT NULL
);
ALTER TABLE projects ADD COLUMN group_id INTEGER REFERENCES project_groups(id) ON DELETE SET NULL;
ALTER TABLE projects ADD COLUMN composer_proxy_url TEXT NOT NULL DEFAULT '';
`)
}

// Group is a named folder of projects shown in the UI sidebar.
type Group struct {
	ID          int64     `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	CreatedAt   time.Time `json:"created_at"`
}

// ErrInvalidGroupName is returned for empty or over-long group names and for
// names with control, invisible (zero-width) or bidirectional characters.
var ErrInvalidGroupName = errors.New("group name must be 1-64 characters without control, invisible or bidirectional characters")

// NormalizeGroupName converts the name to Unicode NFC, trims it and checks
// its length (1-64 characters). Control (Cc), format (Cf: zero-width,
// bidirectional overrides, BOM), line/paragraph separator, surrogate and
// invalid UTF-8 characters are refused: they make look-alike names that
// cannot be told apart in the UI (R6-6).
func NormalizeGroupName(name string) (string, error) {
	if !utf8.ValidString(name) {
		return "", ErrInvalidGroupName
	}
	name = strings.TrimSpace(norm.NFC.String(name))
	if n := utf8.RuneCountInString(name); n < 1 || n > 64 {
		return "", ErrInvalidGroupName
	}
	for _, r := range name {
		if r == utf8.RuneError || unicode.In(r, unicode.Cc, unicode.Cf, unicode.Cs, unicode.Zl, unicode.Zp) {
			return "", ErrInvalidGroupName
		}
	}
	return name, nil
}

const groupCols = `id, name, description, created_at`

func scanGroup(row interface{ Scan(...any) error }) (*Group, error) {
	g := &Group{}
	if err := row.Scan(&g.ID, &g.Name, &g.Description, &g.CreatedAt); err != nil {
		return nil, notFound(err)
	}
	return g, nil
}

// CreateGroup inserts g (name normalized). Names are unique
// case-insensitively; a duplicate gives ErrConflict.
func (s *Store) CreateGroup(ctx context.Context, g *Group) error {
	defer s.invalidate(ctx, nsGroups)
	name, err := NormalizeGroupName(g.Name)
	if err != nil {
		return err
	}
	g.Name = name
	g.CreatedAt = now()
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if taken, err := groupNameTaken(ctx, tx, g.Name, 0); err != nil {
		return err
	} else if taken {
		return ErrConflict
	}
	err = tx.QueryRowContext(ctx, `INSERT INTO project_groups(name,description,created_at) VALUES(?,?,?) RETURNING id`, g.Name, g.Description, g.CreatedAt).Scan(&g.ID)
	if isUnique(err) {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return nil
}

func (s *Store) GetGroup(ctx context.Context, id int64) (*Group, error) {
	return cache.Load(ctx, s.records(), nsGroups, "id:"+itoa(id), 0, func() (*Group, error) {
		return scanGroup(s.DB.QueryRowContext(ctx, `SELECT `+groupCols+` FROM project_groups WHERE id=?`, id))
	})
}

// ListGroups returns all groups ordered by name.
func (s *Store) ListGroups(ctx context.Context) ([]*Group, error) {
	return cache.Load(ctx, s.records(), nsGroups, "list", 0, func() ([]*Group, error) { return s.listGroupsDB(ctx) })
}

func (s *Store) listGroupsDB(ctx context.Context) ([]*Group, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+groupCols+` FROM project_groups ORDER BY `+s.dialect.noCase("name")+`, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Group
	for rows.Next() {
		g, err := scanGroup(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// UpdateGroup changes name (normalized) and description of group g.ID.
// Renaming to a name another group has (case-insensitively) gives
// ErrConflict; changing only the case of the group's own name is allowed.
func (s *Store) UpdateGroup(ctx context.Context, g *Group) error {
	defer s.invalidate(ctx, nsGroups)
	name, err := NormalizeGroupName(g.Name)
	if err != nil {
		return err
	}
	g.Name = name
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if taken, err := groupNameTaken(ctx, tx, g.Name, g.ID); err != nil {
		return err
	} else if taken {
		return ErrConflict
	}
	res, err := tx.ExecContext(ctx, `UPDATE project_groups SET name=?, description=? WHERE id=?`, g.Name, g.Description, g.ID)
	if isUnique(err) {
		return ErrConflict
	}
	if err := affected(res, err); err != nil {
		return err
	}
	return tx.Commit()
}

// DeleteGroup removes the group; its projects stay and get group_id NULL.
func (s *Store) DeleteGroup(ctx context.Context, id int64) error {
	// Its projects get group_id NULL.
	defer s.invalidate(ctx, nsGroups, nsProjects)
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Explicit, so behaviour does not depend on the foreign_keys pragma.
	if _, err := tx.ExecContext(ctx, `UPDATE projects SET group_id=NULL WHERE group_id=?`, id); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM project_groups WHERE id=?`, id)
	if err := affected(res, err); err != nil {
		return err
	}
	return tx.Commit()
}

// GroupProjectCounts returns the number of projects per group ID (all projects).
func (s *Store) GroupProjectCounts(ctx context.Context) (map[int64]int, error) {
	return cache.Load(ctx, s.records(), nsProjects, "group_counts", 0, func() (map[int64]int, error) { return s.groupProjectCountsDB(ctx) })
}

func (s *Store) groupProjectCountsDB(ctx context.Context) (map[int64]int, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT group_id, COUNT(*) FROM projects WHERE group_id IS NOT NULL GROUP BY group_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]int{}
	for rows.Next() {
		var id int64
		var n int
		if err := rows.Scan(&id, &n); err != nil {
			return nil, err
		}
		out[id] = n
	}
	return out, rows.Err()
}
