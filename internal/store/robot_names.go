package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Robot name template (admin setting robot_name_prefix /
// robot_name_separator, like Harbor's "Robot Name Prefix"):
//
//	system robot:  <prefix><name>                    robot$builder, robot-builder
//	project robot: <prefix><project><separator><name> robot$team+ci, robot-team-ci
//
// The full name is only built, never parsed back: a robot is identified by
// the exact name stored in robots.name (UNIQUE). With a separator such as
// "-", which project and robot names may contain themselves, two different
// (project, name) pairs can produce the same full name ("robot-a-b" + "c" and
// "robot-a" + "b-c"); the second robot is then refused with 409 like any
// other duplicate. The robot's own name is kept in robots.short_name, so a
// later rename to another template never has to split the full name either.
//
// Robots and users share one login namespace: a user name may not equal a
// robot name (case-insensitively) or start with the current or the legacy
// prefix, and a robot is not created when a user already holds its name.

// The built-in (Harbor-compatible) template.
const (
	LegacyRobotPrefix    = "robot$"
	LegacyRobotSeparator = "+"
)

// Migration 150: the robot's own name (without prefix and project). Rows of
// older databases keep ” and derive it from the legacy name (Robot.Short).
func init() {
	RegisterMigration(150, "robots_short_name", `
ALTER TABLE robots ADD COLUMN short_name TEXT NOT NULL DEFAULT '';
`)
}

// RobotNameTemplate builds full robot names.
type RobotNameTemplate struct {
	Prefix    string `json:"prefix"`
	Separator string `json:"separator"`
}

// DefaultRobotNameTemplate is robot$<name> / robot$<project>+<name>.
func DefaultRobotNameTemplate() RobotNameTemplate {
	return RobotNameTemplate{Prefix: LegacyRobotPrefix, Separator: LegacyRobotSeparator}
}

// FullName is the login of robot name in project ("" = system robot).
func (t RobotNameTemplate) FullName(project, name string) string {
	if project == "" {
		return t.Prefix + name
	}
	return t.Prefix + project + t.Separator + name
}

// Prefix: starts with a letter, ends with one of "$ . _ -" (so the prefix is
// visibly delimited from the name), 2–32 characters; "$" only as the last
// character (the legacy "robot$"). Separator: "+" (legacy) or 1–3 of ". _ -".
// Everything else is valid in docker login user names and needs no quoting
// in shells and CI variables.
var (
	robotPrefixRe    = regexp.MustCompile(`^[a-z][a-z0-9._-]{0,30}[$._-]$`)
	robotSeparatorRe = regexp.MustCompile(`^(\+|[._-]{1,3})$`)
)

// Validate checks the template (messages in Russian, shown in the UI; they
// start with the settings field name).
func (t RobotNameTemplate) Validate() error {
	if t.Prefix == "" {
		return errors.New("robot_name_prefix: префикс не может быть пустым")
	}
	if !robotPrefixRe.MatchString(t.Prefix) {
		return fmt.Errorf("robot_name_prefix: недопустимый префикс %q — 2–32 символа: строчные латинские буквы, цифры, «.», «_», «-»; начинается с буквы и заканчивается на «-», «_», «.» или «$»", t.Prefix)
	}
	if !robotSeparatorRe.MatchString(t.Separator) {
		return fmt.Errorf("robot_name_separator: недопустимый разделитель %q — «+» либо от 1 до 3 символов «-», «_», «.»", t.Separator)
	}
	return nil
}

// HasRobotPrefix reports whether name starts with prefix, ignoring ASCII case.
func HasRobotPrefix(name, prefix string) bool {
	return prefix != "" && len(name) >= len(prefix) && strings.EqualFold(name[:len(prefix)], prefix)
}

// RobotNameTemplate returns the current template (the default when the
// settings cannot be read).
func (s *Store) RobotNameTemplate(ctx context.Context) RobotNameTemplate {
	set, err := s.OpsSettings(ctx)
	if err != nil {
		return DefaultRobotNameTemplate()
	}
	return set.RobotNames()
}

// InRobotNamespace reports whether name starts with the current robot
// prefix or the legacy "robot$" (ASCII case ignored). Such names are robot
// logins only: users may not take them and authentication never falls back
// to a user account for them.
func (s *Store) InRobotNamespace(ctx context.Context, name string) bool {
	return HasRobotPrefix(name, LegacyRobotPrefix) || HasRobotPrefix(name, s.RobotNameTemplate(ctx).Prefix)
}

// Short is the robot's own name: robots.short_name, or for robots created
// before migration 150 the legacy name without "robot$" and, for project
// robots, without "<projectName>+".
func (r *Robot) Short(projectName string) string {
	if r.ShortName != "" {
		return r.ShortName
	}
	n := strings.TrimPrefix(r.Name, LegacyRobotPrefix)
	if r.ProjectID != nil && projectName != "" {
		n = strings.TrimPrefix(n, projectName+LegacyRobotSeparator)
	}
	return n
}

// UsernamesWithPrefix returns up to limit user names that start with prefix
// (ASCII case ignored), ordered by name.
func (s *Store) UsernamesWithPrefix(ctx context.Context, prefix string, limit int) ([]string, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT username FROM users WHERE lower(substr(username, 1, ?)) = ? ORDER BY username LIMIT ?`,
		len(prefix), strings.ToLower(prefix), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// usernameTaken reports whether a user named name exists (case-insensitively).
func usernameTaken(ctx context.Context, q queryRower, name string) (bool, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE lower(username) = lower(?)`, name).Scan(&n)
	return n > 0, err
}

// robotNameTaken reports whether a robot named name exists (case-insensitively).
func robotNameTaken(ctx context.Context, q queryRower, name string) (bool, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM robots WHERE lower(name) = lower(?)`, name).Scan(&n)
	return n > 0, err
}

type queryRower interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// RobotRename is one entry of RenameRobots.
type RobotRename struct {
	ID        int64
	Name      string // new full name
	ShortName string
}

// RenameRobots gives robots new full names in one transaction (secrets,
// permissions and expiry stay). A new name held by another robot that is not
// renamed as well, or by a user, fails the whole call with ErrConflict;
// renames may swap names among themselves.
func (s *Store) RenameRobots(ctx context.Context, renames []RobotRename) error {
	if len(renames) == 0 {
		return nil
	}
	defer s.invalidate(ctx, nsRobots)
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Two phases, so that renames chained among themselves never hit the
	// UNIQUE index: first a temporary name no robot can have ("#" is not
	// valid in robot names), then the target.
	for _, rn := range renames {
		res, err := tx.ExecContext(ctx, `UPDATE robots SET name=? WHERE id=?`, "#rename#"+strconv.FormatInt(rn.ID, 10), rn.ID)
		if err := affected(res, err); err != nil {
			return err
		}
	}
	for _, rn := range renames {
		if taken, err := usernameTaken(ctx, tx, rn.Name); err != nil {
			return err
		} else if taken {
			return ErrConflict
		}
		res, err := tx.ExecContext(ctx, `UPDATE robots SET name=?, short_name=? WHERE id=?`, rn.Name, rn.ShortName, rn.ID)
		if err := affected(res, err); err != nil {
			return err
		}
	}
	return tx.Commit()
}
