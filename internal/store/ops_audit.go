package store

import (
	"context"
	"database/sql"
	"strings"
	"time"
)

// LoginActions are the audit actions of the "logins" category (sign-ins,
// failed sign-ins, SSO sign-ins and sign-outs); every other action belongs
// to the "actions" category.
var LoginActions = []string{"login", "login_failed", "logout", "sso_login", "sso_login_failed", "ldap_login", "ldap_login_failed"}

// Audit categories.
const (
	AuditCategoryActions = "actions"
	AuditCategoryLogins  = "logins"
)

// AuditFilter selects audit entries; zero values mean "any".
type AuditFilter struct {
	ProjectID *int64
	Category  string   // "", AuditCategoryActions or AuditCategoryLogins
	User      string   // substring of the user name
	Actions   []string // exact action names (any of)
	Query     string   // substring of resource or detail
	From, To  time.Time
	Limit     int
	Offset    int
}

// ListAuditFiltered returns the matching entries (newest first) and their
// total count.
func (s *Store) ListAuditFiltered(ctx context.Context, f AuditFilter) ([]*AuditEntry, int64, error) {
	where := []string{"1=1"}
	var args []any
	if f.ProjectID != nil {
		where = append(where, "project_id=?")
		args = append(args, *f.ProjectID)
	}
	in := "action IN (?" + strings.Repeat(",?", len(LoginActions)-1) + ")"
	switch f.Category {
	case AuditCategoryLogins:
		where = append(where, in)
		for _, a := range LoginActions {
			args = append(args, a)
		}
	case AuditCategoryActions:
		where = append(where, "NOT "+in)
		for _, a := range LoginActions {
			args = append(args, a)
		}
	}
	if f.User != "" {
		where = append(where, `username LIKE ? ESCAPE '\'`)
		args = append(args, "%"+LikeEscape(f.User)+"%")
	}
	if len(f.Actions) > 0 {
		where = append(where, "action IN (?"+strings.Repeat(",?", len(f.Actions)-1)+")")
		for _, a := range f.Actions {
			args = append(args, a)
		}
	}
	if f.Query != "" {
		where = append(where, `(resource LIKE ? ESCAPE '\' OR detail LIKE ? ESCAPE '\')`)
		q := "%" + LikeEscape(f.Query) + "%"
		args = append(args, q, q)
	}
	if !f.From.IsZero() {
		where = append(where, "at >= ?")
		args = append(args, f.From.UTC().Truncate(time.Second))
	}
	if !f.To.IsZero() {
		where = append(where, "at <= ?")
		args = append(args, f.To.UTC().Truncate(time.Second))
	}
	cond := strings.Join(where, " AND ")
	var total int64
	if err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_log WHERE `+cond, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	limit := f.Limit
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT id, at, username, project_id, action, resource, detail FROM audit_log WHERE `+cond+
		` ORDER BY id DESC LIMIT ? OFFSET ?`, append(args, limit, f.Offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []*AuditEntry{}
	for rows.Next() {
		e := &AuditEntry{}
		var pid sql.NullInt64
		if err := rows.Scan(&e.ID, &e.At, &e.Username, &pid, &e.Action, &e.Resource, &e.Detail); err != nil {
			return nil, 0, err
		}
		if pid.Valid {
			e.ProjectID = &pid.Int64
		}
		out = append(out, e)
	}
	return out, total, rows.Err()
}
