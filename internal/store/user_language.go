package store

import "context"

// Migration 130: per-user UI language preference ("" = follow the system
// default, OpsSettings.UILanguage).
func init() {
	RegisterMigration(130, "users_language", `
ALTER TABLE users ADD COLUMN language TEXT NOT NULL DEFAULT '';
`)
}

// SetUserLanguage stores the UI language of a user ("" follows the system
// default). The caller validates the value.
func (s *Store) SetUserLanguage(ctx context.Context, userID int64, lang string) error {
	defer s.invalidate(ctx, nsUsers)
	res, err := s.DB.ExecContext(ctx, `UPDATE users SET language=? WHERE id=?`, lang, userID)
	return affected(res, err)
}
