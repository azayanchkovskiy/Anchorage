package store

import (
	"context"
	"time"
)

// Round 14 (SSO fixes).
//
// Migration 121: user names are unique case-insensitively (R13-L5). Names
// that already differ only in case are left alone (a unique index could not
// be created over them), but triggers refuse every new collision on insert
// and rename. The errors read "UNIQUE constraint failed" so CreateUser maps
// them to ErrConflict. NOCASE folds ASCII only; user names are ASCII.
func init() {
	RegisterMigration(121, "users_username_nocase", `
CREATE INDEX users_username_nocase ON users(username COLLATE NOCASE);
CREATE TRIGGER users_username_nocase_insert BEFORE INSERT ON users
WHEN EXISTS (SELECT 1 FROM users WHERE username = NEW.username COLLATE NOCASE)
BEGIN SELECT RAISE(ABORT, 'UNIQUE constraint failed: users.username (case-insensitive)'); END;
CREATE TRIGGER users_username_nocase_update BEFORE UPDATE OF username ON users
WHEN EXISTS (SELECT 1 FROM users WHERE username = NEW.username COLLATE NOCASE AND id <> NEW.id)
BEGIN SELECT RAISE(ABORT, 'UNIQUE constraint failed: users.username (case-insensitive)'); END;
`)
	// The trigger function takes an advisory lock so that concurrent
	// inserts cannot both pass the check (SQLite has a single writer).
	PostgresMigration(121, `
CREATE INDEX users_username_nocase ON users(lower(username));
CREATE FUNCTION users_username_nocase() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  PERFORM pg_advisory_xact_lock(hashtext('anchorage.users.username'));
  IF EXISTS (SELECT 1 FROM users WHERE lower(username) = lower(NEW.username) AND id <> NEW.id) THEN
    RAISE EXCEPTION 'UNIQUE constraint failed: users.username (case-insensitive)' USING ERRCODE = 'unique_violation';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER users_username_nocase_insert BEFORE INSERT ON users
  FOR EACH ROW EXECUTE FUNCTION users_username_nocase();
CREATE TRIGGER users_username_nocase_update BEFORE UPDATE OF username ON users
  FOR EACH ROW EXECUTE FUNCTION users_username_nocase();
`)
}

// DeleteUserSessionsExcept ends every session of a user but keepID (0 ends
// them all).
func (s *Store) DeleteUserSessionsExcept(ctx context.Context, userID, keepID int64) error {
	defer s.invalidate(ctx, nsSessions)
	_, err := s.DB.ExecContext(ctx, `DELETE FROM sessions WHERE user_id=? AND id<>?`, userID, keepID)
	return err
}

// CountUserSessions returns the number of live sessions of a user.
func (s *Store) CountUserSessions(ctx context.Context, userID int64) (int, error) {
	var n int
	err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM sessions WHERE user_id=? AND expires_at >= ?`, userID, time.Now().UTC()).Scan(&n)
	return n, err
}

// CountAdmins returns the number of system administrators.
func (s *Store) CountAdmins(ctx context.Context) (int, error) {
	var n int
	err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE is_admin=1 OR system_role='admin'`).Scan(&n)
	return n, err
}

// ConvertUserToLocal turns a user of an identity provider into a local user
// with the given password hash: the link to the provider is removed and its
// project and user group memberships become manual ones (no longer
// synchronized). The CLI
// secret and every session end.
func (s *Store) ConvertUserToLocal(ctx context.Context, id int64, passwordHash string) error {
	defer s.invalidate(ctx, nsUsers, nsMembers, nsSessions, nsUserGroups)
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `UPDATE users SET source='local', provider_id=NULL, external_id='', password_hash=?, cli_secret_hash='' WHERE id=?`, passwordHash, id)
	if err := affected(res, err); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE project_members SET source='manual' WHERE user_id=? AND source='idp'`, id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE user_group_members SET source='manual' WHERE user_id=? AND source='idp'`, id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id=?`, id); err != nil {
		return err
	}
	return tx.Commit()
}
