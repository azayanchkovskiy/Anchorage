package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"time"

	"anchorage/internal/cache"
)

// Identity: system roles of users, external identity providers (OIDC /
// LDAP) with group mappings, server-side sessions of the web UI and per-user
// CLI secrets.
func init() {
	RegisterMigration(120, "identity", identitySchema)
	// auth_providers.name is unique ignoring ASCII case (NOCASE).
	PostgresMigration(120, strings.Replace(pgDDL(identitySchema),
		`name TEXT COLLATE "C" NOT NULL UNIQUE COLLATE NOCASE,`, `name TEXT COLLATE "C" NOT NULL,`, 1)+
		`CREATE UNIQUE INDEX auth_providers_name_nocase ON auth_providers(lower(name));`)
}

const identitySchema = `
CREATE TABLE auth_providers (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  type TEXT NOT NULL,
  preset TEXT NOT NULL DEFAULT 'generic',
  name TEXT NOT NULL UNIQUE COLLATE NOCASE,
  enabled INTEGER NOT NULL DEFAULT 0,
  config TEXT NOT NULL DEFAULT '{}',
  created_at TIMESTAMP NOT NULL,
  updated_at TIMESTAMP NOT NULL
);
CREATE TABLE auth_group_mappings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  provider_id INTEGER NOT NULL REFERENCES auth_providers(id) ON DELETE CASCADE,
  external_group TEXT NOT NULL,
  system_role TEXT,
  project_id INTEGER REFERENCES projects(id) ON DELETE CASCADE,
  project_role TEXT
);
CREATE INDEX auth_group_mappings_provider ON auth_group_mappings(provider_id);
CREATE TABLE sessions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  token_hash TEXT NOT NULL UNIQUE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  method TEXT NOT NULL DEFAULT '',
  ip TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMP NOT NULL,
  last_used_at TIMESTAMP NOT NULL,
  expires_at TIMESTAMP NOT NULL
);
CREATE INDEX sessions_user ON sessions(user_id);
ALTER TABLE users ADD COLUMN system_role TEXT NOT NULL DEFAULT 'developer';
UPDATE users SET system_role = 'admin' WHERE is_admin = 1;
ALTER TABLE users ADD COLUMN source TEXT NOT NULL DEFAULT 'local';
ALTER TABLE users ADD COLUMN provider_id INTEGER REFERENCES auth_providers(id) ON DELETE SET NULL;
ALTER TABLE users ADD COLUMN external_id TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN display_name TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN cli_secret_hash TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN last_login_at TIMESTAMP;
CREATE UNIQUE INDEX users_external ON users(provider_id, external_id) WHERE provider_id IS NOT NULL AND external_id <> '';
ALTER TABLE project_members ADD COLUMN source TEXT NOT NULL DEFAULT 'manual';
`

// ---------- system roles ----------

// SystemRole is a user's global role (in addition to project roles).
type SystemRole string

const (
	SysAdmin     SystemRole = "admin"
	SysDevSecOps SystemRole = "devsecops"
	SysDevOps    SystemRole = "devops"
	SysInfoSec   SystemRole = "infosec"
	SysDeveloper SystemRole = "developer"
	SysViewer    SystemRole = "viewer"
	// SysNoRole: no system rights; the user's rights come from project
	// memberships (own and of groups) and from the system roles of groups.
	// Unlike Viewer it puts no ceiling on project roles.
	SysNoRole SystemRole = "no_role"
)

// SystemRoles lists the built-in roles from the most to the least
// privileged.
var SystemRoles = []SystemRole{SysAdmin, SysDevSecOps, SysDevOps, SysInfoSec, SysDeveloper, SysViewer, SysNoRole}

// Valid reports whether r is a built-in role or has the form of a custom
// role ("custom:<slug>"; whether it exists is checked by the callers).
func (r SystemRole) Valid() bool { return r.Builtin() || r.Custom() }

// User sources.
const (
	SourceLocal = "local"
	SourceOIDC  = "oidc"
	SourceLDAP  = "ldap"
)

// normalizeUserRole keeps IsAdmin and SystemRole consistent: is_admin set
// means admin; a missing role is derived from is_admin. An empty role of a
// user created through the store directly (bootstrap, tests) stays
// developer for compatibility; the API and SSO always pass an explicit role
// (the setting «Роль новых пользователей по умолчанию», see access.go).
func normalizeUserRole(u *User) {
	switch {
	case u.IsAdmin:
		u.SystemRole = SysAdmin
	case !u.SystemRole.Valid():
		u.SystemRole = SysDeveloper
	}
	u.IsAdmin = u.SystemRole == SysAdmin
	if u.Source == "" {
		u.Source = SourceLocal
	}
}

// SetUserSystemRole changes a user's system role (is_admin follows).
func (s *Store) SetUserSystemRole(ctx context.Context, id int64, role SystemRole) error {
	defer s.invalidate(ctx, nsUsers)
	res, err := s.DB.ExecContext(ctx, `UPDATE users SET system_role=?, is_admin=? WHERE id=?`, role, role == SysAdmin, id)
	return affected(res, err)
}

// SetCLISecret stores the hash of a user's CLI secret ("" removes it).
func (s *Store) SetCLISecret(ctx context.Context, id int64, hash string) error {
	defer s.invalidate(ctx, nsUsers)
	res, err := s.DB.ExecContext(ctx, `UPDATE users SET cli_secret_hash=? WHERE id=?`, hash, id)
	return affected(res, err)
}

// MarkLogin records a successful interactive login.
func (s *Store) MarkLogin(ctx context.Context, id int64) {
	defer s.invalidate(ctx, nsUsers)
	_, _ = s.DB.ExecContext(ctx, `UPDATE users SET last_login_at=? WHERE id=?`, now(), id)
}

// FindExternalUser returns the user linked to (provider, external ID).
func (s *Store) FindExternalUser(ctx context.Context, providerID int64, externalID string) (*User, error) {
	return scanUser(s.DB.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE provider_id=? AND external_id=?`, providerID, externalID))
}

// UpdateExternalUser refreshes the profile of an external user.
func (s *Store) UpdateExternalUser(ctx context.Context, u *User) error {
	defer s.invalidate(ctx, nsUsers)
	normalizeUserRole(u)
	res, err := s.DB.ExecContext(ctx, `UPDATE users SET email=?, display_name=?, system_role=?, is_admin=?, external_id=? WHERE id=?`,
		u.Email, u.DisplayName, u.SystemRole, u.IsAdmin, u.ExternalID, u.ID)
	return affected(res, err)
}

// ---------- auth providers ----------

// AuthProvider is an external identity provider. Config is the provider's
// JSON configuration with secrets already encrypted (internal/sso owns the
// format).
type AuthProvider struct {
	ID        int64           `json:"id"`
	Type      string          `json:"type"`   // "oidc" | "ldap"
	Preset    string          `json:"preset"` // "keycloak" | "gitlab" | "ldap" | "generic"
	Name      string          `json:"name"`
	Enabled   bool            `json:"enabled"`
	Config    json.RawMessage `json:"config"`
	CreatedAt time.Time       `json:"created_at"`
	UpdatedAt time.Time       `json:"updated_at"`
}

const providerCols = `id, type, preset, name, enabled, config, created_at, updated_at`

func scanProvider(row interface{ Scan(...any) error }) (*AuthProvider, error) {
	p := &AuthProvider{}
	var cfg string
	if err := row.Scan(&p.ID, &p.Type, &p.Preset, &p.Name, &p.Enabled, &cfg, &p.CreatedAt, &p.UpdatedAt); err != nil {
		return nil, notFound(err)
	}
	p.Config = json.RawMessage(cfg)
	return p, nil
}

func (s *Store) CreateAuthProvider(ctx context.Context, p *AuthProvider) error {
	defer s.invalidate(ctx, nsProviders)
	p.CreatedAt = now()
	p.UpdatedAt = p.CreatedAt
	if len(p.Config) == 0 {
		p.Config = json.RawMessage(`{}`)
	}
	err := s.DB.QueryRowContext(ctx, `INSERT INTO auth_providers(type,preset,name,enabled,config,created_at,updated_at) VALUES(?,?,?,?,?,?,?) RETURNING id`,
		p.Type, p.Preset, p.Name, p.Enabled, string(p.Config), p.CreatedAt, p.UpdatedAt).Scan(&p.ID)
	if isUnique(err) {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	return nil
}

func (s *Store) GetAuthProvider(ctx context.Context, id int64) (*AuthProvider, error) {
	return scanProvider(s.DB.QueryRowContext(ctx, `SELECT `+providerCols+` FROM auth_providers WHERE id=?`, id))
}

func (s *Store) ListAuthProviders(ctx context.Context) ([]*AuthProvider, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+providerCols+` FROM auth_providers ORDER BY `+s.dialect.noCase("name")+`, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*AuthProvider{}
	for rows.Next() {
		p, err := scanProvider(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) UpdateAuthProvider(ctx context.Context, p *AuthProvider) error {
	defer s.invalidate(ctx, nsProviders)
	p.UpdatedAt = now()
	res, err := s.DB.ExecContext(ctx, `UPDATE auth_providers SET preset=?, name=?, enabled=?, config=?, updated_at=? WHERE id=?`,
		p.Preset, p.Name, p.Enabled, string(p.Config), p.UpdatedAt, p.ID)
	return affected(res, err)
}

// DeleteAuthProvider removes the provider, its mappings, the project and
// user group memberships it granted and the sessions of its users. Its users stay
// (unlinked: they can no longer sign in until an administrator deletes them
// or links them again).
func (s *Store) DeleteAuthProvider(ctx context.Context, id int64) error {
	// users.provider_id is set to NULL by the foreign key.
	defer s.invalidate(ctx, nsProviders, nsUsers, nsMembers, nsSessions, nsUserGroups)
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM project_members WHERE source='idp' AND user_id IN (SELECT id FROM users WHERE provider_id=?)`, id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM user_group_members WHERE source='idp' AND user_id IN (SELECT id FROM users WHERE provider_id=?)`, id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id IN (SELECT id FROM users WHERE provider_id=?)`, id); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM auth_providers WHERE id=?`, id)
	if err := affected(res, err); err != nil {
		return err
	}
	return tx.Commit()
}

// ProviderEnabled reports whether the provider exists and is enabled.
func (s *Store) ProviderEnabled(ctx context.Context, id int64) (bool, error) {
	return cache.Load(ctx, s.records(), nsProviders, "enabled:"+itoa(id), 0, func() (bool, error) {
		var en bool
		err := s.DB.QueryRowContext(ctx, `SELECT enabled FROM auth_providers WHERE id=?`, id).Scan(&en)
		if err == sql.ErrNoRows {
			return false, nil
		}
		return en, err
	})
}

// ---------- group mappings ----------

// GroupMapping maps an external group to a system role and/or a project
// role. Empty SystemRole / nil ProjectID mean "not set".
type GroupMapping struct {
	ID            int64      `json:"id"`
	ProviderID    int64      `json:"provider_id"`
	ExternalGroup string     `json:"external_group"`
	SystemRole    SystemRole `json:"system_role,omitempty"`
	ProjectID     *int64     `json:"project_id,omitempty"`
	Project       string     `json:"project,omitempty"`
	ProjectRole   Role       `json:"project_role,omitempty"`
	// UserGroupID puts matching users into this local user group (source
	// 'idp', migration 160).
	UserGroupID *int64 `json:"user_group_id,omitempty"`
	UserGroup   string `json:"user_group,omitempty"`
}

func (s *Store) ListGroupMappings(ctx context.Context, providerID int64) ([]*GroupMapping, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT m.id, m.provider_id, m.external_group, COALESCE(m.system_role,''), m.project_id, COALESCE(p.name,''), COALESCE(m.project_role,''),
		m.user_group_id, COALESCE(g.name,'')
		FROM auth_group_mappings m LEFT JOIN projects p ON p.id=m.project_id LEFT JOIN user_groups g ON g.id=m.user_group_id WHERE m.provider_id=? ORDER BY m.id`, providerID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*GroupMapping{}
	for rows.Next() {
		g := &GroupMapping{}
		var pid, gid sql.NullInt64
		if err := rows.Scan(&g.ID, &g.ProviderID, &g.ExternalGroup, &g.SystemRole, &pid, &g.Project, &g.ProjectRole, &gid, &g.UserGroup); err != nil {
			return nil, err
		}
		if pid.Valid {
			g.ProjectID = &pid.Int64
		}
		if gid.Valid {
			g.UserGroupID = &gid.Int64
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// ReplaceGroupMappings replaces all mappings of a provider.
func (s *Store) ReplaceGroupMappings(ctx context.Context, providerID int64, ms []*GroupMapping) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM auth_group_mappings WHERE provider_id=?`, providerID); err != nil {
		return err
	}
	for _, m := range ms {
		var sr, pr any
		if m.SystemRole != "" {
			sr = string(m.SystemRole)
		}
		if m.ProjectID != nil && m.ProjectRole != "" {
			pr = string(m.ProjectRole)
		}
		err := tx.QueryRowContext(ctx, `INSERT INTO auth_group_mappings(provider_id,external_group,system_role,project_id,project_role,user_group_id) VALUES(?,?,?,?,?,?) RETURNING id`,
			providerID, m.ExternalGroup, sr, m.ProjectID, pr, m.UserGroupID).Scan(&m.ID)
		if err != nil {
			return err
		}
		m.ProviderID = providerID
	}
	return tx.Commit()
}

// MembershipChange describes one change made by SyncIdPMemberships.
type MembershipChange struct {
	ProjectID int64
	Project   string
	Old, New  Role // "" = none
}

// SyncIdPMemberships makes the user's identity-provider memberships (source
// 'idp') equal to want (project ID -> role). Manual memberships are never
// touched, even when want names their project.
func (s *Store) SyncIdPMemberships(ctx context.Context, userID int64, want map[int64]Role) (changes []MembershipChange, err error) {
	// Runs every SSO sign-in: invalidate only when something changed.
	defer func() {
		if len(changes) > 0 {
			s.invalidate(ctx, nsMembers)
		}
	}()
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	type cur struct {
		role   Role
		source string
		name   string
	}
	have := map[int64]cur{}
	rows, err := tx.QueryContext(ctx, `SELECT m.project_id, m.role, m.source, p.name FROM project_members m JOIN projects p ON p.id=m.project_id WHERE m.user_id=?`, userID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id int64
		var c cur
		if err := rows.Scan(&id, &c.role, &c.source, &c.name); err != nil {
			rows.Close()
			return nil, err
		}
		have[id] = c
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for pid, role := range want {
		c, ok := have[pid]
		switch {
		case !ok:
			var name string
			if err := tx.QueryRowContext(ctx, `SELECT name FROM projects WHERE id=?`, pid).Scan(&name); err != nil {
				if err == sql.ErrNoRows {
					continue
				}
				return nil, err
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO project_members(project_id,user_id,role,source) VALUES(?,?,?,'idp')`, pid, userID, role); err != nil {
				return nil, err
			}
			changes = append(changes, MembershipChange{pid, name, "", role})
		case c.source == "idp" && c.role != role:
			if _, err := tx.ExecContext(ctx, `UPDATE project_members SET role=? WHERE project_id=? AND user_id=?`, role, pid, userID); err != nil {
				return nil, err
			}
			changes = append(changes, MembershipChange{pid, c.name, c.role, role})
		}
	}
	for pid, c := range have {
		if _, keep := want[pid]; keep || c.source != "idp" {
			continue
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM project_members WHERE project_id=? AND user_id=? AND source='idp'`, pid, userID); err != nil {
			return nil, err
		}
		changes = append(changes, MembershipChange{pid, c.name, c.role, ""})
	}
	return changes, tx.Commit()
}

// ---------- sessions ----------

// Session is a web UI login. Only the SHA-256 of the token is stored.
type Session struct {
	ID         int64
	UserID     int64
	Method     string
	IP         string
	CreatedAt  time.Time
	LastUsedAt time.Time
	ExpiresAt  time.Time
}

// CreateSession stores a session in the database and, with Redis, writes
// it through to the cache (key: the token hash, TTL: until it expires).
func (s *Store) CreateSession(ctx context.Context, tokenHash string, ss *Session) error {
	// Snapshot before the insert: a revocation committed in between makes
	// the entry written below unreachable (see internal/cache).
	snap := s.cache.Snapshot(ctx, nsSessions)
	t := time.Now().UTC()
	ss.CreatedAt, ss.LastUsedAt = t, t
	ss.ExpiresAt = ss.ExpiresAt.UTC()
	err := s.DB.QueryRowContext(ctx, `INSERT INTO sessions(token_hash,user_id,method,ip,created_at,last_used_at,expires_at) VALUES(?,?,?,?,?,?,?) RETURNING id`,
		tokenHash, ss.UserID, ss.Method, ss.IP, ss.CreatedAt, ss.LastUsedAt, ss.ExpiresAt).Scan(&ss.ID)
	if err != nil {
		return err
	}
	if ttl := sessionTTL(ss); ttl > 0 {
		cache.SetJSON(ctx, s.cache, snap, tokenHash, ss, ttl)
	}
	return nil
}

// GetSession returns the session of tokenHash: from Redis when it is
// configured and holds it, otherwise from the database (and caches it).
func (s *Store) GetSession(ctx context.Context, tokenHash string) (*Session, error) {
	return cache.LoadTTL(ctx, s.cache, nsSessions, tokenHash, func() (*Session, time.Duration, error) {
		ss, err := s.getSessionDB(ctx, tokenHash)
		if err != nil {
			return nil, 0, err
		}
		return ss, sessionTTL(ss), nil
	})
}

// TouchSession extends a session (sliding expiry). Prefer
// TouchSessionToken, which also refreshes the cached entry; this one drops
// every cached session.
func (s *Store) TouchSession(ctx context.Context, id int64, lastUsed, expires time.Time) error {
	defer s.invalidate(ctx, nsSessions)
	_, err := s.DB.ExecContext(ctx, `UPDATE sessions SET last_used_at=?, expires_at=? WHERE id=?`, lastUsed.UTC(), expires.UTC(), id)
	return err
}

func (s *Store) DeleteSession(ctx context.Context, tokenHash string) error {
	defer s.invalidate(ctx, nsSessions)
	_, err := s.DB.ExecContext(ctx, `DELETE FROM sessions WHERE token_hash=?`, tokenHash)
	return err
}

// DeleteUserSessions ends every session of a user.
func (s *Store) DeleteUserSessions(ctx context.Context, userID int64) error {
	defer s.invalidate(ctx, nsSessions)
	_, err := s.DB.ExecContext(ctx, `DELETE FROM sessions WHERE user_id=?`, userID)
	return err
}

// DeleteExpiredSessions removes sessions that expired before t. Their
// cache entries expire with them (TTL) and an entry is never accepted past
// its expiry, so the cache is not touched.
func (s *Store) DeleteExpiredSessions(ctx context.Context, t time.Time) (int64, error) {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at < ?`, t.UTC())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
