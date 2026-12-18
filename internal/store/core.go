package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"sync/atomic"
	"time"

	"anchorage/internal/cache"
)

func init() {
	RegisterMigration(100, "core", `
CREATE TABLE users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE,
  email TEXT NOT NULL DEFAULT '',
  password_hash TEXT NOT NULL,
  is_admin INTEGER NOT NULL DEFAULT 0,
  created_at TIMESTAMP NOT NULL
);
CREATE TABLE projects (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL UNIQUE,
  description TEXT NOT NULL DEFAULT '',
  public INTEGER NOT NULL DEFAULT 0,
  auto_scan INTEGER NOT NULL DEFAULT 0,
  prevent_vulnerable INTEGER NOT NULL DEFAULT 0,
  severity_threshold TEXT NOT NULL DEFAULT 'HIGH',
  quota_bytes INTEGER NOT NULL DEFAULT 0,
  created_at TIMESTAMP NOT NULL
);
CREATE TABLE project_members (
  project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role TEXT NOT NULL,
  PRIMARY KEY (project_id, user_id)
);
CREATE TABLE robots (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL UNIQUE,
  description TEXT NOT NULL DEFAULT '',
  project_id INTEGER REFERENCES projects(id) ON DELETE CASCADE,
  secret_hash TEXT NOT NULL,
  permissions TEXT NOT NULL DEFAULT '[]',
  disabled INTEGER NOT NULL DEFAULT 0,
  expires_at TIMESTAMP,
  created_at TIMESTAMP NOT NULL
);
CREATE TABLE artifacts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  format TEXT NOT NULL,
  name TEXT NOT NULL,
  version TEXT NOT NULL,
  digest TEXT NOT NULL DEFAULT '',
  size INTEGER NOT NULL DEFAULT 0,
  media_type TEXT NOT NULL DEFAULT '',
  metadata TEXT NOT NULL DEFAULT '{}',
  pushed_by TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMP NOT NULL,
  updated_at TIMESTAMP NOT NULL,
  UNIQUE (project_id, format, name, version)
);
CREATE INDEX artifacts_lookup ON artifacts(project_id, format, name);
CREATE TABLE artifact_files (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  artifact_id INTEGER NOT NULL REFERENCES artifacts(id) ON DELETE CASCADE,
  filename TEXT NOT NULL,
  blob_key TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  size INTEGER NOT NULL,
  created_at TIMESTAMP NOT NULL,
  UNIQUE (artifact_id, filename)
);
CREATE TABLE audit_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  at TIMESTAMP NOT NULL,
  username TEXT NOT NULL,
  project_id INTEGER,
  action TEXT NOT NULL,
  resource TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT ''
);
CREATE INDEX audit_project ON audit_log(project_id, at);
`)
}

// ---------- models ----------

type Role string

const (
	RoleProjectAdmin Role = "project_admin"
	RoleMaintainer   Role = "maintainer"
	RoleDeveloper    Role = "developer"
	RoleGuest        Role = "guest"
	RoleLimitedGuest Role = "limited_guest"
)

// Valid reports whether r is a built-in project role or has the form of a
// custom one ("custom:<slug>", see access.go; existence is checked by the
// callers).
func (r Role) Valid() bool { return r.Builtin() || r.Custom() }

type User struct {
	ID           int64     `json:"id"`
	Username     string    `json:"username"`
	Email        string    `json:"email"`
	PasswordHash string    `json:"-"`
	IsAdmin      bool      `json:"is_admin"` // == (SystemRole == SysAdmin), kept for compatibility
	CreatedAt    time.Time `json:"created_at"`
	// System (global) role and identity source; see identity.go.
	SystemRole    SystemRole `json:"system_role"`
	Source        string     `json:"source"`                // "local" or the provider type ("oidc", "ldap")
	ProviderID    *int64     `json:"provider_id,omitempty"` // external identity provider (auth_providers.id)
	ExternalID    string     `json:"-"`                     // subject / DN at the provider
	DisplayName   string     `json:"display_name"`
	CLISecretHash string     `json:"-"`
	CLISecretSet  bool       `json:"cli_secret_set"`
	LastLoginAt   *time.Time `json:"last_login_at,omitempty"`
	// Language is the preferred UI language ("ru", "en"); "" follows the
	// system default (migration 130, see user_language.go).
	Language string `json:"language"`
}

type Project struct {
	ID                int64  `json:"id"`
	Name              string `json:"name"`
	Description       string `json:"description"`
	Public            bool   `json:"public"`
	AutoScan          bool   `json:"auto_scan"`          // scan artifacts on push
	PreventVulnerable bool   `json:"prevent_vulnerable"` // block pulls of artifacts with vulns >= SeverityThreshold
	SeverityThreshold string `json:"severity_threshold"` // LOW|MEDIUM|HIGH|CRITICAL
	// QuotaBytes: >0 an explicit quota, 0 the default quota
	// (DefaultProjectQuota, projects.default_quota_bytes), <0 unlimited.
	QuotaBytes int64 `json:"quota_bytes"`
	// EffectiveQuotaBytes is the quota in force (0 = unlimited), filled when
	// the project is read; enforcement uses EffectiveQuota().
	EffectiveQuotaBytes int64  `json:"effective_quota_bytes"`
	GroupID             *int64 `json:"group_id,omitempty"` // optional project group (UI navigation)
	// ComposerProxyURL, if set, makes the project's Composer repository also a
	// caching proxy of this upstream (e.g. https://repo.packagist.org).
	ComposerProxyURL string `json:"composer_proxy_url"`
	// NpmProxyURL, if set, makes the project's npm registry also a caching
	// proxy of that upstream (migration 304, internal/packages/npm).
	NpmProxyURL string `json:"npm_proxy_url"`
	// DockerProxyRegistry, if set (e.g. "docker.io"), makes the project a
	// pull-through cache of that registry: a pulled image the project does
	// not hold is imported from it first (migration 206, imports.PullThrough).
	DockerProxyRegistry string `json:"docker_proxy_registry"`
	// GoProxyURL, if set, makes the project's Go module proxy also a
	// caching proxy of that upstream (migration 306, internal/packages/goproxy).
	GoProxyURL string `json:"go_proxy_url"`
	// Kind is KindService (default: a service's own images and packages) or
	// KindPackages (a shared package repository; docker images refused).
	Kind string `json:"kind"`
	// Internal grants read+pull to every authenticated user (not anonymous,
	// not robots). Ignored (stored false) when Public is set.
	Internal  bool      `json:"internal"`
	CreatedAt time.Time `json:"created_at"`
}

type Member struct {
	ProjectID int64  `json:"project_id"`
	UserID    int64  `json:"user_id"`
	Username  string `json:"username"`
	Role      Role   `json:"role"`
	Source    string `json:"source,omitempty"` // "manual" or "idp" (group mapping of an identity provider)
}

// RobotPermission grants Actions on Project ("*" = all projects; only for system robots).
// ProjectID, when non-zero, binds the permission to that exact project row so
// it does not carry over to a later project that reuses the name. Permissions
// stored before ProjectID existed have it 0 and match by name only.
type RobotPermission struct {
	Project   string   `json:"project"`
	ProjectID int64    `json:"project_id,omitempty"`
	Actions   []string `json:"actions"`
}

type Robot struct {
	ID          int64             `json:"id"`
	Name        string            `json:"name"`                 // full login, e.g. "robot$name" (system) or "robot$project+name" (robot_names.go)
	ShortName   string            `json:"short_name,omitempty"` // own name without prefix and project ('' = legacy, see Short)
	Description string            `json:"description"`
	ProjectID   *int64            `json:"project_id,omitempty"` // nil = system-level robot
	SecretHash  string            `json:"-"`
	Permissions []RobotPermission `json:"permissions"`
	Disabled    bool              `json:"disabled"`
	ExpiresAt   *time.Time        `json:"expires_at,omitempty"`
	CreatedAt   time.Time         `json:"created_at"`
}

// Artifact formats.
const (
	FormatDocker    = "docker"
	FormatPyPI      = "pypi"
	FormatComposer  = "composer"
	FormatGo        = "go"
	FormatNpm       = "npm"
	FormatTerraform = "terraform"
)

// Artifact is one versioned unit: a docker manifest (Version = digest),
// a PyPI release, a Composer package version or a Go module version.
type Artifact struct {
	ID        int64           `json:"id"`
	ProjectID int64           `json:"project_id"`
	Format    string          `json:"format"`
	Name      string          `json:"name"`
	Version   string          `json:"version"`
	Digest    string          `json:"digest"`
	Size      int64           `json:"size"`
	MediaType string          `json:"media_type"`
	Metadata  json.RawMessage `json:"metadata"`
	PushedBy  string          `json:"pushed_by"`
	CreatedAt time.Time       `json:"created_at"`
	UpdatedAt time.Time       `json:"updated_at"`
}

type ArtifactFile struct {
	ID         int64     `json:"id"`
	ArtifactID int64     `json:"artifact_id"`
	Filename   string    `json:"filename"`
	BlobKey    string    `json:"-"`
	SHA256     string    `json:"sha256"`
	Size       int64     `json:"size"`
	CreatedAt  time.Time `json:"created_at"`
}

type AuditEntry struct {
	ID        int64     `json:"id"`
	At        time.Time `json:"at"`
	Username  string    `json:"username"`
	ProjectID *int64    `json:"project_id,omitempty"`
	Action    string    `json:"action"`
	Resource  string    `json:"resource"`
	Detail    string    `json:"detail"`
}

func now() time.Time { return time.Now().UTC().Truncate(time.Second) }

// ---------- users ----------

const userCols = `id, username, email, password_hash, is_admin, created_at, system_role, source, provider_id, external_id, display_name, cli_secret_hash, last_login_at, language`

func scanUser(row interface{ Scan(...any) error }) (*User, error) {
	u := &User{}
	var pid sql.NullInt64
	var last sql.NullTime
	if err := row.Scan(&u.ID, &u.Username, &u.Email, &u.PasswordHash, &u.IsAdmin, &u.CreatedAt,
		&u.SystemRole, &u.Source, &pid, &u.ExternalID, &u.DisplayName, &u.CLISecretHash, &last, &u.Language); err != nil {
		return nil, notFound(err)
	}
	if pid.Valid {
		u.ProviderID = &pid.Int64
	}
	if last.Valid {
		u.LastLoginAt = &last.Time
	}
	u.CLISecretSet = u.CLISecretHash != ""
	normalizeUserRole(u)
	return u, nil
}

func (s *Store) CreateUser(ctx context.Context, u *User) error {
	defer s.invalidate(ctx, nsUsers)
	u.CreatedAt = now()
	normalizeUserRole(u)
	// Robots and users share the login namespace (robot_names.go).
	if taken, err := robotNameTaken(ctx, s.DB, u.Username); err != nil {
		return err
	} else if taken {
		return ErrConflict
	}
	err := s.DB.QueryRowContext(ctx, `INSERT INTO users(username,email,password_hash,is_admin,created_at,system_role,source,provider_id,external_id,display_name) VALUES(?,?,?,?,?,?,?,?,?,?) RETURNING id`,
		u.Username, u.Email, u.PasswordHash, u.IsAdmin, u.CreatedAt, u.SystemRole, u.Source, u.ProviderID, u.ExternalID, u.DisplayName).Scan(&u.ID)
	if isUnique(err) {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	return nil
}

func (s *Store) GetUser(ctx context.Context, id int64) (*User, error) {
	return scanUser(s.DB.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE id=?`, id))
}

// GetUserByName finds a user by name, case-insensitively (R13-L5). Names
// that differ only in case and were created before migration 121 are kept;
// the exact spelling wins, otherwise the oldest account.
func (s *Store) GetUserByName(ctx context.Context, username string) (*User, error) {
	return scanUser(s.DB.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE `+s.dialect.pick("username=? COLLATE NOCASE", "lower(username)=lower(?)")+`
		ORDER BY username=? DESC, id LIMIT 1`, username, username))
}

func (s *Store) ListUsers(ctx context.Context) ([]*User, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+userCols+` FROM users ORDER BY username`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (s *Store) UpdateUser(ctx context.Context, u *User) error {
	defer s.invalidate(ctx, nsUsers)
	normalizeUserRole(u)
	res, err := s.DB.ExecContext(ctx, `UPDATE users SET email=?, password_hash=?, is_admin=?, system_role=?, display_name=? WHERE id=?`,
		u.Email, u.PasswordHash, u.IsAdmin, u.SystemRole, u.DisplayName, u.ID)
	return affected(res, err)
}

func (s *Store) DeleteUser(ctx context.Context, id int64) error {
	// Memberships (projects, user groups) and sessions cascade.
	defer s.invalidate(ctx, nsUsers, nsMembers, nsSessions, nsUserGroups)
	res, err := s.DB.ExecContext(ctx, `DELETE FROM users WHERE id=?`, id)
	return affected(res, err)
}

func affected(res sql.Result, err error) error {
	if err != nil {
		if isUnique(err) {
			return ErrConflict
		}
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ---------- projects ----------

const projectCols = `id, name, description, public, auto_scan, prevent_vulnerable, severity_threshold, quota_bytes, group_id, composer_proxy_url, npm_proxy_url, docker_proxy_registry, go_proxy_url, kind, internal, created_at`

func scanProject(row interface{ Scan(...any) error }) (*Project, error) {
	p := &Project{}
	var gid sql.NullInt64
	if err := row.Scan(&p.ID, &p.Name, &p.Description, &p.Public, &p.AutoScan, &p.PreventVulnerable, &p.SeverityThreshold, &p.QuotaBytes, &gid, &p.ComposerProxyURL, &p.NpmProxyURL, &p.DockerProxyRegistry, &p.GoProxyURL, &p.Kind, &p.Internal, &p.CreatedAt); err != nil {
		return nil, notFound(err)
	}
	if gid.Valid {
		p.GroupID = &gid.Int64
	}
	p.EffectiveQuotaBytes = p.EffectiveQuota()
	return p, nil
}

// defaultProjectQuota is the quota of projects without an explicit one
// (QuotaBytes == 0); 0 = unlimited. Set once at startup from the config.
var defaultProjectQuota atomic.Int64

func init() { defaultProjectQuota.Store(DefaultProjectQuotaBytes) }

// DefaultProjectQuotaBytes is the built-in default project quota (100 GiB).
const DefaultProjectQuotaBytes int64 = 100 << 30

// SetDefaultProjectQuota sets the quota of projects without an explicit
// one; n <= 0 means unlimited.
func SetDefaultProjectQuota(n int64) {
	if n < 0 {
		n = 0
	}
	defaultProjectQuota.Store(n)
}

// DefaultProjectQuota returns the quota of projects without an explicit
// one (0 = unlimited).
func DefaultProjectQuota() int64 { return defaultProjectQuota.Load() }

// EffectiveQuota returns the quota in force for p in bytes, 0 = unlimited:
// the explicit QuotaBytes, the default quota when it is 0, none when < 0.
func (p *Project) EffectiveQuota() int64 {
	switch {
	case p.QuotaBytes > 0:
		return p.QuotaBytes
	case p.QuotaBytes < 0:
		return 0
	}
	return defaultProjectQuota.Load()
}

func (s *Store) CreateProject(ctx context.Context, p *Project) error {
	defer s.invalidate(ctx, nsProjects)
	p.CreatedAt = now()
	p.EffectiveQuotaBytes = p.EffectiveQuota()
	if p.SeverityThreshold == "" {
		p.SeverityThreshold = "HIGH"
	}
	if p.Kind == "" {
		p.Kind = KindService
	}
	if p.Public {
		p.Internal = false
	}
	err := s.DB.QueryRowContext(ctx, `INSERT INTO projects(name,description,public,auto_scan,prevent_vulnerable,severity_threshold,quota_bytes,group_id,composer_proxy_url,npm_proxy_url,docker_proxy_registry,go_proxy_url,kind,internal,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) RETURNING id`,
		p.Name, p.Description, p.Public, p.AutoScan, p.PreventVulnerable, p.SeverityThreshold, p.QuotaBytes, p.GroupID, p.ComposerProxyURL, p.NpmProxyURL, p.DockerProxyRegistry, p.GoProxyURL, p.Kind, p.Internal, p.CreatedAt).Scan(&p.ID)
	if isUnique(err) {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	return nil
}

// GetProject, GetProjectByName and ListProjects are served from the Redis
// cache when records are cached (cache.go).
func (s *Store) GetProject(ctx context.Context, id int64) (*Project, error) {
	return cache.Load(ctx, s.records(), nsProjects, "id:"+itoa(id), 0, func() (*Project, error) {
		return scanProject(s.DB.QueryRowContext(ctx, `SELECT `+projectCols+` FROM projects WHERE id=?`, id))
	})
}

func (s *Store) GetProjectByName(ctx context.Context, name string) (*Project, error) {
	return cache.Load(ctx, s.records(), nsProjects, "name:"+name, 0, func() (*Project, error) {
		return scanProject(s.DB.QueryRowContext(ctx, `SELECT `+projectCols+` FROM projects WHERE name=?`, name))
	})
}

func (s *Store) ListProjects(ctx context.Context) ([]*Project, error) {
	return cache.Load(ctx, s.records(), nsProjects, "list", 0, func() ([]*Project, error) { return s.listProjectsDB(ctx) })
}

func (s *Store) listProjectsDB(ctx context.Context) ([]*Project, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+projectCols+` FROM projects ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Project
	for rows.Next() {
		p, err := scanProject(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// UpdateProject saves the mutable fields of p. An empty Kind keeps the stored
// kind; Internal is stored false for public projects.
func (s *Store) UpdateProject(ctx context.Context, p *Project) error {
	defer s.invalidate(ctx, nsProjects)
	p.EffectiveQuotaBytes = p.EffectiveQuota()
	if p.Public {
		p.Internal = false
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var oldProxy string
	if err := tx.QueryRowContext(ctx, `SELECT composer_proxy_url FROM projects WHERE id=?`, p.ID).Scan(&oldProxy); err != nil {
		return notFound(err)
	}
	res, err := tx.ExecContext(ctx, `UPDATE projects SET description=?, public=?, auto_scan=?, prevent_vulnerable=?, severity_threshold=?, quota_bytes=?, group_id=?, composer_proxy_url=?, npm_proxy_url=?, docker_proxy_registry=?, go_proxy_url=?, kind=COALESCE(NULLIF(?,''),kind), internal=? WHERE id=?`,
		p.Description, p.Public, p.AutoScan, p.PreventVulnerable, p.SeverityThreshold, p.QuotaBytes, p.GroupID, p.ComposerProxyURL, p.NpmProxyURL, p.DockerProxyRegistry, p.GoProxyURL, p.Kind, p.Internal, p.ID)
	if err := affected(res, err); err != nil {
		return err
	}
	if oldProxy != p.ComposerProxyURL {
		// Every p2 response of the project changes (R6-2).
		if err := s.touchComposerProject(ctx, tx, p.ID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// DeleteProject removes the project and cascades to members, project robots
// and artifact rows. In the same transaction it strips the project's entries
// from system robots' permission lists. Callers are responsible for deleting blobs.
func (s *Store) DeleteProject(ctx context.Context, id int64) error {
	// Members and project robots cascade; system robots lose permissions.
	defer s.invalidate(ctx, nsProjects, nsMembers, nsRobots)
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var name string
	if err := tx.QueryRowContext(ctx, `SELECT name FROM projects WHERE id=?`, id).Scan(&name); err != nil {
		return notFound(err)
	}
	if err := stripRobotPermissions(ctx, tx, func(p RobotPermission) bool {
		return p.ProjectID == id || (p.ProjectID == 0 && p.Project == name)
	}); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM projects WHERE id=?`, id)
	if err := affected(res, err); err != nil {
		return err
	}
	// After the cascade (whose artifact deletes add rows through triggers).
	if _, err := tx.ExecContext(ctx, `DELETE FROM composer_names WHERE project_id=?`, id); err != nil {
		return err
	}
	err = tx.Commit()
	if err == nil {
		s.packageRevision.Add(1)
	}
	return err
}

// ProjectUsage returns the total size of all artifacts in a project (for quotas).
func (s *Store) ProjectUsage(ctx context.Context, projectID int64) (int64, error) {
	var n sql.NullInt64
	err := s.DB.QueryRowContext(ctx, `SELECT SUM(size) FROM artifacts WHERE project_id=?`, projectID).Scan(&n)
	return n.Int64, err
}

// ---------- members ----------

func (s *Store) SetMember(ctx context.Context, projectID, userID int64, role Role) error {
	defer s.invalidate(ctx, nsMembers)
	// A manual change takes the membership over from the identity provider
	// (source 'idp' memberships are managed by group mappings, see identity.go).
	_, err := s.DB.ExecContext(ctx, `INSERT INTO project_members(project_id,user_id,role,source) VALUES(?,?,?,'manual')
		ON CONFLICT(project_id,user_id) DO UPDATE SET role=excluded.role, source='manual'`, projectID, userID, role)
	return err
}

func (s *Store) RemoveMember(ctx context.Context, projectID, userID int64) error {
	defer s.invalidate(ctx, nsMembers)
	res, err := s.DB.ExecContext(ctx, `DELETE FROM project_members WHERE project_id=? AND user_id=?`, projectID, userID)
	return affected(res, err)
}

// MemberRole returns the user's role in the project, or ErrNotFound. With
// the record cache "not a member" is cached as well.
func (s *Store) MemberRole(ctx context.Context, projectID, userID int64) (Role, error) {
	r, err := cache.Load(ctx, s.records(), nsMembers, "role:"+itoa(projectID)+":"+itoa(userID), 0, func() (Role, error) {
		var r Role
		err := s.DB.QueryRowContext(ctx, `SELECT role FROM project_members WHERE project_id=? AND user_id=?`, projectID, userID).Scan(&r)
		if err == sql.ErrNoRows {
			return "", nil
		}
		return r, err
	})
	if err == nil && r == "" {
		return "", ErrNotFound
	}
	return r, err
}

func (s *Store) ListMembers(ctx context.Context, projectID int64) ([]*Member, error) {
	return cache.Load(ctx, s.records(), nsMembers, "list:"+itoa(projectID), 0, func() ([]*Member, error) { return s.listMembersDB(ctx, projectID) })
}

func (s *Store) listMembersDB(ctx context.Context, projectID int64) ([]*Member, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT m.project_id, m.user_id, u.username, m.role, m.source FROM project_members m JOIN users u ON u.id=m.user_id WHERE m.project_id=? ORDER BY u.username`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Member
	for rows.Next() {
		m := &Member{}
		if err := rows.Scan(&m.ProjectID, &m.UserID, &m.Username, &m.Role, &m.Source); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// ListUserProjectIDs returns the projects where the user is a member, own
// or through a user group, with one role each: the own membership role,
// else the highest-ranked group role (see ListUserProjectRoles for all).
func (s *Store) ListUserProjectIDs(ctx context.Context, userID int64) (map[int64]Role, error) {
	all, err := s.ListUserProjectRoles(ctx, userID)
	if err != nil {
		return nil, err
	}
	own, err := s.ListOwnProjectIDs(ctx, userID)
	if err != nil {
		return nil, err
	}
	out := make(map[int64]Role, len(all))
	for pid, roles := range all {
		out[pid] = BestProjectRole(own[pid], roles)
	}
	return out, nil
}

// ListOwnProjectIDs returns the projects where the user is a member
// directly (not through a group).
func (s *Store) ListOwnProjectIDs(ctx context.Context, userID int64) (map[int64]Role, error) {
	return cache.Load(ctx, s.records(), nsMembers, "user:"+itoa(userID), 0, func() (map[int64]Role, error) { return s.listUserProjectIDsDB(ctx, userID) })
}

func (s *Store) listUserProjectIDsDB(ctx context.Context, userID int64) (map[int64]Role, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT project_id, role FROM project_members WHERE user_id=?`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]Role{}
	for rows.Next() {
		var id int64
		var r Role
		if err := rows.Scan(&id, &r); err != nil {
			return nil, err
		}
		out[id] = r
	}
	return out, rows.Err()
}

// ---------- robots (service accounts) ----------

const robotCols = `id, name, description, project_id, secret_hash, permissions, disabled, expires_at, created_at, short_name`

func scanRobot(row interface{ Scan(...any) error }) (*Robot, error) {
	r := &Robot{}
	var pid sql.NullInt64
	var perms string
	var exp sql.NullTime
	if err := row.Scan(&r.ID, &r.Name, &r.Description, &pid, &r.SecretHash, &perms, &r.Disabled, &exp, &r.CreatedAt, &r.ShortName); err != nil {
		return nil, notFound(err)
	}
	if pid.Valid {
		r.ProjectID = &pid.Int64
	}
	if exp.Valid {
		r.ExpiresAt = &exp.Time
	}
	if err := json.Unmarshal([]byte(perms), &r.Permissions); err != nil {
		return nil, err
	}
	return r, nil
}

func (s *Store) CreateRobot(ctx context.Context, r *Robot) error {
	defer s.invalidate(ctx, nsRobots)
	r.CreatedAt = now()
	perms, _ := json.Marshal(r.Permissions)
	// Robots and users share the login namespace (robot_names.go).
	if taken, err := usernameTaken(ctx, s.DB, r.Name); err != nil {
		return err
	} else if taken {
		return ErrConflict
	}
	if taken, err := robotNameTaken(ctx, s.DB, r.Name); err != nil {
		return err
	} else if taken {
		return ErrConflict
	}
	err := s.DB.QueryRowContext(ctx, `INSERT INTO robots(name,description,project_id,secret_hash,permissions,disabled,expires_at,created_at,short_name) VALUES(?,?,?,?,?,?,?,?,?) RETURNING id`,
		r.Name, r.Description, r.ProjectID, r.SecretHash, string(perms), r.Disabled, r.ExpiresAt, r.CreatedAt, r.ShortName).Scan(&r.ID)
	if isUnique(err) {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	return nil
}

func (s *Store) GetRobot(ctx context.Context, id int64) (*Robot, error) {
	return s.loadRobot(ctx, "id:"+itoa(id), func() (*Robot, error) {
		return scanRobot(s.DB.QueryRowContext(ctx, `SELECT `+robotCols+` FROM robots WHERE id=?`, id))
	})
}

func (s *Store) GetRobotByName(ctx context.Context, name string) (*Robot, error) {
	return s.loadRobot(ctx, "name:"+name, func() (*Robot, error) {
		return scanRobot(s.DB.QueryRowContext(ctx, `SELECT `+robotCols+` FROM robots WHERE name=?`, name))
	})
}

// ListRobots lists robots of a project; projectID nil lists system-level robots.
func (s *Store) ListRobots(ctx context.Context, projectID *int64) ([]*Robot, error) {
	key := "list:sys"
	if projectID != nil {
		key = "list:" + itoa(*projectID)
	}
	return s.loadRobots(ctx, key, func() ([]*Robot, error) { return s.listRobotsDB(ctx, projectID) })
}

func (s *Store) listRobotsDB(ctx context.Context, projectID *int64) ([]*Robot, error) {
	var rows *sql.Rows
	var err error
	if projectID == nil {
		rows, err = s.DB.QueryContext(ctx, `SELECT `+robotCols+` FROM robots WHERE project_id IS NULL ORDER BY name`)
	} else {
		rows, err = s.DB.QueryContext(ctx, `SELECT `+robotCols+` FROM robots WHERE project_id=? ORDER BY name`, *projectID)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Robot
	for rows.Next() {
		r, err := scanRobot(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) UpdateRobot(ctx context.Context, r *Robot) error {
	defer s.invalidate(ctx, nsRobots)
	perms, _ := json.Marshal(r.Permissions)
	res, err := s.DB.ExecContext(ctx, `UPDATE robots SET description=?, secret_hash=?, permissions=?, disabled=?, expires_at=? WHERE id=?`,
		r.Description, r.SecretHash, string(perms), r.Disabled, r.ExpiresAt, r.ID)
	return affected(res, err)
}

func (s *Store) DeleteRobot(ctx context.Context, id int64) error {
	defer s.invalidate(ctx, nsRobots)
	res, err := s.DB.ExecContext(ctx, `DELETE FROM robots WHERE id=?`, id)
	return affected(res, err)
}

// ---------- artifacts ----------

const artifactCols = `id, project_id, format, name, version, digest, size, media_type, metadata, pushed_by, created_at, updated_at`

func scanArtifact(row interface{ Scan(...any) error }) (*Artifact, error) {
	a := &Artifact{}
	var meta string
	if err := row.Scan(&a.ID, &a.ProjectID, &a.Format, &a.Name, &a.Version, &a.Digest, &a.Size, &a.MediaType, &meta, &a.PushedBy, &a.CreatedAt, &a.UpdatedAt); err != nil {
		return nil, notFound(err)
	}
	a.Metadata = json.RawMessage(meta)
	return a, nil
}

// UpsertArtifact inserts the artifact or, if (project, format, name, version)
// exists, updates digest/size/media_type/metadata/pushed_by. a.ID is set.
func (s *Store) UpsertArtifact(ctx context.Context, a *Artifact) error {
	t := now()
	if len(a.Metadata) == 0 {
		a.Metadata = json.RawMessage(`{}`)
	}
	err := s.DB.QueryRowContext(ctx, `INSERT INTO artifacts(project_id,format,name,version,digest,size,media_type,metadata,pushed_by,created_at,updated_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(project_id,format,name,version) DO UPDATE SET digest=excluded.digest, size=excluded.size, media_type=excluded.media_type,
		  metadata=excluded.metadata, pushed_by=excluded.pushed_by, updated_at=excluded.updated_at
		RETURNING id, created_at, updated_at`,
		a.ProjectID, a.Format, a.Name, a.Version, a.Digest, a.Size, a.MediaType, string(a.Metadata), a.PushedBy, t, t).Scan(&a.ID, &a.CreatedAt, &a.UpdatedAt)
	if err == nil && a.Format != FormatDocker {
		s.packageRevision.Add(1)
	}
	return err
}

func (s *Store) GetArtifact(ctx context.Context, id int64) (*Artifact, error) {
	return scanArtifact(s.DB.QueryRowContext(ctx, `SELECT `+artifactCols+` FROM artifacts WHERE id=?`, id))
}

func (s *Store) FindArtifact(ctx context.Context, projectID int64, format, name, version string) (*Artifact, error) {
	return scanArtifact(s.DB.QueryRowContext(ctx, `SELECT `+artifactCols+` FROM artifacts WHERE project_id=? AND format=? AND name=? AND version=?`, projectID, format, name, version))
}

// ArtifactFilter: zero values mean "any".
type ArtifactFilter struct {
	MaxName   string
	ProjectID int64
	Format    string
	Formats   []string // any of these formats (combined with Format if both set)
	Name      string
	Query     string // substring match on name
	// TopLevel keeps, of the docker manifests, only top-level images: not a
	// platform of an image index and not an auxiliary manifest (attestation,
	// signature, SBOM referrer). Other formats are not affected.
	TopLevel bool
	// Tag keeps docker manifests having a tag that contains it (ASCII
	// case-insensitive); Tagged keeps manifests having any tag.
	Tag    string
	Tagged bool
	Limit  int
	Offset int
}

// artifactWhere returns the WHERE clause of f (without ORDER BY / LIMIT).
func (s *Store) artifactWhere(f ArtifactFilter) (string, []any) {
	q := ` WHERE 1=1`
	var args []any
	if f.ProjectID != 0 {
		q += ` AND project_id=?`
		args = append(args, f.ProjectID)
	}
	if f.Format != "" {
		q += ` AND format=?`
		args = append(args, f.Format)
	}
	if len(f.Formats) > 0 {
		q += ` AND format IN (?` + strings.Repeat(`,?`, len(f.Formats)-1) + `)`
		for _, x := range f.Formats {
			args = append(args, x)
		}
	}
	if f.Name != "" {
		q += ` AND name=?`
		args = append(args, f.Name)
	}
	if f.Query != "" {
		q += ` AND name LIKE ? ESCAPE '\'`
		args = append(args, "%"+LikeEscape(f.Query)+"%")
	}
	if f.MaxName != "" && s.dialect != dialectPostgres {
		q += " AND name <= ?"
		args = append(args, f.MaxName)
	}
	if f.Tag != "" {
		q += ` AND EXISTS (SELECT 1 FROM docker_tags dt WHERE dt.artifact_id = artifacts.id AND dt.tag LIKE ? ESCAPE '\')`
		args = append(args, "%"+LikeEscape(f.Tag)+"%")
	} else if f.Tagged {
		q += ` AND EXISTS (SELECT 1 FROM docker_tags dt WHERE dt.artifact_id = artifacts.id)`
	}
	if f.TopLevel {
		c, a := dockerTopLevelSQL(s.dialect, f.ProjectID)
		q += ` AND ` + c
		args = append(args, a...)
	}
	return q, args
}

// CountArtifactsFiltered counts the artifacts matching f (Limit and Offset
// are ignored).
func (s *Store) CountArtifactsFiltered(ctx context.Context, f ArtifactFilter) (int64, error) {
	w, args := s.artifactWhere(f)
	var n int64
	err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM artifacts`+w, args...).Scan(&n)
	return n, err
}

func (s *Store) ListArtifacts(ctx context.Context, f ArtifactFilter) ([]*Artifact, error) {
	w, args := s.artifactWhere(f)
	q := `SELECT ` + artifactCols + ` FROM artifacts` + w
	q += ` ORDER BY name, created_at DESC, id DESC`
	if f.Limit > 0 {
		q += ` LIMIT ? OFFSET ?`
		args = append(args, f.Limit, f.Offset)
	}
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Artifact
	for rows.Next() {
		a, err := scanArtifact(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// DeleteArtifact removes the artifact row (files cascade). Callers delete blobs.
func (s *Store) DeleteArtifact(ctx context.Context, id int64) error {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM artifacts WHERE id=?`, id)
	err = affected(res, err)
	if err == nil {
		s.packageRevision.Add(1)
	}
	return err
}

func (s *Store) AddArtifactFile(ctx context.Context, f *ArtifactFile) error {
	f.CreatedAt = now()
	err := s.DB.QueryRowContext(ctx, `INSERT INTO artifact_files(artifact_id,filename,blob_key,sha256,size,created_at) VALUES(?,?,?,?,?,?) RETURNING id`,
		f.ArtifactID, f.Filename, f.BlobKey, f.SHA256, f.Size, f.CreatedAt).Scan(&f.ID)
	if isUnique(err) {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	return nil
}

func (s *Store) ListArtifactFiles(ctx context.Context, artifactID int64) ([]*ArtifactFile, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id, artifact_id, filename, blob_key, sha256, size, created_at FROM artifact_files WHERE artifact_id=? ORDER BY filename`, artifactID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*ArtifactFile
	for rows.Next() {
		f := &ArtifactFile{}
		if err := rows.Scan(&f.ID, &f.ArtifactID, &f.Filename, &f.BlobKey, &f.SHA256, &f.Size, &f.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// FindFile looks up a file by name among all artifacts of (project, format).
func (s *Store) FindFile(ctx context.Context, projectID int64, format, filename string) (*ArtifactFile, *Artifact, error) {
	row := s.DB.QueryRowContext(ctx, `SELECT f.id, f.artifact_id, f.filename, f.blob_key, f.sha256, f.size, f.created_at FROM artifact_files f
		JOIN artifacts a ON a.id=f.artifact_id WHERE a.project_id=? AND a.format=? AND f.filename=?`, projectID, format, filename)
	f := &ArtifactFile{}
	if err := row.Scan(&f.ID, &f.ArtifactID, &f.Filename, &f.BlobKey, &f.SHA256, &f.Size, &f.CreatedAt); err != nil {
		return nil, nil, notFound(err)
	}
	a, err := s.GetArtifact(ctx, f.ArtifactID)
	return f, a, err
}

// ---------- audit ----------

func (s *Store) Audit(ctx context.Context, e AuditEntry) {
	if e.At.IsZero() {
		e.At = now()
	}
	_, _ = s.DB.ExecContext(ctx, `INSERT INTO audit_log(at,username,project_id,action,resource,detail) VALUES(?,?,?,?,?,?)`,
		e.At, e.Username, e.ProjectID, e.Action, e.Resource, e.Detail)
}

// ListAudit returns newest entries first; projectID nil = all projects.
func (s *Store) ListAudit(ctx context.Context, projectID *int64, limit int) ([]*AuditEntry, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	q := `SELECT id, at, username, project_id, action, resource, detail FROM audit_log`
	var args []any
	if projectID != nil {
		q += ` WHERE project_id=?`
		args = append(args, *projectID)
	}
	q += ` ORDER BY id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*AuditEntry
	for rows.Next() {
		e := &AuditEntry{}
		var pid sql.NullInt64
		if err := rows.Scan(&e.ID, &e.At, &e.Username, &pid, &e.Action, &e.Resource, &e.Detail); err != nil {
			return nil, err
		}
		if pid.Valid {
			e.ProjectID = &pid.Int64
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
