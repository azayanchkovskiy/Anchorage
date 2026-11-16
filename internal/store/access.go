package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"regexp"
	"sort"
	"strings"
	"time"

	"anchorage/internal/cache"
)

// Flexible roles (migration 160): custom system and project roles, local
// user groups with a system role, groups as project members, and group
// mappings of identity providers onto local groups.
//
//	custom_roles           custom roles (scope system | project), permissions = JSON list
//	user_groups            local user groups; system_role '' = none
//	user_group_members     members of a group (source manual | idp)
//	project_group_members  a group as a project member with a project role
//	auth_group_mappings    + user_group_id: an IdP group puts the user into a local group
//
// Effective rights: a user's system capabilities are the union of the own
// system role and the system roles of the user's groups; the project roles
// of a user in a project are the own membership plus the roles of the
// groups that are members of the project (union of their actions).
func init() {
	RegisterMigration(160, "flexible_roles", accessSchema)
	PostgresMigration(160, strings.Replace(pgDDL(accessSchema),
		`name TEXT COLLATE "C" NOT NULL UNIQUE COLLATE NOCASE,`, `name TEXT COLLATE "C" NOT NULL,`, 1)+
		`CREATE UNIQUE INDEX user_groups_name_nocase ON user_groups(lower(name));`)
}

const accessSchema = `
CREATE TABLE custom_roles (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  scope TEXT NOT NULL,
  role_id TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  permissions TEXT NOT NULL DEFAULT '[]',
  created_at TIMESTAMP NOT NULL,
  updated_at TIMESTAMP NOT NULL
);
CREATE TABLE user_groups (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL UNIQUE COLLATE NOCASE,
  description TEXT NOT NULL DEFAULT '',
  system_role TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMP NOT NULL,
  updated_at TIMESTAMP NOT NULL
);
CREATE TABLE user_group_members (
  group_id INTEGER NOT NULL REFERENCES user_groups(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  source TEXT NOT NULL DEFAULT 'manual',
  PRIMARY KEY (group_id, user_id)
);
CREATE INDEX user_group_members_user ON user_group_members(user_id);
CREATE TABLE project_group_members (
  project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  group_id INTEGER NOT NULL REFERENCES user_groups(id) ON DELETE CASCADE,
  role TEXT NOT NULL,
  PRIMARY KEY (project_id, group_id)
);
CREATE INDEX project_group_members_group ON project_group_members(group_id);
ALTER TABLE auth_group_mappings ADD COLUMN user_group_id INTEGER REFERENCES user_groups(id) ON DELETE CASCADE;
`

// ---------- role identifiers ----------

// CustomRolePrefix starts the identifier of every custom role
// ("custom:release-managers"); built-in roles never have it.
const CustomRolePrefix = "custom:"

var customSlugRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,47}$`)

// IsCustomRoleID reports whether id is syntactically a custom role ID.
func IsCustomRoleID(id string) bool {
	return strings.HasPrefix(id, CustomRolePrefix) && customSlugRe.MatchString(strings.TrimPrefix(id, CustomRolePrefix))
}

// ValidCustomSlug reports whether slug may name a custom role.
func ValidCustomSlug(slug string) bool { return customSlugRe.MatchString(slug) }

// Role scopes of custom roles.
const (
	ScopeSystem  = "system"
	ScopeProject = "project"
)

// Builtin reports whether r is a built-in system role.
func (r SystemRole) Builtin() bool {
	for _, x := range SystemRoles {
		if r == x {
			return true
		}
	}
	return false
}

// Custom reports whether r is (syntactically) a custom system role.
func (r SystemRole) Custom() bool { return IsCustomRoleID(string(r)) }

// Builtin reports whether r is a built-in project role.
func (r Role) Builtin() bool {
	switch r {
	case RoleProjectAdmin, RoleMaintainer, RoleDeveloper, RoleGuest, RoleLimitedGuest:
		return true
	}
	return false
}

// Custom reports whether r is (syntactically) a custom project role.
func (r Role) Custom() bool { return IsCustomRoleID(string(r)) }

// ProjectRoleRank orders built-in project roles (custom roles rank 0).
func ProjectRoleRank(r Role) int {
	switch r {
	case RoleProjectAdmin:
		return 5
	case RoleMaintainer:
		return 4
	case RoleDeveloper:
		return 3
	case RoleGuest:
		return 2
	case RoleLimitedGuest:
		return 1
	}
	return 0
}

// BestProjectRole picks the role shown for several grants: the first
// (own membership) when own is set, else the highest-ranked one.
func BestProjectRole(own Role, roles []Role) Role {
	if own != "" {
		return own
	}
	var best Role
	for _, r := range roles {
		if best == "" || ProjectRoleRank(r) > ProjectRoleRank(best) {
			best = r
		}
	}
	return best
}

// ErrRoleInUse: the role is still assigned (users, groups, memberships,
// mappings or the default role of new users) and no replacement was given.
var ErrRoleInUse = errors.New("role is in use")

// ---------- custom roles ----------

// CustomRole is a role defined by an administrator. ID is the role
// identifier ("custom:<slug>") stored in users.system_role,
// project_members.role etc.; Permissions are capability IDs (system scope)
// or project actions (project scope), validated by the API (internal/auth
// owns the lists).
type CustomRole struct {
	ID          string    `json:"id"`
	Scope       string    `json:"scope"`
	Title       string    `json:"title"`
	Description string    `json:"description"`
	Permissions []string  `json:"permissions"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

const customRoleCols = `role_id, scope, title, description, permissions, created_at, updated_at`

func scanCustomRole(row interface{ Scan(...any) error }) (*CustomRole, error) {
	c := &CustomRole{}
	var perms string
	if err := row.Scan(&c.ID, &c.Scope, &c.Title, &c.Description, &perms, &c.CreatedAt, &c.UpdatedAt); err != nil {
		return nil, notFound(err)
	}
	if err := json.Unmarshal([]byte(perms), &c.Permissions); err != nil || c.Permissions == nil {
		c.Permissions = []string{}
	}
	return c, nil
}

// CustomRoles returns every custom role ordered by scope and title (cached,
// namespace roles).
func (s *Store) CustomRoles(ctx context.Context) ([]*CustomRole, error) {
	return cache.Load(ctx, s.records(), nsRoles, "custom", 0, func() ([]*CustomRole, error) {
		rows, err := s.DB.QueryContext(ctx, `SELECT `+customRoleCols+` FROM custom_roles ORDER BY scope, `+s.dialect.noCase("title")+`, role_id`)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		out := []*CustomRole{}
		for rows.Next() {
			c, err := scanCustomRole(rows)
			if err != nil {
				return nil, err
			}
			out = append(out, c)
		}
		return out, rows.Err()
	})
}

// GetCustomRole returns the custom role id.
func (s *Store) GetCustomRole(ctx context.Context, id string) (*CustomRole, error) {
	all, err := s.CustomRoles(ctx)
	if err != nil {
		return nil, err
	}
	for _, c := range all {
		if c.ID == id {
			return c, nil
		}
	}
	return nil, ErrNotFound
}

// CustomRoleExists reports whether id is a custom role of scope.
func (s *Store) CustomRoleExists(ctx context.Context, scope, id string) (bool, error) {
	c, err := s.GetCustomRole(ctx, id)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return c.Scope == scope, nil
}

func marshalPerms(p []string) string {
	if p == nil {
		p = []string{}
	}
	b, _ := json.Marshal(p)
	return string(b)
}

// CreateCustomRole inserts c (ID "custom:<slug>"); a taken ID gives
// ErrConflict.
func (s *Store) CreateCustomRole(ctx context.Context, c *CustomRole) error {
	defer s.invalidate(ctx, nsRoles)
	t := now()
	c.CreatedAt, c.UpdatedAt = t, t
	_, err := s.DB.ExecContext(ctx, `INSERT INTO custom_roles(scope,role_id,title,description,permissions,created_at,updated_at) VALUES(?,?,?,?,?,?,?)`,
		c.Scope, c.ID, c.Title, c.Description, marshalPerms(c.Permissions), t, t)
	if isUnique(err) {
		return ErrConflict
	}
	return err
}

// UpdateCustomRole changes title, description and permissions of c.ID.
func (s *Store) UpdateCustomRole(ctx context.Context, c *CustomRole) error {
	// Permissions decide every authorization of the role's holders.
	defer s.invalidate(ctx, nsRoles)
	t := now()
	c.UpdatedAt = t
	res, err := s.DB.ExecContext(ctx, `UPDATE custom_roles SET title=?, description=?, permissions=?, updated_at=? WHERE role_id=?`,
		c.Title, c.Description, marshalPerms(c.Permissions), t, c.ID)
	return affected(res, err)
}

// RoleUsage counts where a role (built-in or custom, either scope) is
// assigned.
type RoleUsage struct {
	Users          int `json:"users"`
	Groups         int `json:"groups"`
	ProjectMembers int `json:"project_members"`
	ProjectGroups  int `json:"project_groups"`
	Mappings       int `json:"mappings"`
}

// Total is the number of assignments.
func (u RoleUsage) Total() int {
	return u.Users + u.Groups + u.ProjectMembers + u.ProjectGroups + u.Mappings
}

// RoleUsage reports where role id is assigned.
func (s *Store) RoleUsage(ctx context.Context, id string) (RoleUsage, error) {
	var u RoleUsage
	for _, q := range []struct {
		sql string
		dst *int
	}{
		{`SELECT COUNT(*) FROM users WHERE system_role=?`, &u.Users},
		{`SELECT COUNT(*) FROM user_groups WHERE system_role=?`, &u.Groups},
		{`SELECT COUNT(*) FROM project_members WHERE role=?`, &u.ProjectMembers},
		{`SELECT COUNT(*) FROM project_group_members WHERE role=?`, &u.ProjectGroups},
		{`SELECT COUNT(*) FROM auth_group_mappings WHERE system_role=? OR project_role=?`, &u.Mappings},
	} {
		args := []any{id}
		if strings.Count(q.sql, "?") == 2 {
			args = append(args, id)
		}
		if err := s.DB.QueryRowContext(ctx, q.sql, args...).Scan(q.dst); err != nil {
			return u, err
		}
	}
	return u, nil
}

// DeleteCustomRole removes custom role id. When the role is assigned,
// reassign (a role of the same scope, "" = none) replaces it everywhere in
// the same transaction; without reassign a role in use gives ErrRoleInUse.
// For a system role reassign "" means "no role" for groups and mappings
// and SysNoRole for users. A project role cannot be replaced by "": project
// memberships need a role.
func (s *Store) DeleteCustomRole(ctx context.Context, id string, reassign *string) error {
	defer s.invalidate(ctx, nsRoles, nsUsers, nsUserGroups, nsMembers)
	c, err := s.GetCustomRole(ctx, id)
	if err != nil {
		return err
	}
	if reassign == nil {
		// Checked before the transaction: SQLite has one connection.
		u, err := s.RoleUsage(ctx, id)
		if err != nil {
			return err
		}
		if u.Total() > 0 {
			return ErrRoleInUse
		}
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if reassign != nil {
		to := *reassign
		var stmts []struct {
			q    string
			args []any
		}
		add := func(q string, args ...any) {
			stmts = append(stmts, struct {
				q    string
				args []any
			}{q, args})
		}
		if c.Scope == ScopeSystem {
			userRole := to
			if userRole == "" {
				userRole = string(SysNoRole)
			}
			add(`UPDATE users SET system_role=?, is_admin=? WHERE system_role=?`, userRole, userRole == string(SysAdmin), id)
			add(`UPDATE user_groups SET system_role=? WHERE system_role=?`, to, id)
			var nullable any
			if to != "" {
				nullable = to
			}
			add(`UPDATE auth_group_mappings SET system_role=? WHERE system_role=?`, nullable, id)
		} else {
			if to == "" {
				return errors.New("a project role needs a replacement role")
			}
			add(`UPDATE project_members SET role=? WHERE role=?`, to, id)
			add(`UPDATE project_group_members SET role=? WHERE role=?`, to, id)
			add(`UPDATE auth_group_mappings SET project_role=? WHERE project_role=?`, to, id)
		}
		for _, st := range stmts {
			if _, err := tx.ExecContext(ctx, st.q, st.args...); err != nil {
				return err
			}
		}
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM custom_roles WHERE role_id=?`, id)
	if err := affected(res, err); err != nil {
		return err
	}
	return tx.Commit()
}

// ---------- user groups ----------

// UserGroup is a local group of users. Its system role (empty = none) is
// added to the rights of every member; as a project member it gives its
// members a project role.
type UserGroup struct {
	ID          int64      `json:"id"`
	Name        string     `json:"name"`
	Description string     `json:"description"`
	SystemRole  SystemRole `json:"system_role"`
	MemberCount int        `json:"member_count"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
}

// UserGroupMember is a member of a user group.
type UserGroupMember struct {
	GroupID  int64  `json:"group_id"`
	UserID   int64  `json:"user_id"`
	Username string `json:"username"`
	Source   string `json:"source"` // "manual" or "idp" (group mapping of an identity provider)
}

// ProjectGroupMember is a user group that is a member of a project.
type ProjectGroupMember struct {
	ProjectID   int64  `json:"project_id"`
	Project     string `json:"project"`
	GroupID     int64  `json:"group_id"`
	Group       string `json:"group"`
	Role        Role   `json:"role"`
	MemberCount int    `json:"member_count"`
}

const userGroupSelect = `SELECT g.id, g.name, g.description, g.system_role, g.created_at, g.updated_at,
	(SELECT COUNT(*) FROM user_group_members m WHERE m.group_id=g.id) FROM user_groups g`

func scanUserGroup(row interface{ Scan(...any) error }) (*UserGroup, error) {
	g := &UserGroup{}
	if err := row.Scan(&g.ID, &g.Name, &g.Description, &g.SystemRole, &g.CreatedAt, &g.UpdatedAt, &g.MemberCount); err != nil {
		return nil, notFound(err)
	}
	return g, nil
}

func (s *Store) userGroupNameTaken(ctx context.Context, tx *sql.Tx, name string, exceptID int64) (bool, error) {
	var n int
	err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_groups WHERE lower(name)=lower(?) AND id<>?`, name, exceptID).Scan(&n)
	return n > 0, err
}

// CreateUserGroup inserts g (name normalized like project group names,
// unique case-insensitively: ErrConflict).
func (s *Store) CreateUserGroup(ctx context.Context, g *UserGroup) error {
	defer s.invalidate(ctx, nsUserGroups)
	name, err := NormalizeGroupName(g.Name)
	if err != nil {
		return err
	}
	g.Name = name
	t := now()
	g.CreatedAt, g.UpdatedAt = t, t
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if taken, err := s.userGroupNameTaken(ctx, tx, g.Name, 0); err != nil {
		return err
	} else if taken {
		return ErrConflict
	}
	err = tx.QueryRowContext(ctx, `INSERT INTO user_groups(name,description,system_role,created_at,updated_at) VALUES(?,?,?,?,?) RETURNING id`,
		g.Name, g.Description, g.SystemRole, t, t).Scan(&g.ID)
	if isUnique(err) {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	return tx.Commit()
}

// UpdateUserGroup changes name, description and system role of g.ID.
func (s *Store) UpdateUserGroup(ctx context.Context, g *UserGroup) error {
	defer s.invalidate(ctx, nsUserGroups)
	name, err := NormalizeGroupName(g.Name)
	if err != nil {
		return err
	}
	g.Name = name
	t := now()
	g.UpdatedAt = t
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if taken, err := s.userGroupNameTaken(ctx, tx, g.Name, g.ID); err != nil {
		return err
	} else if taken {
		return ErrConflict
	}
	res, err := tx.ExecContext(ctx, `UPDATE user_groups SET name=?, description=?, system_role=?, updated_at=? WHERE id=?`,
		g.Name, g.Description, g.SystemRole, t, g.ID)
	if err := affected(res, err); err != nil {
		return err
	}
	return tx.Commit()
}

// DeleteUserGroup removes the group, its memberships, its project
// memberships and the IdP mappings onto it.
func (s *Store) DeleteUserGroup(ctx context.Context, id int64) error {
	defer s.invalidate(ctx, nsUserGroups, nsMembers)
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Explicit, so behaviour does not depend on the foreign_keys pragma.
	for _, q := range []string{`DELETE FROM user_group_members WHERE group_id=?`, `DELETE FROM project_group_members WHERE group_id=?`,
		`DELETE FROM auth_group_mappings WHERE user_group_id=?`} {
		if _, err := tx.ExecContext(ctx, q, id); err != nil {
			return err
		}
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM user_groups WHERE id=?`, id)
	if err := affected(res, err); err != nil {
		return err
	}
	return tx.Commit()
}

// GetUserGroup returns group id.
func (s *Store) GetUserGroup(ctx context.Context, id int64) (*UserGroup, error) {
	return scanUserGroup(s.DB.QueryRowContext(ctx, userGroupSelect+` WHERE g.id=?`, id))
}

// GetUserGroupByName finds a group by name, case-insensitively.
func (s *Store) GetUserGroupByName(ctx context.Context, name string) (*UserGroup, error) {
	return scanUserGroup(s.DB.QueryRowContext(ctx, userGroupSelect+` WHERE lower(g.name)=lower(?) ORDER BY g.id LIMIT 1`, strings.TrimSpace(name)))
}

// ListUserGroups returns every group ordered by name (cached).
func (s *Store) ListUserGroups(ctx context.Context) ([]*UserGroup, error) {
	return cache.Load(ctx, s.records(), nsUserGroups, "list", 0, func() ([]*UserGroup, error) {
		return s.queryUserGroups(ctx, userGroupSelect+` ORDER BY `+s.dialect.noCase("g.name")+`, g.id`)
	})
}

func (s *Store) queryUserGroups(ctx context.Context, q string, args ...any) ([]*UserGroup, error) {
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*UserGroup{}
	for rows.Next() {
		g, err := scanUserGroup(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// UserGroupsOf returns the groups user userID belongs to (cached; used by
// every authorization of the user).
func (s *Store) UserGroupsOf(ctx context.Context, userID int64) ([]*UserGroup, error) {
	return cache.Load(ctx, s.records(), nsUserGroups, "user:"+itoa(userID), 0, func() ([]*UserGroup, error) {
		return s.queryUserGroups(ctx, userGroupSelect+` WHERE g.id IN (SELECT group_id FROM user_group_members WHERE user_id=?) ORDER BY `+s.dialect.noCase("g.name")+`, g.id`, userID)
	})
}

// ListUserGroupMembers returns the members of group id ordered by name.
func (s *Store) ListUserGroupMembers(ctx context.Context, groupID int64) ([]*UserGroupMember, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT m.group_id, m.user_id, u.username, m.source FROM user_group_members m JOIN users u ON u.id=m.user_id
		WHERE m.group_id=? ORDER BY u.username`, groupID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*UserGroupMember{}
	for rows.Next() {
		m := &UserGroupMember{}
		if err := rows.Scan(&m.GroupID, &m.UserID, &m.Username, &m.Source); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// AddUserGroupMember adds user to group (source "manual"); a manual add
// takes an IdP membership over. Unknown group or user: ErrNotFound.
func (s *Store) AddUserGroupMember(ctx context.Context, groupID, userID int64) error {
	// Group membership changes system rights (user groups) and project
	// roles (members).
	defer s.invalidate(ctx, nsUserGroups, nsMembers)
	var n int
	if err := s.DB.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM user_groups WHERE id=?) + (SELECT COUNT(*) FROM users WHERE id=?)`, groupID, userID).Scan(&n); err != nil {
		return err
	}
	if n != 2 {
		return ErrNotFound
	}
	_, err := s.DB.ExecContext(ctx, `INSERT INTO user_group_members(group_id,user_id,source) VALUES(?,?,'manual')
		ON CONFLICT(group_id,user_id) DO UPDATE SET source='manual'`, groupID, userID)
	return err
}

// RemoveUserGroupMember removes user from group.
func (s *Store) RemoveUserGroupMember(ctx context.Context, groupID, userID int64) error {
	defer s.invalidate(ctx, nsUserGroups, nsMembers)
	res, err := s.DB.ExecContext(ctx, `DELETE FROM user_group_members WHERE group_id=? AND user_id=?`, groupID, userID)
	return affected(res, err)
}

// UserGroupChange describes one change made by SyncIdPUserGroups.
type UserGroupChange struct {
	GroupID int64
	Group   string
	Added   bool
}

// SyncIdPUserGroups makes the user's identity-provider group memberships
// (source 'idp') equal to want. Manual memberships are never touched.
func (s *Store) SyncIdPUserGroups(ctx context.Context, userID int64, want map[int64]bool) (changes []UserGroupChange, err error) {
	defer func() {
		if len(changes) > 0 {
			s.invalidate(ctx, nsUserGroups, nsMembers)
		}
	}()
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	type cur struct{ source, name string }
	have := map[int64]cur{}
	rows, err := tx.QueryContext(ctx, `SELECT m.group_id, m.source, g.name FROM user_group_members m JOIN user_groups g ON g.id=m.group_id WHERE m.user_id=?`, userID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id int64
		var c cur
		if err := rows.Scan(&id, &c.source, &c.name); err != nil {
			rows.Close()
			return nil, err
		}
		have[id] = c
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	ids := make([]int64, 0, len(want))
	for id := range want {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	for _, gid := range ids {
		if _, ok := have[gid]; ok {
			continue
		}
		var name string
		if err := tx.QueryRowContext(ctx, `SELECT name FROM user_groups WHERE id=?`, gid).Scan(&name); err != nil {
			if err == sql.ErrNoRows {
				continue
			}
			return nil, err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO user_group_members(group_id,user_id,source) VALUES(?,?,'idp')`, gid, userID); err != nil {
			return nil, err
		}
		changes = append(changes, UserGroupChange{gid, name, true})
	}
	for gid, c := range have {
		if want[gid] || c.source != "idp" {
			continue
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM user_group_members WHERE group_id=? AND user_id=? AND source='idp'`, gid, userID); err != nil {
			return nil, err
		}
		changes = append(changes, UserGroupChange{gid, c.name, false})
	}
	return changes, tx.Commit()
}

// ---------- groups as project members ----------

// SetProjectGroupMember makes group a member of project with role (insert
// or change). Unknown project or group: ErrNotFound.
func (s *Store) SetProjectGroupMember(ctx context.Context, projectID, groupID int64, role Role) error {
	defer s.invalidate(ctx, nsMembers)
	var n int
	if err := s.DB.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM projects WHERE id=?) + (SELECT COUNT(*) FROM user_groups WHERE id=?)`, projectID, groupID).Scan(&n); err != nil {
		return err
	}
	if n != 2 {
		return ErrNotFound
	}
	_, err := s.DB.ExecContext(ctx, `INSERT INTO project_group_members(project_id,group_id,role) VALUES(?,?,?)
		ON CONFLICT(project_id,group_id) DO UPDATE SET role=excluded.role`, projectID, groupID, role)
	return err
}

// RemoveProjectGroupMember removes group from the project's members.
func (s *Store) RemoveProjectGroupMember(ctx context.Context, projectID, groupID int64) error {
	defer s.invalidate(ctx, nsMembers)
	res, err := s.DB.ExecContext(ctx, `DELETE FROM project_group_members WHERE project_id=? AND group_id=?`, projectID, groupID)
	return affected(res, err)
}

const projectGroupSelect = `SELECT pg.project_id, p.name, pg.group_id, g.name, pg.role,
	(SELECT COUNT(*) FROM user_group_members m WHERE m.group_id=pg.group_id)
	FROM project_group_members pg JOIN projects p ON p.id=pg.project_id JOIN user_groups g ON g.id=pg.group_id`

func (s *Store) queryProjectGroups(ctx context.Context, q string, args ...any) ([]*ProjectGroupMember, error) {
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*ProjectGroupMember{}
	for rows.Next() {
		m := &ProjectGroupMember{}
		if err := rows.Scan(&m.ProjectID, &m.Project, &m.GroupID, &m.Group, &m.Role, &m.MemberCount); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// ListProjectGroupMembers returns the groups that are members of project.
func (s *Store) ListProjectGroupMembers(ctx context.Context, projectID int64) ([]*ProjectGroupMember, error) {
	return cache.Load(ctx, s.records(), nsMembers, "groups:"+itoa(projectID), 0, func() ([]*ProjectGroupMember, error) {
		return s.queryProjectGroups(ctx, projectGroupSelect+` WHERE pg.project_id=? ORDER BY `+s.dialect.noCase("g.name"), projectID)
	})
}

// ListGroupProjects returns the projects group groupID is a member of.
func (s *Store) ListGroupProjects(ctx context.Context, groupID int64) ([]*ProjectGroupMember, error) {
	return s.queryProjectGroups(ctx, projectGroupSelect+` WHERE pg.group_id=? ORDER BY p.name`, groupID)
}

// ProjectGrant is one source of a user's role in a project: the own
// membership (GroupID 0) or a group that is a project member.
type ProjectGrant struct {
	ProjectID int64  `json:"project_id"`
	Role      Role   `json:"role"`
	GroupID   int64  `json:"group_id,omitempty"`
	Group     string `json:"group,omitempty"`
	Source    string `json:"source,omitempty"` // own membership: "manual" | "idp"
}

const userGrantsSQL = `SELECT project_id, role, 0, '', source FROM project_members WHERE user_id=? %s
	UNION ALL
	SELECT pg.project_id, pg.role, g.id, g.name, '' FROM project_group_members pg
	JOIN user_group_members gm ON gm.group_id=pg.group_id JOIN user_groups g ON g.id=pg.group_id
	WHERE gm.user_id=? %s`

func (s *Store) queryGrants(ctx context.Context, userID int64, projectID *int64) ([]ProjectGrant, error) {
	q := userGrantsSQL
	args := []any{userID}
	if projectID != nil {
		q = strings.Replace(q, "%s", "AND project_id=?", 1)
		q = strings.Replace(q, "%s", "AND pg.project_id=?", 1)
		args = []any{userID, *projectID, userID, *projectID}
	} else {
		q = strings.ReplaceAll(q, "%s", "")
		args = append(args, userID)
	}
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ProjectGrant{}
	for rows.Next() {
		var g ProjectGrant
		if err := rows.Scan(&g.ProjectID, &g.Role, &g.GroupID, &g.Group, &g.Source); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].ProjectID != out[j].ProjectID {
			return out[i].ProjectID < out[j].ProjectID
		}
		return out[i].GroupID < out[j].GroupID // own membership (0) first
	})
	return out, rows.Err()
}

// ProjectGrants returns every grant of user in project: the own membership
// first, then group memberships (cached; used by every authorization).
func (s *Store) ProjectGrants(ctx context.Context, projectID, userID int64) ([]ProjectGrant, error) {
	return cache.Load(ctx, s.records(), nsMembers, "grants:"+itoa(projectID)+":"+itoa(userID), 0, func() ([]ProjectGrant, error) {
		return s.queryGrants(ctx, userID, &projectID)
	})
}

// UserProjectGrants returns every grant of user in every project.
func (s *Store) UserProjectGrants(ctx context.Context, userID int64) ([]ProjectGrant, error) {
	return cache.Load(ctx, s.records(), nsMembers, "allgrants:"+itoa(userID), 0, func() ([]ProjectGrant, error) {
		return s.queryGrants(ctx, userID, nil)
	})
}

// ListUserProjectRoles returns, per project, every role the user holds
// there (own membership first, then groups).
func (s *Store) ListUserProjectRoles(ctx context.Context, userID int64) (map[int64][]Role, error) {
	gs, err := s.UserProjectGrants(ctx, userID)
	if err != nil {
		return nil, err
	}
	out := map[int64][]Role{}
	for _, g := range gs {
		out[g.ProjectID] = append(out[g.ProjectID], g.Role)
	}
	return out, nil
}

// ---------- administrators ----------

// AdminSet returns the IDs of the effective system administrators: users
// whose own role is admin and members of groups with the admin role.
// ownAdmin tells which of them are admins by their own role.
func (s *Store) AdminSet(ctx context.Context) (all map[int64]bool, ownAdmin map[int64]bool, viaGroup map[int64][]int64, err error) {
	all, ownAdmin, viaGroup = map[int64]bool{}, map[int64]bool{}, map[int64][]int64{}
	rows, err := s.DB.QueryContext(ctx, `SELECT id, 0 FROM users WHERE is_admin=1 OR system_role='admin'
		UNION ALL SELECT m.user_id, g.id FROM user_group_members m JOIN user_groups g ON g.id=m.group_id WHERE g.system_role='admin'`)
	if err != nil {
		return nil, nil, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var uid, gid int64
		if err := rows.Scan(&uid, &gid); err != nil {
			return nil, nil, nil, err
		}
		all[uid] = true
		if gid == 0 {
			ownAdmin[uid] = true
		} else {
			viaGroup[uid] = append(viaGroup[uid], gid)
		}
	}
	return all, ownAdmin, viaGroup, rows.Err()
}
