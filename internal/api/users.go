package api

import (
	"errors"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"anchorage/internal/app"
	"anchorage/internal/auth"
	"anchorage/internal/store"
)

var usernameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@-]{1,63}$`)

// reservedUsername reports names users may not take (R11-8): "anonymous"
// names unauthenticated callers in usage statistics and audit entries, and
// names with the current or legacy robot prefix are the robot namespace
// (store.InRobotNamespace; the name of an existing robot is refused by
// store.CreateUser).
func (m *Module) reservedUsername(r *http.Request, name string) bool {
	return strings.EqualFold(name, "anonymous") || m.d.Store.InRobotNamespace(r.Context(), name)
}

// checkPassword enforces the password policy: >= 8 chars, a letter and a digit.
func checkPassword(pw string) error {
	if len([]rune(pw)) < 8 {
		return errors.New("password must be at least 8 characters long")
	}
	var letter, digit bool
	for _, c := range pw {
		switch {
		case unicode.IsLetter(c):
			letter = true
		case unicode.IsDigit(c):
			digit = true
		}
	}
	if !letter || !digit {
		return errors.New("password must contain at least one letter and one digit")
	}
	return nil
}

// ---------- system / me ----------

func (m *Module) systemInfo(w http.ResponseWriter, r *http.Request) {
	// Login required (ui.anonymous_browse off): an anonymous caller (the
	// login window) gets only what the login page needs.
	if c := m.d.Config; c != nil && !c.UI.AnonymousBrowse && !auth.FromContext(r.Context()).Authenticated() {
		info := map[string]any{"anonymous_browse": false, "limited": true, "ui_language": store.LangRU}
		if m.d.Store != nil {
			if set, err := m.d.Store.OpsSettings(r.Context()); err == nil {
				info["ui_language"] = set.UILanguage
			}
		}
		app.WriteJSON(w, http.StatusOK, info)
		return
	}
	info := map[string]any{"anonymous_browse": m.d.Config == nil || m.d.Config.UI.AnonymousBrowse, "version": Version, "storage_driver": "", "external_url": "", "scanner_enabled": false,
		"formats":      []string{store.FormatDocker, store.FormatPyPI, store.FormatComposer, store.FormatGo, store.FormatNpm},
		"gc_available": GCFunc != nil}
	if m.d.Blobs != nil {
		info["storage_driver"] = m.d.Blobs.Name()
	}
	if c := m.d.Config; c != nil {
		info["external_url"] = strings.TrimRight(c.ExternalURL, "/")
		info["scanner_enabled"] = c.Scanner.Enabled
		info["project_creation_restriction"] = c.Projects.CreationRestriction
		info["default_project_quota_bytes"] = store.DefaultProjectQuota()
		info["composer_proxy_allowed_hosts"] = c.ComposerProxyHosts()
		info["npm_proxy_allowed_hosts"] = c.NpmProxyHosts()
		info["go_proxy_allowed_hosts"] = c.GoProxyHosts()
		info["import_allowed_registries"] = c.ImportRegistries()
		info["import_max_bytes"] = c.ImportMaxBytes()
		info["watch_interval_seconds"] = int64(c.WatchInterval().Seconds())
	}
	// Default UI language (login page, anonymous visitors, users without an
	// own preference).
	info["ui_language"] = store.LangRU
	if m.d.Store != nil {
		if set, err := m.d.Store.OpsSettings(r.Context()); err == nil {
			info["ui_language"] = set.UILanguage
			// Robot name template: the UI shows the full names of new robots.
			info["robot_name_prefix"] = set.RobotNamePrefix
			info["robot_name_separator"] = set.RobotNameSeparator
		}
	}
	app.WriteJSON(w, http.StatusOK, info)
}

type projectRole struct {
	ProjectID int64      `json:"project_id"`
	Project   string     `json:"project"`
	Role      store.Role `json:"role"`
	Kind      string     `json:"kind"`
	// Roles are all roles of the user in the project (own membership
	// first, then user groups); Role is the one shown.
	Roles []store.Role `json:"roles,omitempty"`
}

type internalProject struct {
	ProjectID int64  `json:"project_id"`
	Project   string `json:"project"`
	Kind      string `json:"kind"`
}

func (m *Module) me(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	if !p.Authenticated() {
		deny(w, r)
		return
	}
	out := map[string]any{"kind": p.Kind, "name": p.Name, "is_admin": p.IsAdmin}
	switch p.Kind {
	case auth.KindUser:
		// System roles (own and of the user's groups): effective
		// capabilities, actions granted in every project and the ceiling of
		// project roles (UI mirrors auth.Can with them).
		out["system_role"] = p.Role
		out["system_roles"] = p.EffectiveRoles()
		out["capabilities"] = p.Capabilities()
		out["global_actions"] = p.GlobalActions()
		if c := p.Ceiling(); c != nil && !p.IsAdmin {
			out["action_ceiling"] = c
		}
		groups, err := m.d.Store.UserGroupsOf(r.Context(), p.User.ID)
		if err != nil {
			m.internal(w, r, err)
			return
		}
		gv := make([]groupRef, 0, len(groups))
		for _, g := range groups {
			gv = append(gv, groupRef{ID: g.ID, Name: g.Name, SystemRole: g.SystemRole})
		}
		out["groups"] = gv
		out["session"] = p.Session != 0
		u, err := m.d.Store.GetUserCached(r.Context(), p.User.ID)
		if err != nil {
			m.storeErr(w, r, err, "user")
			return
		}
		out["user"] = u
		out["language"] = u.Language
		roles, err := m.d.Store.ListUserProjectIDs(r.Context(), u.ID)
		if err != nil {
			m.internal(w, r, err)
			return
		}
		allRoles, err := m.d.Store.ListUserProjectRoles(r.Context(), u.ID)
		if err != nil {
			m.internal(w, r, err)
			return
		}
		list := []projectRole{}
		for id, role := range roles {
			proj, err := m.d.Store.GetProject(r.Context(), id)
			if err != nil {
				continue
			}
			list = append(list, projectRole{id, proj.Name, role, proj.Kind, allRoles[id]})
		}
		sort.Slice(list, func(i, j int) bool { return list[i].Project < list[j].Project })
		out["projects"] = list
		// Internal projects the user reaches without membership (read+pull).
		all, err := m.d.Store.ListProjects(r.Context())
		if err != nil {
			m.internal(w, r, err)
			return
		}
		internal := []internalProject{}
		for _, proj := range all {
			if _, member := roles[proj.ID]; !member && proj.Internal && !proj.Public {
				internal = append(internal, internalProject{proj.ID, proj.Name, proj.Kind})
			}
		}
		out["internal_projects"] = internal
	case auth.KindRobot:
		out["language"] = ""
		out["robot"] = robotView(p.Robot)
		out["projects"] = []projectRole{}
		out["internal_projects"] = []internalProject{}
	}
	app.WriteJSON(w, http.StatusOK, out)
}

func (m *Module) changeOwnPassword(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	if p.Kind != auth.KindUser {
		deny(w, r)
		return
	}
	var body struct {
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
	}
	if !decode(w, r, &body) {
		return
	}
	u, err := m.d.Store.GetUser(r.Context(), p.User.ID)
	if err != nil {
		m.storeErr(w, r, err, "user")
		return
	}
	if u.Source != "" && u.Source != store.SourceLocal {
		app.WriteError(w, http.StatusConflict, "the password of this account is managed by its identity provider")
		return
	}
	// Checked with the failed-login limiter (R15): a stolen session must
	// not turn this endpoint into an unthrottled password oracle.
	if err := m.d.Auth.VerifyPassword(r, u, body.OldPassword); err != nil {
		var le *auth.LockoutError
		if errors.As(err, &le) {
			w.Header().Set("Retry-After", strconv.Itoa(le.Seconds()))
			app.WriteError(w, http.StatusTooManyRequests, "too many failed login attempts")
			return
		}
		if errors.Is(err, auth.ErrInvalidCredentials) || errors.Is(err, auth.ErrNoPassword) {
			app.WriteError(w, http.StatusForbidden, "old password is incorrect")
			return
		}
		m.internal(w, r, err)
		return
	}
	if err := checkPassword(body.NewPassword); err != nil {
		badRequest(w, err.Error())
		return
	}
	if u.PasswordHash, err = auth.HashPassword(body.NewPassword); err != nil {
		m.internal(w, r, err)
		return
	}
	if err := m.d.Store.UpdateUser(r.Context(), u); err != nil {
		m.storeErr(w, r, err, "user")
		return
	}
	// A new password ends the user's other sessions (R13-M4): a stolen
	// session does not survive the owner changing the password.
	if err := m.d.Store.DeleteUserSessionsExcept(r.Context(), u.ID, p.Session); err != nil {
		m.internal(w, r, err)
		return
	}
	m.d.Auth.InvalidateCache()
	m.audit(r, nil, "change_password", "user:"+u.Username, "other sessions ended")
	w.WriteHeader(http.StatusNoContent)
}

// setOwnLanguage stores the caller's UI language: PUT /api/v1/me/language
// {"language": "" | "ru" | "en"} ("" follows the system default). Only
// users have a preference; robots get 400.
func (m *Module) setOwnLanguage(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	if !p.Authenticated() {
		deny(w, r)
		return
	}
	if p.Kind != auth.KindUser || p.User == nil {
		badRequest(w, "only users have a UI language preference")
		return
	}
	var body struct {
		Language *string `json:"language"`
	}
	if !decode(w, r, &body) {
		return
	}
	if body.Language == nil || (*body.Language != "" && !store.ValidUILanguage(*body.Language)) {
		badRequest(w, `language must be "", "ru" or "en"`)
		return
	}
	if err := m.d.Store.SetUserLanguage(r.Context(), p.User.ID, *body.Language); err != nil {
		m.storeErr(w, r, err, "user")
		return
	}
	app.WriteJSON(w, http.StatusOK, map[string]string{"language": *body.Language})
}

func (m *Module) gc(w http.ResponseWriter, r *http.Request) {
	if !requireCap(w, r, auth.CapGC) {
		return
	}
	if GCFunc == nil {
		app.WriteError(w, http.StatusNotImplemented, "garbage collection is not available")
		return
	}
	n, freed, err := GCFunc(r.Context(), m.d)
	if err != nil {
		m.internal(w, r, err)
		return
	}
	m.audit(r, nil, "gc", "system", "")
	app.WriteJSON(w, http.StatusOK, map[string]any{"deleted_blobs": n, "freed_bytes": freed})
}

// ---------- users (admin only) ----------

func (m *Module) listUsers(w http.ResponseWriter, r *http.Request) {
	if !requireCap(w, r, auth.CapUsers) {
		return
	}
	us, err := m.d.Store.ListUsers(r.Context())
	if err != nil {
		m.internal(w, r, err)
		return
	}
	if us == nil {
		us = []*store.User{}
	}
	app.WriteJSON(w, http.StatusOK, us)
}

// groupRef names a user group in responses.
type groupRef struct {
	ID         int64            `json:"id"`
	Name       string           `json:"name"`
	SystemRole store.SystemRole `json:"system_role"`
}

const systemRoleList = "admin, devsecops, devops, infosec, developer, viewer, no_role or a custom system role custom:<name>"

// defaultUserRole is the setting «Роль новых пользователей по умолчанию».
func (m *Module) defaultUserRole(r *http.Request) store.SystemRole {
	set, err := m.d.Store.OpsSettings(r.Context())
	if err != nil || !set.DefaultUserRole.Valid() {
		return store.SysNoRole
	}
	return set.DefaultUserRole
}

// checkSystemRole answers 400 for an unknown system role and 403 when the
// caller may not assign it (auth.Principal.CanGrantSystemRole).
func (m *Module) checkSystemRole(w http.ResponseWriter, r *http.Request, role store.SystemRole) bool {
	if !role.Valid() {
		badRequest(w, "invalid system_role ("+systemRoleList+")")
		return false
	}
	defs, err := m.d.Auth.Defs(r.Context(), string(role))
	if err != nil {
		m.internal(w, r, err)
		return false
	}
	if !defs.SystemRoleExists(role) {
		badRequest(w, "unknown system role "+string(role))
		return false
	}
	if !principal(r).CanGrantSystemRole(defs, role) {
		app.WriteError(w, http.StatusForbidden, "you cannot assign the system role "+string(role)+": it has rights you do not hold")
		return false
	}
	return true
}

// adminChange describes a change that may remove administrators: the own
// admin role of DropOwn goes away, DropUser is deleted, DropGroup loses the
// admin role (or is deleted), user DropMember[1] leaves group DropMember[0].
type adminChange struct {
	DropOwn, DropUser, DropGroup int64
	DropMember                   [2]int64
}

// adminsAfter returns the number of effective administrators (own role or
// a group with the admin role) left after change c.
func (m *Module) adminsAfter(r *http.Request, c adminChange) (int, error) {
	all, own, via, err := m.d.Store.AdminSet(r.Context())
	if err != nil {
		return 0, err
	}
	n := 0
	for uid := range all {
		if uid == c.DropUser {
			continue
		}
		admin := own[uid] && uid != c.DropOwn
		for _, gid := range via[uid] {
			if gid != c.DropGroup && !(c.DropMember[0] == gid && c.DropMember[1] == uid) {
				admin = true
			}
		}
		if admin {
			n++
		}
	}
	return n, nil
}

// guardLastAdmin answers 409 when change c would leave no administrator
// (before the change there was at least one).
func (m *Module) guardLastAdmin(w http.ResponseWriter, r *http.Request, c adminChange, msg string) bool {
	before, err := m.adminsAfter(r, adminChange{})
	if err != nil {
		m.internal(w, r, err)
		return false
	}
	after, err := m.adminsAfter(r, c)
	if err != nil {
		m.internal(w, r, err)
		return false
	}
	if after == 0 && before > 0 {
		app.WriteError(w, http.StatusConflict, msg)
		return false
	}
	return true
}

func (m *Module) createUser(w http.ResponseWriter, r *http.Request) {
	if !requireCap(w, r, auth.CapUsers) {
		return
	}
	var body struct {
		Username string `json:"username"`
		Email    string `json:"email"`
		Password string `json:"password"`
		IsAdmin  bool   `json:"is_admin"`
		// SystemRole: a built-in or custom system role; empty = the
		// setting default_user_role (admin with is_admin).
		SystemRole store.SystemRole `json:"system_role"`
		// Groups: IDs of user groups the new user joins.
		Groups []int64 `json:"groups"`
	}
	// Unknown fields are refused: a misspelt "role" must not silently
	// create a user with the default role.
	if !decodeStrict(w, r, &body) {
		return
	}
	if body.IsAdmin && body.SystemRole != "" && body.SystemRole != store.SysAdmin {
		badRequest(w, "is_admin contradicts system_role")
		return
	}
	if body.IsAdmin {
		body.SystemRole = store.SysAdmin
	}
	if body.SystemRole == "" {
		body.SystemRole = m.defaultUserRole(r)
	}
	if !m.checkSystemRole(w, r, body.SystemRole) {
		return
	}
	var groups []*store.UserGroup
	for _, gid := range body.Groups {
		g, err := m.d.Store.GetUserGroup(r.Context(), gid)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				badRequest(w, "unknown user group "+strconv.FormatInt(gid, 10))
				return
			}
			m.internal(w, r, err)
			return
		}
		if g.SystemRole != "" && !m.checkSystemRole(w, r, g.SystemRole) {
			return
		}
		groups = append(groups, g)
	}
	if !usernameRe.MatchString(body.Username) {
		badRequest(w, "invalid username (2-64 chars: letters, digits, . _ @ -)")
		return
	}
	if m.reservedUsername(r, body.Username) {
		badRequest(w, "username "+body.Username+" is reserved (robot name prefix)")
		return
	}
	if err := checkPassword(body.Password); err != nil {
		badRequest(w, err.Error())
		return
	}
	h, err := auth.HashPassword(body.Password)
	if err != nil {
		m.internal(w, r, err)
		return
	}
	u := &store.User{Username: body.Username, Email: strings.TrimSpace(body.Email), PasswordHash: h, IsAdmin: body.IsAdmin, SystemRole: body.SystemRole}
	if err := m.d.Store.CreateUser(r.Context(), u); err != nil {
		m.storeErr(w, r, err, "user")
		return
	}
	m.audit(r, nil, "create_user", "user:"+u.Username, "system_role="+string(u.SystemRole))
	for _, g := range groups {
		if err := m.d.Store.AddUserGroupMember(r.Context(), g.ID, u.ID); err != nil {
			m.internal(w, r, err)
			return
		}
		m.audit(r, nil, "add_group_member", "user_group:"+g.Name+"/member:"+u.Username, "")
	}
	m.d.Auth.InvalidateCache()
	app.WriteJSON(w, http.StatusCreated, u)
}

func (m *Module) getUser(w http.ResponseWriter, r *http.Request) {
	if !requireCap(w, r, auth.CapUsers) {
		return
	}
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	u, err := m.d.Store.GetUser(r.Context(), id)
	if err != nil {
		m.storeErr(w, r, err, "user")
		return
	}
	app.WriteJSON(w, http.StatusOK, u)
}

func (m *Module) updateUser(w http.ResponseWriter, r *http.Request) {
	if !requireCap(w, r, auth.CapUsers) {
		return
	}
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	var body struct {
		Email      *string           `json:"email"`
		IsAdmin    *bool             `json:"is_admin"`
		Password   *string           `json:"password"`
		SystemRole *store.SystemRole `json:"system_role"`
		// ConvertToLocal, with password, turns an SSO / LDAP user into a
		// local user (the link to the identity provider is removed).
		ConvertToLocal bool `json:"convert_to_local"`
	}
	if !decode(w, r, &body) {
		return
	}
	u, err := m.d.Store.GetUser(r.Context(), id)
	if err != nil {
		m.storeErr(w, r, err, "user")
		return
	}
	// is_admin is a shorthand for the system role: true = admin, false =
	// the default role of new users (when the user is an admin now).
	if body.SystemRole == nil && body.IsAdmin != nil && *body.IsAdmin != u.IsAdmin {
		role := m.defaultUserRole(r)
		if *body.IsAdmin {
			role = store.SysAdmin
		}
		body.SystemRole = &role
	}
	external := u.Source != "" && u.Source != store.SourceLocal
	if body.Password != nil && external && !body.ConvertToLocal {
		badRequest(w, "the password of this account is managed by its identity provider; send convert_to_local: true to turn it into a local account")
		return
	}
	if body.ConvertToLocal && (body.Password == nil || !external) {
		badRequest(w, "convert_to_local needs a password and an SSO / LDAP user")
		return
	}
	oldRole := u.SystemRole
	var changes []string
	if body.SystemRole != nil && *body.SystemRole != u.SystemRole {
		if !m.checkSystemRole(w, r, *body.SystemRole) {
			return
		}
		// Taking a role away also needs the right to hand it out.
		if !m.checkSystemRole(w, r, u.SystemRole) {
			return
		}
		if u.IsAdmin && *body.SystemRole != store.SysAdmin &&
			!m.guardLastAdmin(w, r, adminChange{DropOwn: u.ID}, "cannot revoke admin rights of the last administrator") {
			return
		}
		u.SystemRole = *body.SystemRole
		u.IsAdmin = u.SystemRole == store.SysAdmin
		changes = append(changes, "system_role")
	}
	if body.Email != nil {
		u.Email = strings.TrimSpace(*body.Email)
		changes = append(changes, "email")
	}
	if body.Password != nil {
		if err := checkPassword(*body.Password); err != nil {
			badRequest(w, err.Error())
			return
		}
		if u.PasswordHash, err = auth.HashPassword(*body.Password); err != nil {
			m.internal(w, r, err)
			return
		}
		changes = append(changes, "password")
	}
	if err := m.d.Store.UpdateUser(r.Context(), u); err != nil {
		m.storeErr(w, r, err, "user")
		return
	}
	if body.ConvertToLocal {
		if err := m.d.Store.ConvertUserToLocal(r.Context(), u.ID, u.PasswordHash); err != nil {
			m.storeErr(w, r, err, "user")
			return
		}
		changes = append(changes, "convert_to_local")
	}
	if body.Password != nil {
		// A password reset ends every web session and revokes the CLI secret
		// (R13-M4): neither may outlive the reset of a compromised account.
		if err := m.d.Store.DeleteUserSessions(r.Context(), u.ID); err != nil {
			m.internal(w, r, err)
			return
		}
		if err := m.d.Store.SetCLISecret(r.Context(), u.ID, ""); err != nil {
			m.internal(w, r, err)
			return
		}
		changes = append(changes, "sessions_ended", "cli_secret_revoked")
	}
	m.d.Auth.InvalidateCache()
	m.audit(r, nil, "update_user", "user:"+u.Username, strings.Join(changes, ","))
	if u.SystemRole != oldRole {
		m.audit(r, nil, "set_system_role", "user:"+u.Username, string(oldRole)+" -> "+string(u.SystemRole))
	}
	if fresh, err := m.d.Store.GetUser(r.Context(), u.ID); err == nil {
		u = fresh
	}
	app.WriteJSON(w, http.StatusOK, u)
}

func (m *Module) deleteUser(w http.ResponseWriter, r *http.Request) {
	if !requireCap(w, r, auth.CapUsers) {
		return
	}
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	p := principal(r)
	if p.User != nil && p.User.ID == id {
		app.WriteError(w, http.StatusConflict, "you cannot delete yourself")
		return
	}
	u, err := m.d.Store.GetUser(r.Context(), id)
	if err != nil {
		m.storeErr(w, r, err, "user")
		return
	}
	if !m.checkSystemRole(w, r, u.SystemRole) {
		return
	}
	if !m.guardLastAdmin(w, r, adminChange{DropUser: u.ID}, "cannot delete the last administrator") {
		return
	}
	// Do not leave projects without a project admin.
	roles, err := m.d.Store.ListOwnProjectIDs(r.Context(), id)
	if err != nil {
		m.internal(w, r, err)
		return
	}
	for projID, role := range roles {
		if role != store.RoleProjectAdmin {
			continue
		}
		if n, err := m.countProjectAdmins(r, projID); err == nil && n <= 1 {
			proj, _ := m.d.Store.GetProject(r.Context(), projID)
			name := ""
			if proj != nil {
				name = proj.Name
			}
			app.WriteError(w, http.StatusConflict, "user is the last project admin of project "+name)
			return
		}
	}
	if err := m.d.Store.DeleteUser(r.Context(), id); err != nil {
		m.storeErr(w, r, err, "user")
		return
	}
	m.d.Auth.InvalidateCache()
	m.audit(r, nil, "delete_user", "user:"+u.Username, "")
	w.WriteHeader(http.StatusNoContent)
}
