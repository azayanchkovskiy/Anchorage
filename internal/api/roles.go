package api

import (
	"errors"
	"net/http"
	"sort"
	"strings"
	"unicode/utf8"

	"anchorage/internal/app"
	"anchorage/internal/auth"
	"anchorage/internal/store"
)

// Roles API (flexible roles, migration 160):
//
//	GET    /api/v1/roles                    system and project roles (built-in + custom), capabilities,
//	                                        project actions, default role of new users (any signed-in user)
//	POST   /api/v1/roles                    create a custom role {scope, name, title, description, permissions} (users)
//	GET    /api/v1/roles/{id}/holders       who has the role: users, groups, project memberships (users)
//	PUT    /api/v1/roles/{id}               change a custom role {title, description, permissions} (users)
//	DELETE /api/v1/roles/{id}[?reassign=R]  delete a custom role; in use: 409 unless reassign (users)
//	PUT    /api/v1/roles/default            {"role": R}: default system role of new users (users)
//
// Built-in roles are read-only presets (PUT / DELETE: 409); clone them by
// creating a custom role with their permissions.

type systemRoleView struct {
	ID            store.SystemRole  `json:"id"`
	Title         string            `json:"title"`
	Description   string            `json:"description"`
	Caps          []auth.Capability `json:"capabilities"`
	GlobalActions []auth.Action     `json:"global_actions"`
	Ceiling       []auth.Action     `json:"action_ceiling,omitempty"`
	Builtin       bool              `json:"builtin"`
	Usage         *store.RoleUsage  `json:"usage,omitempty"`
}

type projectRoleView struct {
	ID          store.Role       `json:"id"`
	Title       string           `json:"title"`
	Description string           `json:"description"`
	Actions     []auth.Action    `json:"actions"`
	Builtin     bool             `json:"builtin"`
	Usage       *store.RoleUsage `json:"usage,omitempty"`
}

// Built-in project role titles (the UI translates them).
var projectRoleTitles = map[store.Role][2]string{
	store.RoleProjectAdmin: {"Администратор проекта", "Всё в проекте: артефакты, политика, участники, роботы, настройки, удаление проекта."},
	store.RoleMaintainer:   {"Мейнтейнер", "Чтение, pull, push, удаление и сканирование."},
	store.RoleDeveloper:    {"Разработчик", "Чтение, pull и push."},
	store.RoleGuest:        {"Гость", "Чтение и pull."},
	store.RoleLimitedGuest: {"Ограниченный гость", "Только pull."},
}

var builtinProjectRoles = []store.Role{store.RoleProjectAdmin, store.RoleMaintainer, store.RoleDeveloper, store.RoleGuest, store.RoleLimitedGuest}

func capsOrEmpty(c []auth.Capability) []auth.Capability {
	if c == nil {
		return []auth.Capability{}
	}
	return c
}

func actionsOrEmpty(a []auth.Action) []auth.Action {
	if a == nil {
		return []auth.Action{}
	}
	return a
}

func ceilingOf(caps []auth.Capability) []auth.Action {
	for _, c := range caps {
		if c == auth.CapMemberWrite {
			return nil
		}
	}
	return []auth.Action{auth.ActionRead, auth.ActionPull}
}

func globalActionsOf(caps []auth.Capability) []auth.Action {
	p := &auth.Principal{Kind: auth.KindUser}
	set := map[auth.Capability]bool{}
	for _, c := range caps {
		set[c] = true
	}
	p.SetCaps(set)
	return p.GlobalActions()
}

// roleViews returns the system and project roles (built-in first).
func (m *Module) roleViews(r *http.Request, withUsage bool) ([]systemRoleView, []projectRoleView, *auth.Defs, error) {
	defs, err := m.d.Auth.Defs(r.Context())
	if err != nil {
		return nil, nil, nil, err
	}
	usage := func(id string) *store.RoleUsage {
		if !withUsage {
			return nil
		}
		u, err := m.d.Store.RoleUsage(r.Context(), id)
		if err != nil {
			return nil
		}
		return &u
	}
	sys := []systemRoleView{}
	for _, ri := range auth.SystemRoleCaps {
		caps := capsOrEmpty(ri.Caps)
		sys = append(sys, systemRoleView{ID: ri.ID, Title: ri.Title, Description: ri.Description, Caps: caps,
			GlobalActions: actionsOrEmpty(auth.GlobalActions(ri.ID)), Ceiling: auth.ActionCeiling(ri.ID), Builtin: true, Usage: usage(string(ri.ID))})
	}
	proj := []projectRoleView{}
	for _, id := range builtinProjectRoles {
		t := projectRoleTitles[id]
		proj = append(proj, projectRoleView{ID: id, Title: t[0], Description: t[1], Actions: actionsOrEmpty(auth.RoleActions[id]), Builtin: true, Usage: usage(string(id))})
	}
	for _, c := range defs.Custom {
		switch c.Scope {
		case store.ScopeSystem:
			caps := capsOrEmpty(defs.CapsOf(store.SystemRole(c.ID)))
			sys = append(sys, systemRoleView{ID: store.SystemRole(c.ID), Title: c.Title, Description: c.Description, Caps: caps,
				GlobalActions: globalActionsOf(caps), Ceiling: ceilingOf(caps), Usage: usage(c.ID)})
		case store.ScopeProject:
			proj = append(proj, projectRoleView{ID: store.Role(c.ID), Title: c.Title, Description: c.Description,
				Actions: actionsOrEmpty(defs.ActionsOf(store.Role(c.ID))), Usage: usage(c.ID)})
		}
	}
	return sys, proj, defs, nil
}

// rolesMatrix answers GET /api/v1/roles. Any signed-in user may read it;
// usage counts only holders of the users capability.
func (m *Module) rolesMatrix(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	if !p.Authenticated() {
		deny(w, r)
		return
	}
	sys, proj, _, err := m.roleViews(r, p.Has(auth.CapUsers))
	if err != nil {
		m.internal(w, r, err)
		return
	}
	app.WriteJSON(w, http.StatusOK, map[string]any{
		"roles": sys, "project_roles": proj,
		"capabilities": auth.Capabilities, "project_actions": auth.ProjectActionInfos,
		"default_user_role": m.defaultUserRole(r),
	})
}

type roleBody struct {
	Scope       string   `json:"scope"`
	Name        string   `json:"name"` // slug; the role ID is custom:<name>
	Title       *string  `json:"title"`
	Description *string  `json:"description"`
	Permissions []string `json:"permissions"`
}

// checkPermissions validates and normalizes the permissions of a custom
// role of scope (display order, no duplicates) and refuses rights the
// caller does not hold.
func checkPermissions(p *auth.Principal, scope string, perms []string) ([]string, int, error) {
	seen := map[string]bool{}
	for _, x := range perms {
		x = strings.TrimSpace(x)
		switch scope {
		case store.ScopeSystem:
			if !auth.ValidCapability(auth.Capability(x)) {
				return nil, http.StatusBadRequest, errors.New("unknown capability " + x)
			}
		case store.ScopeProject:
			if !auth.ValidProjectAction(auth.Action(x)) {
				return nil, http.StatusBadRequest, errors.New("unknown project action " + x)
			}
		}
		seen[x] = true
	}
	out := []string{}
	if scope == store.ScopeSystem {
		var caps []auth.Capability
		for _, c := range auth.Capabilities {
			if seen[string(c.ID)] {
				out = append(out, string(c.ID))
				caps = append(caps, c.ID)
			}
		}
		if !p.CanGrantCaps(caps) {
			return nil, http.StatusForbidden, errors.New("a role cannot get capabilities you do not hold")
		}
	} else {
		for _, a := range auth.ProjectActions {
			if seen[string(a)] {
				out = append(out, string(a))
			}
		}
	}
	return out, 0, nil
}

func checkRoleText(title, descr string) error {
	if n := utf8.RuneCountInString(strings.TrimSpace(title)); n < 1 || n > 64 {
		return errors.New("title must be 1-64 characters")
	}
	if utf8.RuneCountInString(descr) > 1024 {
		return errors.New("description must be at most 1024 characters")
	}
	return nil
}

func (m *Module) createRole(w http.ResponseWriter, r *http.Request) {
	if !requireCap(w, r, auth.CapUsers) {
		return
	}
	var body roleBody
	if !decodeStrict(w, r, &body) {
		return
	}
	if body.Scope != store.ScopeSystem && body.Scope != store.ScopeProject {
		badRequest(w, `scope must be "system" or "project"`)
		return
	}
	slug := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(body.Name, store.CustomRolePrefix)))
	if !store.ValidCustomSlug(slug) {
		badRequest(w, "invalid name: 1-48 characters a-z, 0-9, _ and -, starting with a letter or digit")
		return
	}
	title, descr := "", ""
	if body.Title != nil {
		title = strings.TrimSpace(*body.Title)
	}
	if body.Description != nil {
		descr = strings.TrimSpace(*body.Description)
	}
	if err := checkRoleText(title, descr); err != nil {
		badRequest(w, err.Error())
		return
	}
	perms, code, err := checkPermissions(principal(r), body.Scope, body.Permissions)
	if err != nil {
		app.WriteError(w, code, err.Error())
		return
	}
	c := &store.CustomRole{ID: store.CustomRolePrefix + slug, Scope: body.Scope, Title: title, Description: descr, Permissions: perms}
	if err := m.d.Store.CreateCustomRole(r.Context(), c); err != nil {
		if errors.Is(err, store.ErrConflict) {
			app.WriteError(w, http.StatusConflict, "role "+c.ID+" already exists")
			return
		}
		m.internal(w, r, err)
		return
	}
	m.audit(r, nil, "create_role", "role:"+c.ID, c.Scope+": "+strings.Join(perms, ","))
	app.WriteJSON(w, http.StatusCreated, c)
}

// customRoleTarget loads custom role {id}; built-in roles answer 409.
func (m *Module) customRoleTarget(w http.ResponseWriter, r *http.Request) *store.CustomRole {
	id := r.PathValue("id")
	if store.SystemRole(id).Builtin() || store.Role(id).Builtin() {
		app.WriteError(w, http.StatusConflict, "built-in roles are read-only; create a custom role with the same permissions to change them")
		return nil
	}
	c, err := m.d.Store.GetCustomRole(r.Context(), id)
	if err != nil {
		m.storeErr(w, r, err, "role")
		return nil
	}
	return c
}

func (m *Module) updateRole(w http.ResponseWriter, r *http.Request) {
	if !requireCap(w, r, auth.CapUsers) {
		return
	}
	c := m.customRoleTarget(w, r)
	if c == nil {
		return
	}
	var body roleBody
	if !decodeStrict(w, r, &body) {
		return
	}
	if body.Scope != "" && body.Scope != c.Scope {
		badRequest(w, "the scope of a role cannot change")
		return
	}
	p := principal(r)
	before := strings.Join(c.Permissions, ",")
	if c.Scope == store.ScopeSystem {
		// Editing a role changes the rights of its holders: the caller must
		// hold what the role has now as well.
		var caps []auth.Capability
		for _, x := range c.Permissions {
			caps = append(caps, auth.Capability(x))
		}
		if !p.CanGrantCaps(caps) {
			app.WriteError(w, http.StatusForbidden, "the role has capabilities you do not hold")
			return
		}
	}
	if body.Title != nil {
		c.Title = strings.TrimSpace(*body.Title)
	}
	if body.Description != nil {
		c.Description = strings.TrimSpace(*body.Description)
	}
	if err := checkRoleText(c.Title, c.Description); err != nil {
		badRequest(w, err.Error())
		return
	}
	if body.Permissions != nil {
		perms, code, err := checkPermissions(p, c.Scope, body.Permissions)
		if err != nil {
			app.WriteError(w, code, err.Error())
			return
		}
		c.Permissions = perms
	}
	if err := m.d.Store.UpdateCustomRole(r.Context(), c); err != nil {
		m.storeErr(w, r, err, "role")
		return
	}
	m.d.Auth.InvalidateCache()
	detail := "title, description"
	if after := strings.Join(c.Permissions, ","); after != before {
		detail = before + " -> " + after
	}
	m.audit(r, nil, "update_role", "role:"+c.ID, detail)
	app.WriteJSON(w, http.StatusOK, c)
}

func (m *Module) deleteRole(w http.ResponseWriter, r *http.Request) {
	if !requireCap(w, r, auth.CapUsers) {
		return
	}
	c := m.customRoleTarget(w, r)
	if c == nil {
		return
	}
	p := principal(r)
	if c.Scope == store.ScopeSystem {
		var caps []auth.Capability
		for _, x := range c.Permissions {
			caps = append(caps, auth.Capability(x))
		}
		if !p.CanGrantCaps(caps) {
			app.WriteError(w, http.StatusForbidden, "the role has capabilities you do not hold")
			return
		}
	}
	var reassign *string
	if q := r.URL.Query(); q.Has("reassign") {
		to := q.Get("reassign")
		if to == c.ID {
			badRequest(w, "reassign must name another role")
			return
		}
		defs, err := m.d.Auth.Defs(r.Context())
		if err != nil {
			m.internal(w, r, err)
			return
		}
		switch c.Scope {
		case store.ScopeSystem:
			if to != "" && !defs.SystemRoleExists(store.SystemRole(to)) {
				badRequest(w, "unknown system role "+to)
				return
			}
			if to != "" && !p.CanGrantSystemRole(defs, store.SystemRole(to)) {
				app.WriteError(w, http.StatusForbidden, "you cannot assign the system role "+to)
				return
			}
		case store.ScopeProject:
			if !defs.ProjectRoleExists(store.Role(to)) {
				badRequest(w, "reassign: unknown project role "+to)
				return
			}
		}
		reassign = &to
	}
	usage, err := m.d.Store.RoleUsage(r.Context(), c.ID)
	if err != nil {
		m.internal(w, r, err)
		return
	}
	// The default role of new users is a use as well.
	set, err := m.d.Store.OpsSettings(r.Context())
	if err != nil {
		m.internal(w, r, err)
		return
	}
	isDefault := c.Scope == store.ScopeSystem && set.DefaultUserRole == store.SystemRole(c.ID)
	if reassign == nil && (usage.Total() > 0 || isDefault) {
		app.WriteJSON(w, http.StatusConflict, map[string]any{
			"error": "role " + c.ID + " is in use; pass ?reassign=<role> to replace it everywhere", "usage": usage, "default_user_role": isDefault,
		})
		return
	}
	if err := m.d.Store.DeleteCustomRole(r.Context(), c.ID, reassign); err != nil {
		if errors.Is(err, store.ErrRoleInUse) {
			app.WriteJSON(w, http.StatusConflict, map[string]any{"error": "role " + c.ID + " is in use; pass ?reassign=<role>", "usage": usage})
			return
		}
		m.storeErr(w, r, err, "role")
		return
	}
	if isDefault {
		set.DefaultUserRole = store.SystemRole(*reassign)
		if set.DefaultUserRole == "" {
			set.DefaultUserRole = store.SysNoRole
		}
		if err := m.d.Store.SaveOpsSettings(r.Context(), set); err != nil {
			m.internal(w, r, err)
			return
		}
	}
	m.d.Auth.InvalidateCache()
	detail := ""
	if reassign != nil {
		detail = "reassigned to " + *reassign
		if *reassign == "" {
			detail = "reassigned to none"
		}
	}
	m.audit(r, nil, "delete_role", "role:"+c.ID, detail)
	w.WriteHeader(http.StatusNoContent)
}

// roleHolders answers GET /api/v1/roles/{id}/holders: users with the role
// as their own role, groups with it, and project memberships (users and
// groups) with a project role.
func (m *Module) roleHolders(w http.ResponseWriter, r *http.Request) {
	if !requireCap(w, r, auth.CapUsers) {
		return
	}
	id := r.PathValue("id")
	ctx := r.Context()
	type userRef struct {
		ID       int64  `json:"id"`
		Username string `json:"username"`
	}
	type memberRef struct {
		Project  string `json:"project"`
		Username string `json:"username,omitempty"`
		Group    string `json:"group,omitempty"`
		GroupID  int64  `json:"group_id,omitempty"`
	}
	out := struct {
		Role     string      `json:"role"`
		Users    []userRef   `json:"users"`
		Groups   []groupRef  `json:"groups"`
		Projects []memberRef `json:"projects"`
	}{Role: id, Users: []userRef{}, Groups: []groupRef{}, Projects: []memberRef{}}
	q := func(sql string, scan func(func(...any) error) error, args ...any) error {
		rows, err := m.d.Store.DB.QueryContext(ctx, sql, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			if err := scan(rows.Scan); err != nil {
				return err
			}
		}
		return rows.Err()
	}
	err := q(`SELECT id, username FROM users WHERE system_role=? ORDER BY username`, func(sc func(...any) error) error {
		var u userRef
		if err := sc(&u.ID, &u.Username); err != nil {
			return err
		}
		out.Users = append(out.Users, u)
		return nil
	}, id)
	if err == nil {
		err = q(`SELECT id, name, system_role FROM user_groups WHERE system_role=? ORDER BY name`, func(sc func(...any) error) error {
			var g groupRef
			if err := sc(&g.ID, &g.Name, &g.SystemRole); err != nil {
				return err
			}
			out.Groups = append(out.Groups, g)
			return nil
		}, id)
	}
	if err == nil {
		err = q(`SELECT p.name, u.username, '', 0 FROM project_members m JOIN projects p ON p.id=m.project_id JOIN users u ON u.id=m.user_id WHERE m.role=?
			UNION ALL SELECT p.name, '', g.name, g.id FROM project_group_members pg JOIN projects p ON p.id=pg.project_id JOIN user_groups g ON g.id=pg.group_id WHERE pg.role=?`,
			func(sc func(...any) error) error {
				var mr memberRef
				if err := sc(&mr.Project, &mr.Username, &mr.Group, &mr.GroupID); err != nil {
					return err
				}
				out.Projects = append(out.Projects, mr)
				return nil
			}, id, id)
	}
	if err != nil {
		m.internal(w, r, err)
		return
	}
	sort.SliceStable(out.Projects, func(i, j int) bool { return out.Projects[i].Project < out.Projects[j].Project })
	app.WriteJSON(w, http.StatusOK, out)
}

// putDefaultRole answers PUT /api/v1/roles/default {"role": R}.
func (m *Module) putDefaultRole(w http.ResponseWriter, r *http.Request) {
	if !requireCap(w, r, auth.CapUsers) {
		return
	}
	var body struct {
		Role store.SystemRole `json:"role"`
	}
	if !decodeStrict(w, r, &body) {
		return
	}
	if !m.checkSystemRole(w, r, body.Role) {
		return
	}
	set, err := m.d.Store.OpsSettings(r.Context())
	if err != nil {
		m.internal(w, r, err)
		return
	}
	old := set.DefaultUserRole
	set.DefaultUserRole = body.Role
	if err := m.d.Store.SaveOpsSettings(r.Context(), set); err != nil {
		badRequest(w, err.Error())
		return
	}
	m.audit(r, nil, "set_default_user_role", "system:settings", string(old)+" -> "+string(body.Role))
	app.WriteJSON(w, http.StatusOK, map[string]any{"default_user_role": body.Role})
}
