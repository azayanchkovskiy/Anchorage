package api

import (
	"errors"
	"net/http"
	"sort"
	"strings"

	"anchorage/internal/app"
	"anchorage/internal/auth"
	"anchorage/internal/store"
)

// User groups (local groups of users, migration 160) and groups as project
// members:
//
//	GET    /api/v1/user-groups                          list (users: full; other signed-in users: id + name)
//	POST   /api/v1/user-groups                          {name, description, system_role} (users)
//	GET    /api/v1/user-groups/{id}                     group, members, projects (users)
//	PUT    /api/v1/user-groups/{id}                     {name?, description?, system_role?} (users)
//	DELETE /api/v1/user-groups/{id}                     (users)
//	POST   /api/v1/user-groups/{id}/members             {username | user_id} (users)
//	DELETE /api/v1/user-groups/{id}/members/{user_id}   (users)
//	GET    /api/v1/projects/{name}/group-members        groups of the project (read)
//	POST   /api/v1/projects/{name}/group-members        {group | group_id, role} (members)
//	PUT    /api/v1/projects/{name}/group-members/{group_id}  {role} (members)
//	DELETE /api/v1/projects/{name}/group-members/{group_id}  (members)
//	GET    /api/v1/users/{id}/access                    effective rights and their sources (users)
//	GET    /api/v1/me/access                            the same for the caller

type userGroupBody struct {
	Name        *string           `json:"name"`
	Description *string           `json:"description"`
	SystemRole  *store.SystemRole `json:"system_role"`
}

func (m *Module) listUserGroups(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	if !p.Authenticated() || p.Kind != auth.KindUser {
		deny(w, r)
		return
	}
	gs, err := m.d.Store.ListUserGroups(r.Context())
	if err != nil {
		m.internal(w, r, err)
		return
	}
	if p.Has(auth.CapUsers) {
		app.WriteJSON(w, http.StatusOK, gs)
		return
	}
	// Project administrators pick groups by name when adding them to a
	// project; roles and member counts stay with the users right.
	type brief struct {
		ID   int64  `json:"id"`
		Name string `json:"name"`
	}
	out := make([]brief, 0, len(gs))
	for _, g := range gs {
		out = append(out, brief{g.ID, g.Name})
	}
	app.WriteJSON(w, http.StatusOK, out)
}

// checkGroupRole validates the system role of a group ("" = none).
func (m *Module) checkGroupRole(w http.ResponseWriter, r *http.Request, role store.SystemRole) bool {
	if role == "" {
		return true
	}
	return m.checkSystemRole(w, r, role)
}

func (m *Module) createUserGroup(w http.ResponseWriter, r *http.Request) {
	if !requireCap(w, r, auth.CapUsers) {
		return
	}
	var body userGroupBody
	if !decodeStrict(w, r, &body) {
		return
	}
	g := &store.UserGroup{}
	if body.Name != nil {
		g.Name = *body.Name
	}
	if body.Description != nil {
		g.Description = strings.TrimSpace(*body.Description)
	}
	if body.SystemRole != nil {
		g.SystemRole = *body.SystemRole
	}
	if len([]rune(g.Description)) > 1024 {
		badRequest(w, "description must be at most 1024 characters")
		return
	}
	if !m.checkGroupRole(w, r, g.SystemRole) {
		return
	}
	if err := m.d.Store.CreateUserGroup(r.Context(), g); err != nil {
		m.userGroupErr(w, r, err)
		return
	}
	m.audit(r, nil, "create_user_group", "user_group:"+g.Name, "system_role="+string(g.SystemRole))
	app.WriteJSON(w, http.StatusCreated, g)
}

func (m *Module) userGroupErr(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, store.ErrInvalidGroupName):
		badRequest(w, err.Error())
	case errors.Is(err, store.ErrConflict):
		app.WriteError(w, http.StatusConflict, "a user group with this name already exists")
	default:
		m.storeErr(w, r, err, "user group")
	}
}

func (m *Module) userGroupTarget(w http.ResponseWriter, r *http.Request) *store.UserGroup {
	if !requireCap(w, r, auth.CapUsers) {
		return nil
	}
	id, ok := pathID(w, r, "id")
	if !ok {
		return nil
	}
	g, err := m.d.Store.GetUserGroup(r.Context(), id)
	if err != nil {
		m.storeErr(w, r, err, "user group")
		return nil
	}
	return g
}

func (m *Module) getUserGroup(w http.ResponseWriter, r *http.Request) {
	g := m.userGroupTarget(w, r)
	if g == nil {
		return
	}
	members, err := m.d.Store.ListUserGroupMembers(r.Context(), g.ID)
	if err != nil {
		m.internal(w, r, err)
		return
	}
	projects, err := m.d.Store.ListGroupProjects(r.Context(), g.ID)
	if err != nil {
		m.internal(w, r, err)
		return
	}
	app.WriteJSON(w, http.StatusOK, map[string]any{"group": g, "members": members, "projects": projects})
}

func (m *Module) updateUserGroup(w http.ResponseWriter, r *http.Request) {
	g := m.userGroupTarget(w, r)
	if g == nil {
		return
	}
	var body userGroupBody
	if !decodeStrict(w, r, &body) {
		return
	}
	old := *g
	if body.Name != nil {
		g.Name = *body.Name
	}
	if body.Description != nil {
		g.Description = strings.TrimSpace(*body.Description)
		if len([]rune(g.Description)) > 1024 {
			badRequest(w, "description must be at most 1024 characters")
			return
		}
	}
	if body.SystemRole != nil && *body.SystemRole != g.SystemRole {
		// Both the new and the old role must be within the caller's rights.
		if !m.checkGroupRole(w, r, *body.SystemRole) || !m.checkGroupRole(w, r, g.SystemRole) {
			return
		}
		if g.SystemRole == store.SysAdmin &&
			!m.guardLastAdmin(w, r, adminChange{DropGroup: g.ID}, "cannot take the admin role from the group: it holds the last administrators") {
			return
		}
		g.SystemRole = *body.SystemRole
	}
	if err := m.d.Store.UpdateUserGroup(r.Context(), g); err != nil {
		m.userGroupErr(w, r, err)
		return
	}
	m.d.Auth.InvalidateCache()
	var changes []string
	if g.Name != old.Name {
		changes = append(changes, "name "+old.Name+" -> "+g.Name)
	}
	if g.Description != old.Description {
		changes = append(changes, "description")
	}
	m.audit(r, nil, "update_user_group", "user_group:"+g.Name, strings.Join(changes, ", "))
	if g.SystemRole != old.SystemRole {
		m.audit(r, nil, "set_group_system_role", "user_group:"+g.Name, roleOrNone(old.SystemRole)+" -> "+roleOrNone(g.SystemRole))
	}
	if fresh, err := m.d.Store.GetUserGroup(r.Context(), g.ID); err == nil {
		g = fresh
	}
	app.WriteJSON(w, http.StatusOK, g)
}

func roleOrNone(r store.SystemRole) string {
	if r == "" {
		return "none"
	}
	return string(r)
}

func (m *Module) deleteUserGroup(w http.ResponseWriter, r *http.Request) {
	g := m.userGroupTarget(w, r)
	if g == nil {
		return
	}
	if !m.checkGroupRole(w, r, g.SystemRole) {
		return
	}
	if g.SystemRole == store.SysAdmin &&
		!m.guardLastAdmin(w, r, adminChange{DropGroup: g.ID}, "cannot delete the group: it holds the last administrators") {
		return
	}
	// A group that is the last project admin of a project must not vanish.
	projects, err := m.d.Store.ListGroupProjects(r.Context(), g.ID)
	if err != nil {
		m.internal(w, r, err)
		return
	}
	for _, pg := range projects {
		if pg.Role == store.RoleProjectAdmin && !m.projectAdminGuard(w, r, pg.ProjectID, pg.Project, 0, g.ID) {
			return
		}
	}
	if err := m.d.Store.DeleteUserGroup(r.Context(), g.ID); err != nil {
		m.storeErr(w, r, err, "user group")
		return
	}
	m.d.Auth.InvalidateCache()
	m.audit(r, nil, "delete_user_group", "user_group:"+g.Name, "")
	w.WriteHeader(http.StatusNoContent)
}

func (m *Module) addUserGroupMember(w http.ResponseWriter, r *http.Request) {
	g := m.userGroupTarget(w, r)
	if g == nil {
		return
	}
	var body struct {
		Username string `json:"username"`
		UserID   int64  `json:"user_id"`
	}
	if !decodeStrict(w, r, &body) {
		return
	}
	var u *store.User
	var err error
	switch {
	case body.UserID != 0:
		u, err = m.d.Store.GetUser(r.Context(), body.UserID)
	case body.Username != "":
		u, err = m.d.Store.GetUserByName(r.Context(), strings.TrimSpace(body.Username))
	default:
		badRequest(w, "username or user_id is required")
		return
	}
	if err != nil {
		m.storeErr(w, r, err, "user")
		return
	}
	// Joining a group hands out its system role.
	if !m.checkGroupRole(w, r, g.SystemRole) {
		return
	}
	if err := m.d.Store.AddUserGroupMember(r.Context(), g.ID, u.ID); err != nil {
		m.storeErr(w, r, err, "user group")
		return
	}
	m.d.Auth.InvalidateCache()
	m.audit(r, nil, "add_group_member", "user_group:"+g.Name+"/member:"+u.Username, "")
	app.WriteJSON(w, http.StatusCreated, store.UserGroupMember{GroupID: g.ID, UserID: u.ID, Username: u.Username, Source: "manual"})
}

func (m *Module) removeUserGroupMember(w http.ResponseWriter, r *http.Request) {
	g := m.userGroupTarget(w, r)
	if g == nil {
		return
	}
	uid, ok := pathID(w, r, "user_id")
	if !ok {
		return
	}
	u, err := m.d.Store.GetUser(r.Context(), uid)
	if err != nil {
		m.storeErr(w, r, err, "user")
		return
	}
	if !m.checkGroupRole(w, r, g.SystemRole) {
		return
	}
	if g.SystemRole == store.SysAdmin &&
		!m.guardLastAdmin(w, r, adminChange{DropMember: [2]int64{g.ID, uid}}, "cannot remove the last administrator from the group") {
		return
	}
	if err := m.d.Store.RemoveUserGroupMember(r.Context(), g.ID, uid); err != nil {
		m.storeErr(w, r, err, "group member")
		return
	}
	m.d.Auth.InvalidateCache()
	m.audit(r, nil, "remove_group_member", "user_group:"+g.Name+"/member:"+u.Username, "")
	w.WriteHeader(http.StatusNoContent)
}

// ---------- groups as project members ----------

// projectAdminGuard answers 409 when removing the project admin role of
// user exceptUser / group exceptGroup would leave the project without one.
func (m *Module) projectAdminGuard(w http.ResponseWriter, r *http.Request, projectID int64, project string, exceptUser, exceptGroup int64) bool {
	var n int
	err := m.d.Store.DB.QueryRowContext(r.Context(),
		`SELECT (SELECT COUNT(*) FROM project_members WHERE project_id=? AND role=? AND user_id<>?) +
			(SELECT COUNT(*) FROM project_group_members pg WHERE pg.project_id=? AND pg.role=? AND pg.group_id<>?
				AND EXISTS (SELECT 1 FROM user_group_members gm WHERE gm.group_id=pg.group_id))`,
		projectID, store.RoleProjectAdmin, exceptUser, projectID, store.RoleProjectAdmin, exceptGroup).Scan(&n)
	if err != nil {
		m.internal(w, r, err)
		return false
	}
	if n == 0 {
		app.WriteError(w, http.StatusConflict, "cannot remove the last project admin of project "+project)
		return false
	}
	return true
}

func (m *Module) listProjectGroupMembers(w http.ResponseWriter, r *http.Request) {
	proj := m.loadProject(w, r, auth.ActionRead)
	if proj == nil {
		return
	}
	gs, err := m.d.Store.ListProjectGroupMembers(r.Context(), proj.ID)
	if err != nil {
		m.internal(w, r, err)
		return
	}
	app.WriteJSON(w, http.StatusOK, gs)
}

func (m *Module) addProjectGroupMember(w http.ResponseWriter, r *http.Request) {
	proj := m.loadProject(w, r, auth.ActionMembers)
	if proj == nil {
		return
	}
	var body struct {
		Group   string     `json:"group"`
		GroupID int64      `json:"group_id"`
		Role    store.Role `json:"role"`
	}
	if !decodeStrict(w, r, &body) {
		return
	}
	if !m.validProjectRole(w, r, proj, body.Role) {
		return
	}
	var g *store.UserGroup
	var err error
	switch {
	case body.GroupID != 0:
		g, err = m.d.Store.GetUserGroup(r.Context(), body.GroupID)
	case strings.TrimSpace(body.Group) != "":
		g, err = m.d.Store.GetUserGroupByName(r.Context(), body.Group)
	default:
		badRequest(w, "group or group_id is required")
		return
	}
	if err != nil {
		m.storeErr(w, r, err, "user group")
		return
	}
	cur, err := m.d.Store.ListProjectGroupMembers(r.Context(), proj.ID)
	if err != nil {
		m.internal(w, r, err)
		return
	}
	for _, c := range cur {
		if c.GroupID == g.ID {
			app.WriteError(w, http.StatusConflict, "the group is already a member")
			return
		}
	}
	if err := m.d.Store.SetProjectGroupMember(r.Context(), proj.ID, g.ID, body.Role); err != nil {
		m.storeErr(w, r, err, "user group")
		return
	}
	m.d.Auth.InvalidateCache()
	m.audit(r, &proj.ID, "add_group_member", "project:"+proj.Name+"/group:"+g.Name, string(body.Role))
	app.WriteJSON(w, http.StatusCreated, store.ProjectGroupMember{ProjectID: proj.ID, Project: proj.Name, GroupID: g.ID, Group: g.Name, Role: body.Role, MemberCount: g.MemberCount})
}

func (m *Module) projectGroupTarget(w http.ResponseWriter, r *http.Request) (*store.Project, *store.ProjectGroupMember, bool) {
	proj := m.loadProject(w, r, auth.ActionMembers)
	if proj == nil {
		return nil, nil, false
	}
	gid, ok := pathID(w, r, "group_id")
	if !ok {
		return nil, nil, false
	}
	cur, err := m.d.Store.ListProjectGroupMembers(r.Context(), proj.ID)
	if err != nil {
		m.internal(w, r, err)
		return nil, nil, false
	}
	for _, c := range cur {
		if c.GroupID == gid {
			return proj, c, true
		}
	}
	app.WriteError(w, http.StatusNotFound, "group member not found")
	return nil, nil, false
}

func (m *Module) updateProjectGroupMember(w http.ResponseWriter, r *http.Request) {
	proj, c, ok := m.projectGroupTarget(w, r)
	if !ok {
		return
	}
	var body struct {
		Role store.Role `json:"role"`
	}
	if !decodeStrict(w, r, &body) {
		return
	}
	if !m.validProjectRole(w, r, proj, body.Role) {
		return
	}
	if c.Role == store.RoleProjectAdmin && body.Role != store.RoleProjectAdmin && !m.projectAdminGuard(w, r, proj.ID, proj.Name, 0, c.GroupID) {
		return
	}
	if err := m.d.Store.SetProjectGroupMember(r.Context(), proj.ID, c.GroupID, body.Role); err != nil {
		m.storeErr(w, r, err, "user group")
		return
	}
	m.d.Auth.InvalidateCache()
	m.audit(r, &proj.ID, "update_group_member", "project:"+proj.Name+"/group:"+c.Group, string(c.Role)+" -> "+string(body.Role))
	c.Role = body.Role
	app.WriteJSON(w, http.StatusOK, c)
}

func (m *Module) removeProjectGroupMember(w http.ResponseWriter, r *http.Request) {
	proj, c, ok := m.projectGroupTarget(w, r)
	if !ok {
		return
	}
	if c.Role == store.RoleProjectAdmin && !m.projectAdminGuard(w, r, proj.ID, proj.Name, 0, c.GroupID) {
		return
	}
	if err := m.d.Store.RemoveProjectGroupMember(r.Context(), proj.ID, c.GroupID); err != nil {
		m.storeErr(w, r, err, "group member")
		return
	}
	m.d.Auth.InvalidateCache()
	m.audit(r, &proj.ID, "remove_group_member", "project:"+proj.Name+"/group:"+c.Group, string(c.Role))
	w.WriteHeader(http.StatusNoContent)
}

// ---------- effective rights ----------

// roleSource is one source of a system role or capability.
type roleSource struct {
	Role    store.SystemRole `json:"role"`
	Title   string           `json:"title"`
	Source  string           `json:"source"` // "own" | "group"
	GroupID int64            `json:"group_id,omitempty"`
	Group   string           `json:"group,omitempty"`
}

type capView struct {
	ID      auth.Capability `json:"id"`
	Sources []roleSource    `json:"sources"`
}

type grantView struct {
	Role    store.Role `json:"role"`
	Title   string     `json:"title"`
	Source  string     `json:"source"` // "own" | "group"
	GroupID int64      `json:"group_id,omitempty"`
	Group   string     `json:"group,omitempty"`
	IdP     bool       `json:"idp,omitempty"`
}

type projectAccess struct {
	ProjectID int64         `json:"project_id"`
	Project   string        `json:"project"`
	Kind      string        `json:"kind"`
	Grants    []grantView   `json:"grants"`
	Actions   []auth.Action `json:"actions"`
}

func systemRoleTitle(defs *auth.Defs, r store.SystemRole) string {
	if ri := auth.RoleInfo(r); ri != nil {
		return ri.Title
	}
	for _, c := range defs.Custom {
		if c.ID == string(r) {
			return c.Title
		}
	}
	return string(r)
}

func projectRoleTitle(defs *auth.Defs, r store.Role) string {
	if t, ok := projectRoleTitles[r]; ok {
		return t[0]
	}
	for _, c := range defs.Custom {
		if c.ID == string(r) {
			return c.Title
		}
	}
	return string(r)
}

// accessOf builds the effective rights of u with their sources.
func (m *Module) accessOf(w http.ResponseWriter, r *http.Request, u *store.User) {
	ctx := r.Context()
	p, err := m.d.Auth.ResolveUser(ctx, u)
	if err != nil {
		m.internal(w, r, err)
		return
	}
	defs, err := m.d.Auth.Defs(ctx)
	if err != nil {
		m.internal(w, r, err)
		return
	}
	groups, err := m.d.Store.UserGroupsOf(ctx, u.ID)
	if err != nil {
		m.internal(w, r, err)
		return
	}
	sources := []roleSource{{Role: u.SystemRole, Title: systemRoleTitle(defs, u.SystemRole), Source: "own"}}
	gv := make([]groupRef, 0, len(groups))
	for _, g := range groups {
		gv = append(gv, groupRef{ID: g.ID, Name: g.Name, SystemRole: g.SystemRole})
		if g.SystemRole != "" {
			sources = append(sources, roleSource{Role: g.SystemRole, Title: systemRoleTitle(defs, g.SystemRole), Source: "group", GroupID: g.ID, Group: g.Name})
		}
	}
	caps := []capView{}
	for _, c := range auth.Capabilities {
		if !p.Has(c.ID) {
			continue
		}
		cv := capView{ID: c.ID, Sources: []roleSource{}}
		for _, s := range sources {
			if s.Role == store.SysAdmin || defs.Has(s.Role, c.ID) {
				cv.Sources = append(cv.Sources, s)
			}
		}
		caps = append(caps, cv)
	}
	grants, err := m.d.Store.UserProjectGrants(ctx, u.ID)
	if err != nil {
		m.internal(w, r, err)
		return
	}
	byProject := map[int64]*projectAccess{}
	var order []int64
	for _, g := range grants {
		pa := byProject[g.ProjectID]
		if pa == nil {
			proj, err := m.d.Store.GetProject(ctx, g.ProjectID)
			if err != nil {
				continue
			}
			pa = &projectAccess{ProjectID: proj.ID, Project: proj.Name, Kind: proj.Kind, Grants: []grantView{}, Actions: []auth.Action{}}
			for _, a := range auth.ProjectActions {
				if m.d.Auth.Can(ctx, p, proj, a) {
					pa.Actions = append(pa.Actions, a)
				}
			}
			byProject[g.ProjectID] = pa
			order = append(order, g.ProjectID)
		}
		gv := grantView{Role: g.Role, Title: projectRoleTitle(defs, g.Role), Source: "own", IdP: g.Source == "idp"}
		if g.GroupID != 0 {
			gv.Source, gv.GroupID, gv.Group = "group", g.GroupID, g.Group
		}
		pa.Grants = append(pa.Grants, gv)
	}
	projects := make([]*projectAccess, 0, len(order))
	for _, id := range order {
		projects = append(projects, byProject[id])
	}
	sort.Slice(projects, func(i, j int) bool { return projects[i].Project < projects[j].Project })
	out := map[string]any{
		"user": u, "is_admin": p.IsAdmin, "system_roles": sources, "groups": gv, "capabilities": caps,
		"global_actions": p.GlobalActions(), "projects": projects,
	}
	if c := p.Ceiling(); c != nil && !p.IsAdmin {
		out["action_ceiling"] = c
	}
	app.WriteJSON(w, http.StatusOK, out)
}

func (m *Module) userAccess(w http.ResponseWriter, r *http.Request) {
	if !requireCap(w, r, auth.CapUsers) {
		return
	}
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	u, err := m.d.Store.GetUserCached(r.Context(), id)
	if err != nil {
		m.storeErr(w, r, err, "user")
		return
	}
	m.accessOf(w, r, u)
}

func (m *Module) myAccess(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	if p.Kind != auth.KindUser || p.User == nil {
		deny(w, r)
		return
	}
	u, err := m.d.Store.GetUserCached(r.Context(), p.User.ID)
	if err != nil {
		m.storeErr(w, r, err, "user")
		return
	}
	m.accessOf(w, r, u)
}
