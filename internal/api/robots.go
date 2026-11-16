package api

import (
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"anchorage/internal/app"
	"anchorage/internal/auth"
	"anchorage/internal/store"
)

// defaultRobotDays is used when duration_days is omitted or 0.
const defaultRobotDays = 30

// robotResponse is the public representation of a robot (never contains the secret hash).
type robotResponse struct {
	ID          int64                   `json:"id"`
	Name        string                  `json:"name"`
	Description string                  `json:"description"`
	Level       string                  `json:"level"` // "project" | "system"
	ProjectID   *int64                  `json:"project_id,omitempty"`
	Project     string                  `json:"project,omitempty"` // project name (project robots in ?scope=all)
	Permissions []store.RobotPermission `json:"permissions"`
	Disabled    bool                    `json:"disabled"`
	ExpiresAt   *time.Time              `json:"expires_at"`
	Expired     bool                    `json:"expired"`
	CreatedAt   time.Time               `json:"created_at"`
}

func robotView(rb *store.Robot) robotResponse {
	v := robotResponse{ID: rb.ID, Name: rb.Name, Description: rb.Description, Level: "system", ProjectID: rb.ProjectID,
		Permissions: rb.Permissions, Disabled: rb.Disabled, ExpiresAt: rb.ExpiresAt, CreatedAt: rb.CreatedAt}
	if rb.ProjectID != nil {
		v.Level = "project"
	}
	if v.Permissions == nil {
		v.Permissions = []store.RobotPermission{}
	}
	if rb.ExpiresAt != nil && time.Now().After(*rb.ExpiresAt) {
		v.Expired = true
	}
	return v
}

// secretResponse is returned only by create and refresh.
type secretResponse struct {
	ID        int64      `json:"id"`
	Name      string     `json:"name"`
	Secret    string     `json:"secret"`
	ExpiresAt *time.Time `json:"expires_at"`
}

type robotBody struct {
	Name         string                  `json:"name"`
	Description  *string                 `json:"description"`
	DurationDays *int                    `json:"duration_days"`
	Permissions  []store.RobotPermission `json:"permissions"`
	Disabled     *bool                   `json:"disabled"`
}

func expiry(days *int) (*time.Time, error) {
	d := defaultRobotDays
	if days != nil && *days != 0 {
		d = *days
	}
	switch {
	case d == -1:
		return nil, nil
	case d < -1 || d > 36500:
		return nil, errors.New("duration_days must be -1 (never expires) or between 1 and 36500")
	}
	t := time.Now().UTC().Add(time.Duration(d) * 24 * time.Hour).Truncate(time.Second)
	return &t, nil
}

// robotActions are the actions a robot may be granted. Robots never get
// "manage": project administration (settings, members, robots, deletion) is
// reserved for users, so a leaked CI credential cannot escalate.
var robotActions = []auth.Action{auth.ActionRead, auth.ActionPull, auth.ActionPush, auth.ActionDelete, auth.ActionScan}

func validActions(actions []string) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	for _, a := range actions {
		a = strings.TrimSpace(a)
		if a == string(auth.ActionManage) {
			return nil, errors.New(`robots cannot be granted "manage": project administration is reserved for users`)
		}
		ok := false
		for _, k := range robotActions {
			if string(k) == a {
				ok = true
			}
		}
		if !ok {
			return nil, fmt.Errorf("unknown action %q (allowed: read, pull, push, delete, scan)", a)
		}
		if !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	sort.Slice(out, func(i, j int) bool { return actionOrder(out[i]) < actionOrder(out[j]) })
	return out, nil
}

func actionOrder(a string) int {
	for i, k := range auth.AllActions {
		if string(k) == a {
			return i
		}
	}
	return len(auth.AllActions)
}

// robotPermsWithinCaller refuses project robot permissions the caller does
// not hold in the project itself: a custom project role with the robots
// right but without push cannot mint a robot that pushes.
func (m *Module) robotPermsWithinCaller(r *http.Request, proj *store.Project, perms []store.RobotPermission) error {
	p := principal(r)
	for _, perm := range perms {
		for _, a := range perm.Actions {
			if !m.d.Auth.Can(r.Context(), p, proj, auth.Action(a)) {
				return fmt.Errorf("you cannot grant %q: you do not hold it in project %s yourself", a, proj.Name)
			}
		}
	}
	return nil
}

// projectPerms forces all permissions onto a single project.
func projectPerms(proj *store.Project, perms []store.RobotPermission) ([]store.RobotPermission, error) {
	var actions []string
	for _, p := range perms {
		if p.Project != "" && p.Project != proj.Name {
			return nil, fmt.Errorf("project robot may only have permissions on project %q", proj.Name)
		}
		actions = append(actions, p.Actions...)
	}
	actions, err := validActions(actions)
	if err != nil {
		return nil, err
	}
	if len(actions) == 0 {
		return nil, errors.New("at least one permission is required")
	}
	return []store.RobotPermission{{Project: proj.Name, ProjectID: proj.ID, Actions: actions}}, nil
}

// systemPerms validates system robot permissions: project "*" or existing projects.
func (m *Module) systemPerms(r *http.Request, perms []store.RobotPermission) ([]store.RobotPermission, error) {
	byProject := map[string][]string{}
	ids := map[string]int64{}
	var order []string
	for _, p := range perms {
		name := strings.TrimSpace(p.Project)
		if name == "" {
			return nil, errors.New("permission project is required (\"*\" for all projects)")
		}
		if name != "*" {
			proj, err := m.d.Store.GetProjectByName(r.Context(), name)
			if err != nil {
				if errors.Is(err, store.ErrNotFound) {
					return nil, fmt.Errorf("project %q does not exist", name)
				}
				return nil, err
			}
			ids[name] = proj.ID // bind to this project row, not just the name
		}
		if _, ok := byProject[name]; !ok {
			order = append(order, name)
		}
		byProject[name] = append(byProject[name], p.Actions...)
	}
	var out []store.RobotPermission
	for _, name := range order {
		acts, err := validActions(byProject[name])
		if err != nil {
			return nil, err
		}
		if len(acts) > 0 {
			out = append(out, store.RobotPermission{Project: name, ProjectID: ids[name], Actions: acts})
		}
	}
	if len(out) == 0 {
		return nil, errors.New("at least one permission is required")
	}
	return out, nil
}

// robotManager rejects robots managing robots (prevents privilege escalation
// via self-issued long-lived credentials).
func robotManager(w http.ResponseWriter, r *http.Request) bool {
	if principal(r).Kind != auth.KindUser {
		deny(w, r)
		return false
	}
	return true
}

func (m *Module) createRobot(w http.ResponseWriter, r *http.Request, proj *store.Project) {
	var body robotBody
	if !decode(w, r, &body) {
		return
	}
	if len(body.Name) < 1 || len(body.Name) > 63 || !nameRe.MatchString(body.Name) {
		badRequest(w, "invalid robot name: lowercase letters, digits and . _ - separators, up to 63 chars")
		return
	}
	exp, err := expiry(body.DurationDays)
	if err != nil {
		badRequest(w, err.Error())
		return
	}
	rb := &store.Robot{}
	if body.Description != nil {
		rb.Description = *body.Description
	}
	if body.Disabled != nil {
		rb.Disabled = *body.Disabled
	}
	rb.ExpiresAt = exp
	var projID *int64
	tmpl := m.d.Store.RobotNameTemplate(r.Context())
	rb.ShortName = body.Name
	if proj != nil {
		rb.Name = tmpl.FullName(proj.Name, body.Name)
		rb.ProjectID = pid(proj.ID)
		projID = &proj.ID
		rb.Permissions, err = projectPerms(proj, body.Permissions)
		if err == nil {
			err = m.robotPermsWithinCaller(r, proj, rb.Permissions)
		}
	} else {
		rb.Name = tmpl.FullName("", body.Name)
		rb.Permissions, err = m.systemPerms(r, body.Permissions)
	}
	if err != nil {
		badRequest(w, err.Error())
		return
	}
	secret, hash := auth.NewRobotSecret()
	rb.SecretHash = hash
	if err := m.d.Store.CreateRobot(r.Context(), rb); err != nil {
		if errors.Is(err, store.ErrConflict) {
			// Another robot (possibly of another project: with a separator
			// such as "-" different pairs can give one name) or a user.
			app.WriteError(w, http.StatusConflict, "name "+rb.Name+" is already taken by a robot or a user")
			return
		}
		m.storeErr(w, r, err, "robot")
		return
	}
	m.audit(r, projID, "create_robot", rb.Name, permsDetail(rb.Permissions))
	app.WriteJSON(w, http.StatusCreated, secretResponse{ID: rb.ID, Name: rb.Name, Secret: secret, ExpiresAt: rb.ExpiresAt})
}

func permsDetail(perms []store.RobotPermission) string {
	var parts []string
	for _, p := range perms {
		parts = append(parts, p.Project+":"+strings.Join(p.Actions, ","))
	}
	return strings.Join(parts, "; ")
}

// loadRobot fetches robot {id}, requiring it to belong to proj (nil = system robot).
func (m *Module) loadRobot(w http.ResponseWriter, r *http.Request, proj *store.Project) *store.Robot {
	id, ok := pathID(w, r, "id")
	if !ok {
		return nil
	}
	rb, err := m.d.Store.GetRobot(r.Context(), id)
	if err != nil {
		m.storeErr(w, r, err, "robot")
		return nil
	}
	if proj == nil && rb.ProjectID != nil || proj != nil && (rb.ProjectID == nil || *rb.ProjectID != proj.ID) {
		notFound(w, "robot")
		return nil
	}
	return rb
}

func (m *Module) updateRobot(w http.ResponseWriter, r *http.Request, proj *store.Project, rb *store.Robot) {
	var body robotBody
	if !decode(w, r, &body) {
		return
	}
	var err error
	if body.Description != nil {
		rb.Description = *body.Description
	}
	if body.Disabled != nil {
		rb.Disabled = *body.Disabled
	}
	if body.DurationDays != nil {
		if rb.ExpiresAt, err = expiry(body.DurationDays); err != nil {
			badRequest(w, err.Error())
			return
		}
	}
	if body.Permissions != nil {
		if proj != nil {
			rb.Permissions, err = projectPerms(proj, body.Permissions)
			if err == nil {
				err = m.robotPermsWithinCaller(r, proj, rb.Permissions)
			}
		} else {
			rb.Permissions, err = m.systemPerms(r, body.Permissions)
		}
		if err != nil {
			badRequest(w, err.Error())
			return
		}
	}
	if err := m.d.Store.UpdateRobot(r.Context(), rb); err != nil {
		m.storeErr(w, r, err, "robot")
		return
	}
	m.d.Auth.InvalidateCache()
	m.audit(r, rb.ProjectID, "update_robot", rb.Name, fmt.Sprintf("disabled=%v perms=%s", rb.Disabled, permsDetail(rb.Permissions)))
	app.WriteJSON(w, http.StatusOK, robotView(rb))
}

func (m *Module) deleteRobot(w http.ResponseWriter, r *http.Request, rb *store.Robot) {
	if err := m.d.Store.DeleteRobot(r.Context(), rb.ID); err != nil {
		m.storeErr(w, r, err, "robot")
		return
	}
	m.d.Auth.InvalidateCache()
	m.audit(r, rb.ProjectID, "delete_robot", rb.Name, "")
	w.WriteHeader(http.StatusNoContent)
}

func (m *Module) refreshRobot(w http.ResponseWriter, r *http.Request, rb *store.Robot) {
	secret, hash := auth.NewRobotSecret()
	rb.SecretHash = hash
	if err := m.d.Store.UpdateRobot(r.Context(), rb); err != nil {
		m.storeErr(w, r, err, "robot")
		return
	}
	m.d.Auth.InvalidateCache()
	m.audit(r, rb.ProjectID, "refresh_robot_secret", rb.Name, "")
	app.WriteJSON(w, http.StatusOK, secretResponse{ID: rb.ID, Name: rb.Name, Secret: secret, ExpiresAt: rb.ExpiresAt})
}

func (m *Module) writeRobotList(w http.ResponseWriter, r *http.Request, projectID *int64) {
	rbs, err := m.d.Store.ListRobots(r.Context(), projectID)
	if err != nil {
		m.internal(w, r, err)
		return
	}
	out := []robotResponse{}
	for _, rb := range rbs {
		out = append(out, robotView(rb))
	}
	app.WriteJSON(w, http.StatusOK, out)
}

// ---------- project robots (ActionRobots) ----------

func (m *Module) projectForRobots(w http.ResponseWriter, r *http.Request) *store.Project {
	proj := m.loadProject(w, r, auth.ActionRobots)
	if proj == nil {
		return nil
	}
	if !robotManager(w, r) {
		return nil
	}
	return proj
}

func (m *Module) listProjectRobots(w http.ResponseWriter, r *http.Request) {
	if proj := m.projectForRobots(w, r); proj != nil {
		m.writeRobotList(w, r, &proj.ID)
	}
}

func (m *Module) createProjectRobot(w http.ResponseWriter, r *http.Request) {
	if proj := m.projectForRobots(w, r); proj != nil {
		m.createRobot(w, r, proj)
	}
}

func (m *Module) getProjectRobot(w http.ResponseWriter, r *http.Request) {
	if proj := m.projectForRobots(w, r); proj != nil {
		if rb := m.loadRobot(w, r, proj); rb != nil {
			app.WriteJSON(w, http.StatusOK, robotView(rb))
		}
	}
}

func (m *Module) updateProjectRobot(w http.ResponseWriter, r *http.Request) {
	if proj := m.projectForRobots(w, r); proj != nil {
		if rb := m.loadRobot(w, r, proj); rb != nil {
			m.updateRobot(w, r, proj, rb)
		}
	}
}

func (m *Module) deleteProjectRobot(w http.ResponseWriter, r *http.Request) {
	if proj := m.projectForRobots(w, r); proj != nil {
		if rb := m.loadRobot(w, r, proj); rb != nil {
			m.deleteRobot(w, r, rb)
		}
	}
}

func (m *Module) refreshProjectRobot(w http.ResponseWriter, r *http.Request) {
	if proj := m.projectForRobots(w, r); proj != nil {
		if rb := m.loadRobot(w, r, proj); rb != nil {
			m.refreshRobot(w, r, rb)
		}
	}
}

// ---------- system robots (admin) ----------

func systemRobotAccess(w http.ResponseWriter, r *http.Request) bool {
	return requireCap(w, r, auth.CapSystemRobots) && robotManager(w, r)
}

func (m *Module) listSystemRobots(w http.ResponseWriter, r *http.Request) {
	if !systemRobotAccess(w, r) {
		return
	}
	if r.URL.Query().Get("scope") != "all" {
		m.writeRobotList(w, r, nil)
		return
	}
	// scope=all: system robots followed by every project's robots (with the
	// project name), so administrators see all service accounts in one place.
	ctx := r.Context()
	out := []robotResponse{}
	sys, err := m.d.Store.ListRobots(ctx, nil)
	if err != nil {
		m.internal(w, r, err)
		return
	}
	for _, rb := range sys {
		out = append(out, robotView(rb))
	}
	projects, err := m.d.Store.ListProjects(ctx)
	if err != nil {
		m.internal(w, r, err)
		return
	}
	for _, proj := range projects {
		id := proj.ID
		rbs, err := m.d.Store.ListRobots(ctx, &id)
		if err != nil {
			m.internal(w, r, err)
			return
		}
		for _, rb := range rbs {
			v := robotView(rb)
			v.Project = proj.Name
			out = append(out, v)
		}
	}
	app.WriteJSON(w, http.StatusOK, out)
}

func (m *Module) createSystemRobot(w http.ResponseWriter, r *http.Request) {
	if systemRobotAccess(w, r) {
		m.createRobot(w, r, nil)
	}
}

func (m *Module) getSystemRobot(w http.ResponseWriter, r *http.Request) {
	if systemRobotAccess(w, r) {
		if rb := m.loadRobot(w, r, nil); rb != nil {
			app.WriteJSON(w, http.StatusOK, robotView(rb))
		}
	}
}

func (m *Module) updateSystemRobot(w http.ResponseWriter, r *http.Request) {
	if systemRobotAccess(w, r) {
		if rb := m.loadRobot(w, r, nil); rb != nil {
			m.updateRobot(w, r, nil, rb)
		}
	}
}

func (m *Module) deleteSystemRobot(w http.ResponseWriter, r *http.Request) {
	if systemRobotAccess(w, r) {
		if rb := m.loadRobot(w, r, nil); rb != nil {
			m.deleteRobot(w, r, rb)
		}
	}
}

func (m *Module) refreshSystemRobot(w http.ResponseWriter, r *http.Request) {
	if systemRobotAccess(w, r) {
		if rb := m.loadRobot(w, r, nil); rb != nil {
			m.refreshRobot(w, r, rb)
		}
	}
}
