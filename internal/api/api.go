// Package api implements the Anchorage management REST API under /api/v1:
// system info, current user, users, project groups, projects, members, robot accounts,
// artifacts, search, audit log and garbage collection.
//
// Vulnerability scanning endpoints (/api/v1/artifacts/{id}/scan|vulnerabilities,
// /api/v1/projects/{name}/scan, /api/v1/scanners) belong to internal/scan.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"

	"anchorage/internal/app"
	"anchorage/internal/auth"
	"anchorage/internal/store"
)

// Version is reported by GET /api/v1/systeminfo (set via -ldflags or by main).
var Version = "dev"

// GCFunc runs registry garbage collection and returns the number of deleted
// blobs and freed bytes. The integrator sets it (e.g. to docker.GC); while
// nil, POST /api/v1/system/gc answers 501.
var GCFunc func(ctx context.Context, d *app.Deps) (int, int64, error)

const maxBody = 1 << 20

var nameRe = regexp.MustCompile(`^[a-z0-9]+(?:[._-][a-z0-9]+)*$`)

type Module struct {
	overview overviewCache
	d        *app.Deps
	// agg memoizes the projects-list aggregates (per-project usage and
	// counts) for a few seconds; see projectAggCache.
	agg *projectAggCache
}

func New(d *app.Deps) *Module { return &Module{d: d, agg: newProjectAggCache()} }

func (m *Module) Register(mux *http.ServeMux) {
	// system / me
	mux.HandleFunc("GET /api/v1/systeminfo", m.systemInfo)
	mux.HandleFunc("GET /api/v1/me", m.me)
	mux.HandleFunc("POST /api/v1/me/password", m.changeOwnPassword)
	mux.HandleFunc("PUT /api/v1/me/language", m.setOwnLanguage)
	mux.HandleFunc("POST /api/v1/system/gc", m.gc)
	mux.HandleFunc("GET /api/v1/roles", m.rolesMatrix)
	mux.HandleFunc("POST /api/v1/roles", m.createRole)
	mux.HandleFunc("PUT /api/v1/roles/default", m.putDefaultRole)
	mux.HandleFunc("GET /api/v1/roles/{id}/holders", m.roleHolders)
	mux.HandleFunc("PUT /api/v1/roles/{id}", m.updateRole)
	mux.HandleFunc("DELETE /api/v1/roles/{id}", m.deleteRole)
	mux.HandleFunc("GET /api/v1/me/access", m.myAccess)
	mux.HandleFunc("GET /api/v1/stats/overview", m.statsOverview)
	mux.HandleFunc("GET /api/v1/stats/integrations", m.overviewIntegrations)

	// users (admin)
	mux.HandleFunc("GET /api/v1/users", m.listUsers)
	mux.HandleFunc("POST /api/v1/users", m.createUser)
	mux.HandleFunc("GET /api/v1/users/{id}", m.getUser)
	mux.HandleFunc("PUT /api/v1/users/{id}", m.updateUser)
	mux.HandleFunc("DELETE /api/v1/users/{id}", m.deleteUser)
	mux.HandleFunc("GET /api/v1/users/{id}/access", m.userAccess)

	// user groups (local groups with a system role; project members)
	mux.HandleFunc("GET /api/v1/user-groups", m.listUserGroups)
	mux.HandleFunc("POST /api/v1/user-groups", m.createUserGroup)
	mux.HandleFunc("GET /api/v1/user-groups/{id}", m.getUserGroup)
	mux.HandleFunc("PUT /api/v1/user-groups/{id}", m.updateUserGroup)
	mux.HandleFunc("DELETE /api/v1/user-groups/{id}", m.deleteUserGroup)
	mux.HandleFunc("POST /api/v1/user-groups/{id}/members", m.addUserGroupMember)
	mux.HandleFunc("DELETE /api/v1/user-groups/{id}/members/{user_id}", m.removeUserGroupMember)

	// projects
	mux.HandleFunc("GET /api/v1/projects", m.listProjects)
	mux.HandleFunc("POST /api/v1/projects", m.createProject)
	mux.HandleFunc("GET /api/v1/projects/{name}", m.getProject)
	mux.HandleFunc("PUT /api/v1/projects/{name}", m.updateProject)
	mux.HandleFunc("DELETE /api/v1/projects/{name}", m.deleteProject)

	// project groups
	mux.HandleFunc("GET /api/v1/groups", m.listGroups)
	mux.HandleFunc("POST /api/v1/groups", m.createGroup)
	mux.HandleFunc("GET /api/v1/groups/{id}", m.getGroup)
	mux.HandleFunc("PUT /api/v1/groups/{id}", m.updateGroup)
	mux.HandleFunc("DELETE /api/v1/groups/{id}", m.deleteGroup)

	// members
	mux.HandleFunc("GET /api/v1/projects/{name}/members", m.listMembers)
	mux.HandleFunc("POST /api/v1/projects/{name}/members", m.addMember)
	mux.HandleFunc("PUT /api/v1/projects/{name}/members/{user_id}", m.updateMember)
	mux.HandleFunc("DELETE /api/v1/projects/{name}/members/{user_id}", m.removeMember)
	mux.HandleFunc("GET /api/v1/projects/{name}/group-members", m.listProjectGroupMembers)
	mux.HandleFunc("POST /api/v1/projects/{name}/group-members", m.addProjectGroupMember)
	mux.HandleFunc("PUT /api/v1/projects/{name}/group-members/{group_id}", m.updateProjectGroupMember)
	mux.HandleFunc("DELETE /api/v1/projects/{name}/group-members/{group_id}", m.removeProjectGroupMember)

	// project robots
	mux.HandleFunc("GET /api/v1/projects/{name}/robots", m.listProjectRobots)
	mux.HandleFunc("POST /api/v1/projects/{name}/robots", m.createProjectRobot)
	mux.HandleFunc("GET /api/v1/projects/{name}/robots/{id}", m.getProjectRobot)
	mux.HandleFunc("PUT /api/v1/projects/{name}/robots/{id}", m.updateProjectRobot)
	mux.HandleFunc("DELETE /api/v1/projects/{name}/robots/{id}", m.deleteProjectRobot)
	mux.HandleFunc("POST /api/v1/projects/{name}/robots/{id}/refresh", m.refreshProjectRobot)

	// system robots (admin)
	mux.HandleFunc("GET /api/v1/robots", m.listSystemRobots)
	mux.HandleFunc("POST /api/v1/robots", m.createSystemRobot)
	mux.HandleFunc("GET /api/v1/robots/{id}", m.getSystemRobot)
	mux.HandleFunc("PUT /api/v1/robots/{id}", m.updateSystemRobot)
	mux.HandleFunc("DELETE /api/v1/robots/{id}", m.deleteSystemRobot)
	mux.HandleFunc("POST /api/v1/robots/{id}/refresh", m.refreshSystemRobot)
	// rename every robot to the current name template (robot_rename.go)
	mux.HandleFunc("POST /api/v1/admin/robots/rename", m.renameRobots)

	// artifacts, search, audit
	mux.HandleFunc("GET /api/v1/projects/{name}/artifacts", m.listArtifacts)
	mux.HandleFunc("GET /api/v1/projects/{name}/repositories", m.listRepositories)
	mux.HandleFunc("GET /api/v1/projects/{name}/repositories/{repo...}", m.getRepository)
	mux.HandleFunc("DELETE /api/v1/projects/{name}/repositories/{repo...}", m.deleteRepository)
	mux.HandleFunc("GET /api/v1/artifacts/{id}", m.getArtifact)
	mux.HandleFunc("DELETE /api/v1/artifacts/{id}", m.deleteArtifact)
	mux.HandleFunc("GET /api/v1/search", m.search)
	mux.HandleFunc("GET /api/v1/audit", m.listAudit)

	// packages by ecosystem (php, go, python)
	mux.HandleFunc("GET /api/v1/ecosystems", m.listEcosystems)
	mux.HandleFunc("GET /api/v1/ecosystems/{id}/packages", m.listEcosystemPackages)
	mux.HandleFunc("GET /api/v1/ecosystems/{id}/packages/{name...}", m.getEcosystemPackage)

	// operations: settings, lifecycle, notifications, reports (settings.go,
	// lifecycle.go, notifications.go, reports.go)
	mux.HandleFunc("GET /api/v1/admin/settings", m.getSettings)
	mux.HandleFunc("PUT /api/v1/admin/settings", m.putSettings)
	mux.HandleFunc("POST /api/v1/admin/lifecycle/run", m.runLifecycle)
	mux.HandleFunc("GET /api/v1/admin/limits", m.getLimits)
	mux.HandleFunc("PUT /api/v1/admin/limits", m.putLimits)
	mux.HandleFunc("GET /api/v1/projects/{name}/limits", m.getProjectLimits)
	mux.HandleFunc("PUT /api/v1/projects/{name}/limits", m.putProjectLimits)
	mux.HandleFunc("GET /api/v1/projects/{name}/lifecycle", m.getLifecycle)
	mux.HandleFunc("PUT /api/v1/projects/{name}/lifecycle", m.putLifecycle)
	mux.HandleFunc("POST /api/v1/projects/{name}/lifecycle/preview", m.previewLifecycle)
	mux.HandleFunc("GET /api/v1/admin/notifications/channels", m.listChannels(true))
	mux.HandleFunc("POST /api/v1/admin/notifications/channels", m.createChannel(true))
	mux.HandleFunc("PUT /api/v1/admin/notifications/channels/{id}", m.updateChannel(true))
	mux.HandleFunc("DELETE /api/v1/admin/notifications/channels/{id}", m.deleteChannel(true))
	mux.HandleFunc("POST /api/v1/admin/notifications/channels/{id}/test", m.testChannel(true))
	mux.HandleFunc("GET /api/v1/admin/notifications/log", m.notifyLog(true))
	mux.HandleFunc("GET /api/v1/projects/{name}/notifications/channels", m.listChannels(false))
	mux.HandleFunc("POST /api/v1/projects/{name}/notifications/channels", m.createChannel(false))
	mux.HandleFunc("PUT /api/v1/projects/{name}/notifications/channels/{id}", m.updateChannel(false))
	mux.HandleFunc("DELETE /api/v1/projects/{name}/notifications/channels/{id}", m.deleteChannel(false))
	mux.HandleFunc("POST /api/v1/projects/{name}/notifications/channels/{id}/test", m.testChannel(false))
	mux.HandleFunc("GET /api/v1/projects/{name}/notifications", m.getProjectNotify)
	mux.HandleFunc("PUT /api/v1/projects/{name}/notifications", m.putProjectNotify)
	mux.HandleFunc("GET /api/v1/projects/{name}/notifications/log", m.notifyLog(false))
	mux.HandleFunc("GET /api/v1/reports/vulnerabilities", m.vulnReport)
	mux.HandleFunc("GET /api/v1/reports/vulnerabilities/summary", m.vulnReportSummary)

	// image imports, upstream watches, project owner (upstream.go)
	m.registerUpstream(mux)
}

// ---------- helpers ----------

func principal(r *http.Request) *auth.Principal { return auth.FromContext(r.Context()) }

// deny answers 401/403. Requests from the web UI (X-Requested-With) get no
// Basic challenge so browsers do not pop up their native login dialog.
func deny(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Requested-With") != "" {
		if !principal(r).Authenticated() {
			app.WriteError(w, http.StatusUnauthorized, "authentication required")
		} else {
			app.WriteError(w, http.StatusForbidden, "forbidden")
		}
		return
	}
	app.Deny(w, r)
}

func badRequest(w http.ResponseWriter, msg string) { app.WriteError(w, http.StatusBadRequest, msg) }

func notFound(w http.ResponseWriter, what string) {
	app.WriteError(w, http.StatusNotFound, what+" not found")
}

func (m *Module) internal(w http.ResponseWriter, r *http.Request, err error) {
	if m.d.Log != nil {
		m.d.Log.Error("api", "path", r.URL.Path, "err", err)
	}
	app.WriteError(w, http.StatusInternalServerError, "internal error")
}

// storeErr maps common store errors to HTTP statuses.
func (m *Module) storeErr(w http.ResponseWriter, r *http.Request, err error, what string) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		notFound(w, what)
	case errors.Is(err, store.ErrConflict):
		app.WriteError(w, http.StatusConflict, what+" already exists")
	default:
		m.internal(w, r, err)
	}
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	if !isJSON(r) {
		app.WriteError(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
		return false
	}
	body := http.MaxBytesReader(w, r.Body, maxBody)
	dec := json.NewDecoder(body)
	if err := dec.Decode(v); err != nil {
		var mbe *http.MaxBytesError
		switch {
		case errors.As(err, &mbe):
			app.WriteError(w, http.StatusRequestEntityTooLarge, "request body too large")
		case isTimeout(err):
			app.WriteError(w, http.StatusRequestTimeout, "request body timeout")
		case errors.Is(err, io.EOF):
			badRequest(w, "request body is required")
		default:
			badRequest(w, "invalid JSON: "+err.Error())
		}
		return false
	}
	return true
}

// decodeStrict is decode that also refuses unknown fields.
func decodeStrict(w http.ResponseWriter, r *http.Request, v any) bool {
	if !isJSON(r) {
		app.WriteError(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
		return false
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		if errors.Is(err, io.EOF) {
			badRequest(w, "request body is required")
		} else {
			badRequest(w, "invalid JSON: "+err.Error())
		}
		return false
	}
	return true
}

func pathID(w http.ResponseWriter, r *http.Request, key string) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue(key), 10, 64)
	if err != nil || id <= 0 {
		badRequest(w, "invalid "+key)
		return 0, false
	}
	return id, true
}

func (m *Module) audit(r *http.Request, projectID *int64, action, resource, detail string) {
	m.d.Store.Audit(r.Context(), store.AuditEntry{Username: principal(r).Name, ProjectID: projectID,
		Action: action, Resource: resource, Detail: detail})
}

func requireAdmin(w http.ResponseWriter, r *http.Request) bool {
	if !principal(r).IsAdmin {
		deny(w, r)
		return false
	}
	return true
}

// requireCap answers 401/403 unless the caller holds capability c (system
// role, see auth.SystemRoleCaps).
func requireCap(w http.ResponseWriter, r *http.Request, c auth.Capability) bool {
	if !principal(r).Has(c) {
		deny(w, r)
		return false
	}
	return true
}

// visible reports whether the principal has any access to the project.
func (m *Module) visible(ctx context.Context, p *auth.Principal, proj *store.Project) bool {
	if p.ReadsAll() || proj.Public || seesInternal(p, proj) {
		return true
	}
	switch p.Kind {
	case auth.KindUser:
		if p.User == nil {
			return false
		}
		grants, err := m.d.Store.ProjectGrants(ctx, proj.ID, p.User.ID)
		return err == nil && len(grants) > 0
	case auth.KindRobot:
		return m.robotSees(ctx, p.Robot, proj)
	}
	return false
}

// seesInternal reports whether p sees proj because it is an internal
// project (any signed-in user, not robots or anonymous).
func seesInternal(p *auth.Principal, proj *store.Project) bool {
	return proj.Internal && p.Kind == auth.KindUser
}

// robotSees reports whether robot rb sees proj: its own project, the
// internal package repositories a service project robot may read
// (auth.Service.ServiceRobotReadsPackages), or for a system robot the
// projects in its permissions.
func (m *Module) robotSees(ctx context.Context, rb *store.Robot, proj *store.Project) bool {
	if rb.ProjectID != nil {
		return *rb.ProjectID == proj.ID || m.d.Auth.ServiceRobotReadsPackages(ctx, rb, proj)
	}
	for _, perm := range rb.Permissions {
		if auth.RobotPermissionMatches(rb, perm, proj) && len(perm.Actions) > 0 {
			return true
		}
	}
	return false
}

// loadProject resolves {name} and checks that the caller may see it and
// perform action. It writes the error response and returns nil on failure.
// Invisible projects are reported as 404 to authenticated callers (401 for
// anonymous ones) so private project names do not leak.
func (m *Module) loadProject(w http.ResponseWriter, r *http.Request, action auth.Action) *store.Project {
	p := principal(r)
	proj, err := m.d.Store.GetProjectByName(r.Context(), r.PathValue("name"))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			if !p.Authenticated() {
				deny(w, r)
			} else {
				notFound(w, "project")
			}
			return nil
		}
		m.internal(w, r, err)
		return nil
	}
	if !m.visible(r.Context(), p, proj) {
		if !p.Authenticated() {
			deny(w, r)
		} else {
			notFound(w, "project")
		}
		return nil
	}
	if action != "" && !m.d.Auth.Can(r.Context(), p, proj, action) {
		deny(w, r)
		return nil
	}
	return proj
}

func pid(id int64) *int64 { return &id }

// isTimeout reports whether err is a read deadline error (a stalled request
// body, see ratelimit.Deadlines).
func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}
