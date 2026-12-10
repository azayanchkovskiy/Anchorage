package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"anchorage/internal/app"
	"anchorage/internal/auth"
	"anchorage/internal/config"
	"anchorage/internal/packages/composer"
	"anchorage/internal/store"
	"anchorage/internal/upstream"
)

var severities = map[string]bool{"LOW": true, "MEDIUM": true, "HIGH": true, "CRITICAL": true}

type projectView struct {
	*store.Project
	// GroupID shadows the embedded field so the key is always present (null
	// when the project is not in a group).
	GroupID       *int64 `json:"group_id"`
	GroupName     string `json:"group_name"`
	UsageBytes    int64  `json:"usage_bytes"`
	ArtifactCount int64  `json:"artifact_count"`
	// Counts splits ArtifactCount into images / packages and per format.
	Counts *store.ArtifactCounts `json:"counts"`
	Role   store.Role            `json:"current_user_role,omitempty"`
	// Actions the caller may perform in the project (GET of one project
	// only): read, pull, push, delete, scan, manage, policy.
	Actions []auth.Action `json:"allowed_actions,omitempty"`
}

// projectView builds the API representation of p. names maps group IDs to
// names; when nil the group is looked up individually.
func (m *Module) projectView(r *http.Request, p *store.Project, role store.Role, names ...map[int64]string) (*projectView, error) {
	usage, err := m.d.Store.QuotaUsage(r.Context(), p.ID)
	if err != nil {
		return nil, err
	}
	counts, err := m.d.Store.CountArtifacts(r.Context(), p.ID)
	if err != nil {
		return nil, err
	}
	v := m.projectViewFrom(r, p, role, usage, counts, names...)
	// Single-project callers may pass no names map: look the group up.
	if p.GroupID != nil && v.GroupName == "" && (len(names) == 0 || names[0] == nil) {
		if g, err := m.d.Store.GetGroup(r.Context(), *p.GroupID); err == nil {
			v.GroupName = g.Name
		} else if !errors.Is(err, store.ErrNotFound) {
			return nil, err
		}
	}
	return v, nil
}

// projectViewFrom assembles a projectView from already-computed usage and
// counts (no per-project query), so the projects list can render every row
// from a couple of batch queries instead of an N+1. names maps group IDs to
// names; when absent the group name is left blank.
func (m *Module) projectViewFrom(r *http.Request, p *store.Project, role store.Role, usage int64, counts *store.ArtifactCounts, names ...map[int64]string) *projectView {
	if counts == nil {
		counts = store.ZeroArtifactCounts()
	}
	v := &projectView{Project: p, GroupID: p.GroupID, UsageBytes: usage, ArtifactCount: counts.Images + counts.Packages,
		Counts: counts, Role: role}
	if p.GroupID != nil && len(names) > 0 && names[0] != nil {
		v.GroupName = names[0][*p.GroupID]
	}
	return v
}

// listableProjects returns the projects the caller may see (as m.visible:
// admin, public, internal for signed-in users, membership, robot
// permissions) plus the caller's membership roles (users only).
func (m *Module) listableProjects(r *http.Request) ([]*store.Project, map[int64]store.Role, error) {
	p := principal(r)
	all, err := m.d.Store.ListProjects(r.Context())
	if err != nil {
		return nil, nil, err
	}
	roles := map[int64]store.Role{}
	if p.Kind == auth.KindUser {
		if roles, err = m.d.Store.ListUserProjectIDs(r.Context(), p.User.ID); err != nil {
			return nil, nil, err
		}
	}
	out := all[:0]
	for _, proj := range all {
		_, member := roles[proj.ID]
		if p.ReadsAll() || proj.Public || seesInternal(p, proj) || member || (p.Kind == auth.KindRobot && m.robotSees(r.Context(), p.Robot, proj)) {
			out = append(out, proj)
		}
	}
	return out, roles, nil
}

func (m *Module) listProjects(w http.ResponseWriter, r *http.Request) {
	kind := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("kind")))
	if kind != "" && !store.ValidKind(kind) {
		badRequest(w, "unknown kind (service, packages)")
		return
	}
	projs, roles, err := m.listableProjects(r)
	if err != nil {
		m.internal(w, r, err)
		return
	}
	names, err := m.groupNames(r)
	if err != nil {
		m.internal(w, r, err)
		return
	}
	// Usage and artifact counts for all projects in a couple of batch queries
	// (R: no N+1 — the per-project QuotaUsage/CountArtifacts are not called in
	// the loop).
	usage, err := m.d.Store.UsageByProject(r.Context())
	if err != nil {
		m.internal(w, r, err)
		return
	}
	counts, err := m.d.Store.CountArtifactsByProject(r.Context())
	if err != nil {
		m.internal(w, r, err)
		return
	}
	out := []*projectView{}
	for _, proj := range projs {
		if kind != "" && proj.Kind != kind {
			continue
		}
		out = append(out, m.projectViewFrom(r, proj, roles[proj.ID], usage[proj.ID], counts[proj.ID], names))
	}
	app.WriteJSON(w, http.StatusOK, out)
}

type projectBody struct {
	Name              string  `json:"name"`
	Description       *string `json:"description"`
	Public            *bool   `json:"public"`
	Internal          *bool   `json:"internal"`
	Kind              *string `json:"kind"`
	AutoScan          *bool   `json:"auto_scan"`
	PreventVulnerable *bool   `json:"prevent_vulnerable"`
	SeverityThreshold *string `json:"severity_threshold"`
	QuotaBytes        *int64  `json:"quota_bytes"`
	// GroupID is kept raw to tell an absent field (keep) from null (clear).
	GroupID          json.RawMessage `json:"group_id"`
	ComposerProxyURL *string         `json:"composer_proxy_url"`
	NpmProxyURL      *string         `json:"npm_proxy_url"`
	// DockerProxyRegistry: "" (off) or a registry of
	// imports.allowed_registries, e.g. "docker.io".
	DockerProxyRegistry *string `json:"docker_proxy_registry"`
	GoProxyURL          *string `json:"go_proxy_url"`
}

const maxProxyURL = 512

// normalizeProxyURL validates a Composer upstream URL; "" disables the proxy.
// Only https is accepted (the proxy refuses anything else) and the host must
// be in composer_proxy.allowed_hosts.
func (m *Module) normalizeProxyURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	bad := invalidInput("composer_proxy_url must be an absolute https URL without credentials, query or fragment (max 512 chars)")
	if len(raw) > maxProxyURL || strings.ContainsAny(raw, "?#") {
		return "", bad
	}
	u, err := url.Parse(raw)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Host == "" || u.Hostname() == "" ||
		u.User != nil || u.Opaque != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", bad
	}
	cfg := m.d.Config
	if cfg == nil {
		cfg = &config.Config{}
	}
	if !cfg.ComposerProxyHostAllowed(u.Hostname()) {
		return "", invalidInput(fmt.Sprintf("composer_proxy_url: host %q is not allowed; allowed hosts: %s (composer_proxy.allowed_hosts)",
			u.Hostname(), strings.Join(cfg.ComposerProxyHosts(), ", ")))
	}
	return strings.TrimRight(raw, "/"), nil
}

// errGroupNotFound is the answer for both nonexistent groups and groups the
// caller may not use, so group IDs cannot be enumerated.
const errGroupNotFound = invalidInput("group_id: group not found")

// groupAssignable reports whether the caller may put a project into group id.
// Groups are curated by system administrators: admins may use any group,
// other users only groups that already contain a project visible to them
// (i.e. groups they can see in GET /api/v1/groups).
func (m *Module) groupAssignable(r *http.Request, id int64) (bool, error) {
	if _, err := m.d.Store.GetGroup(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return false, nil
		}
		return false, err
	}
	if principal(r).Has(auth.CapGroups) {
		return true, nil
	}
	counts, err := m.visibleGroupCounts(r)
	if err != nil {
		return false, err
	}
	return counts[id] > 0, nil
}

// applyLinks validates and copies group_id / composer_proxy_url into p.
// Keeping the current group (same ID) needs no check.
func (m *Module) applyLinks(r *http.Request, b *projectBody, p *store.Project) error {
	if len(b.GroupID) > 0 {
		var gid *int64
		if err := json.Unmarshal(b.GroupID, &gid); err != nil {
			return invalidInput("group_id must be a number or null")
		}
		if gid != nil && !sameID(gid, p.GroupID) {
			ok, err := m.groupAssignable(r, *gid)
			if err != nil {
				return err
			}
			if !ok {
				return errGroupNotFound
			}
		}
		p.GroupID = gid
	}
	if b.ComposerProxyURL != nil {
		u, err := m.normalizeProxyURL(*b.ComposerProxyURL)
		if err != nil {
			return err
		}
		p.ComposerProxyURL = u
	}
	if b.NpmProxyURL != nil {
		u, err := m.normalizeNpmProxyURL(*b.NpmProxyURL)
		if err != nil {
			return err
		}
		p.NpmProxyURL = u
	}
	if b.DockerProxyRegistry != nil {
		reg, err := m.normalizeDockerProxy(*b.DockerProxyRegistry, p)
		if err != nil {
			return err
		}
		p.DockerProxyRegistry = reg
	}
	if b.GoProxyURL != nil {
		u, err := m.normalizeGoProxyURL(*b.GoProxyURL)
		if err != nil {
			return err
		}
		p.GoProxyURL = u
	}
	return nil
}

// normalizeDockerProxy validates the pull-through registry of a project:
// "" turns it off; otherwise a host of imports.allowed_registries
// ("registry-1.docker.io" and "index.docker.io" mean Docker Hub).
func (m *Module) normalizeDockerProxy(raw string, p *store.Project) (string, error) {
	h := strings.ToLower(strings.TrimSpace(raw))
	h = strings.TrimSuffix(strings.TrimPrefix(h, "https://"), "/")
	if h == "" {
		return "", nil
	}
	if h == "registry-1.docker.io" || h == "index.docker.io" {
		h = upstream.DockerHub
	}
	if !store.ImagesAllowed(p) {
		return "", invalidInput("docker_proxy_registry: a package repository holds no images")
	}
	list := config.DefaultImportRegistries
	if m.d.Config != nil {
		list = m.d.Config.ImportRegistries()
	}
	if len(h) > 253 || strings.ContainsAny(h, "/@?# ") || !upstream.HostAllowed(list, h) {
		return "", invalidInput(fmt.Sprintf("docker_proxy_registry: %q is not allowed; allowed registries: %s (imports.allowed_registries)",
			h, strings.Join(list, ", ")))
	}
	return h, nil
}

// linkAudit records group / proxy changes between before and after.
func (m *Module) linkAudit(r *http.Request, before, after *store.Project) {
	gname := func(id *int64) string {
		if id == nil {
			return "none"
		}
		if g, err := m.d.Store.GetGroup(r.Context(), *id); err == nil {
			return g.Name
		}
		return fmt.Sprintf("#%d", *id)
	}
	if !sameID(before.GroupID, after.GroupID) {
		m.audit(r, &after.ID, "set_project_group", "project:"+after.Name, gname(before.GroupID)+" -> "+gname(after.GroupID))
	}
	if before.ComposerProxyURL != after.ComposerProxyURL {
		show := func(s string) string {
			if s == "" {
				return "disabled"
			}
			return s
		}
		m.audit(r, &after.ID, "set_composer_proxy", "project:"+after.Name, show(before.ComposerProxyURL)+" -> "+show(after.ComposerProxyURL))
	}
	if before.NpmProxyURL != after.NpmProxyURL {
		show := func(s string) string {
			if s == "" {
				return "disabled"
			}
			return s
		}
		m.audit(r, &after.ID, "set_npm_proxy", "project:"+after.Name, show(before.NpmProxyURL)+" -> "+show(after.NpmProxyURL))
	}
	if before.GoProxyURL != after.GoProxyURL {
		show := func(s string) string {
			if s == "" {
				return "disabled"
			}
			return s
		}
		m.audit(r, &after.ID, "set_go_proxy", "project:"+after.Name, show(before.GoProxyURL)+" -> "+show(after.GoProxyURL))
	}
	if before.DockerProxyRegistry != after.DockerProxyRegistry {
		show := func(s string) string {
			if s == "" {
				return "disabled"
			}
			return s
		}
		m.audit(r, &after.ID, "set_docker_proxy", "project:"+after.Name, show(before.DockerProxyRegistry)+" -> "+show(after.DockerProxyRegistry))
	}
}

// visibility names the project's access level: public, internal or private.
func visibility(p *store.Project) string {
	switch {
	case p.Public:
		return "public"
	case p.Internal:
		return "internal"
	}
	return "private"
}

func sameID(a, b *int64) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

// policyOnly reports whether the body changes only security policy fields
// (auto_scan, prevent_vulnerable, severity_threshold); name may repeat the
// project's own name.
func (b *projectBody) policyOnly() bool {
	return b.Description == nil && b.Public == nil && b.Internal == nil && b.Kind == nil &&
		b.QuotaBytes == nil && len(b.GroupID) == 0 && b.ComposerProxyURL == nil && b.NpmProxyURL == nil && b.DockerProxyRegistry == nil && b.GoProxyURL == nil
}

// apply copies set fields into p, validating them.
func (b *projectBody) apply(p *store.Project) error {
	if b.Description != nil {
		p.Description = *b.Description
	}
	if b.Public != nil {
		p.Public = *b.Public
	}
	if b.Internal != nil {
		p.Internal = *b.Internal
	}
	if p.Public {
		p.Internal = false // public already grants read+pull to everyone
	}
	if b.Kind != nil {
		k := strings.ToLower(strings.TrimSpace(*b.Kind))
		if !store.ValidKind(k) {
			return errors.New("kind must be service or packages")
		}
		p.Kind = k
	}
	if b.AutoScan != nil {
		p.AutoScan = *b.AutoScan
	}
	if b.PreventVulnerable != nil {
		p.PreventVulnerable = *b.PreventVulnerable
	}
	if b.SeverityThreshold != nil {
		s := strings.ToUpper(strings.TrimSpace(*b.SeverityThreshold))
		if !severities[s] {
			return errors.New("severity_threshold must be one of LOW, MEDIUM, HIGH, CRITICAL")
		}
		p.SeverityThreshold = s
	}
	if b.QuotaBytes != nil {
		if *b.QuotaBytes < -1 {
			return errors.New("quota_bytes must be > 0 (explicit quota), 0 (default quota) or -1 (unlimited)")
		}
		p.QuotaBytes = *b.QuotaBytes
	}
	return nil
}

// invalidInput is a client error (400) from request validation.
type invalidInput string

func (e invalidInput) Error() string { return string(e) }

// linkErr answers 400 for validation errors from applyLinks, 500 otherwise.
func (m *Module) linkErr(w http.ResponseWriter, r *http.Request, err error) {
	var ve invalidInput
	if errors.As(err, &ve) {
		badRequest(w, err.Error())
		return
	}
	m.internal(w, r, err)
}

func validProjectName(n string) bool { return len(n) >= 2 && len(n) <= 63 && nameRe.MatchString(n) }

func (m *Module) createProject(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	if p.Kind != auth.KindUser || !m.mayCreateProjects(p) {
		deny(w, r)
		return
	}
	var body projectBody
	if !decode(w, r, &body) {
		return
	}
	if !validProjectName(body.Name) {
		badRequest(w, "invalid project name: 2-63 chars, lowercase letters, digits and . _ - separators")
		return
	}
	proj := &store.Project{Name: body.Name, SeverityThreshold: "HIGH", Kind: store.KindService}
	if err := body.apply(proj); err != nil {
		badRequest(w, err.Error())
		return
	}
	if err := m.applyLinks(r, &body, proj); err != nil {
		m.linkErr(w, r, err)
		return
	}
	if err := m.d.Store.CreateProject(r.Context(), proj); err != nil {
		m.storeErr(w, r, err, "project")
		return
	}
	if err := m.d.Store.SetMember(r.Context(), proj.ID, p.User.ID, store.RoleProjectAdmin); err != nil {
		m.internal(w, r, err)
		return
	}
	m.d.Auth.InvalidateCache()
	m.audit(r, &proj.ID, "create_project", "project:"+proj.Name, "")
	m.linkAudit(r, &store.Project{}, proj)
	v, err := m.projectView(r, proj, store.RoleProjectAdmin)
	if err != nil {
		m.internal(w, r, err)
		return
	}
	app.WriteJSON(w, http.StatusCreated, v)
}

// mayCreateProjects applies the system role and
// projects.creation_restriction (users only): administrators and roles that
// manage all projects (DevOps, DevSecOps) always may; roles with
// create_projects (Developer) unless creation is restricted to admins;
// others (Viewer, InfoSec) never.
func (m *Module) mayCreateProjects(p *auth.Principal) bool {
	if p.IsAdmin || p.Has(auth.CapManageProjects) {
		return true
	}
	if !p.Has(auth.CapCreateProjects) {
		return false
	}
	return m.d.Config == nil || m.d.Config.Projects.CreationRestriction != config.CreationAdminOnly
}

func (m *Module) callerRole(r *http.Request, proj *store.Project) store.Role {
	p := principal(r)
	if p.Kind != auth.KindUser {
		return ""
	}
	// Own membership, else the best role of the caller's groups.
	grants, _ := m.d.Store.ProjectGrants(r.Context(), proj.ID, p.User.ID)
	var own store.Role
	roles := make([]store.Role, 0, len(grants))
	for _, g := range grants {
		if g.GroupID == 0 {
			own = g.Role
		}
		roles = append(roles, g.Role)
	}
	return store.BestProjectRole(own, roles)
}

func (m *Module) getProject(w http.ResponseWriter, r *http.Request) {
	proj := m.loadProject(w, r, "")
	if proj == nil {
		return
	}
	v, err := m.projectView(r, proj, m.callerRole(r, proj))
	if err != nil {
		m.internal(w, r, err)
		return
	}
	v.Actions = m.allowedActions(r, proj)
	app.WriteJSON(w, http.StatusOK, v)
}

// allowedActions lists the project actions the caller may perform.
func (m *Module) allowedActions(r *http.Request, proj *store.Project) []auth.Action {
	out := []auth.Action{}
	for _, a := range auth.ProjectActions {
		if m.d.Auth.Can(r.Context(), principal(r), proj, a) {
			out = append(out, a)
		}
	}
	return out
}

func (m *Module) updateProject(w http.ResponseWriter, r *http.Request) {
	proj := m.loadProject(w, r, "")
	if proj == nil {
		return
	}
	var body projectBody
	if !decode(w, r, &body) {
		return
	}
	// Full settings need the settings right (included in manage); the
	// security policy alone (InfoSec, DevSecOps) needs only ActionPolicy.
	if !m.d.Auth.Can(r.Context(), principal(r), proj, auth.ActionSettings) &&
		(!body.policyOnly() || !m.d.Auth.Can(r.Context(), principal(r), proj, auth.ActionPolicy)) {
		deny(w, r)
		return
	}
	if body.Name != "" && body.Name != proj.Name {
		badRequest(w, "project cannot be renamed")
		return
	}
	before := *proj
	if err := body.apply(proj); err != nil {
		badRequest(w, err.Error())
		return
	}
	if err := m.applyLinks(r, &body, proj); err != nil {
		m.linkErr(w, r, err)
		return
	}
	if proj.Kind == store.KindPackages && before.Kind != store.KindPackages {
		// A package repository refuses images; existing ones must go first.
		// The switch is one conditional UPDATE (no docker artifacts) made
		// under the project's quota lock, which the registry also holds
		// while it re-checks the kind and writes a manifest / links a blob,
		// so a push in flight cannot land after the switch (R8-2).
		unlock := m.d.Store.Quota().Lock(proj.ID)
		err := m.d.Store.SetProjectKind(r.Context(), proj.ID, store.KindPackages)
		if err == nil {
			if err = m.d.Store.UpdateProject(r.Context(), proj); err != nil && before.Kind != "" {
				_ = m.d.Store.SetProjectKind(r.Context(), proj.ID, before.Kind)
			}
		}
		unlock()
		if errors.Is(err, store.ErrHasImages) {
			app.WriteError(w, http.StatusConflict, "project holds docker images; delete them before changing kind to packages")
			return
		}
		if err != nil {
			m.storeErr(w, r, err, "project")
			return
		}
	} else if err := m.d.Store.UpdateProject(r.Context(), proj); err != nil {
		m.storeErr(w, r, err, "project")
		return
	}
	m.d.Auth.InvalidateCache()
	if before.ComposerProxyURL != "" && before.ComposerProxyURL != proj.ComposerProxyURL {
		// Proxy turned off or pointed elsewhere: the cached upstream metadata is stale.
		m.purgeProxyCache(r, proj.Name)
	}
	if before.NpmProxyURL != "" && before.NpmProxyURL != proj.NpmProxyURL {
		m.purgeNpmProxyCache(r, proj.Name)
	}
	if before.GoProxyURL != "" && before.GoProxyURL != proj.GoProxyURL {
		m.purgeGoProxyCache(r, proj.Name)
	}
	m.audit(r, &proj.ID, "update_project", "project:"+proj.Name, "")
	m.linkAudit(r, &before, proj)
	if before.Kind != proj.Kind {
		m.audit(r, &proj.ID, "set_project_kind", "project:"+proj.Name, before.Kind+" -> "+proj.Kind)
	}
	if before.Public != proj.Public || before.Internal != proj.Internal {
		m.audit(r, &proj.ID, "set_project_visibility", "project:"+proj.Name, visibility(&before)+" -> "+visibility(proj))
	}
	v, err := m.projectView(r, proj, m.callerRole(r, proj))
	if err != nil {
		m.internal(w, r, err)
		return
	}
	app.WriteJSON(w, http.StatusOK, v)
}

func (m *Module) deleteProject(w http.ResponseWriter, r *http.Request) {
	proj := m.loadProject(w, r, auth.ActionManage)
	if proj == nil {
		return
	}
	arts, err := m.d.Store.ListArtifacts(r.Context(), store.ArtifactFilter{ProjectID: proj.ID})
	if err != nil {
		m.internal(w, r, err)
		return
	}
	for _, a := range arts {
		if err := m.deleteArtifactBlobs(r, a); err != nil {
			m.internal(w, r, err)
			return
		}
	}
	if err := m.d.Store.DeleteProject(r.Context(), proj.ID); err != nil {
		m.storeErr(w, r, err, "project")
		return
	}
	m.d.Auth.InvalidateCache()
	// Composer proxy metadata cache (proxy/composer/<project>/) is not tied
	// to artifacts; drop it so a later project with the same name starts clean.
	m.purgeProxyCache(r, proj.Name)
	m.purgeNpmProxyCache(r, proj.Name)
	m.purgeGoProxyCache(r, proj.Name)
	m.audit(r, &proj.ID, "delete_project", "project:"+proj.Name, "")
	w.WriteHeader(http.StatusNoContent)
}

// purgeProxyCache drops the persisted Composer proxy metadata of a project.
// Failures are logged only: the cache is an optimisation, not data.
func (m *Module) purgeProxyCache(r *http.Request, project string) {
	if m.d.Blobs == nil {
		return
	}
	if err := composer.PurgeProjectCache(r.Context(), m.d, project); err != nil && m.d.Log != nil {
		m.d.Log.Warn("api: purge composer proxy cache", "project", project, "err", err)
	}
}

// ---------- members ----------

// countProjectAdmins counts the project admins of a project: users with the
// own role and user groups with the role that have at least one member.
func (m *Module) countProjectAdmins(r *http.Request, projectID int64) (int, error) {
	var n int
	err := m.d.Store.DB.QueryRowContext(r.Context(),
		`SELECT (SELECT COUNT(*) FROM project_members WHERE project_id=? AND role=?) +
			(SELECT COUNT(*) FROM project_group_members pg WHERE pg.project_id=? AND pg.role=? AND EXISTS (SELECT 1 FROM user_group_members gm WHERE gm.group_id=pg.group_id))`,
		projectID, store.RoleProjectAdmin, projectID, store.RoleProjectAdmin).Scan(&n)
	return n, err
}

// validProjectRole answers 400 unless role is a built-in or an existing
// custom project role the caller may hand out (its actions within the
// caller's own rights in the project).
func (m *Module) validProjectRole(w http.ResponseWriter, r *http.Request, proj *store.Project, role store.Role) bool {
	if !role.Valid() {
		badRequest(w, "invalid role (project_admin, maintainer, developer, guest, limited_guest or a custom project role custom:<name>)")
		return false
	}
	defs, err := m.d.Auth.Defs(r.Context(), string(role))
	if err != nil {
		m.internal(w, r, err)
		return false
	}
	if !defs.ProjectRoleExists(role) {
		badRequest(w, "unknown project role "+string(role))
		return false
	}
	p := principal(r)
	for _, a := range defs.ActionsOf(role) {
		if !m.d.Auth.Can(r.Context(), p, proj, a) {
			app.WriteError(w, http.StatusForbidden, "you cannot grant the role "+string(role)+": it includes "+string(a)+", which you do not hold in this project")
			return false
		}
	}
	return true
}

func (m *Module) listMembers(w http.ResponseWriter, r *http.Request) {
	proj := m.loadProject(w, r, auth.ActionRead)
	if proj == nil {
		return
	}
	ms, err := m.d.Store.ListMembers(r.Context(), proj.ID)
	if err != nil {
		m.internal(w, r, err)
		return
	}
	if ms == nil {
		ms = []*store.Member{}
	}
	app.WriteJSON(w, http.StatusOK, ms)
}

func (m *Module) addMember(w http.ResponseWriter, r *http.Request) {
	proj := m.loadProject(w, r, auth.ActionMembers)
	if proj == nil {
		return
	}
	var body struct {
		Username string     `json:"username"`
		UserID   int64      `json:"user_id"`
		Role     store.Role `json:"role"`
	}
	if !decode(w, r, &body) {
		return
	}
	if !m.validProjectRole(w, r, proj, body.Role) {
		return
	}
	var u *store.User
	var err error
	switch {
	case body.UserID != 0:
		u, err = m.d.Store.GetUser(r.Context(), body.UserID)
	case body.Username != "":
		u, err = m.d.Store.GetUserByName(r.Context(), body.Username)
	default:
		badRequest(w, "username or user_id is required")
		return
	}
	if err != nil {
		m.storeErr(w, r, err, "user")
		return
	}
	if _, err := m.d.Store.MemberRole(r.Context(), proj.ID, u.ID); err == nil {
		app.WriteError(w, http.StatusConflict, "user is already a member")
		return
	}
	if err := m.d.Store.SetMember(r.Context(), proj.ID, u.ID, body.Role); err != nil {
		m.internal(w, r, err)
		return
	}
	m.d.Auth.InvalidateCache()
	m.audit(r, &proj.ID, "add_member", "project:"+proj.Name+"/member:"+u.Username, string(body.Role))
	app.WriteJSON(w, http.StatusCreated, store.Member{ProjectID: proj.ID, UserID: u.ID, Username: u.Username, Role: body.Role})
}

func (m *Module) memberTarget(w http.ResponseWriter, r *http.Request) (*store.Project, *store.User, store.Role, bool) {
	proj := m.loadProject(w, r, auth.ActionMembers)
	if proj == nil {
		return nil, nil, "", false
	}
	uid, ok := pathID(w, r, "user_id")
	if !ok {
		return nil, nil, "", false
	}
	role, err := m.d.Store.MemberRole(r.Context(), proj.ID, uid)
	if err != nil {
		m.storeErr(w, r, err, "member")
		return nil, nil, "", false
	}
	u, err := m.d.Store.GetUser(r.Context(), uid)
	if err != nil {
		m.storeErr(w, r, err, "user")
		return nil, nil, "", false
	}
	return proj, u, role, true
}

func (m *Module) lastAdminGuard(w http.ResponseWriter, r *http.Request, proj *store.Project, current store.Role) bool {
	if current != store.RoleProjectAdmin {
		return true
	}
	n, err := m.countProjectAdmins(r, proj.ID)
	if err != nil {
		m.internal(w, r, err)
		return false
	}
	if n <= 1 {
		app.WriteError(w, http.StatusConflict, "cannot remove the last project admin")
		return false
	}
	return true
}

func (m *Module) updateMember(w http.ResponseWriter, r *http.Request) {
	proj, u, current, ok := m.memberTarget(w, r)
	if !ok {
		return
	}
	var body struct {
		Role store.Role `json:"role"`
	}
	if !decode(w, r, &body) {
		return
	}
	if !m.validProjectRole(w, r, proj, body.Role) {
		return
	}
	if body.Role != store.RoleProjectAdmin && !m.lastAdminGuard(w, r, proj, current) {
		return
	}
	if err := m.d.Store.SetMember(r.Context(), proj.ID, u.ID, body.Role); err != nil {
		m.internal(w, r, err)
		return
	}
	m.d.Auth.InvalidateCache()
	m.audit(r, &proj.ID, "update_member", "project:"+proj.Name+"/member:"+u.Username, string(current)+" -> "+string(body.Role))
	app.WriteJSON(w, http.StatusOK, store.Member{ProjectID: proj.ID, UserID: u.ID, Username: u.Username, Role: body.Role})
}

func (m *Module) removeMember(w http.ResponseWriter, r *http.Request) {
	proj, u, current, ok := m.memberTarget(w, r)
	if !ok {
		return
	}
	if !m.lastAdminGuard(w, r, proj, current) {
		return
	}
	if err := m.d.Store.RemoveMember(r.Context(), proj.ID, u.ID); err != nil {
		m.storeErr(w, r, err, "member")
		return
	}
	m.d.Auth.InvalidateCache()
	m.audit(r, &proj.ID, "remove_member", "project:"+proj.Name+"/member:"+u.Username, string(current))
	w.WriteHeader(http.StatusNoContent)
}
