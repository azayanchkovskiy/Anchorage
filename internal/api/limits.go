package api

import (
	"encoding/json"
	"fmt"
	"net/http"

	"anchorage/internal/app"
	"anchorage/internal/auth"
	"anchorage/internal/store"
)

// Request limits, Docker upload session caps and the default project quota
// set in the web UI (internal/limits): they override the server
// configuration at run time, a project's own limits override the global
// ones for that project. In every value 0 means "inherit" (the
// configuration, or the global value for a project) and -1 "no limit".
//
//	GET /api/v1/admin/limits             admin: settings, base (configuration), effective, throttled
//	PUT /api/v1/admin/limits             admin: partial update of the settings
//	GET /api/v1/projects/{name}/limits   project settings readers: own, effective, global
//	PUT /api/v1/projects/{name}/limits   manage_projects (administrators, DevOps): partial update

type limitsView struct {
	Settings  store.LimitsSettings `json:"settings"`
	Base      store.LimitsSettings `json:"base"`
	Effective store.LimitsSettings `json:"effective"`
	Throttled map[string]uint64    `json:"throttled"`
}

func (m *Module) limitsAvailable(w http.ResponseWriter) bool {
	if m.d.Limits == nil {
		app.WriteError(w, http.StatusServiceUnavailable, "limits are not available")
		return false
	}
	return true
}

func (m *Module) limitsView() limitsView {
	th := m.d.Limits.Throttled()
	if th == nil {
		th = map[string]uint64{}
	}
	return limitsView{Settings: m.d.Limits.Settings(), Base: m.d.Limits.Base(), Effective: m.d.Limits.Effective(), Throttled: th}
}

func (m *Module) getLimits(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) || !m.limitsAvailable(w) {
		return
	}
	if err := m.d.Limits.Reload(r.Context()); err != nil {
		m.internal(w, r, err)
		return
	}
	app.WriteJSON(w, http.StatusOK, m.limitsView())
}

// limitsInput accepts the settings object itself or a whole GET response
// (only its "settings" are used).
type limitsInput struct {
	store.LimitsSettings
	Settings  json.RawMessage `json:"settings"`
	Base      json.RawMessage `json:"base"`
	Effective json.RawMessage `json:"effective"`
	Throttled json.RawMessage `json:"throttled"`
}

func (m *Module) putLimits(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) || !m.limitsAvailable(w) {
		return
	}
	body, ok := readBody(w, r, false)
	if !ok {
		return
	}
	set, err := m.d.Store.LimitsSettings(r.Context())
	if err != nil {
		m.internal(w, r, err)
		return
	}
	// Partial merge: only the fields present in the body change.
	in := limitsInput{LimitsSettings: set}
	if err := strictUnmarshal(body, &in); err != nil {
		badRequest(w, "invalid JSON: "+err.Error())
		return
	}
	set = in.LimitsSettings
	if len(in.Settings) > 0 {
		if err := strictUnmarshal(in.Settings, &set); err != nil {
			badRequest(w, "invalid JSON: settings: "+err.Error())
			return
		}
	}
	if err := m.d.Store.SaveLimitsSettings(r.Context(), set); err != nil {
		badRequest(w, err.Error())
		return
	}
	if err := m.d.Limits.Reload(r.Context()); err != nil {
		m.internal(w, r, err)
		return
	}
	detail, _ := json.Marshal(m.d.Limits.Settings())
	m.audit(r, nil, "update_limits", "system:limits", string(detail))
	app.WriteJSON(w, http.StatusOK, m.limitsView())
}

type projectLimitsView struct {
	store.ProjectLimits
	Effective store.ProjectLimits `json:"effective"`
	// Global: the global values for comparison (registry budget per
	// principal before the robot / user factors).
	Global struct {
		RegistryRPS                float64 `json:"registry_rps"`
		RegistryBurst              int     `json:"registry_burst"`
		RobotFactor                float64 `json:"robot_factor"`
		UserFactor                 float64 `json:"user_factor"`
		UploadSessionsPerPrincipal int     `json:"upload_sessions_per_principal"`
		UploadSessionsPerProject   int     `json:"upload_sessions_per_project"`
	} `json:"global"`
	// CanEdit: the caller may change the project's limits.
	CanEdit bool `json:"can_edit"`
}

func (m *Module) projectLimitsView(r *http.Request, pl *store.ProjectLimits) projectLimitsView {
	v := projectLimitsView{ProjectLimits: *pl, Effective: m.d.Limits.ProjectEffective(pl), CanEdit: canEditLimits(principal(r))}
	g := m.d.Limits.Effective()
	v.Global.RegistryRPS, v.Global.RegistryBurst = g.RegistryRPS, g.RegistryBurst
	v.Global.RobotFactor, v.Global.UserFactor = g.RobotFactor, g.UserFactor
	v.Global.UploadSessionsPerPrincipal, v.Global.UploadSessionsPerProject = g.UploadSessionsPerPrincipal, g.UploadSessionsPerProject
	return v
}

// canEditLimits: project limits may weaken the server's protection, so only
// operators change them, not project administrators.
func canEditLimits(p *auth.Principal) bool { return p.IsAdmin || p.Has(auth.CapManageProjects) }

func (m *Module) getProjectLimits(w http.ResponseWriter, r *http.Request) {
	proj := m.loadProject(w, r, auth.ActionSettings)
	if proj == nil || !m.limitsAvailable(w) {
		return
	}
	pl, err := m.d.Store.ProjectLimits(r.Context(), proj.ID)
	if err != nil {
		m.internal(w, r, err)
		return
	}
	app.WriteJSON(w, http.StatusOK, m.projectLimitsView(r, pl))
}

type projectLimitsInput struct {
	RegistryRPS                *float64 `json:"registry_rps"`
	RegistryBurst              *int     `json:"registry_burst"`
	UploadSessionsPerPrincipal *int     `json:"upload_sessions_per_principal"`
	UploadSessionsPerProject   *int     `json:"upload_sessions_per_project"`
	// Read-only fields of the GET response are accepted and ignored.
	Effective json.RawMessage `json:"effective"`
	Global    json.RawMessage `json:"global"`
	CanEdit   json.RawMessage `json:"can_edit"`
}

func (m *Module) putProjectLimits(w http.ResponseWriter, r *http.Request) {
	if !requireCap(w, r, auth.CapManageProjects) {
		return
	}
	proj := m.loadProject(w, r, auth.ActionRead)
	if proj == nil || !m.limitsAvailable(w) {
		return
	}
	body, ok := readBody(w, r, false)
	if !ok {
		return
	}
	var in projectLimitsInput
	if err := strictUnmarshal(body, &in); err != nil {
		badRequest(w, "invalid JSON: "+err.Error())
		return
	}
	pl, err := m.d.Store.ProjectLimits(r.Context(), proj.ID)
	if err != nil {
		m.internal(w, r, err)
		return
	}
	if in.RegistryRPS != nil {
		pl.RegistryRPS = *in.RegistryRPS
	}
	if in.RegistryBurst != nil {
		pl.RegistryBurst = *in.RegistryBurst
	}
	if in.UploadSessionsPerPrincipal != nil {
		pl.UploadSessionsPerPrincipal = *in.UploadSessionsPerPrincipal
	}
	if in.UploadSessionsPerProject != nil {
		pl.UploadSessionsPerProject = *in.UploadSessionsPerProject
	}
	if err := m.d.Store.SetProjectLimits(r.Context(), pl); err != nil {
		badRequest(w, err.Error())
		return
	}
	if err := m.d.Limits.Reload(r.Context()); err != nil {
		m.internal(w, r, err)
		return
	}
	m.audit(r, &proj.ID, "update_limits", "project:"+proj.Name,
		fmt.Sprintf("registry_rps=%g registry_burst=%d upload_sessions_per_principal=%d upload_sessions_per_project=%d",
			pl.RegistryRPS, pl.RegistryBurst, pl.UploadSessionsPerPrincipal, pl.UploadSessionsPerProject))
	app.WriteJSON(w, http.StatusOK, m.projectLimitsView(r, pl))
}
