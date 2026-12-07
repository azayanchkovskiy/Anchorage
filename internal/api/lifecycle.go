package api

import (
	"encoding/json"
	"fmt"
	"net/http"

	"anchorage/internal/app"
	"anchorage/internal/auth"
	"anchorage/internal/lifecycle"
	"anchorage/internal/store"
)

// Image lifecycle (retention) of docker repositories:
//
//	GET  /api/v1/projects/{name}/lifecycle          (settings)
//	PUT  /api/v1/projects/{name}/lifecycle          (settings) partial update
//	POST /api/v1/projects/{name}/lifecycle/preview  (settings) what would be deleted now
//	POST /api/v1/admin/lifecycle/run                (admin)  {dry_run} for all projects

func (m *Module) getLifecycle(w http.ResponseWriter, r *http.Request) {
	proj := m.loadProject(w, r, auth.ActionSettings)
	if proj == nil {
		return
	}
	set, err := m.d.Store.OpsSettings(r.Context())
	if err != nil {
		m.internal(w, r, err)
		return
	}
	pl, err := m.d.Store.ProjectLifecycle(r.Context(), proj.ID, set.LifecycleDefault)
	if err != nil {
		m.internal(w, r, err)
		return
	}
	app.WriteJSON(w, http.StatusOK, newLifecycleView(pl, set.LifecycleDefault))
}

type lifecycleInput struct {
	Mode        *string   `json:"mode"`
	KeepDays    *int      `json:"keep_days"`
	KeepMin     *int      `json:"keep_min"`
	ExcludeTags *[]string `json:"exclude_tags"`
	IncludeTags *[]string `json:"include_tags"`
	// Read-only fields of the GET response are accepted and ignored, so a
	// client can send back what it received.
	Effective json.RawMessage `json:"effective"`
	Global    json.RawMessage `json:"global"`
}

func (in *lifecycleInput) apply(pl *store.ProjectLifecycle) {
	if in.Mode != nil {
		pl.Mode = *in.Mode
	}
	if in.KeepDays != nil {
		pl.KeepDays = *in.KeepDays
	}
	if in.KeepMin != nil {
		pl.KeepMin = *in.KeepMin
	}
	if in.ExcludeTags != nil {
		pl.ExcludeTags = *in.ExcludeTags
	}
	if in.IncludeTags != nil {
		pl.IncludeTags = *in.IncludeTags
	}
}

func (m *Module) putLifecycle(w http.ResponseWriter, r *http.Request) {
	proj := m.loadProject(w, r, auth.ActionSettings)
	if proj == nil {
		return
	}
	body, ok := readBody(w, r, false)
	if !ok {
		return
	}
	var in lifecycleInput
	if err := strictUnmarshal(body, &in); err != nil {
		badRequest(w, "invalid JSON: "+err.Error())
		return
	}
	set, err := m.d.Store.OpsSettings(r.Context())
	if err != nil {
		m.internal(w, r, err)
		return
	}
	pl, err := m.d.Store.ProjectLifecycle(r.Context(), proj.ID, set.LifecycleDefault)
	if err != nil {
		m.internal(w, r, err)
		return
	}
	in.apply(pl)
	if err := m.d.Store.SetProjectLifecycle(r.Context(), pl); err != nil {
		badRequest(w, err.Error())
		return
	}
	m.audit(r, &proj.ID, "update_lifecycle", "project:"+proj.Name,
		fmt.Sprintf("mode=%s keep_days=%d keep_min=%d exclude_tags=%v include_tags=%v", pl.Mode, pl.KeepDays, pl.KeepMin, pl.ExcludeTags, pl.IncludeTags))
	app.WriteJSON(w, http.StatusOK, newLifecycleView(pl, set.LifecycleDefault))
}

// previewLifecycle computes the deletion list of the effective policy, or
// of the policy values given in the body (unsaved form values: keep_days,
// keep_min, exclude_tags; mode is accepted and resolved as on save).
func (m *Module) previewLifecycle(w http.ResponseWriter, r *http.Request) {
	proj := m.loadProject(w, r, auth.ActionSettings)
	if proj == nil {
		return
	}
	body, ok := readBody(w, r, true)
	if !ok {
		return
	}
	set, err := m.d.Store.OpsSettings(r.Context())
	if err != nil {
		m.internal(w, r, err)
		return
	}
	pl, err := m.d.Store.ProjectLifecycle(r.Context(), proj.ID, set.LifecycleDefault)
	if err != nil {
		m.internal(w, r, err)
		return
	}
	if body != nil {
		var in lifecycleInput
		if err := strictUnmarshal(body, &in); err != nil {
			badRequest(w, "invalid JSON: "+err.Error())
			return
		}
		in.apply(pl)
		if !store.ValidLifecycleMode(pl.Mode) {
			badRequest(w, "mode: допустимо inherit, custom или disabled")
			return
		}
		p := pl.Policy()
		if err := p.Validate(); err != nil {
			badRequest(w, err.Error())
			return
		}
		pl.ExcludeTags, pl.IncludeTags = p.ExcludeTags, p.IncludeTags
	}
	pol := pl.Effective(set.LifecycleDefault)
	plan, err := lifecycle.Preview(r.Context(), m.d.Store, proj.ID, pol)
	if err != nil {
		m.internal(w, r, err)
		return
	}
	if pol.ExcludeTags == nil {
		pol.ExcludeTags = []string{}
	}
	if pol.IncludeTags == nil {
		pol.IncludeTags = []string{}
	}
	app.WriteJSON(w, http.StatusOK, map[string]any{
		"enabled": pol.Enabled, "policy": pol,
		"delete": plan.Delete, "keep": plan.Keep, "freed_bytes": plan.FreedBytes,
	})
}

func (m *Module) runLifecycle(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	body, ok := readBody(w, r, true)
	if !ok {
		return
	}
	var in struct {
		DryRun bool `json:"dry_run"`
	}
	if body != nil {
		if err := strictUnmarshal(body, &in); err != nil {
			badRequest(w, "invalid JSON: "+err.Error())
			return
		}
	}
	res, err := lifecycle.RunAll(r.Context(), m.d, in.DryRun, principal(r).Name)
	if err != nil {
		m.internal(w, r, err)
		return
	}
	deleted, freed := 0, int64(0)
	for _, p := range res {
		deleted += p.Deleted
		freed += p.FreedBytes
	}
	if !in.DryRun {
		m.audit(r, nil, "lifecycle_manual_run", "system:lifecycle", fmt.Sprintf("проектов: %d, удалено манифестов: %d", len(res), deleted))
	}
	app.WriteJSON(w, http.StatusOK, map[string]any{"dry_run": in.DryRun, "projects": res, "deleted": deleted, "freed_bytes": freed})
}
