package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"anchorage/internal/app"
	"anchorage/internal/store"
)

// Global operational settings (admin): retention of the audit log, scan
// reports and notification log, the default image lifecycle policy, the
// lifecycle schedule, the default UI language (ui_language: "ru" / "en") and
// the robot name template (robot_name_prefix, robot_name_separator; applies
// to new robots, existing ones keep their names until
// POST /api/v1/admin/robots/rename).
//
//	GET /api/v1/admin/settings
//	PUT /api/v1/admin/settings   partial update (only the given keys change;
//	                             lifecycle_default is merged field by field)

// readBody reads a JSON request body (at most maxBody). An empty body
// yields nil without error when optional is set.
func readBody(w http.ResponseWriter, r *http.Request, optional bool) ([]byte, bool) {
	if r.ContentLength == 0 && optional {
		return nil, true
	}
	if !isJSON(r) {
		app.WriteError(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
		return nil, false
	}
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		badRequest(w, "request body too large")
		return nil, false
	}
	if len(bytes.TrimSpace(b)) == 0 {
		if optional {
			return nil, true
		}
		badRequest(w, "request body is required")
		return nil, false
	}
	return b, true
}

// strictUnmarshal decodes b into v refusing unknown fields and trailing data.
func strictUnmarshal(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("unexpected data after the JSON value")
	}
	return nil
}

func (m *Module) getSettings(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	set, err := m.d.Store.OpsSettings(r.Context())
	if err != nil {
		m.internal(w, r, err)
		return
	}
	app.WriteJSON(w, http.StatusOK, set)
}

func (m *Module) putSettings(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	body, ok := readBody(w, r, false)
	if !ok {
		return
	}
	set, err := m.d.Store.OpsSettings(r.Context())
	if err != nil {
		m.internal(w, r, err)
		return
	}
	cur := set
	// Partial merge: decoding into the current values changes only the
	// fields present in the body (also inside lifecycle_default).
	if err := strictUnmarshal(body, &set); err != nil {
		badRequest(w, "invalid JSON: "+err.Error())
		return
	}
	if err := set.Validate(); err != nil {
		badRequest(w, err.Error())
		return
	}
	if set.RobotNamePrefix != cur.RobotNamePrefix && !store.HasRobotPrefix(set.RobotNamePrefix, store.LegacyRobotPrefix) {
		// Names with the robot prefix become robot logins only: existing
		// users must not lose their account to the new namespace.
		users, err := m.d.Store.UsernamesWithPrefix(r.Context(), set.RobotNamePrefix, 5)
		if err != nil {
			m.internal(w, r, err)
			return
		}
		if len(users) > 0 {
			app.WriteError(w, http.StatusConflict, "robot_name_prefix: префикс «"+set.RobotNamePrefix+
				"» совпадает с началом имён пользователей ("+strings.Join(users, ", ")+") — выберите другой")
			return
		}
	}
	if err := m.d.Store.SaveOpsSettings(r.Context(), set); err != nil {
		m.internal(w, r, err)
		return
	}
	set, err = m.d.Store.OpsSettings(r.Context())
	if err != nil {
		m.internal(w, r, err)
		return
	}
	detail, _ := json.Marshal(set)
	m.audit(r, nil, "update_settings", "system:settings", string(detail))
	app.WriteJSON(w, http.StatusOK, set)
}

// lifecycleView is the project lifecycle setting as returned by the API.
type lifecycleView struct {
	Mode        string                `json:"mode"`
	KeepDays    int                   `json:"keep_days"`
	KeepMin     int                   `json:"keep_min"`
	ExcludeTags []string              `json:"exclude_tags"`
	IncludeTags []string              `json:"include_tags"`
	Effective   store.LifecyclePolicy `json:"effective"`
	Global      store.LifecyclePolicy `json:"global"`
}

func newLifecycleView(pl *store.ProjectLifecycle, global store.LifecyclePolicy) lifecycleView {
	orEmpty := func(s []string) []string {
		if s == nil {
			return []string{}
		}
		return s
	}
	global.ExcludeTags = orEmpty(global.ExcludeTags)
	global.IncludeTags = orEmpty(global.IncludeTags)
	return lifecycleView{Mode: pl.Mode, KeepDays: pl.KeepDays, KeepMin: pl.KeepMin,
		ExcludeTags: orEmpty(pl.ExcludeTags), IncludeTags: orEmpty(pl.IncludeTags),
		Effective: pl.Effective(global), Global: global}
}
