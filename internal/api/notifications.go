package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"time"

	"anchorage/internal/app"
	"anchorage/internal/auth"
	"anchorage/internal/notify"
	"anchorage/internal/store"
)

// Notification channels (Telegram, Slack, Bitrix24, webhook):
//
//	admin (global channels):   /api/v1/admin/notifications/channels[/{id}[/test]], /api/v1/admin/notifications/log
//	project (manage):          /api/v1/projects/{name}/notifications/channels[/{id}[/test]],
//	                           /api/v1/projects/{name}/notifications ({inherit_global}),
//	                           /api/v1/projects/{name}/notifications/log
//
// Secret config fields are returned as {"set": true|false} and kept on
// update when omitted (or sent back as that placeholder).

// maxChannelsPerScope bounds the channels of one project (or global ones).
const maxChannelsPerScope = 50

type channelView struct {
	ID        int64          `json:"id"`
	Project   *string        `json:"project"`
	Type      string         `json:"type"`
	Name      string         `json:"name"`
	Enabled   bool           `json:"enabled"`
	MinScore  float64        `json:"min_score"`
	Events    []string       `json:"events"`
	Config    map[string]any `json:"config"`
	CreatedAt time.Time      `json:"created_at"`
	UpdatedAt time.Time      `json:"updated_at"`
}

func newChannelView(c *store.NotifyChannel, project *store.Project) channelView {
	v := channelView{ID: c.ID, Type: c.Type, Name: c.Name, Enabled: c.Enabled, MinScore: c.MinScore, Events: c.Events,
		Config: notify.Public(c.Type, c.Config), CreatedAt: c.CreatedAt, UpdatedAt: c.UpdatedAt}
	if project != nil {
		n := project.Name
		v.Project = &n
	}
	if v.Events == nil {
		v.Events = []string{}
	}
	return v
}

type channelInput struct {
	Type     *string                    `json:"type"`
	Name     *string                    `json:"name"`
	Enabled  *bool                      `json:"enabled"`
	MinScore *float64                   `json:"min_score"`
	Events   *[]string                  `json:"events"`
	Config   map[string]json.RawMessage `json:"config"`
	// Read-only fields of the response are accepted and ignored.
	ID        json.RawMessage `json:"id"`
	Project   json.RawMessage `json:"project"`
	CreatedAt json.RawMessage `json:"created_at"`
	UpdatedAt json.RawMessage `json:"updated_at"`
}

// channelScope is the project of the request (nil: global channels).
func (m *Module) channelScope(w http.ResponseWriter, r *http.Request, global bool) (*store.Project, bool) {
	if global {
		return nil, requireAdmin(w, r)
	}
	proj := m.loadProject(w, r, auth.ActionSettings)
	return proj, proj != nil
}

func scopeID(p *store.Project) *int64 {
	if p == nil {
		return nil
	}
	return &p.ID
}

func channelResource(c *store.NotifyChannel) string {
	return fmt.Sprintf("notification_channel:%d:%s", c.ID, c.Name)
}

func (m *Module) listChannels(global bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		proj, ok := m.channelScope(w, r, global)
		if !ok {
			return
		}
		chans, err := m.d.Store.ListNotifyChannels(r.Context(), scopeID(proj))
		if err != nil {
			m.internal(w, r, err)
			return
		}
		out := []channelView{}
		for _, c := range chans {
			out = append(out, newChannelView(c, proj))
		}
		app.WriteJSON(w, http.StatusOK, out)
	}
}

// applyChannelInput validates in and applies it to c (cfg: decrypted
// current config). It returns the sealed config to store.
func (m *Module) applyChannelInput(c *store.NotifyChannel, cfg notify.Config, in *channelInput, create bool) error {
	if create {
		if in.Type == nil || !notify.ValidType(*in.Type) {
			return fmt.Errorf("type: допустимо telegram, webhook, slack или bitrix24")
		}
		c.Type = *in.Type
		c.Enabled, c.MinScore, c.Events = true, 7.0, []string{notify.EventScanVulnerable}
	} else if in.Type != nil && *in.Type != c.Type {
		return fmt.Errorf("type: тип канала изменить нельзя, создайте новый канал")
	}
	if in.Name != nil || create {
		name := ""
		if in.Name != nil {
			name = *in.Name
		}
		n, err := notify.ValidateName(name)
		if err != nil {
			return err
		}
		c.Name = n
	}
	if in.Enabled != nil {
		c.Enabled = *in.Enabled
	}
	if in.MinScore != nil {
		v, err := notify.ValidateMinScore(*in.MinScore)
		if err != nil {
			return err
		}
		c.MinScore = v
	}
	if in.Events != nil {
		ev, err := notify.ValidateEvents(*in.Events)
		if err != nil {
			return err
		}
		c.Events = ev
	}
	if in.Config == nil && create {
		in.Config = map[string]json.RawMessage{}
	}
	if in.Config != nil {
		merged, err := notify.Merge(c.Type, cfg, in.Config)
		if err != nil {
			return err
		}
		cfg = merged
	}
	if err := cfg.Validate(c.Type, notify.For(m.d).AllowPrivate()); err != nil {
		return err
	}
	sealed, err := notify.Seal(m.d.Secrets, c.Type, cfg)
	if err != nil {
		return fmt.Errorf("%w: %v", errSecrets, err)
	}
	c.Config = sealed
	return nil
}

func (m *Module) channelError(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, errSecrets) {
		m.internal(w, r, err)
		return
	}
	badRequest(w, err.Error())
}

var errSecrets = errors.New("secret storage unavailable")

func (m *Module) createChannel(global bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		proj, ok := m.channelScope(w, r, global)
		if !ok {
			return
		}
		if m.d.Secrets == nil {
			m.internal(w, r, errSecrets)
			return
		}
		body, ok := readBody(w, r, false)
		if !ok {
			return
		}
		var in channelInput
		if err := strictUnmarshal(body, &in); err != nil {
			badRequest(w, "invalid JSON: "+err.Error())
			return
		}
		existing, err := m.d.Store.ListNotifyChannels(r.Context(), scopeID(proj))
		if err != nil {
			m.internal(w, r, err)
			return
		}
		if len(existing) >= maxChannelsPerScope {
			badRequest(w, fmt.Sprintf("не больше %d каналов", maxChannelsPerScope))
			return
		}
		c := &store.NotifyChannel{ProjectID: scopeID(proj)}
		if err := m.applyChannelInput(c, notify.Config{}, &in, true); err != nil {
			m.channelError(w, r, err)
			return
		}
		if err := m.d.Store.CreateNotifyChannel(r.Context(), c); err != nil {
			m.internal(w, r, err)
			return
		}
		m.audit(r, scopeID(proj), "create_notification_channel", channelResource(c), c.Type)
		app.WriteJSON(w, http.StatusCreated, newChannelView(c, proj))
	}
}

// loadChannel resolves {id} within the scope (other scopes: 404).
func (m *Module) loadChannel(w http.ResponseWriter, r *http.Request, proj *store.Project) *store.NotifyChannel {
	id, ok := pathID(w, r, "id")
	if !ok {
		return nil
	}
	c, err := m.d.Store.GetNotifyChannel(r.Context(), id)
	if err == nil {
		same := (proj == nil && c.ProjectID == nil) || (proj != nil && c.ProjectID != nil && *c.ProjectID == proj.ID)
		if same {
			return c
		}
		err = store.ErrNotFound
	}
	m.storeErr(w, r, err, "notification channel")
	return nil
}

func (m *Module) updateChannel(global bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		proj, ok := m.channelScope(w, r, global)
		if !ok {
			return
		}
		c := m.loadChannel(w, r, proj)
		if c == nil {
			return
		}
		if m.d.Secrets == nil {
			m.internal(w, r, errSecrets)
			return
		}
		body, ok := readBody(w, r, false)
		if !ok {
			return
		}
		var in channelInput
		if err := strictUnmarshal(body, &in); err != nil {
			badRequest(w, "invalid JSON: "+err.Error())
			return
		}
		cfg, err := notify.Open(m.d.Secrets, c.Type, c.Config)
		if err != nil {
			m.internal(w, r, err)
			return
		}
		if err := m.applyChannelInput(c, cfg, &in, false); err != nil {
			m.channelError(w, r, err)
			return
		}
		if err := m.d.Store.UpdateNotifyChannel(r.Context(), c); err != nil {
			m.storeErr(w, r, err, "notification channel")
			return
		}
		m.audit(r, scopeID(proj), "update_notification_channel", channelResource(c), "")
		app.WriteJSON(w, http.StatusOK, newChannelView(c, proj))
	}
}

func (m *Module) deleteChannel(global bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		proj, ok := m.channelScope(w, r, global)
		if !ok {
			return
		}
		c := m.loadChannel(w, r, proj)
		if c == nil {
			return
		}
		if err := m.d.Store.DeleteNotifyChannel(r.Context(), c.ID); err != nil {
			m.storeErr(w, r, err, "notification channel")
			return
		}
		m.audit(r, scopeID(proj), "delete_notification_channel", channelResource(c), "")
		w.WriteHeader(http.StatusNoContent)
	}
}

func (m *Module) testChannel(global bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		proj, ok := m.channelScope(w, r, global)
		if !ok {
			return
		}
		c := m.loadChannel(w, r, proj)
		if c == nil {
			return
		}
		res := notify.For(m.d).Test(r.Context(), c)
		m.audit(r, scopeID(proj), "test_notification_channel", channelResource(c), res.Status)
		app.WriteJSON(w, http.StatusOK, res)
	}
}

func (m *Module) getProjectNotify(w http.ResponseWriter, r *http.Request) {
	proj := m.loadProject(w, r, auth.ActionSettings)
	if proj == nil {
		return
	}
	inh, err := m.d.Store.ProjectNotifyInherit(r.Context(), proj.ID)
	if err != nil {
		m.internal(w, r, err)
		return
	}
	app.WriteJSON(w, http.StatusOK, map[string]bool{"inherit_global": inh})
}

func (m *Module) putProjectNotify(w http.ResponseWriter, r *http.Request) {
	proj := m.loadProject(w, r, auth.ActionSettings)
	if proj == nil {
		return
	}
	body, ok := readBody(w, r, false)
	if !ok {
		return
	}
	var in struct {
		InheritGlobal *bool `json:"inherit_global"`
	}
	if err := strictUnmarshal(body, &in); err != nil {
		badRequest(w, "invalid JSON: "+err.Error())
		return
	}
	if in.InheritGlobal == nil {
		badRequest(w, "inherit_global: обязательное поле")
		return
	}
	if err := m.d.Store.SetProjectNotifyInherit(r.Context(), proj.ID, *in.InheritGlobal); err != nil {
		m.internal(w, r, err)
		return
	}
	m.audit(r, &proj.ID, "update_notifications", "project:"+proj.Name, fmt.Sprintf("inherit_global=%v", *in.InheritGlobal))
	app.WriteJSON(w, http.StatusOK, map[string]bool{"inherit_global": *in.InheritGlobal})
}

type notifyLogView struct {
	At          time.Time `json:"at"`
	ChannelID   int64     `json:"channel_id"`
	ChannelName string    `json:"channel_name"`
	Type        string    `json:"type"`
	Event       string    `json:"event"`
	Artifact    string    `json:"artifact"`
	ArtifactID  *int64    `json:"artifact_id,omitempty"`
	Status      string    `json:"status"`
	Error       string    `json:"error"`
}

// ---------- GET /api/v1/stats/integrations ----------
//
// The overview "Integrations" section: the notification channels (Telegram,
// Slack, Bitrix24, webhook) with their delivery health over the last
// integrationWindow. A channel is flagged when at least one delivery failed
// in the window. Global channels (service-wide) are shown to administrators,
// who manage the global notification settings; project channels to callers
// who may read the project, as the rest of the overview data.

// integrationWindow is the recent window the overview flags failures over.
const integrationWindow = 8 * time.Hour

type integrationView struct {
	ChannelID   int64      `json:"channel_id"`
	Scope       string     `json:"scope"` // "global" or "project"
	Project     *string    `json:"project,omitempty"`
	Type        string     `json:"type"`
	Name        string     `json:"name"`
	Enabled     bool       `json:"enabled"`
	Failures    int64      `json:"failures"`
	LastError   string     `json:"last_error,omitempty"`
	LastErrorAt *time.Time `json:"last_error_at,omitempty"`
}

func (m *Module) overviewIntegrations(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	if !p.Authenticated() {
		deny(w, r)
		return
	}
	ctx := r.Context()
	// Project channels are shown for the projects the caller may read; global
	// channels only to administrators (who manage the global notifications).
	byID, ids, _, err := m.readableProjects(ctx, p)
	if err != nil {
		m.internal(w, r, err)
		return
	}
	since := statsNow().UTC().Add(-integrationWindow)
	statuses, err := m.d.Store.IntegrationHealth(ctx, ids, p.IsAdmin, since)
	if err != nil {
		m.internal(w, r, err)
		return
	}
	out := []integrationView{}
	for _, st := range statuses {
		v := integrationView{ChannelID: st.ChannelID, Type: st.Type, Name: st.Name, Enabled: st.Enabled,
			Failures: st.Failures, LastError: st.LastError, LastErrorAt: st.LastErrorAt}
		if st.ProjectID == nil {
			v.Scope = "global"
		} else {
			v.Scope = "project"
			if proj := byID[*st.ProjectID]; proj != nil {
				n := proj.Name
				v.Project = &n
			}
		}
		out = append(out, v)
	}
	// Global channels first, then by project name, then channel name.
	sort.SliceStable(out, func(i, j int) bool {
		if (out[i].Scope == "global") != (out[j].Scope == "global") {
			return out[i].Scope == "global"
		}
		pi, pj := "", ""
		if out[i].Project != nil {
			pi = *out[i].Project
		}
		if out[j].Project != nil {
			pj = *out[j].Project
		}
		if pi != pj {
			return pi < pj
		}
		return out[i].Name < out[j].Name
	})
	w.Header().Set("Cache-Control", "no-store")
	app.WriteJSON(w, http.StatusOK, map[string]any{"window_hours": int64(integrationWindow / time.Hour), "integrations": out})
}

func (m *Module) notifyLog(global bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		proj, ok := m.channelScope(w, r, global)
		if !ok {
			return
		}
		entries, err := m.d.Store.ListNotifyLog(r.Context(), scopeID(proj), queryInt(r, "limit", 100, 1, 1000))
		if err != nil {
			m.internal(w, r, err)
			return
		}
		out := []notifyLogView{}
		for _, e := range entries {
			out = append(out, notifyLogView{At: e.At, ChannelID: e.ChannelID, ChannelName: e.ChannelName, Type: e.Type, Event: e.Event,
				Artifact: e.Artifact, ArtifactID: e.ArtifactID, Status: e.Status, Error: e.Error})
		}
		app.WriteJSON(w, http.StatusOK, out)
	}
}
