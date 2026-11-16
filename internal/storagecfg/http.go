package storagecfg

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strconv"

	"anchorage/internal/app"
	"anchorage/internal/auth"
	"anchorage/internal/store"
)

// Module serves the admin storage API under /api/v1/admin/storage:
//
//	GET    /api/v1/admin/storage                         backends, active, usage, migration
//	POST   /api/v1/admin/storage/backends                create {kind, name, config}
//	PUT    /api/v1/admin/storage/backends/{id}           update {name, config, clear_secrets}
//	DELETE /api/v1/admin/storage/backends/{id}           delete (not the active one)
//	POST   /api/v1/admin/storage/backends/{id}/test      connection check of a saved backend
//	POST   /api/v1/admin/storage/test                    check of unsaved settings {id?, kind, config, mount_only?}
//	POST   /api/v1/admin/storage/backends/{id}/activate  {migrate: true (default) | false}
//	GET    /api/v1/admin/storage/migration               progress
//	POST   /api/v1/admin/storage/migration/cancel
//
// Every endpoint requires a system administrator. Secrets are never
// returned: the response says only {"set": true|false}.
type Module struct {
	d *app.Deps
	m *Manager
}

func NewModule(d *app.Deps, m *Manager) *Module { return &Module{d: d, m: m} }

const prefix = "/api/v1/admin/storage"

func (h *Module) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET "+prefix, h.admin(h.overview))
	mux.HandleFunc("POST "+prefix+"/backends", h.admin(h.create))
	mux.HandleFunc("PUT "+prefix+"/backends/{id}", h.admin(h.update))
	mux.HandleFunc("DELETE "+prefix+"/backends/{id}", h.admin(h.delete))
	mux.HandleFunc("POST "+prefix+"/backends/{id}/test", h.admin(h.testSaved))
	mux.HandleFunc("POST "+prefix+"/test", h.admin(h.testUnsaved))
	mux.HandleFunc("POST "+prefix+"/backends/{id}/activate", h.admin(h.activate))
	mux.HandleFunc("GET "+prefix+"/migration", h.admin(h.migration))
	mux.HandleFunc("POST "+prefix+"/migration/cancel", h.admin(h.cancel))
}

// admin wraps a handler with the system administrator check.
func (h *Module) admin(fn http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p := auth.FromContext(r.Context())
		if p == nil || !p.IsAdmin {
			if r.Header.Get("X-Requested-With") != "" {
				if p == nil || !p.Authenticated() {
					app.WriteError(w, http.StatusUnauthorized, "authentication required")
				} else {
					app.WriteError(w, http.StatusForbidden, "forbidden")
				}
				return
			}
			app.Deny(w, r)
			return
		}
		fn(w, r)
	}
}

func (h *Module) audit(r *http.Request, action, resource, detail string) {
	h.d.Store.Audit(r.Context(), store.AuditEntry{Username: auth.FromContext(r.Context()).Name, Action: action, Resource: resource, Detail: detail})
}

func decodeJSON(w http.ResponseWriter, r *http.Request, v any, optional bool) bool {
	if r.ContentLength == 0 && optional {
		return true
	}
	if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt != "application/json" {
		app.WriteError(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
		return false
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		if optional && errors.Is(err, io.EOF) {
			return true
		}
		app.WriteError(w, http.StatusBadRequest, "некорректный JSON: "+err.Error())
		return false
	}
	return true
}

func pathID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		app.WriteError(w, http.StatusBadRequest, "некорректный id")
		return 0, false
	}
	return id, true
}

// fail maps manager errors to HTTP statuses.
func (h *Module) fail(w http.ResponseWriter, r *http.Request, err error) {
	var ve *ValidationError
	var md *MissingDataError
	switch {
	case errors.As(err, &ve):
		app.WriteError(w, http.StatusBadRequest, ve.Msg)
	case errors.As(err, &md):
		app.WriteError(w, http.StatusConflict, md.Error())
	case errors.Is(err, store.ErrNotFound):
		app.WriteError(w, http.StatusNotFound, "хранилище не найдено")
	case errors.Is(err, store.ErrConflict):
		app.WriteError(w, http.StatusConflict, "хранилище с таким названием уже есть")
	case errors.Is(err, ErrLocked), errors.Is(err, ErrBusy), errors.Is(err, ErrActive), errors.Is(err, ErrActiveDelete),
		errors.Is(err, ErrInMigration), errors.Is(err, ErrNoMigration):
		app.WriteError(w, http.StatusConflict, err.Error())
	case errors.Is(err, ErrKindImmutable):
		app.WriteError(w, http.StatusBadRequest, err.Error())
	default:
		if h.d.Log != nil {
			h.d.Log.Error("storage api", "path", r.URL.Path, "err", err)
		}
		app.WriteError(w, http.StatusInternalServerError, "internal error")
	}
}

type overviewResp struct {
	Locked        bool                    `json:"locked"`
	CurrentDriver string                  `json:"current_driver"`
	ActiveID      int64                   `json:"active_id"`
	Backends      []Backend               `json:"backends"`
	Usage         *Usage                  `json:"usage,omitempty"`
	Migration     *store.StorageMigration `json:"migration"`
	Running       bool                    `json:"migration_running"`
	NFSOptions    string                  `json:"nfs_default_options"`
	// SecretKeyWeak: ANCHORAGE_SECRET_KEY is shorter than 32 bytes.
	SecretKeyWeak bool `json:"secret_key_weak"`
}

func (h *Module) overview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	list, err := h.m.List(ctx)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	resp := overviewResp{Locked: h.m.Locked(), CurrentDriver: h.m.Blobs().Name(), Backends: list, NFSOptions: DefaultNFSOptions,
		SecretKeyWeak: h.m.SecretKeyWeak()}
	for _, b := range list {
		if b.Active {
			resp.ActiveID = b.ID
		}
	}
	if u, err := h.m.Usage(ctx); err == nil {
		resp.Usage = &u
	}
	if resp.Migration, resp.Running, err = h.m.Migration(ctx); err != nil {
		h.fail(w, r, err)
		return
	}
	app.WriteJSON(w, http.StatusOK, resp)
}

type backendReq struct {
	Kind         string   `json:"kind"`
	Name         string   `json:"name"`
	Config       Settings `json:"config"`
	ClearSecrets []string `json:"clear_secrets"`
}

func (h *Module) create(w http.ResponseWriter, r *http.Request) {
	var req backendReq
	if !decodeJSON(w, r, &req, false) {
		return
	}
	b, err := h.m.Create(r.Context(), req.Kind, req.Name, req.Config)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	h.audit(r, "storage_backend_create", "storage:"+b.Name, b.Kind+" "+b.Location)
	app.WriteJSON(w, http.StatusCreated, b)
}

func (h *Module) update(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var req backendReq
	if !decodeJSON(w, r, &req, false) {
		return
	}
	b, err := h.m.Update(r.Context(), id, req.Kind, req.Name, req.Config, req.ClearSecrets)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	h.audit(r, "storage_backend_update", "storage:"+b.Name, b.Kind+" "+b.Location)
	app.WriteJSON(w, http.StatusOK, b)
}

func (h *Module) delete(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	b, err := h.m.Delete(r.Context(), id)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	h.audit(r, "storage_backend_delete", "storage:"+b.Name, b.Kind+" "+b.Location)
	w.WriteHeader(http.StatusNoContent)
}

func (h *Module) testSaved(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var req struct {
		MountOnly bool `json:"mount_only"`
	}
	if !decodeJSON(w, r, &req, true) {
		return
	}
	b, err := h.m.Get(r.Context(), id)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	kind, s, err := h.m.Settings(r.Context(), id)
	if err != nil {
		app.WriteJSON(w, http.StatusOK, TestReport{Error: Humanize(err), Checks: []Check{{Name: "Настройки", Detail: Humanize(err)}}})
		return
	}
	rep := h.m.Test(r.Context(), kind, s, req.MountOnly)
	h.audit(r, "storage_backend_test", "storage:"+b.Name, testDetail(rep))
	app.WriteJSON(w, http.StatusOK, rep)
}

// testDetail is the audit detail of a check: the (already sanitized,
// Humanize) error, capped again — never a raw response body.
func testDetail(rep TestReport) string {
	if rep.OK {
		return fmt.Sprintf("ok, %d ms", rep.LatencyMS)
	}
	return "failed: " + sanitizeMsg(rep.Error)
}

func (h *Module) testUnsaved(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID        int64    `json:"id"`
		Kind      string   `json:"kind"`
		Config    Settings `json:"config"`
		MountOnly bool     `json:"mount_only"`
	}
	if !decodeJSON(w, r, &req, false) {
		return
	}
	if !KindValid(req.Kind) {
		app.WriteError(w, http.StatusBadRequest, fmt.Sprintf("неизвестный тип хранилища %q", req.Kind))
		return
	}
	s, err := h.m.MergedSettings(r.Context(), req.ID, req.Kind, req.Config)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	if !(req.MountOnly && req.Kind == KindNFS && s.MountPath != "") {
		if err := h.m.validate(req.Kind, s); err != nil {
			h.fail(w, r, err)
			return
		}
	}
	rep := h.m.Test(r.Context(), req.Kind, s, req.MountOnly)
	h.audit(r, "storage_backend_test", "storage:"+req.Kind+":"+s.Location(req.Kind), testDetail(rep))
	app.WriteJSON(w, http.StatusOK, rep)
}

func (h *Module) activate(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	req := struct {
		Migrate *bool `json:"migrate"`
	}{}
	if !decodeJSON(w, r, &req, true) {
		return
	}
	migrate := req.Migrate == nil || *req.Migrate
	p := auth.FromContext(r.Context())
	mig, err := h.m.Activate(r.Context(), id, migrate, p.Name)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	b, _ := h.m.Get(r.Context(), id)
	if migrate {
		h.audit(r, "storage_migration_start", "storage:"+b.Name, fmt.Sprintf("migration %d from backend %d", mig.ID, mig.SourceID))
		app.WriteJSON(w, http.StatusAccepted, map[string]any{"migration": mig, "migration_running": true})
		return
	}
	h.audit(r, "storage_activate", "storage:"+b.Name, fmt.Sprintf("without copying; %d objects verified", mig.Total))
	app.WriteJSON(w, http.StatusOK, map[string]any{"migration": mig, "migration_running": false,
		"warning": "переключено без переноса данных: целевое хранилище уже содержало все объекты"})
}

func (h *Module) migration(w http.ResponseWriter, r *http.Request) {
	mig, running, err := h.m.Migration(r.Context())
	if err != nil {
		h.fail(w, r, err)
		return
	}
	app.WriteJSON(w, http.StatusOK, map[string]any{"migration": mig, "migration_running": running})
}

func (h *Module) cancel(w http.ResponseWriter, r *http.Request) {
	mig, _, _ := h.m.Migration(r.Context())
	if err := h.m.CancelMigration(r.Context()); err != nil {
		h.fail(w, r, err)
		return
	}
	if mig != nil {
		h.audit(r, "storage_migration_cancel", "storage_migration:"+strconv.FormatInt(mig.ID, 10), "")
	}
	mig, running, _ := h.m.Migration(r.Context())
	app.WriteJSON(w, http.StatusOK, map[string]any{"migration": mig, "migration_running": running})
}
