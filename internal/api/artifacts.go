package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"anchorage/internal/app"
	"anchorage/internal/auth"
	"anchorage/internal/packages/pkgutil"
	"anchorage/internal/store"
)

var formats = map[string]bool{store.FormatDocker: true, store.FormatPyPI: true, store.FormatComposer: true, store.FormatGo: true, store.FormatNpm: true}

type artifactView struct {
	*store.Artifact
	Project string                `json:"project"`
	Tags    []string              `json:"tags"`
	Files   []*store.ArtifactFile `json:"files,omitempty"`
	// Scan is the newest scan report (any status), null if never scanned.
	// For an image index it is the index's own report, i.e. of the platform
	// the scanner picks (linux/amd64, else the first image entry).
	Scan *scanView `json:"scan"`
	// Docker only: TotalSize is the size of the image — of an index its
	// manifest plus its stored platform manifests (attestations excluded),
	// else Size; PlatformCount is the number of stored platforms of an index.
	TotalSize     *int64 `json:"total_size,omitempty"`
	PlatformCount *int   `json:"platform_count,omitempty"`
	// Docker detail (GET /api/v1/artifacts/{id}) only: platforms, layers,
	// attestations.
	*ImageDetail
}

// allParam: ?all=1 lists every docker manifest (platforms of indexes,
// attestations, referrers), not only top-level images.
func allParam(r *http.Request) bool { return boolParam(r, "all") }

// boolParam: ?key=1|true|yes.
func boolParam(r *http.Request, key string) bool {
	v := strings.ToLower(strings.TrimSpace(r.URL.Query().Get(key)))
	return v == "1" || v == "true" || v == "yes"
}

// tagsOf returns docker tags of a manifest artifact. The docker module keeps
// them in the docker_tags table; if that table is unavailable the tags are
// read from artifact metadata ({"tags": [...]}).
func (m *Module) tagsOf(ctx context.Context, a *store.Artifact) []string {
	tags := []string{}
	if a.Format != store.FormatDocker {
		return tags
	}
	rows, err := m.d.Store.DB.QueryContext(ctx, `SELECT tag FROM docker_tags WHERE artifact_id=? ORDER BY tag`, a.ID)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var t string
			if rows.Scan(&t) == nil {
				tags = append(tags, t)
			}
		}
		if rows.Err() == nil {
			return tags
		}
		tags = []string{}
	}
	var meta struct {
		Tags []string `json:"tags"`
	}
	if len(a.Metadata) > 0 && json.Unmarshal(a.Metadata, &meta) == nil && meta.Tags != nil {
		tags = meta.Tags
	}
	return tags
}

func (m *Module) view(ctx context.Context, a *store.Artifact, project string) *artifactView {
	return &artifactView{Artifact: a, Project: project, Tags: m.tagsOf(ctx, a)}
}

func queryInt(r *http.Request, key string, def, min, max int) int {
	v, err := strconv.Atoi(r.URL.Query().Get(key))
	if err != nil {
		return def
	}
	if v < min {
		return min
	}
	if v > max {
		return max
	}
	return v
}

func formatParam(w http.ResponseWriter, r *http.Request) (string, bool) {
	f := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if f != "" && !formats[f] {
		badRequest(w, "unknown format (docker, pypi, composer, go)")
		return "", false
	}
	return f, true
}

// categoryParam parses ?category=images|packages into its formats (nil = any).
// It combines with ?format= (both must match).
func categoryParam(w http.ResponseWriter, r *http.Request) ([]string, bool) {
	c := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("category")))
	if c == "" {
		return nil, true
	}
	fs := store.CategoryFormats(c)
	if fs == nil {
		badRequest(w, "unknown category (images, packages)")
		return nil, false
	}
	return fs, true
}

func (m *Module) listArtifacts(w http.ResponseWriter, r *http.Request) {
	proj := m.loadProject(w, r, auth.ActionRead)
	if proj == nil {
		return
	}
	format, ok := formatParam(w, r)
	if !ok {
		return
	}
	cat, ok := categoryParam(w, r)
	if !ok {
		return
	}
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	page := queryInt(r, "page", 1, 1, 1<<30)
	size := queryInt(r, "page_size", 50, 1, 500)

	// Docker: top-level images only (an index stands for its platforms and
	// attestations) unless ?all=1.
	f := store.ArtifactFilter{ProjectID: proj.ID, Format: format, Formats: cat, Query: q, TopLevel: !allParam(r),
		Limit: size, Offset: (page - 1) * size}
	// ?repository=<name>: one repository exactly (the images of a repository
	// page); ?tag=: a tag containing the text; ?tagged=1: tagged images only.
	f.Name = strings.TrimSpace(r.URL.Query().Get("repository"))
	f.Tag = strings.TrimSpace(r.URL.Query().Get("tag"))
	f.Tagged = boolParam(r, "tagged")
	total, err := m.d.Store.CountArtifactsFiltered(r.Context(), f)
	if err != nil {
		m.internal(w, r, err)
		return
	}
	arts, err := m.d.Store.ListArtifacts(r.Context(), f)
	if err != nil {
		m.internal(w, r, err)
		return
	}
	items := []*artifactView{}
	for _, a := range arts {
		items = append(items, m.view(r.Context(), a, proj.Name))
	}
	if err := m.attachScans(r.Context(), items); err != nil {
		m.internal(w, r, err)
		return
	}
	if err := m.attachDockerTotals(r.Context(), items); err != nil {
		m.internal(w, r, err)
		return
	}
	app.WriteJSON(w, http.StatusOK, map[string]any{"items": items, "total": total, "page": page, "page_size": size})
}

// loadArtifact resolves {id} and checks action on its project.
func (m *Module) loadArtifact(w http.ResponseWriter, r *http.Request, action auth.Action) (*store.Artifact, *store.Project) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return nil, nil
	}
	p := principal(r)
	a, err := m.d.Store.GetArtifact(r.Context(), id)
	if err == nil {
		var proj *store.Project
		if proj, err = m.d.Store.GetProject(r.Context(), a.ProjectID); err == nil {
			if !m.visible(r.Context(), p, proj) {
				err = store.ErrNotFound
			} else if !m.d.Auth.Can(r.Context(), p, proj, action) {
				deny(w, r)
				return nil, nil
			} else {
				return a, proj
			}
		}
	}
	if errors.Is(err, store.ErrNotFound) && !p.Authenticated() {
		deny(w, r)
		return nil, nil
	}
	m.storeErr(w, r, err, "artifact")
	return nil, nil
}

func (m *Module) getArtifact(w http.ResponseWriter, r *http.Request) {
	a, proj := m.loadArtifact(w, r, auth.ActionRead)
	if a == nil {
		return
	}
	files, err := m.d.Store.ListArtifactFiles(r.Context(), a.ID)
	if err != nil {
		m.internal(w, r, err)
		return
	}
	v := m.view(r.Context(), a, proj.Name)
	if err := m.attachScans(r.Context(), []*artifactView{v}); err != nil {
		m.internal(w, r, err)
		return
	}
	v.Files = files
	if v.Files == nil {
		v.Files = []*store.ArtifactFile{}
	}
	if a.Format == store.FormatDocker {
		if err := m.attachDockerTotals(r.Context(), []*artifactView{v}); err != nil {
			m.internal(w, r, err)
			return
		}
		if v.ImageDetail, err = m.dockerDetail(r.Context(), a); err != nil {
			m.internal(w, r, err)
			return
		}
	}
	app.WriteJSON(w, http.StatusOK, v)
}

// deleteArtifactBlobs removes package file blobs. Docker blobs are shared and
// content-addressed; they are reclaimed by garbage collection instead.
func (m *Module) deleteArtifactBlobs(r *http.Request, a *store.Artifact) error {
	if a.Format == store.FormatDocker {
		return nil
	}
	files, err := m.d.Store.ListArtifactFiles(r.Context(), a.ID)
	if err != nil {
		return err
	}
	for _, f := range files {
		if f.BlobKey == "" || strings.HasPrefix(f.BlobKey, "docker/") {
			continue
		}
		if err := m.d.Blobs.Delete(r.Context(), f.BlobKey); err != nil {
			return err
		}
	}
	return nil
}

func (m *Module) deleteArtifact(w http.ResponseWriter, r *http.Request) {
	a, proj := m.loadArtifact(w, r, auth.ActionDelete)
	if a == nil {
		return
	}
	if a.Format != store.FormatDocker {
		// Same per-version lock as package uploads (R9-3).
		unlock := pkgutil.LockVersion(proj.ID, a.Format, a.Name, a.Version)
		defer unlock()
	}
	if err := m.deleteArtifactBlobs(r, a); err != nil {
		m.internal(w, r, err)
		return
	}
	if err := m.d.Store.DeleteArtifact(r.Context(), a.ID); err != nil {
		m.storeErr(w, r, err, "artifact")
		return
	}
	m.audit(r, &proj.ID, "delete", a.Format+":"+proj.Name+"/"+a.Name+"@"+a.Version, "")
	w.WriteHeader(http.StatusNoContent)
}

// ---------- search ----------

func (m *Module) search(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	format, ok := formatParam(w, r)
	if !ok {
		return
	}
	cat, ok := categoryParam(w, r)
	if !ok {
		return
	}
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	limit := queryInt(r, "limit", 100, 1, 500)
	projects, err := m.d.Store.ListProjects(r.Context())
	if err != nil {
		m.internal(w, r, err)
		return
	}
	items := []*artifactView{}
	filter := store.ArtifactFilter{Format: format, Formats: cat, Query: q, TopLevel: !allParam(r), Limit: limit}
	for _, proj := range projects {
		if !m.visible(r.Context(), p, proj) || !m.d.Auth.Can(r.Context(), p, proj, auth.ActionRead) {
			continue
		}
		filter.ProjectID = proj.ID
		arts, err := m.d.Store.ListArtifacts(r.Context(), filter)
		if err != nil {
			m.internal(w, r, err)
			return
		}
		if len(arts) == 0 {
			continue
		}
		for _, a := range arts {
			items = append(items, &artifactView{Artifact: a, Project: proj.Name})
		}
		sort.SliceStable(items, func(i, j int) bool {
			if items[i].Name != items[j].Name {
				return items[i].Name < items[j].Name
			}
			return items[i].UpdatedAt.After(items[j].UpdatedAt)
		})
		if len(items) >= limit {
			clear(items[limit:])
			items = items[:limit]
			filter.MaxName = items[limit-1].Name
		}
	}
	for _, item := range items {
		item.Tags = m.tagsOf(r.Context(), item.Artifact)
	}
	if err := m.attachScans(r.Context(), items); err != nil {
		m.internal(w, r, err)
		return
	}
	if err := m.attachDockerTotals(r.Context(), items); err != nil {
		m.internal(w, r, err)
		return
	}
	app.WriteJSON(w, http.StatusOK, map[string]any{"items": items, "total": len(items)})
}

// ---------- audit ----------

func (m *Module) listAudit(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	limit := queryInt(r, "limit", 100, 1, 1000)
	name := strings.TrimSpace(r.URL.Query().Get("project"))
	var projID *int64
	if name == "" {
		if !p.Has(auth.CapAudit) {
			deny(w, r)
			return
		}
	} else {
		proj, err := m.d.Store.GetProjectByName(r.Context(), name)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) && !p.Has(auth.CapAudit) {
				deny(w, r)
				return
			}
			m.storeErr(w, r, err, "project")
			return
		}
		if !p.Has(auth.CapAudit) && !m.d.Auth.Can(r.Context(), p, proj, auth.ActionManage) {
			deny(w, r)
			return
		}
		projID = &proj.ID
	}
	q := r.URL.Query()
	if q.Get("legacy") == "1" {
		// Old response: a plain array of the newest `limit` entries.
		entries, err := m.d.Store.ListAudit(r.Context(), projID, limit)
		if err != nil {
			m.internal(w, r, err)
			return
		}
		if entries == nil {
			entries = []*store.AuditEntry{}
		}
		app.WriteJSON(w, http.StatusOK, entries)
		return
	}
	f := store.AuditFilter{ProjectID: projID, User: strings.TrimSpace(q.Get("user")), Query: strings.TrimSpace(q.Get("q"))}
	switch c := strings.TrimSpace(q.Get("category")); c {
	case "", "all":
	case store.AuditCategoryActions, store.AuditCategoryLogins:
		f.Category = c
	default:
		badRequest(w, "category: допустимо actions или logins")
		return
	}
	for _, a := range strings.Split(q.Get("action"), ",") {
		if a = strings.TrimSpace(a); a != "" {
			f.Actions = append(f.Actions, a)
		}
	}
	var ok bool
	if f.From, ok = auditTime(w, q.Get("from"), "from", false); !ok {
		return
	}
	if f.To, ok = auditTime(w, q.Get("to"), "to", true); !ok {
		return
	}
	size := queryInt(r, "page_size", 0, 1, 500)
	if size == 0 {
		size = queryInt(r, "limit", 50, 1, 500)
	}
	page := queryInt(r, "page", 1, 1, 1<<20)
	f.Limit, f.Offset = size, (page-1)*size
	items, total, err := m.d.Store.ListAuditFiltered(r.Context(), f)
	if err != nil {
		m.internal(w, r, err)
		return
	}
	app.WriteJSON(w, http.StatusOK, map[string]any{"items": items, "total": total, "page": page, "page_size": size})
}

// auditTime parses an RFC 3339 time or a date (YYYY-MM-DD: start of the
// day, or its end when endOfDay is set, UTC). Empty means unset.
func auditTime(w http.ResponseWriter, v, name string, endOfDay bool) (time.Time, bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return time.Time{}, true
	}
	if t, err := time.Parse(time.RFC3339, v); err == nil {
		return t, true
	}
	if t, err := time.Parse("2006-01-02", v); err == nil {
		if endOfDay {
			t = t.Add(24*time.Hour - time.Second)
		}
		return t, true
	}
	badRequest(w, name+": ожидается дата в формате RFC 3339 (2026-01-02T15:04:05Z) или YYYY-MM-DD")
	return time.Time{}, false
}
