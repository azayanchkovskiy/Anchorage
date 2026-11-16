package api

import (
	"errors"
	"net/http"
	"strings"

	"anchorage/internal/app"
	"anchorage/internal/auth"
	"anchorage/internal/store"
)

// Image repositories of a project (the «Образы» tab, level 1): one row per
// docker repository name, aggregated over its top-level images. The images
// of one repository are listed by GET /api/v1/projects/{name}/artifacts
// ?category=images&repository=<name>.

// repoLatestView is the most recently pushed tagged top-level image of a
// repository (the most recent untagged one when nothing is tagged).
type repoLatestView struct {
	ArtifactID int64     `json:"artifact_id"`
	Digest     string    `json:"digest"`
	Tags       []string  `json:"tags"`
	Scan       *scanView `json:"scan"`
}

type repositoryView struct {
	*store.ImageRepository
	Latest *repoLatestView `json:"latest"`
}

var repoSorts = map[string]bool{"name": true, "updated": true, "size": true}

// repoViews adds the latest image (tags and newest scan report) to every
// repository: two queries for the whole page.
func (m *Module) repoViews(r *http.Request, repos []*store.ImageRepository) ([]*repositoryView, error) {
	ids := make([]int64, 0, len(repos))
	for _, rp := range repos {
		ids = append(ids, rp.LatestID)
	}
	tags, err := m.d.Store.DockerTagsOf(r.Context(), ids)
	if err != nil {
		return nil, err
	}
	scans, err := m.latestScans(r.Context(), ids)
	if err != nil {
		return nil, err
	}
	out := make([]*repositoryView, 0, len(repos))
	for _, rp := range repos {
		lt := &repoLatestView{ArtifactID: rp.LatestID, Digest: rp.LatestDigest, Tags: tags[rp.LatestID], Scan: scans[rp.LatestID]}
		if lt.Tags == nil {
			lt.Tags = []string{}
		}
		out = append(out, &repositoryView{ImageRepository: rp, Latest: lt})
	}
	return out, nil
}

// GET /api/v1/projects/{name}/repositories?q=&sort=updated|name|size&page=&per_page=
// (default sort: updated — the most recently built repositories first)
func (m *Module) listRepositories(w http.ResponseWriter, r *http.Request) {
	proj := m.loadProject(w, r, auth.ActionRead)
	if proj == nil {
		return
	}
	sortKey := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("sort")))
	if sortKey == "" {
		sortKey = "updated"
	}
	if !repoSorts[sortKey] {
		badRequest(w, "unknown sort (name, updated, size)")
		return
	}
	page := queryInt(r, "page", 1, 1, 1<<30)
	size := queryInt(r, "per_page", 0, 1, 500)
	if size == 0 {
		size = queryInt(r, "page_size", 50, 1, 500)
	}
	f := store.RepositoryFilter{ProjectID: proj.ID, Query: strings.TrimSpace(r.URL.Query().Get("q")), Sort: sortKey,
		Limit: size, Offset: (page - 1) * size}
	total, err := m.d.Store.CountImageRepositories(r.Context(), f)
	if err != nil {
		m.internal(w, r, err)
		return
	}
	repos, err := m.d.Store.ListImageRepositories(r.Context(), f)
	if err != nil {
		m.internal(w, r, err)
		return
	}
	items, err := m.repoViews(r, repos)
	if err != nil {
		m.internal(w, r, err)
		return
	}
	app.WriteJSON(w, http.StatusOK, map[string]any{"items": items, "total": total, "page": page, "per_page": size})
}

// GET /api/v1/projects/{name}/repositories/{repo...}: one repository.
func (m *Module) getRepository(w http.ResponseWriter, r *http.Request) {
	proj := m.loadProject(w, r, auth.ActionRead)
	if proj == nil {
		return
	}
	repo := r.PathValue("repo")
	repos, err := m.d.Store.ListImageRepositories(r.Context(), store.RepositoryFilter{ProjectID: proj.ID, Name: repo})
	if err != nil {
		m.internal(w, r, err)
		return
	}
	if len(repos) == 0 {
		notFound(w, "repository")
		return
	}
	items, err := m.repoViews(r, repos)
	if err != nil {
		m.internal(w, r, err)
		return
	}
	app.WriteJSON(w, http.StatusOK, items[0])
}

// DELETE /api/v1/projects/{name}/repositories/{repo...}: deletes every
// manifest of the repository (top-level images first, one audit entry per
// image as DELETE /api/v1/artifacts/{id}; then the remaining platform and
// auxiliary manifests). Tags go with their manifests; blobs are reclaimed
// by garbage collection.
func (m *Module) deleteRepository(w http.ResponseWriter, r *http.Request) {
	proj := m.loadProject(w, r, auth.ActionDelete)
	if proj == nil {
		return
	}
	repo := r.PathValue("repo")
	ctx := r.Context()
	// Same lock as manifest pushes and lifecycle cleanup: no image of the
	// repository is written while it is being deleted.
	unlock := m.d.Store.Quota().Lock(proj.ID)
	defer unlock()
	top, err := m.d.Store.ListArtifacts(ctx, store.ArtifactFilter{ProjectID: proj.ID, Format: store.FormatDocker, Name: repo, TopLevel: true})
	if err != nil {
		m.internal(w, r, err)
		return
	}
	all, err := m.d.Store.ListArtifacts(ctx, store.ArtifactFilter{ProjectID: proj.ID, Format: store.FormatDocker, Name: repo})
	if err != nil {
		m.internal(w, r, err)
		return
	}
	if len(all) == 0 {
		notFound(w, "repository")
		return
	}
	tags := map[int64][]string{}
	if len(top) > 0 {
		ids := make([]int64, len(top))
		for i, a := range top {
			ids[i] = a.ID
		}
		if tags, err = m.d.Store.DockerTagsOf(ctx, ids); err != nil {
			m.internal(w, r, err)
			return
		}
	}
	images := 0
	for _, a := range top {
		err := m.d.Store.DeleteArtifact(ctx, a.ID)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			m.internal(w, r, err)
			return
		}
		images++
		detail := ""
		if t := tags[a.ID]; len(t) > 0 {
			detail = "теги: " + strings.Join(t, ", ")
		}
		m.audit(r, &proj.ID, "delete", a.Format+":"+proj.Name+"/"+a.Name+"@"+a.Version, detail)
	}
	for _, a := range all {
		// Platforms of a deleted index may already be gone (trigger).
		if err := m.d.Store.DeleteArtifact(ctx, a.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
			m.internal(w, r, err)
			return
		}
	}
	app.WriteJSON(w, http.StatusOK, map[string]any{"repository": repo, "images": images, "manifests": len(all)})
}
