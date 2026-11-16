package api

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"anchorage/internal/app"
	"anchorage/internal/auth"
	"anchorage/internal/imports"
	"anchorage/internal/registry/docker"
	"anchorage/internal/store"
	"anchorage/internal/upstream"
	"anchorage/internal/watch"
)

// Image imports from upstream registries, upstream watches (new version
// notifications) and the project's responsible person. The work itself is
// done by internal/imports and internal/watch; these are their REST
// endpoints:
//
//	POST   /api/v1/projects/{name}/imports           start an import (push)
//	POST   /api/v1/projects/{name}/imports/inspect   platforms, size, digest of a source (push)
//	GET    /api/v1/projects/{name}/imports           recent imports (read)
//	GET    /api/v1/imports/{id}                      one import (read)
//	GET    /api/v1/projects/{name}/watches           watches (read)
//	POST   /api/v1/projects/{name}/watches           create (push or security policy)
//	PUT    /api/v1/projects/{name}/watches/{id}      change (push or security policy)
//	DELETE /api/v1/projects/{name}/watches/{id}      delete (push or security policy)
//	POST   /api/v1/watches/{id}/check                check now (push or security policy)
//	GET    /api/v1/watches?kind=&format=&name=       watches of visible projects (package / image pages)
//	GET    /api/v1/projects/{name}/owner             responsible person (read)
//	PUT    /api/v1/projects/{name}/owner             set / clear it (manage)

func (m *Module) registerUpstream(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v1/projects/{name}/imports", m.createImport)
	mux.HandleFunc("POST /api/v1/projects/{name}/imports/inspect", m.inspectImport)
	mux.HandleFunc("GET /api/v1/projects/{name}/imports", m.listImports)
	mux.HandleFunc("GET /api/v1/imports/{id}", m.getImport)
	mux.HandleFunc("GET /api/v1/projects/{name}/watches", m.listWatches)
	mux.HandleFunc("POST /api/v1/projects/{name}/watches", m.createWatch)
	mux.HandleFunc("PUT /api/v1/projects/{name}/watches/{id}", m.updateWatch)
	mux.HandleFunc("DELETE /api/v1/projects/{name}/watches/{id}", m.deleteWatch)
	mux.HandleFunc("POST /api/v1/watches/{id}/check", m.checkWatch)
	mux.HandleFunc("GET /api/v1/watches", m.findWatches)
	mux.HandleFunc("GET /api/v1/projects/{name}/owner", m.getOwner)
	mux.HandleFunc("PUT /api/v1/projects/{name}/owner", m.putOwner)
}

// ---------- imports ----------

type credentialsBody struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func (c *credentialsBody) creds() *upstream.Credentials {
	if c == nil || c.Username == "" || c.Password == "" {
		return nil
	}
	return &upstream.Credentials{Username: c.Username, Password: c.Password}
}

type importBody struct {
	Source           string           `json:"source"`
	TargetRepository string           `json:"target_repository"`
	TargetTag        string           `json:"target_tag"`
	Platforms        any              `json:"platforms"` // "all" or ["linux/amd64", …]
	Credentials      *credentialsBody `json:"credentials"`
	Watch            bool             `json:"watch"`
	AutoImport       bool             `json:"auto_import"`
}

func parsePlatforms(v any) ([]string, bool) {
	switch x := v.(type) {
	case nil:
		return nil, true
	case string:
		if x == "" || strings.EqualFold(x, "all") {
			return nil, true
		}
		return []string{x}, true
	case []any:
		out := []string{}
		for _, e := range x {
			s, ok := e.(string)
			if !ok {
				return nil, false
			}
			out = append(out, s)
		}
		return out, true
	}
	return nil, false
}

type importView struct {
	*store.ImageImport
	Project        string `json:"project"`
	RepositoryLink string `json:"repository_link"`
}

func (m *Module) importView(p *store.Project, j *store.ImageImport) *importView {
	return &importView{ImageImport: j, Project: p.Name,
		RepositoryLink: "#/projects/" + p.Name + "/images/" + j.TargetRepository}
}

func (m *Module) importer(w http.ResponseWriter) *imports.Service {
	s := imports.For(m.d)
	if s == nil {
		app.WriteError(w, http.StatusNotImplemented, "image imports are not available")
	}
	return s
}

// importErr answers an import / inspect error.
func (m *Module) importErr(w http.ResponseWriter, r *http.Request, err error, upstreamCall bool) {
	switch {
	case errors.Is(err, imports.ErrInvalid):
		badRequest(w, strings.TrimPrefix(err.Error(), imports.ErrInvalid.Error()+": "))
	case errors.Is(err, imports.ErrHostNotAllowed):
		app.WriteError(w, http.StatusForbidden, err.Error())
	case errors.Is(err, upstream.ErrForbiddenAddr):
		app.WriteError(w, http.StatusForbidden, "upstream address refused: "+err.Error())
	case upstream.IsUnauthorized(err):
		app.WriteError(w, http.StatusFailedDependency, "access denied by the upstream registry (private image? give credentials): "+err.Error())
	case upstream.IsNotFound(err):
		app.WriteError(w, http.StatusNotFound, "not found upstream: "+err.Error())
	case upstreamCall:
		// Network errors, upstream errors, invalid upstream content: the
		// message names the host, never credentials.
		app.WriteError(w, http.StatusFailedDependency, err.Error())
	default:
		m.internal(w, r, err)
	}
}

func (m *Module) createImport(w http.ResponseWriter, r *http.Request) {
	proj := m.loadProject(w, r, auth.ActionPush)
	if proj == nil {
		return
	}
	svc := m.importer(w)
	if svc == nil {
		return
	}
	var in importBody
	if !decode(w, r, &in) {
		return
	}
	plats, ok := parsePlatforms(in.Platforms)
	if !ok {
		badRequest(w, `platforms: "all" or a list like ["linux/amd64", "linux/arm64"]`)
		return
	}
	if strings.TrimSpace(in.Source) == "" {
		badRequest(w, "source is required, e.g. docker.io/library/nginx:1.27")
		return
	}
	j, err := svc.Submit(r.Context(), proj, imports.Request{Source: in.Source, TargetRepository: in.TargetRepository, TargetTag: in.TargetTag,
		Platforms: plats, Credentials: in.Credentials.creds(), Watch: in.Watch, AutoImport: in.AutoImport && in.Watch}, principal(r))
	if err != nil {
		m.importErr(w, r, err, false)
		return
	}
	detail := j.Source + " → " + j.TargetRepository
	if j.TargetTag != "" {
		detail += ":" + j.TargetTag
	}
	if len(j.Platforms) > 0 {
		detail += " (" + strings.Join(j.Platforms, ", ") + ")"
	}
	if in.Credentials.creds() != nil {
		detail += "; with upstream credentials (not stored)"
	}
	m.audit(r, &proj.ID, "image_import_start", "docker:"+proj.Name+"/"+j.TargetRepository, detail)
	app.WriteJSON(w, http.StatusAccepted, m.importView(proj, j))
}

func (m *Module) inspectImport(w http.ResponseWriter, r *http.Request) {
	proj := m.loadProject(w, r, auth.ActionPush)
	if proj == nil {
		return
	}
	svc := m.importer(w)
	if svc == nil {
		return
	}
	var in struct {
		Source      string           `json:"source"`
		Credentials *credentialsBody `json:"credentials"`
	}
	if !decode(w, r, &in) {
		return
	}
	if strings.TrimSpace(in.Source) == "" {
		badRequest(w, "source is required, e.g. docker.io/library/nginx:1.27")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	res, err := svc.Inspect(ctx, in.Source, in.Credentials.creds())
	if err != nil {
		m.importErr(w, r, err, true)
		return
	}
	if !docker.ValidRepository(proj.Name, res.TargetRepository) {
		res.TargetRepository = ""
	}
	app.WriteJSON(w, http.StatusOK, res)
}

func (m *Module) listImports(w http.ResponseWriter, r *http.Request) {
	proj := m.loadProject(w, r, auth.ActionRead)
	if proj == nil {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	jobs, err := m.d.Store.ListImageImports(r.Context(), proj.ID, limit)
	if err != nil {
		m.internal(w, r, err)
		return
	}
	items := make([]*importView, 0, len(jobs))
	for _, j := range jobs {
		items = append(items, m.importView(proj, j))
	}
	app.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

// projectOf loads project id and checks that the caller sees it and may
// perform action (404 for invisible projects, as loadProject).
func (m *Module) projectOf(w http.ResponseWriter, r *http.Request, id int64, action auth.Action, what string) *store.Project {
	p := principal(r)
	proj, err := m.d.Store.GetProject(r.Context(), id)
	if err != nil {
		m.storeErr(w, r, err, what)
		return nil
	}
	if !m.visible(r.Context(), p, proj) {
		if !p.Authenticated() {
			deny(w, r)
		} else {
			notFound(w, what)
		}
		return nil
	}
	if !m.d.Auth.Can(r.Context(), p, proj, action) {
		deny(w, r)
		return nil
	}
	return proj
}

func (m *Module) getImport(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	j, err := m.d.Store.GetImageImport(r.Context(), id)
	if err != nil {
		m.storeErr(w, r, err, "import")
		return
	}
	proj := m.projectOf(w, r, j.ProjectID, auth.ActionRead, "import")
	if proj == nil {
		return
	}
	app.WriteJSON(w, http.StatusOK, m.importView(proj, j))
}

// ---------- watches ----------

// mayWatch: watches are managed by those who may push (they also import)
// and by the security roles (CapSecurityPolicy, e.g. InfoSec).
func (m *Module) mayWatch(r *http.Request, proj *store.Project) bool {
	p := principal(r)
	return m.d.Auth.Can(r.Context(), p, proj, auth.ActionPush) || m.d.Auth.Can(r.Context(), p, proj, auth.ActionPolicy)
}

func (m *Module) loadWatchProject(w http.ResponseWriter, r *http.Request) *store.Project {
	proj := m.loadProject(w, r, auth.ActionRead)
	if proj == nil {
		return nil
	}
	if !m.mayWatch(r, proj) {
		deny(w, r)
		return nil
	}
	return proj
}

type watchView struct {
	*store.UpstreamWatch
	Project string `json:"project"`
	// NewVersion is the newer version seen upstream ("" when up to date).
	NewVersion string `json:"new_version"`
}

func newWatchView(p *store.Project, wt *store.UpstreamWatch) *watchView {
	v := &watchView{UpstreamWatch: wt, Project: p.Name}
	switch {
	case wt.Policy == store.PolicyDigest:
		if wt.CurrentDigest != "" && wt.LatestDigest != "" && wt.LatestDigest != wt.CurrentDigest {
			v.NewVersion = wt.Current + "@" + wt.LatestDigest
		}
	case wt.Latest != "" && wt.Current != "" && upstream.CompareVersions(wt.Latest, wt.Current) > 0:
		v.NewVersion = wt.Latest
	}
	return v
}

func (m *Module) listWatches(w http.ResponseWriter, r *http.Request) {
	proj := m.loadProject(w, r, auth.ActionRead)
	if proj == nil {
		return
	}
	ws, err := m.d.Store.ListWatches(r.Context(), proj.ID)
	if err != nil {
		m.internal(w, r, err)
		return
	}
	q := r.URL.Query()
	items := []*watchView{}
	for _, wt := range ws {
		if (q.Get("kind") != "" && wt.Kind != q.Get("kind")) || (q.Get("name") != "" && wt.Name != q.Get("name")) {
			continue
		}
		items = append(items, newWatchView(proj, wt))
	}
	app.WriteJSON(w, http.StatusOK, map[string]any{"items": items, "can_manage": m.mayWatch(r, proj)})
}

func (m *Module) findWatches(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	kind, format, name := q.Get("kind"), q.Get("format"), q.Get("name")
	if kind == "" || format == "" || name == "" {
		badRequest(w, "kind, format and name are required")
		return
	}
	ws, err := m.d.Store.ListWatchesFor(r.Context(), kind, format, name)
	if err != nil {
		m.internal(w, r, err)
		return
	}
	p := principal(r)
	items := []*watchView{}
	projects := map[int64]*store.Project{}
	for _, wt := range ws {
		proj, seen := projects[wt.ProjectID]
		if !seen {
			pp, err := m.d.Store.GetProject(r.Context(), wt.ProjectID)
			if err == nil && m.visible(r.Context(), p, pp) && m.d.Auth.Can(r.Context(), p, pp, auth.ActionRead) {
				proj = pp
			}
			projects[wt.ProjectID] = proj
		}
		if proj != nil {
			items = append(items, newWatchView(proj, wt))
		}
	}
	app.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

type watchBody struct {
	Kind       string `json:"kind"`
	Repository string `json:"repository"` // image: repository in the project
	Format     string `json:"format"`     // package: pypi | composer | npm | go
	Name       string `json:"name"`       // package name
	Upstream   string `json:"upstream"`   // image: "nginx:1.27" / "docker.io/library/nginx"; package: URL, "" (default) or "anchorage"
	Current    string `json:"current"`
	Policy     string `json:"policy"`
	AutoImport bool   `json:"auto_import"`
	Enabled    *bool  `json:"enabled"`
}

var packageFormats = map[string]bool{store.FormatPyPI: true, store.FormatComposer: true, store.FormatNpm: true, store.FormatGo: true}

func (m *Module) checker(w http.ResponseWriter) *watch.Checker {
	c := watch.For(m.d)
	if c == nil {
		app.WriteError(w, http.StatusNotImplemented, "upstream watches are not available")
	}
	return c
}

func (m *Module) createWatch(w http.ResponseWriter, r *http.Request) {
	proj := m.loadWatchProject(w, r)
	if proj == nil {
		return
	}
	c := m.checker(w)
	if c == nil {
		return
	}
	var in watchBody
	if !decode(w, r, &in) {
		return
	}
	wt := &store.UpstreamWatch{ProjectID: proj.ID, Kind: in.Kind, Enabled: in.Enabled == nil || *in.Enabled, CreatedBy: principal(r).Name,
		Current: strings.TrimSpace(in.Current), Policy: in.Policy}
	switch in.Kind {
	case store.WatchImage:
		if !store.ImagesAllowed(proj) {
			badRequest(w, "package repositories hold no images")
			return
		}
		ref, err := upstream.ParseRef(in.Upstream)
		if err != nil {
			badRequest(w, "upstream: "+err.Error())
			return
		}
		if !c.ImageHostAllowed(ref.Registry) && !c.ImageHostAllowed(ref.Host) {
			app.WriteError(w, http.StatusForbidden, "registry "+ref.Registry+" is not allowed (imports.allowed_registries)")
			return
		}
		repo := strings.Trim(strings.TrimSpace(in.Repository), "/")
		if repo == "" {
			repo = imports.DefaultRepository(ref)
		}
		if !docker.ValidRepository(proj.Name, repo) {
			badRequest(w, "repository: invalid repository name")
			return
		}
		if wt.Current == "" {
			wt.Current = ref.Tag
		}
		if !upstream.ValidTag(wt.Current) {
			badRequest(w, "current: the watched tag, e.g. 1.27 or latest")
			return
		}
		wt.Format, wt.Name, wt.Upstream, wt.AutoImport = store.FormatDocker, repo, ref.Repo(), in.AutoImport
		if wt.Policy == "" {
			wt.Policy = store.PolicyDigest
			if upstream.IsVersion(wt.Current) {
				wt.Policy = store.PolicySemver
			}
		}
		if wt.Policy == store.PolicySemver && !upstream.IsVersion(wt.Current) {
			badRequest(w, "policy semver needs a version tag (e.g. 1.27); use policy digest for "+wt.Current)
			return
		}
	case store.WatchPackage:
		if !packageFormats[in.Format] {
			badRequest(w, "format: pypi, composer, npm or go")
			return
		}
		name := strings.TrimSpace(in.Name)
		if name == "" || utf8.RuneCountInString(name) > 214 || strings.ContainsAny(name, " \t\r\n?#\\") {
			badRequest(w, "name: the package name")
			return
		}
		up := strings.TrimSpace(in.Upstream)
		switch strings.ToLower(up) {
		case "anchorage", "local", "hosted":
			up = ""
		case "":
			up = upstream.DefaultPackageUpstream[in.Format]
			if in.Format == store.FormatComposer && proj.ComposerProxyURL != "" {
				up = proj.ComposerProxyURL
			}
			if in.Format == store.FormatNpm && proj.NpmProxyURL != "" {
				up = proj.NpmProxyURL
			}
			if in.Format == store.FormatGo && proj.GoProxyURL != "" {
				up = proj.GoProxyURL
			}
			fallthrough
		default:
			norm, err := c.CheckPackageUpstream(in.Format, up)
			if err != nil {
				badRequest(w, "upstream: "+err.Error())
				return
			}
			up = norm
		}
		if wt.Current != "" && !upstream.IsVersion(wt.Current) {
			badRequest(w, "current: a version, e.g. 1.2.3")
			return
		}
		wt.Format, wt.Name, wt.Upstream, wt.Policy = in.Format, name, up, store.PolicySemver
	default:
		badRequest(w, "kind: image or package")
		return
	}
	if wt.Policy != store.PolicySemver && wt.Policy != store.PolicyDigest {
		badRequest(w, "policy: semver or digest")
		return
	}
	if err := m.d.Store.CreateWatch(r.Context(), wt); err != nil {
		if errors.Is(err, store.ErrConflict) {
			app.WriteError(w, http.StatusConflict, "this project already watches "+wt.Name+" ("+firstNonEmpty(wt.Upstream, "anchorage")+")")
			return
		}
		m.internal(w, r, err)
		return
	}
	m.audit(r, &proj.ID, "watch_create", wt.Format+":"+proj.Name+"/"+wt.Name,
		"upstream "+firstNonEmpty(wt.Upstream, "anchorage")+", "+wt.Policy+" "+wt.Current)
	app.WriteJSON(w, http.StatusCreated, newWatchView(proj, wt))
}

func firstNonEmpty(a ...string) string {
	for _, s := range a {
		if s != "" {
			return s
		}
	}
	return ""
}

// projectWatch loads watch {id} of project {name} for a change.
func (m *Module) projectWatch(w http.ResponseWriter, r *http.Request) (*store.Project, *store.UpstreamWatch) {
	proj := m.loadWatchProject(w, r)
	if proj == nil {
		return nil, nil
	}
	id, ok := pathID(w, r, "id")
	if !ok {
		return nil, nil
	}
	wt, err := m.d.Store.GetWatch(r.Context(), id)
	if err != nil || wt.ProjectID != proj.ID {
		notFound(w, "watch")
		return nil, nil
	}
	return proj, wt
}

func (m *Module) updateWatch(w http.ResponseWriter, r *http.Request) {
	proj, wt := m.projectWatch(w, r)
	if wt == nil {
		return
	}
	var in struct {
		Current    *string `json:"current"`
		Policy     *string `json:"policy"`
		AutoImport *bool   `json:"auto_import"`
		Enabled    *bool   `json:"enabled"`
	}
	if !decode(w, r, &in) {
		return
	}
	if in.Current != nil && strings.TrimSpace(*in.Current) != wt.Current {
		cur := strings.TrimSpace(*in.Current)
		if (wt.Kind == store.WatchImage && !upstream.ValidTag(cur)) || (wt.Kind == store.WatchPackage && cur != "" && !upstream.IsVersion(cur)) {
			badRequest(w, "current: invalid tag / version")
			return
		}
		wt.Current, wt.CurrentDigest = cur, ""
	}
	if in.Policy != nil {
		if wt.Kind == store.WatchPackage && *in.Policy != store.PolicySemver {
			badRequest(w, "package watches use policy semver")
			return
		}
		if *in.Policy != store.PolicySemver && *in.Policy != store.PolicyDigest {
			badRequest(w, "policy: semver or digest")
			return
		}
		if *in.Policy != wt.Policy {
			wt.Policy, wt.CurrentDigest = *in.Policy, ""
		}
	}
	if wt.Kind == store.WatchImage && wt.Policy == store.PolicySemver && !upstream.IsVersion(wt.Current) {
		badRequest(w, "policy semver needs a version tag")
		return
	}
	if in.AutoImport != nil {
		wt.AutoImport = *in.AutoImport && wt.Kind == store.WatchImage
	}
	if in.Enabled != nil {
		wt.Enabled = *in.Enabled
	}
	if err := m.d.Store.UpdateWatchSettings(r.Context(), wt); err != nil {
		m.storeErr(w, r, err, "watch")
		return
	}
	m.audit(r, &proj.ID, "watch_update", wt.Format+":"+proj.Name+"/"+wt.Name,
		"current "+wt.Current+", "+wt.Policy+", enabled "+strconv.FormatBool(wt.Enabled)+", auto_import "+strconv.FormatBool(wt.AutoImport))
	app.WriteJSON(w, http.StatusOK, newWatchView(proj, wt))
}

func (m *Module) deleteWatch(w http.ResponseWriter, r *http.Request) {
	proj, wt := m.projectWatch(w, r)
	if wt == nil {
		return
	}
	if err := m.d.Store.DeleteWatch(r.Context(), wt.ID); err != nil {
		m.storeErr(w, r, err, "watch")
		return
	}
	m.audit(r, &proj.ID, "watch_delete", wt.Format+":"+proj.Name+"/"+wt.Name, firstNonEmpty(wt.Upstream, "anchorage"))
	w.WriteHeader(http.StatusNoContent)
}

func (m *Module) checkWatch(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	wt, err := m.d.Store.GetWatch(r.Context(), id)
	if err != nil {
		m.storeErr(w, r, err, "watch")
		return
	}
	proj := m.projectOf(w, r, wt.ProjectID, auth.ActionRead, "watch")
	if proj == nil {
		return
	}
	if !m.mayWatch(r, proj) {
		deny(w, r)
		return
	}
	c := m.checker(w)
	if c == nil {
		return
	}
	res, err := c.Check(r.Context(), wt)
	out := map[string]any{"watch": newWatchView(proj, wt), "new": "", "notified": false}
	if res != nil {
		out["new"], out["notified"] = res.New, res.Notified
		if res.ImportID != 0 {
			out["import_id"] = res.ImportID
		}
	}
	if err != nil {
		out["error"] = err.Error()
	}
	app.WriteJSON(w, http.StatusOK, out)
}

// ---------- responsible person ----------

type ownerView struct {
	UserID      int64  `json:"user_id,omitempty"`
	Username    string `json:"username"`
	DisplayName string `json:"display_name"`
}

func (m *Module) getOwner(w http.ResponseWriter, r *http.Request) {
	proj := m.loadProject(w, r, auth.ActionRead)
	if proj == nil {
		return
	}
	u, err := m.d.Store.ProjectOwner(r.Context(), proj.ID)
	if err != nil {
		m.internal(w, r, err)
		return
	}
	if u == nil {
		app.WriteJSON(w, http.StatusOK, map[string]any{"owner": nil})
		return
	}
	app.WriteJSON(w, http.StatusOK, map[string]any{"owner": ownerView{UserID: u.ID, Username: u.Username, DisplayName: u.DisplayName}})
}

func (m *Module) putOwner(w http.ResponseWriter, r *http.Request) {
	proj := m.loadProject(w, r, auth.ActionSettings)
	if proj == nil {
		return
	}
	var in struct {
		Username string `json:"username"`
	}
	if !decode(w, r, &in) {
		return
	}
	name := strings.TrimSpace(in.Username)
	var u *store.User
	if name != "" {
		var err error
		if u, err = m.d.Store.GetUserByName(r.Context(), name); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				badRequest(w, "username: no such user")
				return
			}
			m.internal(w, r, err)
			return
		}
	}
	var uid int64
	if u != nil {
		uid = u.ID
	}
	if err := m.d.Store.SetProjectOwner(r.Context(), proj.ID, uid); err != nil {
		m.internal(w, r, err)
		return
	}
	m.audit(r, &proj.ID, "project_owner", "project:"+proj.Name, firstNonEmpty(name, "—"))
	if u == nil {
		app.WriteJSON(w, http.StatusOK, map[string]any{"owner": nil})
		return
	}
	app.WriteJSON(w, http.StatusOK, map[string]any{"owner": ownerView{UserID: u.ID, Username: u.Username, DisplayName: u.DisplayName}})
}
