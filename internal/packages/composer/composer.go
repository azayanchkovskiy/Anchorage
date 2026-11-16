// Package composer implements a Composer (v2) repository per project.
//
//	PUT    /repository/composer/{project}/upload[?version=X]            zip body
//	PUT    /repository/composer/{project}/packages/{vendor}/{package}/{version}
//	DELETE /repository/composer/{project}/packages/{vendor}/{package}/{version}
//	GET    /repository/composer/{project}/packages.json
//	GET    /repository/composer/{project}/p2/{vendor}/{package}.json   (and ~dev.json)
//	GET    /repository/composer/{project}/dist/{vendor}/{package}/{version}.zip
//	GET    /repository/composer/{project}/proxy-dist/{vendor}/{package}/{version}.zip
//
// When the project has ComposerProxyURL set, the repository additionally acts
// as a caching proxy of that upstream (see proxy.go).
package composer

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"

	"anchorage/internal/app"
	"anchorage/internal/auth"
	"anchorage/internal/packages/pkgutil"
	"anchorage/internal/store"
)

const (
	prefix          = "/repository/composer/{project}"
	maxComposerJSON = 1 << 20
)

type Module struct {
	d        *app.Deps
	px       *proxy
	scanWarn sync.Once // "scanning disabled" warning (prevent_vulnerable + proxy)
}

func New(d *app.Deps) *Module { return &Module{d: d, px: newProxy()} }

func (m *Module) Register(mux *http.ServeMux) {
	mux.HandleFunc("PUT "+prefix+"/upload", m.upload)
	mux.HandleFunc("POST "+prefix+"/upload", m.upload)
	mux.HandleFunc("PUT "+prefix+"/packages/{vendor}/{package}/{version}", m.upload)
	mux.HandleFunc("DELETE "+prefix+"/packages/{vendor}/{package}/{version}", m.deleteVersion)
	mux.HandleFunc("GET "+prefix+"/packages.json", m.packagesJSON)
	mux.HandleFunc("GET "+prefix+"/p2/{vendor}/{file}", m.p2)
	mux.HandleFunc("GET "+prefix+"/dist/{vendor}/{package}/{file}", m.dist)
	mux.HandleFunc("GET "+prefix+"/proxy-dist/{vendor}/{package}/{file}", m.proxyDist)
	mux.HandleFunc("DELETE "+prefix+"/reservations/{vendor}/{package}", m.releaseName)
}

// meta is stored in store.Artifact.Metadata.
type meta struct {
	Composer          map[string]any `json:"composer"`
	VersionNormalized string         `json:"version_normalized"`
	SHA1              string         `json:"sha1"`
	Dev               bool           `json:"dev"`
	// Set for artifacts cached from the project's Composer proxy upstream.
	Proxied   bool   `json:"proxied,omitempty"`
	Upstream  string `json:"upstream,omitempty"`  // upstream dist URL
	Reference string `json:"reference,omitempty"` // upstream dist.reference (e.g. git commit)
}

// findComposerJSON locates composer.json at the archive root or inside a
// single top-level directory (GitHub-style zipballs).
func findComposerJSON(zr *zip.Reader) (*zip.File, error) {
	var top string
	single := true
	byName := map[string]*zip.File{}
	for _, f := range zr.File {
		name := strings.TrimPrefix(f.Name, "./")
		if strings.HasPrefix(name, "/") || strings.Contains(name, "\\") || strings.Contains(name, "../") {
			return nil, errors.New("archive contains unsafe paths")
		}
		byName[name] = f
		first, _, _ := strings.Cut(name, "/")
		if !strings.Contains(name, "/") {
			single = false // file at root
		}
		if top == "" {
			top = first
		} else if top != first {
			single = false
		}
	}
	if f, ok := byName["composer.json"]; ok {
		return f, nil
	}
	if single && top != "" {
		if f, ok := byName[top+"/composer.json"]; ok {
			return f, nil
		}
	}
	return nil, errors.New("composer.json not found at archive root or in a single top-level directory")
}

func (m *Module) upload(w http.ResponseWriter, r *http.Request) {
	d := m.d
	p, ok := pkgutil.Project(d, w, r, auth.ActionPush)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, pkgutil.MaxUpload)
	spool, err := pkgutil.NewSpool(r.Body, pkgutil.MaxUpload)
	if err != nil {
		pkgutil.WriteUploadError(d, w, err)
		return
	}
	defer spool.Close()
	zr, err := pkgutil.OpenZip(spool.ReaderAt(), spool.Size)
	if errors.Is(err, pkgutil.ErrZipTooManyEntries) {
		app.WriteError(w, http.StatusRequestEntityTooLarge, err.Error())
		return
	}
	if err != nil {
		app.WriteError(w, http.StatusBadRequest, "body is not a valid zip archive")
		return
	}
	cf, err := findComposerJSON(zr)
	if err != nil {
		app.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	rc, err := cf.Open()
	if err != nil {
		app.WriteError(w, http.StatusBadRequest, "cannot read composer.json: "+err.Error())
		return
	}
	raw, err := io.ReadAll(io.LimitReader(rc, maxComposerJSON+1))
	rc.Close()
	if err != nil || len(raw) > maxComposerJSON {
		app.WriteError(w, http.StatusBadRequest, "cannot read composer.json (corrupt or too large)")
		return
	}
	var cj map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&cj); err != nil || cj == nil {
		app.WriteError(w, http.StatusBadRequest, "composer.json is not a JSON object")
		return
	}
	name, _ := cj["name"].(string)
	name = strings.ToLower(strings.TrimSpace(name))
	if !ValidName(name) {
		app.WriteError(w, http.StatusBadRequest, "composer.json: missing or invalid \"name\" (vendor/package)")
		return
	}
	if v, pk := r.PathValue("vendor"), r.PathValue("package"); v != "" && strings.ToLower(v+"/"+pk) != name {
		app.WriteError(w, http.StatusBadRequest, "URL package "+v+"/"+pk+" does not match composer.json name "+name)
		return
	}
	version := r.PathValue("version")
	if version == "" {
		version = r.URL.Query().Get("version")
	}
	if version == "" {
		version, _ = cj["version"].(string)
	}
	version = strings.TrimSpace(version)
	if version == "" {
		app.WriteError(w, http.StatusBadRequest, "version is required (URL, ?version= or composer.json \"version\")")
		return
	}
	norm, err := NormalizeVersion(version)
	if err != nil {
		app.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	delete(cj, "version")
	delete(cj, "version_normalized")
	delete(cj, "dist")
	delete(cj, "source")
	cj["name"] = name
	_, pkgName, _ := strings.Cut(name, "/")
	filename := pkgName + "-" + version + ".zip"
	_, err = pkgutil.Publish(r.Context(), d, pkgutil.Publication{
		Project: p, Format: store.FormatComposer, Name: name, Version: version,
		Files: []pkgutil.File{{Name: filename, Spool: spool}}, Immutable: true, MediaType: "application/zip",
		Metadata: func(json.RawMessage) (json.RawMessage, error) {
			return json.Marshal(meta{Composer: cj, VersionNormalized: norm, SHA1: spool.SHA1, Dev: IsDev(norm)})
		},
	})
	if err != nil {
		pkgutil.WriteUploadError(d, w, err)
		return
	}
	app.WriteJSON(w, http.StatusCreated, map[string]any{"name": name, "version": version,
		"version_normalized": norm, "shasum": spool.SHA1, "url": m.distURL(r, p, name, version)})
}

func (m *Module) distURL(r *http.Request, p *store.Project, name, version string) string {
	return pkgutil.BaseURL(m.d, r) + "/repository/composer/" + url.PathEscape(p.Name) + "/dist/" + name + "/" + url.PathEscape(version) + ".zip"
}

func (m *Module) packagesJSON(w http.ResponseWriter, r *http.Request) {
	p, ok := pkgutil.Project(m.d, w, r, auth.ActionPull)
	if !ok {
		return
	}
	names, err := m.d.Store.ListPackageNames(r.Context(), p.ID, store.FormatComposer)
	if err != nil {
		pkgutil.InternalError(m.d, w, err)
		return
	}
	if names == nil {
		names = []string{}
	}
	doc := map[string]any{
		"packages":     []any{},
		"metadata-url": "/repository/composer/" + url.PathEscape(p.Name) + "/p2/%package%.json",
	}
	// In proxy mode the set of packages is unknown: Composer would only ask
	// for names listed in available-packages, so the key must be omitted.
	if p.ComposerProxyURL == "" {
		doc["available-packages"] = names
	}
	app.WriteJSON(w, http.StatusOK, doc)
}

func (m *Module) lookup(w http.ResponseWriter, r *http.Request, action auth.Action, version string) (*store.Project, *store.Artifact, bool) {
	p, ok := pkgutil.Project(m.d, w, r, action)
	if !ok {
		return nil, nil, false
	}
	name := strings.ToLower(r.PathValue("vendor") + "/" + r.PathValue("package"))
	a, err := m.d.Store.FindArtifact(r.Context(), p.ID, store.FormatComposer, name, version)
	if errors.Is(err, store.ErrNotFound) {
		app.WriteError(w, http.StatusNotFound, "version not found")
		return nil, nil, false
	}
	if err != nil {
		pkgutil.InternalError(m.d, w, err)
		return nil, nil, false
	}
	return p, a, true
}

func (m *Module) dist(w http.ResponseWriter, r *http.Request) {
	file := r.PathValue("file")
	if path.Ext(file) != ".zip" {
		app.WriteError(w, http.StatusNotFound, "not found")
		return
	}
	p, a, ok := m.lookup(w, r, auth.ActionPull, strings.TrimSuffix(file, ".zip"))
	if !ok {
		return
	}
	if artifactMeta(a).Proxied {
		// A version cached from the upstream before the name became hosted
		// (its /dist/ URL may be in old composer.lock files) is not served:
		// hosted names are canonical (R6-1).
		reserved, _, err := m.d.Store.ComposerNameState(r.Context(), p.ID, a.Name)
		if err != nil {
			pkgutil.InternalError(m.d, w, err)
			return
		}
		if reserved {
			app.WriteError(w, http.StatusNotFound, "version not found (package "+a.Name+" is hosted in this project; upstream versions are not served)")
			return
		}
	}
	m.serveArtifact(w, r, p, a)
}

func (m *Module) deleteVersion(w http.ResponseWriter, r *http.Request) {
	p, a, ok := m.lookup(w, r, auth.ActionDelete, r.PathValue("version"))
	if !ok {
		return
	}
	if err := pkgutil.DeleteVersion(r.Context(), m.d, p, a); err != nil {
		pkgutil.InternalError(m.d, w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// releaseName lifts the hosted reservation of a package name that has no
// hosted versions left, so the upstream (and versions cached from it) are
// used again for it. Requires the delete permission.
func (m *Module) releaseName(w http.ResponseWriter, r *http.Request) {
	p, ok := pkgutil.Project(m.d, w, r, auth.ActionDelete)
	if !ok {
		return
	}
	name := strings.ToLower(r.PathValue("vendor") + "/" + r.PathValue("package"))
	arts, err := m.d.Store.ListArtifacts(r.Context(), store.ArtifactFilter{ProjectID: p.ID, Format: store.FormatComposer, Name: name})
	if err != nil {
		pkgutil.InternalError(m.d, w, err)
		return
	}
	if hasHosted(arts) {
		app.WriteError(w, http.StatusConflict, "package "+name+" still has uploaded versions; delete them first")
		return
	}
	if err := m.d.Store.ReleaseComposerName(r.Context(), p.ID, name); errors.Is(err, store.ErrNotFound) {
		app.WriteError(w, http.StatusNotFound, "package name "+name+" is not reserved")
		return
	} else if err != nil {
		pkgutil.InternalError(m.d, w, err)
		return
	}
	m.d.Store.Audit(r.Context(), store.AuditEntry{Username: auth.FromContext(r.Context()).Name, ProjectID: &p.ID,
		Action: "composer_release_name", Resource: store.FormatComposer + ":" + p.Name + "/" + name})
	w.WriteHeader(http.StatusNoContent)
}
