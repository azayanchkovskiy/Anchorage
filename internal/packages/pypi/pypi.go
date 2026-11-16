// Package pypi implements a PyPI-compatible repository per project:
// twine "legacy" uploads, the PEP 503 / PEP 691 simple index, file
// downloads, a minimal JSON API and version deletion.
//
//	POST   /repository/pypi/{project}/            twine upload (also .../legacy/)
//	GET    /repository/pypi/{project}/simple/     project list
//	GET    /repository/pypi/{project}/simple/{name}/
//	GET    /repository/pypi/{project}/packages/{name}/{version}/{filename}
//	GET    /repository/pypi/{project}/pypi/{name}/json   (and /pypi/{name}/{version}/json)
//	DELETE /repository/pypi/{project}/packages/{name}/{version}
package pypi

import (
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"mime"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"anchorage/internal/app"
	"anchorage/internal/auth"
	"anchorage/internal/packages/pkgutil"
	"anchorage/internal/store"
)

const (
	prefix    = "/repository/pypi/{project}"
	jsonType  = "application/vnd.pypi.simple.v1+json"
	maxField  = 1 << 20  // 1 MiB per form field
	maxFields = 16 << 20 // 16 MiB of non-file fields in total
	// maxParts bounds the number of form parts (twine sends about 30).
	maxParts = 1000
	// partOverhead is charged per kept field on top of its name and value,
	// so empty fields with long names cannot bypass maxFields (R15).
	partOverhead = 64
	maxDescSize  = 256 << 10
)

type Module struct{ d *app.Deps }

func New(d *app.Deps) *Module { return &Module{d: d} }

func (m *Module) Register(mux *http.ServeMux) {
	for _, p := range []string{prefix, prefix + "/{$}", prefix + "/legacy", prefix + "/legacy/{$}"} {
		mux.HandleFunc("POST "+p, m.upload)
	}
	mux.HandleFunc("GET "+prefix+"/simple", addSlash)
	mux.HandleFunc("GET "+prefix+"/simple/{$}", m.simpleRoot)
	mux.HandleFunc("GET "+prefix+"/simple/{name}", addSlash)
	mux.HandleFunc("GET "+prefix+"/simple/{name}/{$}", m.simpleProject)
	mux.HandleFunc("GET "+prefix+"/packages/{name}/{version}/{filename}", m.download)
	mux.HandleFunc("DELETE "+prefix+"/packages/{name}/{version}", m.deleteVersion)
	mux.HandleFunc("GET "+prefix+"/pypi/{name}/json", m.jsonAPI)
	mux.HandleFunc("GET "+prefix+"/pypi/{name}/{version}/json", m.jsonAPI)
}

func addSlash(w http.ResponseWriter, r *http.Request) {
	u := *r.URL
	u.Path += "/"
	u.RawPath = ""
	http.Redirect(w, r, u.RequestURI(), http.StatusMovedPermanently)
}

// ---------- metadata ----------

type fileMeta struct {
	PackageType    string    `json:"packagetype,omitempty"`
	PythonVersion  string    `json:"python_version,omitempty"`
	RequiresPython string    `json:"requires_python,omitempty"`
	MD5            string    `json:"md5,omitempty"`
	UploadTime     time.Time `json:"upload_time"`
}

type versionMeta struct {
	DisplayName            string              `json:"display_name"`
	Summary                string              `json:"summary,omitempty"`
	Description            string              `json:"description,omitempty"`
	DescriptionContentType string              `json:"description_content_type,omitempty"`
	Author                 string              `json:"author,omitempty"`
	AuthorEmail            string              `json:"author_email,omitempty"`
	Maintainer             string              `json:"maintainer,omitempty"`
	License                string              `json:"license,omitempty"`
	HomePage               string              `json:"home_page,omitempty"`
	Keywords               string              `json:"keywords,omitempty"`
	RequiresPython         string              `json:"requires_python,omitempty"`
	RequiresDist           []string            `json:"requires_dist,omitempty"`
	Classifiers            []string            `json:"classifiers,omitempty"`
	ProjectURLs            []string            `json:"project_urls,omitempty"`
	Files                  map[string]fileMeta `json:"files"`
}

func parseMeta(raw json.RawMessage) *versionMeta {
	vm := &versionMeta{}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, vm)
	}
	if vm.Files == nil {
		vm.Files = map[string]fileMeta{}
	}
	return vm
}

var allowedExt = []string{".whl", ".tar.gz", ".zip", ".tar.bz2", ".tar.xz", ".tgz", ".egg"}

func validFilename(fn, normName string) bool {
	if fn == "" || len(fn) > 255 || strings.ContainsAny(fn, "/\\\x00") || strings.HasPrefix(fn, ".") || strings.Contains(fn, "..") {
		return false
	}
	ok := false
	lower := strings.ToLower(fn)
	for _, e := range allowedExt {
		if strings.HasSuffix(lower, e) {
			ok = true
		}
	}
	return ok && strings.HasPrefix(Normalize(fn), normName+"-")
}

// ---------- upload ----------

func (m *Module) upload(w http.ResponseWriter, r *http.Request) {
	d := m.d
	p, ok := pkgutil.Project(d, w, r, auth.ActionPush)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, pkgutil.MaxUpload+maxFields)
	mr, err := r.MultipartReader()
	if err != nil {
		app.WriteError(w, http.StatusBadRequest, "expected multipart/form-data upload")
		return
	}
	fields := map[string][]string{}
	var spool *pkgutil.Spool
	defer func() { spool.Close() }()
	var filename string
	var total int64
	parts := 0
	for {
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			uploadReadError(d, w, err)
			return
		}
		if parts++; parts > maxParts {
			app.WriteError(w, http.StatusRequestEntityTooLarge, "too many form fields")
			return
		}
		name := part.FormName()
		switch {
		case name == "content":
			if spool != nil {
				app.WriteError(w, http.StatusBadRequest, "multiple content parts")
				return
			}
			filename = part.FileName()
			if spool, err = pkgutil.NewSpool(part, pkgutil.MaxUpload); err != nil {
				uploadReadError(d, w, err)
				return
			}
		case part.FileName() != "": // gpg_signature, attestations, ...
			_, _ = io.Copy(io.Discard, part)
		default:
			b, err := io.ReadAll(io.LimitReader(part, maxField+1))
			if err != nil {
				uploadReadError(d, w, err)
				return
			}
			if len(b) > maxField {
				app.WriteError(w, http.StatusRequestEntityTooLarge, "form field "+name+" too large")
				return
			}
			if total += int64(len(name) + len(b) + partOverhead); total > maxFields {
				app.WriteError(w, http.StatusRequestEntityTooLarge, "form too large")
				return
			}
			fields[name] = append(fields[name], string(b))
		}
		part.Close()
	}
	get := func(k string) string {
		if v := fields[k]; len(v) > 0 {
			return strings.TrimSpace(v[0])
		}
		return ""
	}
	if a := get(":action"); a != "" && a != "file_upload" {
		app.WriteError(w, http.StatusBadRequest, "unsupported :action "+a)
		return
	}
	name, version := get("name"), get("version")
	if !ValidName(name) {
		app.WriteError(w, http.StatusBadRequest, "invalid or missing project name")
		return
	}
	if !ValidVersion(version) {
		app.WriteError(w, http.StatusBadRequest, "invalid or missing version (PEP 440)")
		return
	}
	if spool == nil {
		app.WriteError(w, http.StatusBadRequest, "missing content file")
		return
	}
	norm := Normalize(name)
	if !validFilename(filename, norm) {
		app.WriteError(w, http.StatusBadRequest, fmt.Sprintf("invalid filename %q for project %s", filename, norm))
		return
	}
	if s := strings.ToLower(get("sha256_digest")); s != "" && s != spool.SHA256 {
		app.WriteError(w, http.StatusBadRequest, "sha256_digest does not match uploaded content")
		return
	}
	if s := strings.ToLower(get("md5_digest")); s != "" && s != spool.MD5 {
		app.WriteError(w, http.StatusBadRequest, "md5_digest does not match uploaded content")
		return
	}

	desc := get("description")
	if len(desc) > maxDescSize {
		desc = desc[:maxDescSize]
	}
	fm := fileMeta{PackageType: get("filetype"), PythonVersion: get("pyversion"),
		RequiresPython: get("requires_python"), MD5: spool.MD5, UploadTime: time.Now().UTC()}
	_, err = pkgutil.Publish(r.Context(), d, pkgutil.Publication{
		Project: p, Format: store.FormatPyPI, Name: norm, Version: version,
		Files:     []pkgutil.File{{Name: filename, Spool: spool}},
		MediaType: "application/octet-stream",
		Metadata: func(prev json.RawMessage) (json.RawMessage, error) {
			vm := parseMeta(prev)
			set := func(dst *string, v string) {
				if *dst == "" {
					*dst = v
				}
			}
			set(&vm.DisplayName, name)
			set(&vm.Summary, get("summary"))
			set(&vm.Description, desc)
			set(&vm.DescriptionContentType, get("description_content_type"))
			set(&vm.Author, get("author"))
			set(&vm.AuthorEmail, get("author_email"))
			set(&vm.Maintainer, get("maintainer"))
			set(&vm.License, get("license"))
			set(&vm.HomePage, get("home_page"))
			set(&vm.Keywords, get("keywords"))
			set(&vm.RequiresPython, get("requires_python"))
			if len(vm.RequiresDist) == 0 {
				vm.RequiresDist = fields["requires_dist"]
			}
			if len(vm.Classifiers) == 0 {
				vm.Classifiers = fields["classifiers"]
			}
			if len(vm.ProjectURLs) == 0 {
				vm.ProjectURLs = fields["project_urls"]
			}
			vm.Files[filename] = fm
			return json.Marshal(vm)
		},
	})
	if err != nil {
		pkgutil.WriteUploadError(d, w, err)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	fmt.Fprintf(w, "OK: uploaded %s (%s %s)\n", filename, norm, version)
}

func uploadReadError(d *app.Deps, w http.ResponseWriter, err error) {
	var mbe *http.MaxBytesError
	if errors.As(err, &mbe) || errors.Is(err, pkgutil.ErrTooLarge) {
		pkgutil.WriteUploadError(d, w, err)
		return
	}
	app.WriteError(w, http.StatusBadRequest, "malformed upload: "+err.Error())
}

// ---------- simple index ----------

// wantJSON negotiates PEP 691 JSON vs HTML.
func wantJSON(r *http.Request) bool {
	if f := r.URL.Query().Get("format"); f != "" {
		return strings.HasSuffix(f, "+json")
	}
	bestJSON, bestHTML := -1.0, -1.0
	for _, part := range strings.Split(r.Header.Get("Accept"), ",") {
		mt, params, err := mime.ParseMediaType(strings.TrimSpace(part))
		if err != nil {
			continue
		}
		q := 1.0
		if qs, ok := params["q"]; ok {
			if f, err := strconv.ParseFloat(qs, 64); err == nil {
				q = f
			}
		}
		switch mt {
		case jsonType, "application/vnd.pypi.simple.latest+json":
			bestJSON = max(bestJSON, q)
		case "application/vnd.pypi.simple.v1+html", "application/vnd.pypi.simple.latest+html", "text/html", "*/*":
			bestHTML = max(bestHTML, q)
		}
	}
	return bestJSON > 0 && bestJSON > bestHTML
}

func writeIndex(w http.ResponseWriter, r *http.Request, asJSON bool, v any, htmlBody string) {
	w.Header().Set("Vary", "Accept")
	if asJSON {
		w.Header().Set("Content-Type", jsonType)
		_ = json.NewEncoder(w).Encode(v)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	io.WriteString(w, htmlBody)
}

func (m *Module) simpleRoot(w http.ResponseWriter, r *http.Request) {
	p, ok := pkgutil.Project(m.d, w, r, auth.ActionPull)
	if !ok {
		return
	}
	names, err := m.d.Store.ListPackageNames(r.Context(), p.ID, store.FormatPyPI)
	if err != nil {
		pkgutil.InternalError(m.d, w, err)
		return
	}
	type proj struct {
		Name string `json:"name"`
	}
	projects := []proj{}
	var b strings.Builder
	b.WriteString("<!DOCTYPE html>\n<html>\n<head>\n<meta name=\"pypi:repository-version\" content=\"1.1\">\n<title>Simple index</title>\n</head>\n<body>\n")
	for _, n := range names {
		projects = append(projects, proj{n})
		fmt.Fprintf(&b, "<a href=\"%s/\">%s</a><br/>\n", html.EscapeString(url.PathEscape(n)), html.EscapeString(n))
	}
	b.WriteString("</body>\n</html>\n")
	writeIndex(w, r, wantJSON(r), map[string]any{"meta": map[string]string{"api-version": "1.1"}, "projects": projects}, b.String())
}

type indexFile struct {
	Filename       string            `json:"filename"`
	URL            string            `json:"url"`
	Hashes         map[string]string `json:"hashes"`
	RequiresPython string            `json:"requires-python,omitempty"`
	Size           int64             `json:"size"`
	UploadTime     string            `json:"upload-time"`
	version        string
}

// releases loads all versions of a normalized name with their files, sorted by version.
func (m *Module) releases(r *http.Request, p *store.Project, norm string) ([]*store.Artifact, map[int64][]*store.ArtifactFile, error) {
	arts, err := m.d.Store.ListArtifacts(r.Context(), store.ArtifactFilter{ProjectID: p.ID, Format: store.FormatPyPI, Name: norm})
	if err != nil {
		return nil, nil, err
	}
	sort.SliceStable(arts, func(i, j int) bool { return CompareVersions(arts[i].Version, arts[j].Version) < 0 })
	files := map[int64][]*store.ArtifactFile{}
	for _, a := range arts {
		fs, err := m.d.Store.ListArtifactFiles(r.Context(), a.ID)
		if err != nil {
			return nil, nil, err
		}
		files[a.ID] = fs
	}
	return arts, files, nil
}

func fileURL(norm, version, filename string) string {
	return "packages/" + url.PathEscape(norm) + "/" + url.PathEscape(version) + "/" + url.PathEscape(filename)
}

func (m *Module) simpleProject(w http.ResponseWriter, r *http.Request) {
	p, ok := pkgutil.Project(m.d, w, r, auth.ActionPull)
	if !ok {
		return
	}
	name := r.PathValue("name")
	norm := Normalize(name)
	if norm != name {
		u := "/repository/pypi/" + url.PathEscape(p.Name) + "/simple/" + url.PathEscape(norm) + "/"
		if r.URL.RawQuery != "" {
			u += "?" + r.URL.RawQuery
		}
		http.Redirect(w, r, u, http.StatusMovedPermanently)
		return
	}
	arts, files, err := m.releases(r, p, norm)
	if err != nil {
		pkgutil.InternalError(m.d, w, err)
		return
	}
	if len(arts) == 0 {
		app.WriteError(w, http.StatusNotFound, "project "+norm+" not found")
		return
	}
	var list []indexFile
	versions := []string{}
	for _, a := range arts {
		versions = append(versions, a.Version)
		vm := parseMeta(a.Metadata)
		for _, f := range files[a.ID] {
			fm := vm.Files[f.Filename]
			rp := fm.RequiresPython
			if rp == "" {
				rp = vm.RequiresPython
			}
			ut := fm.UploadTime
			if ut.IsZero() {
				ut = f.CreatedAt
			}
			list = append(list, indexFile{Filename: f.Filename, URL: "../../" + fileURL(norm, a.Version, f.Filename),
				Hashes: map[string]string{"sha256": f.SHA256}, RequiresPython: rp, Size: f.Size,
				UploadTime: ut.UTC().Format("2006-01-02T15:04:05.000000Z"), version: a.Version})
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "<!DOCTYPE html>\n<html>\n<head>\n<meta name=\"pypi:repository-version\" content=\"1.1\">\n<title>Links for %s</title>\n</head>\n<body>\n<h1>Links for %s</h1>\n",
		html.EscapeString(norm), html.EscapeString(norm))
	for _, f := range list {
		attr := ""
		if f.RequiresPython != "" {
			attr = ` data-requires-python="` + html.EscapeString(f.RequiresPython) + `"`
		}
		fmt.Fprintf(&b, "<a href=\"%s#sha256=%s\"%s>%s</a><br/>\n", html.EscapeString(f.URL), f.Hashes["sha256"], attr, html.EscapeString(f.Filename))
	}
	b.WriteString("</body>\n</html>\n")
	if list == nil {
		list = []indexFile{}
	}
	writeIndex(w, r, wantJSON(r), map[string]any{"meta": map[string]string{"api-version": "1.1"}, "name": norm,
		"versions": versions, "files": list}, b.String())
}

// ---------- download / delete ----------

func (m *Module) download(w http.ResponseWriter, r *http.Request) {
	p, ok := pkgutil.Project(m.d, w, r, auth.ActionPull)
	if !ok {
		return
	}
	a, err := m.d.Store.FindArtifact(r.Context(), p.ID, store.FormatPyPI, Normalize(r.PathValue("name")), r.PathValue("version"))
	if err != nil {
		notFoundOr500(m.d, w, err, "version not found")
		return
	}
	f, err := pkgutil.FindFile(r.Context(), m.d, a, r.PathValue("filename"))
	if err != nil {
		notFoundOr500(m.d, w, err, "file not found")
		return
	}
	pkgutil.ServeFile(m.d, w, r, p, a, f, "application/octet-stream")
}

func notFoundOr500(d *app.Deps, w http.ResponseWriter, err error, msg string) {
	if errors.Is(err, store.ErrNotFound) {
		app.WriteError(w, http.StatusNotFound, msg)
		return
	}
	pkgutil.InternalError(d, w, err)
}

func (m *Module) deleteVersion(w http.ResponseWriter, r *http.Request) {
	p, ok := pkgutil.Project(m.d, w, r, auth.ActionDelete)
	if !ok {
		return
	}
	a, err := m.d.Store.FindArtifact(r.Context(), p.ID, store.FormatPyPI, Normalize(r.PathValue("name")), r.PathValue("version"))
	if err != nil {
		notFoundOr500(m.d, w, err, "version not found")
		return
	}
	if err := pkgutil.DeleteVersion(r.Context(), m.d, p, a); err != nil {
		pkgutil.InternalError(m.d, w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---------- JSON API ----------

type jsonFile struct {
	Filename       string            `json:"filename"`
	URL            string            `json:"url"`
	Digests        map[string]string `json:"digests"`
	MD5            string            `json:"md5_digest"`
	Size           int64             `json:"size"`
	PackageType    string            `json:"packagetype"`
	PythonVersion  string            `json:"python_version"`
	RequiresPython *string           `json:"requires_python"`
	UploadTime     string            `json:"upload_time_iso_8601"`
	Yanked         bool              `json:"yanked"`
}

func (m *Module) jsonAPI(w http.ResponseWriter, r *http.Request) {
	p, ok := pkgutil.Project(m.d, w, r, auth.ActionPull)
	if !ok {
		return
	}
	norm := Normalize(r.PathValue("name"))
	arts, files, err := m.releases(r, p, norm)
	if err != nil {
		pkgutil.InternalError(m.d, w, err)
		return
	}
	if len(arts) == 0 {
		app.WriteError(w, http.StatusNotFound, "project "+norm+" not found")
		return
	}
	var chosen *store.Artifact
	if v := r.PathValue("version"); v != "" {
		for _, a := range arts {
			if a.Version == v {
				chosen = a
			}
		}
		if chosen == nil {
			app.WriteError(w, http.StatusNotFound, "version not found")
			return
		}
	} else {
		chosen = arts[len(arts)-1]
		for i := len(arts) - 1; i >= 0; i-- {
			if !IsPrerelease(arts[i].Version) {
				chosen = arts[i]
				break
			}
		}
	}
	base := pkgutil.BaseURL(m.d, r) + "/repository/pypi/" + url.PathEscape(p.Name) + "/"
	releases := map[string][]jsonFile{}
	for _, a := range arts {
		vm := parseMeta(a.Metadata)
		list := []jsonFile{}
		for _, f := range files[a.ID] {
			fm := vm.Files[f.Filename]
			var rp *string
			if s := fm.RequiresPython; s != "" {
				rp = &s
			} else if vm.RequiresPython != "" {
				rp = &vm.RequiresPython
			}
			ut := fm.UploadTime
			if ut.IsZero() {
				ut = f.CreatedAt
			}
			list = append(list, jsonFile{Filename: f.Filename, URL: base + fileURL(norm, a.Version, f.Filename),
				Digests: map[string]string{"sha256": f.SHA256, "md5": fm.MD5}, MD5: fm.MD5, Size: f.Size,
				PackageType: fm.PackageType, PythonVersion: fm.PythonVersion, RequiresPython: rp,
				UploadTime: ut.UTC().Format(time.RFC3339)})
		}
		releases[a.Version] = list
	}
	vm := parseMeta(chosen.Metadata)
	display := vm.DisplayName
	if display == "" {
		display = norm
	}
	info := map[string]any{
		"name": display, "version": chosen.Version, "summary": vm.Summary, "description": vm.Description,
		"description_content_type": vm.DescriptionContentType, "author": vm.Author, "author_email": vm.AuthorEmail,
		"maintainer": vm.Maintainer, "license": vm.License, "home_page": vm.HomePage, "keywords": vm.Keywords,
		"requires_python": vm.RequiresPython, "requires_dist": vm.RequiresDist, "classifiers": nonNil(vm.Classifiers),
		"project_urls": vm.ProjectURLs, "package_url": base + "simple/" + norm + "/",
		"release_url": base + "pypi/" + norm + "/" + chosen.Version + "/json", "yanked": false,
	}
	resp := map[string]any{"info": info, "releases": releases, "urls": releases[chosen.Version], "last_serial": chosen.ID}
	if r.PathValue("version") != "" {
		delete(resp, "releases")
	}
	app.WriteJSON(w, http.StatusOK, resp)
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
