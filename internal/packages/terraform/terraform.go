// Package terraform implements the Terraform Module Registry Protocol per
// project, plus uploads and deletes.
//
// Service discovery (host-level, anonymous):
//
//	GET /.well-known/terraform.json  ->  {"modules.v1":"/repository/terraform/v1/modules/"}
//
// Module endpoints ({project} is the Terraform namespace):
//
//	GET    /repository/terraform/v1/modules/{project}/{name}/{system}/versions
//	GET    /repository/terraform/v1/modules/{project}/{name}/{system}/{version}/download        204 + X-Terraform-Get
//	GET    /repository/terraform/v1/modules/{project}/{name}/{system}/{version}/archive.tar.gz   the tarball
//	PUT    /repository/terraform/v1/modules/{project}/{name}/{system}/{version}                  upload a module (.tar.gz body)
//	DELETE /repository/terraform/v1/modules/{project}/{name}/{system}/{version}
//
// A module version is stored as one artifact (format "terraform") whose name
// is "{name}/{system}" and whose single file is module.tar.gz. Versions are
// immutable. The upload is not a Terraform-standard operation (the protocol
// is read-only); it mirrors how the other package formats publish.
package terraform

import (
	"archive/tar"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"regexp"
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
	// DiscoveryPath is the host-level service-discovery document.
	DiscoveryPath = "/.well-known/terraform.json"
	// modulesBase is the modules.v1 base URL returned by discovery. It must
	// end with a slash; Terraform appends {namespace}/{name}/{system}/...
	modulesBase = "/repository/terraform/v1/modules/"
	// prefix is the routing pattern for the module endpoints.
	prefix = "/repository/terraform/v1/modules/{project}/{name}/{system}"

	archiveName = "module.tar.gz"

	maxUpload       int64 = 100 << 20 // compressed upload cap
	maxUncompressed int64 = 512 << 20 // decompression cap (archive-bomb guard)
)

// A module name or target system: a single safe path segment.
var reSegment = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._-]*$`)

// A module version: semver without a leading "v", optional pre-release /
// build metadata.
var reVersion = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z][0-9A-Za-z.-]*)*$`)

func validSegment(s string) bool { return len(s) <= 128 && reSegment.MatchString(s) }
func validVersion(s string) bool { return len(s) <= 128 && reVersion.MatchString(s) }

type Module struct{ d *app.Deps }

func New(d *app.Deps) *Module { return &Module{d: d} }

func (m *Module) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET "+DiscoveryPath, m.discovery)
	mux.HandleFunc("GET "+prefix+"/versions", m.versions)
	mux.HandleFunc("GET "+prefix+"/{version}/download", m.download)
	mux.HandleFunc("GET "+prefix+"/{version}/archive.tar.gz", m.archive)
	mux.HandleFunc("PUT "+prefix+"/{version}", m.put)
	mux.HandleFunc("DELETE "+prefix+"/{version}", m.del)
}

// discovery is the anonymous service-discovery document. It advertises only
// the module protocol (providers are not implemented).
func (m *Module) discovery(w http.ResponseWriter, r *http.Request) {
	app.WriteJSON(w, http.StatusOK, map[string]string{"modules.v1": modulesBase})
}

type meta struct {
	Name   string    `json:"name"`
	System string    `json:"system"`
	Time   time.Time `json:"time"`
	Files  int       `json:"files"`
}

// moduleName is the artifact name holding both the module name and its target
// system, so (project, name, system) is unique.
func moduleName(name, system string) string { return name + "/" + system }

// params reads and validates the {name}/{system} path values.
func params(w http.ResponseWriter, r *http.Request) (name, system string, ok bool) {
	name, system = r.PathValue("name"), r.PathValue("system")
	if !validSegment(name) || !validSegment(system) {
		app.WriteError(w, http.StatusNotFound, "module not found")
		return "", "", false
	}
	return name, system, true
}

type versionsResp struct {
	Modules []struct {
		Versions []struct {
			Version string `json:"version"`
		} `json:"versions"`
	} `json:"modules"`
}

func (m *Module) versions(w http.ResponseWriter, r *http.Request) {
	p, ok := pkgutil.Project(m.d, w, r, auth.ActionPull)
	if !ok {
		return
	}
	name, system, ok := params(w, r)
	if !ok {
		return
	}
	arts, err := m.d.Store.ListArtifacts(r.Context(), store.ArtifactFilter{
		ProjectID: p.ID, Format: store.FormatTerraform, Name: moduleName(name, system)})
	if err != nil {
		pkgutil.InternalError(m.d, w, err)
		return
	}
	if len(arts) == 0 {
		app.WriteError(w, http.StatusNotFound, "module not found")
		return
	}
	all := make([]string, 0, len(arts))
	for _, a := range arts {
		all = append(all, a.Version)
	}
	sortVersions(all)
	var resp versionsResp
	resp.Modules = make([]struct {
		Versions []struct {
			Version string `json:"version"`
		} `json:"versions"`
	}, 1)
	for _, v := range all {
		resp.Modules[0].Versions = append(resp.Modules[0].Versions, struct {
			Version string `json:"version"`
		}{v})
	}
	app.WriteJSON(w, http.StatusOK, resp)
}

func (m *Module) find(w http.ResponseWriter, r *http.Request, p *store.Project) (*store.Artifact, bool) {
	name, system, ok := params(w, r)
	if !ok {
		return nil, false
	}
	version := r.PathValue("version")
	if !validVersion(version) {
		app.WriteError(w, http.StatusNotFound, "module version not found")
		return nil, false
	}
	a, err := m.d.Store.FindArtifact(r.Context(), p.ID, store.FormatTerraform, moduleName(name, system), version)
	if errors.Is(err, store.ErrNotFound) {
		app.WriteError(w, http.StatusNotFound, "module version not found")
		return nil, false
	}
	if err != nil {
		pkgutil.InternalError(m.d, w, err)
		return nil, false
	}
	return a, true
}

// download answers 204 with X-Terraform-Get pointing at the archive endpoint.
func (m *Module) download(w http.ResponseWriter, r *http.Request) {
	p, ok := pkgutil.Project(m.d, w, r, auth.ActionPull)
	if !ok {
		return
	}
	a, ok := m.find(w, r, p)
	if !ok {
		return
	}
	name, system := r.PathValue("name"), r.PathValue("system")
	// Absolute URL + archive hint so go-getter treats it as a tar.gz over HTTP.
	url := pkgutil.BaseURL(m.d, r) + modulesBase + p.Name + "/" + name + "/" + system + "/" + a.Version + "/archive.tar.gz?archive=tar.gz"
	w.Header().Set("X-Terraform-Get", url)
	w.WriteHeader(http.StatusNoContent)
}

// archive streams the stored module tarball.
func (m *Module) archive(w http.ResponseWriter, r *http.Request) {
	p, ok := pkgutil.Project(m.d, w, r, auth.ActionPull)
	if !ok {
		return
	}
	a, ok := m.find(w, r, p)
	if !ok {
		return
	}
	f, err := pkgutil.FindFile(r.Context(), m.d, a, archiveName)
	if err != nil {
		app.WriteError(w, http.StatusNotFound, "archive not found")
		return
	}
	pkgutil.ServeFile(m.d, w, r, p, a, f, "application/gzip")
}

func (m *Module) put(w http.ResponseWriter, r *http.Request) {
	d := m.d
	p, ok := pkgutil.Project(d, w, r, auth.ActionPush)
	if !ok {
		return
	}
	name, system, ok := params(w, r)
	if !ok {
		return
	}
	version := r.PathValue("version")
	if !validVersion(version) {
		app.WriteError(w, http.StatusBadRequest, "invalid module version")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxUpload)
	spool, err := pkgutil.NewSpool(r.Body, maxUpload)
	if err != nil {
		pkgutil.WriteUploadError(d, w, err)
		return
	}
	defer spool.Close()
	files, err := inspectTarGz(spool.ReaderAt(), spool.Size)
	if err != nil {
		app.WriteError(w, http.StatusBadRequest, "invalid module archive: "+err.Error())
		return
	}
	md := meta{Name: name, System: system, Time: time.Now().UTC().Truncate(time.Second), Files: files}
	_, err = pkgutil.Publish(r.Context(), d, pkgutil.Publication{
		Project: p, Format: store.FormatTerraform, Name: moduleName(name, system), Version: version,
		Files:     []pkgutil.File{{Name: archiveName, Spool: spool}},
		Immutable: true, MediaType: "application/gzip",
		Metadata: func(json.RawMessage) (json.RawMessage, error) { return json.Marshal(md) },
	})
	if err != nil {
		if errors.Is(err, pkgutil.ErrConflict) {
			app.WriteError(w, http.StatusConflict,
				fmt.Sprintf("%s/%s@%s already exists: versions are immutable", name, system, version))
			return
		}
		pkgutil.WriteUploadError(d, w, err)
		return
	}
	app.WriteJSON(w, http.StatusCreated, map[string]any{"name": name, "system": system, "version": version})
}

func (m *Module) del(w http.ResponseWriter, r *http.Request) {
	p, ok := pkgutil.Project(m.d, w, r, auth.ActionDelete)
	if !ok {
		return
	}
	a, ok := m.find(w, r, p)
	if !ok {
		return
	}
	if err := pkgutil.DeleteVersion(r.Context(), m.d, p, a); err != nil {
		pkgutil.InternalError(m.d, w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// inspectTarGz validates that the upload is a well-formed, non-empty .tar.gz
// without path-escaping entries, bounding the decompressed size against an
// archive bomb. It returns the number of regular files.
func inspectTarGz(ra io.ReaderAt, size int64) (int, error) {
	gz, err := gzip.NewReader(io.NewSectionReader(ra, 0, size))
	if err != nil {
		return 0, fmt.Errorf("not a gzip archive: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(io.LimitReader(gz, maxUncompressed+1))
	var files int
	var total int64
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return 0, errors.New("not a valid tar archive")
		}
		clean := path.Clean("/" + strings.ReplaceAll(h.Name, "\\", "/"))
		if h.Name == "" || strings.HasPrefix(h.Name, "/") || clean == "/.." || strings.HasPrefix(clean, "/../") {
			return 0, fmt.Errorf("entry %q has an invalid path", h.Name)
		}
		if h.Typeflag == tar.TypeReg || h.Typeflag == tar.TypeRegA {
			files++
		}
		if h.Size > 0 {
			total += h.Size
		}
		if total > maxUncompressed {
			return 0, errors.New("uncompressed size too large")
		}
	}
	if files == 0 {
		return 0, errors.New("archive contains no files")
	}
	return files, nil
}

// sortVersions orders semver-ish version strings ascending (numeric by
// major.minor.patch, pre-release before its release, else lexical).
func sortVersions(v []string) {
	sort.Slice(v, func(i, j int) bool { return lessVersion(v[i], v[j]) })
}

func lessVersion(a, b string) bool {
	an, apre := splitVersion(a)
	bn, bpre := splitVersion(b)
	for k := 0; k < 3; k++ {
		if an[k] != bn[k] {
			return an[k] < bn[k]
		}
	}
	// A pre-release precedes the corresponding release.
	if (apre == "") != (bpre == "") {
		return apre != ""
	}
	if apre != bpre {
		return apre < bpre
	}
	return a < b
}

// splitVersion returns the numeric [major,minor,patch] and the pre-release /
// build remainder of a version string.
func splitVersion(v string) ([3]int, string) {
	var n [3]int
	core, rest := v, ""
	if i := strings.IndexAny(v, "-+"); i >= 0 {
		core, rest = v[:i], v[i:]
	}
	for k, part := range strings.SplitN(core, ".", 3) {
		if k > 2 {
			break
		}
		n[k], _ = strconv.Atoi(part)
	}
	return n, rest
}
