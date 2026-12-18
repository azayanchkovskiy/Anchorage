// Package npm implements an npm registry per project (npm, yarn v1 / berry,
// pnpm):
//
//	GET    /repository/npm/{project}/{pkg}                  packument (full or abbreviated)
//	GET    /repository/npm/{project}/{pkg}/{version|tag}    version manifest
//	GET    /repository/npm/{project}/{pkg}/-/{file}.tgz     tarball (pull policy, usage)
//	PUT    /repository/npm/{project}/{pkg}                  npm publish
//	PUT    /repository/npm/{project}/{pkg}/-rev/{rev}       packument update (unpublish of a version, deprecate, dist-tags)
//	DELETE /repository/npm/{project}/{pkg}/-rev/{rev}       unpublish the whole package
//	DELETE /repository/npm/{project}/{pkg}/-/{file}/-rev/{rev}  delete one tarball (version)
//	GET|PUT|DELETE /repository/npm/{project}/-/package/{pkg}/dist-tags[/{tag}]
//	GET    /repository/npm/{project}/-/ping, -/whoami, -/v1/search
//	PUT    /repository/npm/{project}/-/user/org.couchdb.user:{name}   npm login (legacy)
//	POST   /repository/npm/{project}/-/npm/v1/security/advisories/bulk  npm audit
//
// {pkg} is "name", "@scope%2fname" or "@scope/name". When the project has
// NpmProxyURL set, names that are not hosted in the project are served from
// that upstream registry and their tarballs cached on first download (see
// proxy.go).
package npm

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"anchorage/internal/app"
	"anchorage/internal/auth"
	"anchorage/internal/packages/pkgutil"
	"anchorage/internal/store"
)

const (
	prefix = "/repository/npm/{project}"
	// maxPublishBody bounds the npm publish JSON document (the tarball is
	// embedded base64-encoded).
	maxPublishBody int64 = 256 << 20
	// MaxTarball is the largest accepted package tarball.
	MaxTarball      int64 = 160 << 20
	maxReadme             = 256 << 10
	maxAuditBody          = 32 << 20
	tarballType           = "application/octet-stream"
	abbreviatedType       = "application/vnd.npm.install-v1+json"
)

type Module struct {
	d        *app.Deps
	px       *proxy
	scanWarn sync.Once
}

func New(d *app.Deps) *Module { return &Module{d: d, px: newProxy()} }

func (m *Module) Register(mux *http.ServeMux) {
	for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodPost, http.MethodDelete} {
		mux.HandleFunc(method+" "+prefix+"/{rest...}", m.route)
	}
}

// meta is stored in store.Artifact.Metadata.
type meta struct {
	// Manifest is the version document served in packuments (without dist).
	Manifest             map[string]any    `json:"manifest"`
	Filename             string            `json:"filename"`
	Integrity            string            `json:"integrity"` // sha512-<base64>
	Shasum               string            `json:"shasum"`    // sha1 hex
	FileCount            int               `json:"file_count,omitempty"`
	UnpackedSize         int64             `json:"unpacked_size,omitempty"`
	Description          string            `json:"description,omitempty"`
	License              string            `json:"license,omitempty"`
	Keywords             []string          `json:"keywords,omitempty"`
	Dependencies         map[string]string `json:"dependencies,omitempty"`
	PeerDependencies     map[string]string `json:"peer_dependencies,omitempty"`
	OptionalDependencies map[string]string `json:"optional_dependencies,omitempty"`
	Deprecated           string            `json:"deprecated,omitempty"`
	Frameworks           []string          `json:"frameworks,omitempty"`
	// LockedDependencies are resolved from npm-shrinkwrap.json /
	// package-lock.json inside the tarball (scanned by OSV).
	LockedDependencies []Dep  `json:"locked_dependencies,omitempty"`
	LockFile           string `json:"lock_file,omitempty"`
	Readme             string `json:"readme,omitempty"`
	Proxied            bool   `json:"proxied,omitempty"`
	Upstream           string `json:"upstream,omitempty"` // upstream tarball URL
}

func artifactMeta(a *store.Artifact) *meta {
	var md meta
	if err := json.Unmarshal(a.Metadata, &md); err != nil {
		return &meta{}
	}
	return &md
}

// ---------- routing ----------

// segments returns the unescaped path segments after the project. A
// segment keeps an encoded "/" ("@scope%2fname" -> "@scope/name").
func segments(r *http.Request) ([]string, bool) {
	parts := strings.Split(strings.TrimPrefix(r.URL.EscapedPath(), "/"), "/")
	if len(parts) < 4 {
		return nil, false
	}
	parts = parts[3:] // repository, npm, {project}
	out := make([]string, 0, len(parts))
	for i, p := range parts {
		s, err := url.PathUnescape(p)
		if err != nil {
			return nil, false
		}
		if s == "" && i == len(parts)-1 && i > 0 {
			continue // trailing slash
		}
		out = append(out, s)
	}
	return out, len(out) > 0
}

// splitName takes the package name off the front of segs.
func splitName(segs []string) (string, []string) {
	if len(segs) == 0 {
		return "", nil
	}
	first := segs[0]
	if strings.HasPrefix(first, "@") && !strings.Contains(first, "/") && len(segs) > 1 {
		return first + "/" + segs[1], segs[2:]
	}
	return first, segs[1:]
}

func notFound(w http.ResponseWriter) { app.WriteError(w, http.StatusNotFound, "not found") }

func methodNotAllowed(w http.ResponseWriter) {
	app.WriteError(w, http.StatusMethodNotAllowed, "method not allowed")
}

func (m *Module) route(w http.ResponseWriter, r *http.Request) {
	segs, ok := segments(r)
	if !ok {
		notFound(w)
		return
	}
	if segs[0] == "-" {
		m.special(w, r, segs[1:])
		return
	}
	name, rest := splitName(segs)
	if !ValidLegacyName(name) {
		notFound(w)
		return
	}
	switch {
	case len(rest) == 0:
		switch r.Method {
		case http.MethodGet:
			m.getPackument(w, r, name)
		case http.MethodPut:
			m.put(w, r, name)
		default:
			methodNotAllowed(w)
		}
	case len(rest) == 2 && rest[0] == "-rev":
		switch r.Method {
		case http.MethodPut:
			m.put(w, r, name)
		case http.MethodDelete:
			m.unpublishAll(w, r, name)
		default:
			methodNotAllowed(w)
		}
	case len(rest) == 2 && rest[0] == "-":
		if r.Method != http.MethodGet {
			methodNotAllowed(w)
			return
		}
		m.tarball(w, r, name, rest[1])
	case len(rest) == 4 && rest[0] == "-" && rest[2] == "-rev":
		if r.Method != http.MethodDelete {
			methodNotAllowed(w)
			return
		}
		m.deleteTarball(w, r, name, rest[1])
	case len(rest) == 1:
		if r.Method != http.MethodGet {
			methodNotAllowed(w)
			return
		}
		m.getVersion(w, r, name, rest[0])
	default:
		notFound(w)
	}
}

func (m *Module) special(w http.ResponseWriter, r *http.Request, segs []string) {
	join := strings.Join(segs, "/")
	switch {
	case join == "ping" && r.Method == http.MethodGet:
		if _, ok := pkgutil.Project(m.d, w, r, auth.ActionPull); ok {
			app.WriteJSON(w, http.StatusOK, map[string]any{})
		}
	case join == "whoami" && r.Method == http.MethodGet:
		pr := auth.FromContext(r.Context())
		if !pr.Authenticated() {
			app.Deny(w, r)
			return
		}
		app.WriteJSON(w, http.StatusOK, map[string]string{"username": pr.Name})
	case len(segs) >= 2 && segs[0] == "user" && strings.HasPrefix(segs[1], "org.couchdb.user:"):
		m.login(w, r, strings.TrimPrefix(segs[1], "org.couchdb.user:"))
	case join == "v1/search" && r.Method == http.MethodGet:
		m.search(w, r)
	case join == "npm/v1/security/advisories/bulk" && r.Method == http.MethodPost:
		m.advisories(w, r)
	case len(segs) >= 3 && segs[0] == "package":
		name, rest := splitName(segs[1:])
		if !ValidLegacyName(name) || len(rest) == 0 || rest[0] != "dist-tags" || len(rest) > 2 {
			notFound(w)
			return
		}
		tag := ""
		if len(rest) == 2 {
			tag = rest[1]
		}
		m.distTags(w, r, name, tag)
	default:
		// Includes -/v1/login (web login): the npm CLI then falls back to
		// the legacy user/password login.
		notFound(w)
	}
}

// ---------- reading ----------

// entry is one version as served in a packument.
type entry struct {
	version  string
	manifest map[string]any
	dist     map[string]any
	created  time.Time
	art      *store.Artifact // nil for upstream versions not cached yet
	md       *meta
}

// view is the resolved state of a package in a project.
type view struct {
	name     string
	entries  map[string]*entry
	tags     map[string]string
	hosted   bool
	proxied  bool // served (partly) from the upstream
	upstream *upDoc
}

// hostedState reports whether name is hosted in p: reserved (a hosted
// version was published) or holding non-proxied versions, or belonging to
// a scope with hosted packages (private scopes are never proxied).
func (m *Module) hostedState(ctx context.Context, p *store.Project, name string, arts []*store.Artifact) (bool, error) {
	for _, a := range arts {
		if !artifactMeta(a).Proxied {
			return true, nil
		}
	}
	if ok, err := m.d.Store.NpmHosted(ctx, p.ID, name); err != nil || ok {
		return ok, err
	}
	return m.d.Store.NpmScopeHosted(ctx, p.ID, Scope(name))
}

func (m *Module) tarballURL(r *http.Request, p *store.Project, name, version string) string {
	return pkgutil.BaseURL(m.d, r) + "/repository/npm/" + url.PathEscape(p.Name) + "/" + name + "/-/" + TarballName(name, version)
}

// resolve loads the versions of name: hosted ones, versions cached from the
// upstream and (proxy mode) the upstream's versions. It writes the error
// response and returns nil when the package cannot be served.
func (m *Module) resolve(w http.ResponseWriter, r *http.Request, p *store.Project, name string) *view {
	ctx := r.Context()
	arts, err := m.d.Store.ListArtifacts(ctx, store.ArtifactFilter{ProjectID: p.ID, Format: store.FormatNpm, Name: name})
	if err != nil {
		pkgutil.InternalError(m.d, w, err)
		return nil
	}
	hosted, err := m.hostedState(ctx, p, name, arts)
	if err != nil {
		pkgutil.InternalError(m.d, w, err)
		return nil
	}
	v := &view{name: name, entries: map[string]*entry{}, tags: map[string]string{}, hosted: hosted}
	for _, a := range arts {
		md := artifactMeta(a)
		if hosted && md.Proxied {
			continue // hosted names are canonical
		}
		man := md.Manifest
		if man == nil {
			man = map[string]any{}
		}
		dist := map[string]any{"tarball": m.tarballURL(r, p, name, a.Version), "integrity": md.Integrity, "shasum": md.Shasum}
		if md.FileCount > 0 {
			dist["fileCount"] = md.FileCount
		}
		if md.UnpackedSize > 0 {
			dist["unpackedSize"] = md.UnpackedSize
		}
		v.entries[a.Version] = &entry{version: a.Version, manifest: man, dist: dist, created: a.CreatedAt, art: a, md: md}
	}
	if hosted {
		tags, err := m.d.Store.NpmDistTags(ctx, p.ID, name)
		if err != nil {
			pkgutil.InternalError(m.d, w, err)
			return nil
		}
		v.tags = tags
	} else if p.NpmProxyURL != "" {
		up, err := m.px.packument(ctx, m.d, p, name)
		switch {
		case err != nil && len(v.entries) == 0:
			if m.d.Log != nil {
				m.d.Log.Warn("npm proxy: upstream unavailable", "project", p.Name, "package", name, "err", err)
			}
			app.WriteError(w, upstreamErrStatus(err), "upstream unavailable")
			return nil
		case up != nil:
			v.proxied, v.upstream = true, up
			for ver, uv := range up.parsed.Versions {
				if _, ok := v.entries[ver]; ok {
					continue // the cached copy is what Anchorage serves
				}
				man := make(map[string]any, len(uv))
				for k, val := range uv {
					if k != "dist" {
						man[k] = val
					}
				}
				ud, _ := uv["dist"].(map[string]any)
				dist := map[string]any{"tarball": m.tarballURL(r, p, name, ver)}
				for _, k := range []string{"integrity", "shasum", "fileCount", "unpackedSize"} {
					if val, ok := ud[k]; ok {
						dist[k] = val
					}
				}
				v.entries[ver] = &entry{version: ver, manifest: man, dist: dist, created: up.parsed.Time[ver]}
			}
			for tag, ver := range up.parsed.DistTags {
				v.tags[tag] = ver
			}
		}
	}
	if len(v.entries) == 0 {
		notFound(w)
		return nil
	}
	for tag, ver := range v.tags {
		if _, ok := v.entries[ver]; !ok {
			delete(v.tags, tag)
		}
	}
	if _, ok := v.tags["latest"]; !ok {
		vs := make([]string, 0, len(v.entries))
		for ver := range v.entries {
			vs = append(vs, ver)
		}
		v.tags["latest"] = LatestVersion(vs)
	}
	return v
}

// versionDoc renders one version (full or abbreviated).
func (e *entry) doc(name string, abbreviated bool) map[string]any {
	out := map[string]any{}
	if abbreviated {
		for _, k := range abbreviatedFields {
			if val, ok := e.manifest[k]; ok {
				out[k] = val
			}
		}
	} else {
		for k, val := range e.manifest {
			out[k] = val
		}
		out["_id"] = name + "@" + e.version
	}
	out["name"], out["version"], out["dist"] = name, e.version, e.dist
	if e.md != nil && e.md.Deprecated != "" {
		out["deprecated"] = e.md.Deprecated
	}
	return out
}

// abbreviatedFields are the version fields of the abbreviated ("corgi")
// packument format.
var abbreviatedFields = []string{"name", "version", "dependencies", "optionalDependencies", "devDependencies",
	"bundleDependencies", "bundledDependencies", "peerDependencies", "peerDependenciesMeta", "acceptDependencies",
	"bin", "directories", "engines", "os", "cpu", "libc", "deprecated", "funding", "license",
	"_hasShrinkwrap", "hasInstallScript"}

func wantsAbbreviated(r *http.Request) bool {
	return r.URL.Query().Get("write") != "true" && strings.Contains(r.Header.Get("Accept"), abbreviatedType)
}

func (v *view) rev() string {
	vs := v.sortedVersions()
	h := sha256.New()
	for _, ver := range vs {
		e := v.entries[ver]
		fmt.Fprintf(h, "%s\x00%s\x00", ver, e.dist["integrity"])
		if e.md != nil {
			fmt.Fprintf(h, "%s\x00", e.md.Deprecated)
		}
	}
	tags := make([]string, 0, len(v.tags))
	for t, ver := range v.tags {
		tags = append(tags, t+"="+ver)
	}
	sort.Strings(tags)
	fmt.Fprint(h, strings.Join(tags, ","))
	return strconv.Itoa(len(vs)) + "-" + hex.EncodeToString(h.Sum(nil))[:32]
}

func (v *view) sortedVersions() []string {
	vs := make([]string, 0, len(v.entries))
	for ver := range v.entries {
		vs = append(vs, ver)
	}
	sort.Slice(vs, func(i, j int) bool { return CompareVersions(vs[i], vs[j]) < 0 })
	return vs
}

func (m *Module) getPackument(w http.ResponseWriter, r *http.Request, name string) {
	p, ok := pkgutil.Project(m.d, w, r, auth.ActionPull)
	if !ok {
		return
	}
	v := m.resolve(w, r, p, name)
	if v == nil {
		return
	}
	abbr := wantsAbbreviated(r)
	versions := map[string]any{}
	var modified, created time.Time
	times := map[string]any{}
	for ver, e := range v.entries {
		versions[ver] = e.doc(name, abbr)
		if !e.created.IsZero() {
			times[ver] = e.created.UTC().Format(time.RFC3339Nano)
			if e.created.After(modified) {
				modified = e.created
			}
			if created.IsZero() || e.created.Before(created) {
				created = e.created
			}
		}
	}
	if v.upstream != nil && v.upstream.parsed.Modified.After(modified) {
		modified = v.upstream.parsed.Modified
	}
	if modified.IsZero() {
		modified = time.Now()
	}
	doc := map[string]any{"name": name, "dist-tags": v.tags, "versions": versions, "modified": modified.UTC().Format(time.RFC3339Nano)}
	if abbr {
		w.Header().Set("Content-Type", abbreviatedType)
		w.Header().Set("Cache-Control", "no-cache")
		_ = json.NewEncoder(w).Encode(doc)
		return
	}
	if created.IsZero() {
		created = modified
	}
	times["created"], times["modified"] = created.UTC().Format(time.RFC3339Nano), doc["modified"]
	delete(doc, "modified")
	doc["_id"], doc["_rev"], doc["time"] = name, v.rev(), times
	if latest := v.entries[v.tags["latest"]]; latest != nil {
		for _, k := range []string{"description", "license", "keywords", "homepage", "repository", "bugs", "author"} {
			if val, ok := latest.manifest[k]; ok {
				doc[k] = val
			}
		}
		if latest.md != nil && latest.md.Readme != "" {
			doc["readme"] = latest.md.Readme
		}
	}
	w.Header().Set("Cache-Control", "no-cache")
	app.WriteJSON(w, http.StatusOK, doc)
}

func (m *Module) getVersion(w http.ResponseWriter, r *http.Request, name, spec string) {
	p, ok := pkgutil.Project(m.d, w, r, auth.ActionPull)
	if !ok {
		return
	}
	v := m.resolve(w, r, p, name)
	if v == nil {
		return
	}
	ver := spec
	if t, ok := v.tags[spec]; ok {
		ver = t
	} else if c := CleanVersion(spec); c != "" {
		ver = c
	}
	e := v.entries[ver]
	if e == nil {
		app.WriteError(w, http.StatusNotFound, "version not found: "+name+"@"+spec)
		return
	}
	app.WriteJSON(w, http.StatusOK, e.doc(name, false))
}

// ---------- tarballs ----------

func (m *Module) tarball(w http.ResponseWriter, r *http.Request, name, file string) {
	p, ok := pkgutil.Project(m.d, w, r, auth.ActionPull)
	if !ok {
		return
	}
	version := versionFromTarball(name, file)
	if version == "" {
		notFound(w)
		return
	}
	ctx := r.Context()
	a, err := m.d.Store.FindArtifact(ctx, p.ID, store.FormatNpm, name, version)
	if err == nil && !artifactMeta(a).Proxied {
		m.serveArtifact(w, r, p, a)
		return
	}
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		pkgutil.InternalError(m.d, w, err)
		return
	}
	arts, err := m.d.Store.ListArtifacts(ctx, store.ArtifactFilter{ProjectID: p.ID, Format: store.FormatNpm, Name: name})
	if err != nil {
		pkgutil.InternalError(m.d, w, err)
		return
	}
	hosted, err := m.hostedState(ctx, p, name, arts)
	if err != nil {
		pkgutil.InternalError(m.d, w, err)
		return
	}
	for _, a := range arts {
		if a.Version != version {
			continue
		}
		if hosted && artifactMeta(a).Proxied {
			break // a copy cached before the name became hosted is not served
		}
		m.serveArtifact(w, r, p, a)
		return
	}
	if hosted || p.NpmProxyURL == "" {
		app.WriteError(w, http.StatusNotFound, "version not found: "+name+"@"+version)
		return
	}
	m.proxyTarball(w, r, p, name, version)
}

// serveArtifact serves the tarball of a stored version: prevent_vulnerable
// is enforced for proxied versions not scanned yet, then the pull policy
// (pkgutil.ServeFile).
func (m *Module) serveArtifact(w http.ResponseWriter, r *http.Request, p *store.Project, a *store.Artifact) {
	files, err := m.d.Store.ListArtifactFiles(r.Context(), a.ID)
	if err != nil {
		pkgutil.InternalError(m.d, w, err)
		return
	}
	if len(files) == 0 {
		w.Header().Set("Retry-After", "1")
		app.WriteError(w, http.StatusServiceUnavailable, a.Name+"@"+a.Version+" is being published; retry shortly")
		return
	}
	if !m.ensureScanned(w, r, p, a) {
		return
	}
	pkgutil.ServeFile(m.d, w, r, p, a, files[0], tarballType)
}

// syncScanner is implemented by scan.Service.
type syncScanner interface {
	ScanNow(ctx context.Context, artifactID int64) error
}

// ensureScanned makes prevent_vulnerable effective for the first download
// of a proxied version (same rules as the Composer proxy).
func (m *Module) ensureScanned(w http.ResponseWriter, r *http.Request, p *store.Project, a *store.Artifact) bool {
	if !p.PreventVulnerable || !artifactMeta(a).Proxied {
		return true
	}
	if _, err := m.d.Store.LatestScanReportWithStatus(r.Context(), a.ID, store.ScanSuccess); err == nil {
		return true
	}
	sn, ok := m.d.Scans.(syncScanner)
	if !ok || (m.d.Config != nil && !m.d.Config.Scanner.Enabled) {
		m.scanWarn.Do(func() {
			if m.d.Log != nil {
				m.d.Log.Warn("npm proxy: vulnerability scanning is disabled; prevent_vulnerable cannot block packages downloaded through the proxy for the first time",
					"project", p.Name)
			}
		})
		return true
	}
	if err := sn.ScanNow(r.Context(), a.ID); err != nil {
		if m.d.Log != nil {
			m.d.Log.Warn("npm proxy: synchronous scan failed", "project", p.Name, "package", a.Name, "version", a.Version, "err", err)
		}
		w.Header().Set("Retry-After", "30")
		app.WriteError(w, http.StatusServiceUnavailable, fmt.Sprintf(
			"%s@%s is being scanned for vulnerabilities (project blocks vulnerable packages) and the scan has not completed; retry in 30 seconds",
			a.Name, a.Version))
		return false
	}
	return true
}

// ---------- publishing ----------

type attachment struct {
	ContentType string `json:"content_type"`
	Data        string `json:"data"`
	Length      int64  `json:"length"`
}

type publishDoc struct {
	ID          string                     `json:"_id"`
	Name        string                     `json:"name"`
	DistTags    map[string]string          `json:"dist-tags"`
	Versions    map[string]json.RawMessage `json:"versions"`
	Readme      string                     `json:"readme"`
	Attachments map[string]attachment      `json:"_attachments"`
}

func readPublishBody(r io.Reader, n int64) ([]byte, error) {
	if n <= 0 || n > 2<<20 {
		return io.ReadAll(r)
	}
	var b bytes.Buffer
	b.Grow(int(n) + bytes.MinRead)
	_, err := b.ReadFrom(r)
	return b.Bytes(), err
}

// put handles PUT /{pkg} (publish, or an update without attachments) and
// PUT /{pkg}/-rev/{rev} (update).
func (m *Module) put(w http.ResponseWriter, r *http.Request, name string) {
	d := m.d
	p, ok := pkgutil.Project(d, w, r, auth.ActionPush)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxPublishBody)
	var doc publishDoc
	raw, err := readPublishBody(r.Body, r.ContentLength)
	if err != nil {
		pkgutil.WriteUploadError(d, w, err)
		return
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		app.WriteError(w, http.StatusBadRequest, "body is not a valid npm package document")
		return
	}
	raw = nil
	if doc.Name == "" {
		doc.Name = doc.ID
	}
	if doc.Name != name {
		app.WriteError(w, http.StatusBadRequest, "package name in the document ("+doc.Name+") does not match the URL ("+name+")")
		return
	}
	if len(doc.Attachments) == 0 {
		m.update(w, r, p, name, &doc)
		return
	}
	m.publish(w, r, p, name, &doc)
}

func (m *Module) publish(w http.ResponseWriter, r *http.Request, p *store.Project, name string, doc *publishDoc) {
	d := m.d
	ctx := r.Context()
	if !ValidName(name) {
		app.WriteError(w, http.StatusBadRequest, "invalid package name "+strconv.Quote(name)+": lowercase letters, digits, - . _ ~, optionally @scope/, at most 214 characters")
		return
	}
	if len(doc.Versions) != 1 {
		app.WriteError(w, http.StatusBadRequest, "exactly one version must be published at a time")
		return
	}
	var version string
	var pubManifest map[string]any
	for v, rawMan := range doc.Versions {
		version = v
		if err := json.Unmarshal(rawMan, &pubManifest); err != nil || pubManifest == nil {
			app.WriteError(w, http.StatusBadRequest, "version manifest is not a JSON object")
			return
		}
	}
	if !ValidVersion(version) {
		app.WriteError(w, http.StatusBadRequest, "invalid version "+strconv.Quote(version)+": must be a semantic version (e.g. 1.2.3)")
		return
	}
	if mv, _ := pubManifest["version"].(string); mv != "" && mv != version {
		app.WriteError(w, http.StatusBadRequest, "manifest version does not match the versions key")
		return
	}
	var att *attachment
	for key, a := range doc.Attachments {
		if strings.HasSuffix(key, ".sigstore") {
			continue // provenance bundles are not stored
		}
		if att != nil {
			app.WriteError(w, http.StatusBadRequest, "exactly one tarball attachment is expected")
			return
		}
		a := a
		att = &a
	}
	if att == nil {
		app.WriteError(w, http.StatusBadRequest, "the document has no tarball attachment")
		return
	}
	if int64(base64.StdEncoding.DecodedLen(len(att.Data))) > MaxTarball+3 {
		app.WriteError(w, http.StatusRequestEntityTooLarge, "tarball too large")
		return
	}
	data, err := base64.StdEncoding.DecodeString(att.Data)
	att.Data = ""
	if err != nil {
		app.WriteError(w, http.StatusBadRequest, "attachment data is not valid base64")
		return
	}
	if int64(len(data)) > MaxTarball {
		app.WriteError(w, http.StatusRequestEntityTooLarge, "tarball too large")
		return
	}
	if att.Length > 0 && att.Length != int64(len(data)) {
		app.WriteError(w, http.StatusBadRequest, "attachment length does not match its data")
		return
	}
	spool, err := pkgutil.SpoolBytes(data)
	if err != nil {
		pkgutil.WriteUploadError(d, w, err)
		return
	}
	defer spool.Close()
	sum := sha512.Sum512(data)
	integrity := "sha512-" + base64.StdEncoding.EncodeToString(sum[:])
	if dist, _ := pubManifest["dist"].(map[string]any); dist != nil {
		if s, _ := dist["integrity"].(string); s != "" && !integrityMatches(s, sum[:], spool.SHA1) {
			app.WriteError(w, http.StatusBadRequest, "dist.integrity does not match the tarball")
			return
		}
		if s, _ := dist["shasum"].(string); s != "" && !strings.EqualFold(s, spool.SHA1) {
			app.WriteError(w, http.StatusBadRequest, "dist.shasum does not match the tarball")
			return
		}
	}
	rd, err := spool.Reader()
	if err != nil {
		pkgutil.InternalError(d, w, err)
		return
	}
	info, err := readTarball(rd)
	if err != nil {
		app.WriteError(w, http.StatusBadRequest, "invalid tarball: "+err.Error())
		return
	}
	if n, _ := info.PackageJSON["name"].(string); n != name {
		app.WriteError(w, http.StatusBadRequest, "package.json name "+strconv.Quote(n)+" does not match "+strconv.Quote(name))
		return
	}
	if v, _ := info.PackageJSON["version"].(string); CleanVersion(v) != version {
		app.WriteError(w, http.StatusBadRequest, "package.json version "+strconv.Quote(v)+" does not match "+strconv.Quote(version))
		return
	}
	tags := map[string]string{}
	for tag, v := range doc.DistTags {
		if v != version {
			continue
		}
		if !validTag(tag) {
			app.WriteError(w, http.StatusBadRequest, "invalid dist-tag "+strconv.Quote(tag))
			return
		}
		tags[tag] = v
	}
	md := buildMeta(name, version, info, integrity, spool.SHA1)
	// The install-relevant fields come from package.json inside the
	// tarball, not from the client's manifest (manifest confusion).
	if gh, _ := pubManifest["gitHead"].(string); gh != "" {
		md.Manifest["gitHead"] = gh
	}
	if pr := auth.FromContext(ctx); pr.Authenticated() {
		md.Manifest["_npmUser"] = map[string]any{"name": pr.Name}
	}
	readme := doc.Readme
	if readme == "" {
		readme, _ = pubManifest["readme"].(string)
	}
	if len(readme) > maxReadme {
		readme = readme[:maxReadme]
	}
	md.Readme = readme
	a, err := pkgutil.Publish(ctx, d, pkgutil.Publication{
		Project: p, Format: store.FormatNpm, Name: name, Version: version,
		Files:     []pkgutil.File{{Name: md.Filename, Spool: spool}},
		Immutable: true, MediaType: tarballType,
		Metadata: func(json.RawMessage) (json.RawMessage, error) { return json.Marshal(md) },
	})
	if errors.Is(err, pkgutil.ErrConflict) {
		app.WriteError(w, http.StatusConflict, "cannot publish over the previously published version "+version+" of "+name+": versions are immutable")
		return
	}
	if err != nil {
		pkgutil.WriteUploadError(d, w, err)
		return
	}
	if err := d.Store.NpmReserve(ctx, p.ID, name); err != nil {
		pkgutil.InternalError(d, w, err)
		return
	}
	for tag, v := range tags {
		if err := d.Store.SetNpmDistTag(ctx, p.ID, name, tag, v); err != nil {
			pkgutil.InternalError(d, w, err)
			return
		}
	}
	if cur, err := d.Store.NpmDistTags(ctx, p.ID, name); err == nil && cur["latest"] == "" {
		_ = d.Store.SetNpmDistTag(ctx, p.ID, name, "latest", version)
	}
	if err := d.Store.SetPackageFrameworks(ctx, a.ID, md.Frameworks); err != nil && d.Log != nil {
		d.Log.Warn("npm: store frameworks", "package", name, "err", err)
	}
	app.WriteJSON(w, http.StatusCreated, map[string]any{"ok": true, "id": name, "success": true})
}

// integrityMatches checks an SRI string ("sha512-… sha1-…") against the
// tarball's digests: every sha512 / sha1 entry must match, at least one
// must be present.
func integrityMatches(sri string, sha512Sum []byte, sha1Hex string) bool {
	checked := false
	for _, part := range strings.Fields(sri) {
		algo, val, ok := strings.Cut(part, "-")
		if !ok {
			continue
		}
		if i := strings.IndexByte(val, '?'); i >= 0 {
			val = val[:i]
		}
		b, err := base64.StdEncoding.DecodeString(val)
		if err != nil {
			return false
		}
		switch strings.ToLower(algo) {
		case "sha512":
			if string(b) != string(sha512Sum) {
				return false
			}
			checked = true
		case "sha1":
			if hex.EncodeToString(b) != strings.ToLower(sha1Hex) {
				return false
			}
			checked = true
		}
	}
	return checked
}

// buildMeta derives the stored metadata of a version from its tarball.
func buildMeta(name, version string, info *tarballInfo, integrity, shasum string) *meta {
	pj := info.PackageJSON
	man := make(map[string]any, len(pj)+4)
	for k, v := range pj {
		if strings.HasPrefix(k, "_") || k == "readme" || k == "readmeFilename" || k == "dist" {
			continue
		}
		man[k] = v
	}
	man["name"], man["version"] = name, version
	if info.Shrinkwrap {
		man["_hasShrinkwrap"] = true
	}
	if scripts, ok := pj["scripts"].(map[string]any); ok {
		for _, s := range []string{"preinstall", "install", "postinstall"} {
			if _, ok := scripts[s]; ok {
				man["hasInstallScript"] = true
			}
		}
	}
	desc, _ := pj["description"].(string)
	return &meta{
		Manifest: man, Filename: TarballName(name, version), Integrity: integrity, Shasum: shasum,
		FileCount: info.FileCount, UnpackedSize: info.Unpacked,
		Description: desc, License: license(pj), Keywords: stringList(pj, "keywords"),
		Dependencies: stringMap(pj, "dependencies"), PeerDependencies: stringMap(pj, "peerDependencies"),
		OptionalDependencies: stringMap(pj, "optionalDependencies"),
		Frameworks:           DetectFrameworks(name, pj), LockedDependencies: info.Locked, LockFile: info.LockFile,
	}
}

// update applies a packument update (npm unpublish of one version, npm
// deprecate, dist-tags): versions missing from the document are deleted
// (delete permission), "deprecated" messages and dist-tags are taken over.
func (m *Module) update(w http.ResponseWriter, r *http.Request, p *store.Project, name string, doc *publishDoc) {
	d := m.d
	ctx := r.Context()
	arts, err := d.Store.ListArtifacts(ctx, store.ArtifactFilter{ProjectID: p.ID, Format: store.FormatNpm, Name: name})
	if err != nil {
		pkgutil.InternalError(d, w, err)
		return
	}
	var hostedArts []*store.Artifact
	for _, a := range arts {
		if !artifactMeta(a).Proxied {
			hostedArts = append(hostedArts, a)
		}
	}
	if len(hostedArts) == 0 {
		app.WriteError(w, http.StatusNotFound, "package "+name+" has no published versions in this project")
		return
	}
	if doc.Versions == nil {
		doc.Versions = map[string]json.RawMessage{}
	}
	var remove []*store.Artifact
	for _, a := range hostedArts {
		if _, ok := doc.Versions[a.Version]; !ok {
			remove = append(remove, a)
		}
	}
	if len(remove) > 0 && !pkgutil.Can(d, r, p, auth.ActionDelete) {
		app.Deny(w, r)
		return
	}
	if len(remove) == len(hostedArts) {
		app.WriteError(w, http.StatusBadRequest, "an update must keep at least one version; unpublish the whole package instead")
		return
	}
	for _, a := range remove {
		if err := m.deleteVersion(ctx, p, a); err != nil {
			pkgutil.InternalError(d, w, err)
			return
		}
	}
	kept := map[string]bool{}
	for _, a := range hostedArts {
		if _, ok := doc.Versions[a.Version]; !ok {
			continue
		}
		kept[a.Version] = true
		var vm struct {
			Deprecated *string `json:"deprecated"`
		}
		_ = json.Unmarshal(doc.Versions[a.Version], &vm)
		md := artifactMeta(a)
		dep := ""
		if vm.Deprecated != nil {
			dep = *vm.Deprecated
		}
		if len(dep) > 1024 {
			dep = dep[:1024]
		}
		if dep == md.Deprecated {
			continue
		}
		md.Deprecated = dep
		b, err := json.Marshal(md)
		if err == nil {
			err = d.Store.SetArtifactMetadata(ctx, a.ID, b)
		}
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			pkgutil.InternalError(d, w, err)
			return
		}
		d.Store.Audit(ctx, store.AuditEntry{Username: auth.FromContext(ctx).Name, ProjectID: &p.ID, Action: "npm_deprecate",
			Resource: store.FormatNpm + ":" + p.Name + "/" + name + "@" + a.Version, Detail: dep})
	}
	if doc.DistTags != nil {
		cur, err := d.Store.NpmDistTags(ctx, p.ID, name)
		if err != nil {
			pkgutil.InternalError(d, w, err)
			return
		}
		for tag, v := range doc.DistTags {
			if !validTag(tag) || !kept[v] || cur[tag] == v {
				continue
			}
			if err := d.Store.SetNpmDistTag(ctx, p.ID, name, tag, v); err != nil {
				pkgutil.InternalError(d, w, err)
				return
			}
		}
		for tag := range cur {
			if _, ok := doc.DistTags[tag]; !ok && tag != "latest" {
				_ = d.Store.DeleteNpmDistTag(ctx, p.ID, name, tag)
			}
		}
	}
	app.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "id": name})
}

// deleteVersion removes a version with its blobs and the dist-tags
// pointing at it.
func (m *Module) deleteVersion(ctx context.Context, p *store.Project, a *store.Artifact) error {
	if err := pkgutil.DeleteVersion(ctx, m.d, p, a); err != nil {
		return err
	}
	return m.d.Store.DeleteNpmDistTagsOf(ctx, p.ID, a.Name, a.Version)
}

func (m *Module) unpublishAll(w http.ResponseWriter, r *http.Request, name string) {
	p, ok := pkgutil.Project(m.d, w, r, auth.ActionDelete)
	if !ok {
		return
	}
	ctx := r.Context()
	arts, err := m.d.Store.ListArtifacts(ctx, store.ArtifactFilter{ProjectID: p.ID, Format: store.FormatNpm, Name: name})
	if err != nil {
		pkgutil.InternalError(m.d, w, err)
		return
	}
	reserved, err := m.d.Store.NpmHosted(ctx, p.ID, name)
	if err != nil {
		pkgutil.InternalError(m.d, w, err)
		return
	}
	if len(arts) == 0 && !reserved {
		notFound(w)
		return
	}
	for _, a := range arts {
		if err := m.deleteVersion(ctx, p, a); err != nil {
			pkgutil.InternalError(m.d, w, err)
			return
		}
	}
	if err := m.d.Store.NpmRelease(ctx, p.ID, name); err != nil {
		pkgutil.InternalError(m.d, w, err)
		return
	}
	m.d.Store.Audit(ctx, store.AuditEntry{Username: auth.FromContext(ctx).Name, ProjectID: &p.ID, Action: "npm_unpublish",
		Resource: store.FormatNpm + ":" + p.Name + "/" + name})
	app.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "id": name})
}

func (m *Module) deleteTarball(w http.ResponseWriter, r *http.Request, name, file string) {
	p, ok := pkgutil.Project(m.d, w, r, auth.ActionDelete)
	if !ok {
		return
	}
	version := versionFromTarball(name, file)
	if version == "" {
		notFound(w)
		return
	}
	a, err := m.d.Store.FindArtifact(r.Context(), p.ID, store.FormatNpm, name, version)
	if errors.Is(err, store.ErrNotFound) {
		// Already removed by the packument update of the unpublish flow.
		app.WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
		return
	}
	if err != nil {
		pkgutil.InternalError(m.d, w, err)
		return
	}
	if err := m.deleteVersion(r.Context(), p, a); err != nil {
		pkgutil.InternalError(m.d, w, err)
		return
	}
	app.WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// ---------- dist-tags ----------

func (m *Module) distTags(w http.ResponseWriter, r *http.Request, name, tag string) {
	d := m.d
	ctx := r.Context()
	switch r.Method {
	case http.MethodGet:
		p, ok := pkgutil.Project(d, w, r, auth.ActionPull)
		if !ok {
			return
		}
		v := m.resolve(w, r, p, name)
		if v == nil {
			return
		}
		if tag != "" {
			ver, ok := v.tags[tag]
			if !ok {
				notFound(w)
				return
			}
			app.WriteJSON(w, http.StatusOK, ver)
			return
		}
		app.WriteJSON(w, http.StatusOK, v.tags)
	case http.MethodPut, http.MethodPost:
		p, ok := pkgutil.Project(d, w, r, auth.ActionPush)
		if !ok {
			return
		}
		if !validTag(tag) {
			app.WriteError(w, http.StatusBadRequest, "invalid dist-tag "+strconv.Quote(tag))
			return
		}
		var version string
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&version); err != nil {
			app.WriteError(w, http.StatusBadRequest, "body must be a JSON string with the version")
			return
		}
		version = CleanVersion(version)
		a, err := d.Store.FindArtifact(ctx, p.ID, store.FormatNpm, name, version)
		if errors.Is(err, store.ErrNotFound) || (err == nil && artifactMeta(a).Proxied) {
			app.WriteError(w, http.StatusNotFound, "version not found: "+name+"@"+version)
			return
		}
		if err != nil {
			pkgutil.InternalError(d, w, err)
			return
		}
		if err := d.Store.SetNpmDistTag(ctx, p.ID, name, tag, version); err != nil {
			pkgutil.InternalError(d, w, err)
			return
		}
		d.Store.Audit(ctx, store.AuditEntry{Username: auth.FromContext(ctx).Name, ProjectID: &p.ID, Action: "npm_dist_tag",
			Resource: store.FormatNpm + ":" + p.Name + "/" + name, Detail: tag + " -> " + version})
		app.WriteJSON(w, http.StatusCreated, map[string]any{"ok": true})
	case http.MethodDelete:
		p, ok := pkgutil.Project(d, w, r, auth.ActionPush)
		if !ok {
			return
		}
		if tag == "latest" {
			app.WriteError(w, http.StatusBadRequest, "the latest tag cannot be removed")
			return
		}
		if err := d.Store.DeleteNpmDistTag(ctx, p.ID, name, tag); errors.Is(err, store.ErrNotFound) {
			notFound(w)
			return
		} else if err != nil {
			pkgutil.InternalError(d, w, err)
			return
		}
		d.Store.Audit(ctx, store.AuditEntry{Username: auth.FromContext(ctx).Name, ProjectID: &p.ID, Action: "npm_dist_tag",
			Resource: store.FormatNpm + ":" + p.Name + "/" + name, Detail: tag + " -> removed"})
		app.WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
	default:
		methodNotAllowed(w)
	}
}

// ---------- login, search, audit ----------

// login implements the legacy CouchDB login of npm (npm login /
// npm adduser with --auth-type=legacy, the fallback of the web login): the
// credentials are checked like Basic authentication (rate limited) and the
// token returned is base64("name:password"), which Anchorage accepts as a
// Bearer token. Accounts are never created here.
func (m *Module) login(w http.ResponseWriter, r *http.Request, urlName string) {
	if r.Method != http.MethodPut {
		methodNotAllowed(w)
		return
	}
	var body struct {
		Name     string `json:"name"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&body); err != nil || body.Name == "" || body.Password == "" {
		app.WriteError(w, http.StatusBadRequest, "name and password are required")
		return
	}
	if body.Name != urlName {
		app.WriteError(w, http.StatusBadRequest, "user name in the URL does not match the document")
		return
	}
	cred := base64.StdEncoding.EncodeToString([]byte(body.Name + ":" + body.Password))
	rq := r.Clone(r.Context())
	rq.Header.Set("Authorization", "Basic "+cred)
	pr, err := m.d.Auth.Authenticate(rq)
	var le *auth.LockoutError
	if errors.As(err, &le) {
		w.Header().Set("Retry-After", strconv.Itoa(le.Seconds()))
		app.WriteError(w, http.StatusTooManyRequests, "too many failed login attempts")
		return
	}
	if err != nil || pr == nil || !pr.Authenticated() {
		app.WriteError(w, http.StatusUnauthorized, "invalid user name or password")
		return
	}
	m.d.Store.Audit(r.Context(), store.AuditEntry{Username: pr.Name, Action: "npm_login", Resource: "npm"})
	app.WriteJSON(w, http.StatusCreated, map[string]any{"ok": true, "id": "org.couchdb.user:" + body.Name, "token": cred})
}

func (m *Module) search(w http.ResponseWriter, r *http.Request) {
	p, ok := pkgutil.Project(m.d, w, r, auth.ActionPull)
	if !ok {
		return
	}
	size, _ := strconv.Atoi(r.URL.Query().Get("size"))
	if size <= 0 || size > 250 {
		size = 20
	}
	names, err := m.d.Store.NpmHostedNames(r.Context(), p.ID, r.URL.Query().Get("text"), size)
	if err != nil {
		pkgutil.InternalError(m.d, w, err)
		return
	}
	objects := []any{}
	for _, name := range names {
		arts, err := m.d.Store.ListArtifacts(r.Context(), store.ArtifactFilter{ProjectID: p.ID, Format: store.FormatNpm, Name: name})
		if err != nil {
			pkgutil.InternalError(m.d, w, err)
			return
		}
		var best *store.Artifact
		for _, a := range arts {
			if best == nil || CompareVersions(a.Version, best.Version) > 0 {
				best = a
			}
		}
		if best == nil {
			continue
		}
		md := artifactMeta(best)
		objects = append(objects, map[string]any{"package": map[string]any{"name": name, "version": best.Version,
			"description": md.Description, "keywords": md.Keywords, "date": best.CreatedAt.UTC().Format(time.RFC3339)}})
	}
	app.WriteJSON(w, http.StatusOK, map[string]any{"objects": objects, "total": len(objects), "time": time.Now().UTC().Format(time.RFC1123)})
}

// Advisory is one entry of the npm bulk advisory response.
type Advisory struct {
	ID                 any      `json:"id"`
	URL                string   `json:"url"`
	Title              string   `json:"title"`
	Severity           string   `json:"severity"` // low, moderate, high, critical
	VulnerableVersions string   `json:"vulnerable_versions"`
	CWE                []string `json:"cwe"`
	CVSS               *struct {
		Score        float64 `json:"score"`
		VectorString string  `json:"vectorString"`
	} `json:"cvss,omitempty"`
}

// AdvisoryLookup is implemented by scan.Service: it resolves the
// advisories of npm packages (name -> versions in use) from OSV.
type AdvisoryLookup interface {
	NpmAdvisories(ctx context.Context, pkgs map[string][]string) (map[string][]Advisory, error)
}

const maxAuditPackages = 20000

func (m *Module) advisories(w http.ResponseWriter, r *http.Request) {
	if _, ok := pkgutil.Project(m.d, w, r, auth.ActionPull); !ok {
		return
	}
	lookup, ok := m.d.Scans.(AdvisoryLookup)
	if !ok || (m.d.Config != nil && !m.d.Config.Scanner.Enabled) {
		app.WriteError(w, http.StatusServiceUnavailable, "vulnerability scanning is disabled on this server")
		return
	}
	var body io.Reader = http.MaxBytesReader(w, r.Body, maxAuditBody)
	if strings.EqualFold(r.Header.Get("Content-Encoding"), "gzip") {
		gz, err := gzip.NewReader(body)
		if err != nil {
			app.WriteError(w, http.StatusBadRequest, "invalid gzip body")
			return
		}
		defer gz.Close()
		// The decompressed document is decoded in memory: cap it like a
		// plain body (R15: an 8x larger limit let a 32 MiB gzip body
		// expand to 256 MiB of JSON).
		body = &limitedBody{r: gz, left: maxAuditBody}
	}
	var req map[string][]string
	if err := json.NewDecoder(body).Decode(&req); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) || errors.Is(err, errAuditTooLarge) {
			app.WriteError(w, http.StatusRequestEntityTooLarge, "audit request too large")
			return
		}
		app.WriteError(w, http.StatusBadRequest, "body must be a JSON object: package name -> list of versions")
		return
	}
	if len(req) > maxAuditPackages {
		app.WriteError(w, http.StatusRequestEntityTooLarge, "too many packages in one audit request")
		return
	}
	n := 0
	for name, vs := range req {
		if !ValidLegacyName(name) {
			delete(req, name)
			continue
		}
		n += len(vs)
	}
	if n > maxAuditPackages {
		app.WriteError(w, http.StatusRequestEntityTooLarge, "too many packages in one audit request")
		return
	}
	out, err := lookup.NpmAdvisories(r.Context(), req)
	if err != nil {
		if m.d.Log != nil {
			m.d.Log.Warn("npm audit: advisory lookup failed", "err", err)
		}
		app.WriteError(w, http.StatusBadGateway, "vulnerability database unavailable")
		return
	}
	if out == nil {
		out = map[string][]Advisory{}
	}
	app.WriteJSON(w, http.StatusOK, out)
}

var errAuditTooLarge = errors.New("audit request too large")

// limitedBody reads at most left bytes and then fails (io.LimitReader
// would end with a silent EOF and a truncated document).
type limitedBody struct {
	r    io.Reader
	left int64
}

func (l *limitedBody) Read(p []byte) (int, error) {
	if l.left <= 0 {
		return 0, errAuditTooLarge
	}
	if int64(len(p)) > l.left {
		p = p[:l.left]
	}
	n, err := l.r.Read(p)
	l.left -= int64(n)
	return n, err
}
