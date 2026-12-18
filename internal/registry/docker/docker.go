// Package docker implements the Docker Registry HTTP API v2 / OCI
// Distribution Specification under /v2/.
//
// Repository names are "<project>/<repo...>": the first path component
// selects the Anchorage project (which must exist), the rest is the
// repository name stored as store.Artifact.Name. Each manifest is one
// artifact (Version = digest); tags live in the docker_tags table.
//
// Blobs are content-addressed and stored once under BlobKey(digest); access
// is scoped per repository through docker_blob_links. Uploads are written as
// separate chunk objects (docker/uploads/<uuid>/<seq>) so that S3 backends,
// which cannot append, are supported; the running sha256 state is persisted
// with the upload so the final digest is known without re-reading data.
package docker

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"

	"anchorage/internal/app"
	"anchorage/internal/auth"
	"anchorage/internal/store"
)

// Module serves the registry API.
type Module struct {
	downloads *downloadLimiter
	d         *app.Deps
	// Per-upload locks, keyed by the exact upload UUID (refcounted, removed
	// when unused). They used to be 64 striped mutexes: two unrelated uploads
	// hashing to the same stripe then waited for each other, including for
	// the whole blob commit to storage (minutes for a big layer on S3).
	uploadMu    sync.Mutex
	uploadLocks map[string]*uploadLock
	sessMu      sync.Mutex // serializes the session-cap check with session creation

	// PullThrough, if set, imports a manifest missing from a pull-through
	// project from its upstream registry and returns when it is stored
	// (imports.Service.PullThrough; pullthrough.go).
	PullThrough func(ctx context.Context, p *store.Project, repo, ref string) error
}

func New(d *app.Deps) *Module {
	m := &Module{d: d}
	if d.Config != nil {
		c := d.Config.Storage.S3
		if c.DownloadLimit > 0 {
			m.downloads = &downloadLimiter{slots: make(chan struct{}, c.DownloadLimit), queue: make(chan struct{}, c.DownloadQueue), wait: c.DownloadWait}
		}
	}
	return m
}

func (m *Module) Register(mux *http.ServeMux) {
	mux.Handle("/v2/", http.HandlerFunc(m.serve))
	mux.Handle("/v2", http.HandlerFunc(m.serve))
}

// BlobKey returns the storage key of a blob or manifest by digest
// ("sha256:<hex>" → "docker/blobs/sha256/<hex[:2]>/<hex>").
func BlobKey(digest string) string {
	algo, hex, ok := strings.Cut(digest, ":")
	if !ok || len(hex) < 2 {
		return "docker/blobs/invalid/" + url.PathEscape(digest)
	}
	return "docker/blobs/" + algo + "/" + hex[:2] + "/" + hex
}

func uploadPrefix(uuid string) string { return "docker/uploads/" + uuid + "/" }

func chunkKey(uuid string, seq int) string {
	return uploadPrefix(uuid) + leftPad(strconv.Itoa(seq), 8)
}

func leftPad(s string, n int) string {
	for len(s) < n {
		s = "0" + s
	}
	return s
}

// ---------- validation ----------

var (
	nameComponent = `[a-z0-9]+(?:(?:\.|_|__|-+)[a-z0-9]+)*`
	nameRe        = regexp.MustCompile(`^` + nameComponent + `(?:/` + nameComponent + `)*$`)
	tagRe         = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9._-]{0,127}$`)
	digestRe      = regexp.MustCompile(`^[a-z0-9]+(?:[.+_-][a-z0-9]+)*:[a-zA-Z0-9=_-]+$`)
	sha256Re      = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
)

func validName(n string) bool { return len(n) <= 255 && nameRe.MatchString(n) }

func isDigest(s string) bool { return digestRe.MatchString(s) }

// ---------- errors ----------

const (
	codeBlobUnknown         = "BLOB_UNKNOWN"
	codeBlobUploadInvalid   = "BLOB_UPLOAD_INVALID"
	codeBlobUploadUnknown   = "BLOB_UPLOAD_UNKNOWN"
	codeDigestInvalid       = "DIGEST_INVALID"
	codeManifestBlobUnknown = "MANIFEST_BLOB_UNKNOWN"
	codeManifestInvalid     = "MANIFEST_INVALID"
	codeManifestUnknown     = "MANIFEST_UNKNOWN"
	codeNameInvalid         = "NAME_INVALID"
	codeNameUnknown         = "NAME_UNKNOWN"
	codeSizeInvalid         = "SIZE_INVALID"
	codeUnauthorized        = "UNAUTHORIZED"
	codeDenied              = "DENIED"
	codeUnsupported         = "UNSUPPORTED"
	codeTagInvalid          = "TAG_INVALID"
	codeUnknown             = "UNKNOWN"
)

type ociError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Detail  any    `json:"detail,omitempty"`
}

func writeErr(w http.ResponseWriter, status int, code, msg string, detail any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string][]ociError{"errors": {{Code: code, Message: msg, Detail: detail}}})
}

func (m *Module) internal(w http.ResponseWriter, r *http.Request, err error) {
	if m.d.Log != nil {
		if clientGone(r, err) {
			// Nobody is listening for the answer; not a server fault.
			m.d.Log.Debug("docker registry: client went away", "method", r.Method, "path", r.URL.Path, "err", err)
		} else {
			m.d.Log.Error("docker registry", "method", r.Method, "path", r.URL.Path, "err", err)
		}
	}
	writeErr(w, http.StatusInternalServerError, "UNKNOWN", "internal error", nil)
}

// clientGone reports whether err was caused by the client cancelling the
// request or dropping the connection mid-body.
func clientGone(r *http.Request, err error) bool {
	return r.Context().Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, io.ErrUnexpectedEOF)
}

// deny answers 401 (with Basic challenge) to anonymous callers, 403 otherwise.
func deny(w http.ResponseWriter, r *http.Request) {
	if !auth.FromContext(r.Context()).Authenticated() {
		auth.Challenge(w)
		writeErr(w, http.StatusUnauthorized, codeUnauthorized, "authentication required", nil)
		return
	}
	writeErr(w, http.StatusForbidden, codeDenied, "requested access to the resource is denied", nil)
}

// ---------- routing ----------

type route struct {
	kind string // base, catalog, tags, manifest, blob, upload, referrers
	name string // full repository name "<project>/<repo>"
	ref  string // tag/digest/uuid
}

func parsePath(p string) (route, bool) {
	p = strings.TrimPrefix(p, "/v2")
	p = strings.TrimPrefix(p, "/")
	if p == "" {
		return route{kind: "base"}, true
	}
	if p == "_catalog" {
		return route{kind: "catalog"}, true
	}
	segs := strings.Split(p, "/")
	n := len(segs)
	join := func(k int) string { return strings.Join(segs[:k], "/") }
	switch {
	case n >= 3 && segs[n-2] == "tags" && segs[n-1] == "list":
		return route{"tags", join(n - 2), ""}, true
	case n >= 3 && segs[n-2] == "manifests":
		return route{"manifest", join(n - 2), segs[n-1]}, true
	case n >= 3 && segs[n-2] == "referrers":
		return route{"referrers", join(n - 2), segs[n-1]}, true
	case n >= 3 && segs[n-2] == "blobs" && strings.Contains(segs[n-1], ":"):
		return route{"blob", join(n - 2), segs[n-1]}, true
	case n >= 3 && segs[n-2] == "blobs" && segs[n-1] == "uploads":
		return route{"upload", join(n - 2), ""}, true
	case n >= 4 && segs[n-3] == "blobs" && segs[n-2] == "uploads":
		return route{"upload", join(n - 3), segs[n-1]}, true
	}
	return route{}, false
}

// repoCtx is a resolved repository with the caller's project.
type repoCtx struct {
	project *store.Project
	full    string // "<project>/<repo>"
	repo    string // "<repo>" (artifact name)
}

func (m *Module) serve(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Docker-Distribution-API-Version", "registry/2.0")
	rt, ok := parsePath(r.URL.Path)
	if !ok {
		writeErr(w, http.StatusNotFound, codeUnsupported, "unknown endpoint", nil)
		return
	}
	switch rt.kind {
	case "base":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			methodNotAllowed(w)
			return
		}
		if !auth.FromContext(r.Context()).Authenticated() {
			deny(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte("{}"))
		return
	case "catalog":
		if r.Method != http.MethodGet {
			methodNotAllowed(w)
			return
		}
		m.catalog(w, r)
		return
	}

	type handler struct {
		action auth.Action
		fn     func(http.ResponseWriter, *http.Request, *repoCtx, string)
	}
	var h handler
	switch rt.kind + " " + r.Method {
	case "tags GET":
		h = handler{auth.ActionPull, m.tagsList}
	case "manifest GET", "manifest HEAD":
		h = handler{auth.ActionPull, m.getManifest}
	case "manifest PUT":
		h = handler{auth.ActionPush, m.putManifest}
	case "manifest DELETE":
		h = handler{auth.ActionDelete, m.deleteManifest}
	case "referrers GET":
		h = handler{auth.ActionPull, m.referrers}
	case "blob GET", "blob HEAD":
		h = handler{auth.ActionPull, m.getBlob}
	case "blob DELETE":
		h = handler{auth.ActionDelete, m.deleteBlob}
	case "upload POST":
		if rt.ref != "" {
			methodNotAllowed(w)
			return
		}
		h = handler{auth.ActionPush, m.startUpload}
	case "upload PATCH":
		h = handler{auth.ActionPush, m.patchUpload}
	case "upload PUT":
		h = handler{auth.ActionPush, m.finishUpload}
	case "upload GET":
		h = handler{auth.ActionPush, m.uploadStatus}
	case "upload DELETE":
		h = handler{auth.ActionPush, m.cancelUpload}
	default:
		methodNotAllowed(w)
		return
	}
	if rt.kind == "upload" && r.Method != http.MethodPost && rt.ref == "" {
		writeErr(w, http.StatusNotFound, codeBlobUploadUnknown, "upload unknown", nil)
		return
	}
	rc, ok := m.resolve(w, r, rt.name, h.action)
	if !ok {
		return
	}
	h.fn(w, r, rc, rt.ref)
}

func methodNotAllowed(w http.ResponseWriter) {
	writeErr(w, http.StatusMethodNotAllowed, codeUnsupported, "method not allowed", nil)
}

// resolve validates the name, loads the project and authorizes action.
func (m *Module) resolve(w http.ResponseWriter, r *http.Request, full string, action auth.Action) (*repoCtx, bool) {
	if !validName(full) {
		writeErr(w, http.StatusBadRequest, codeNameInvalid, "invalid repository name", map[string]string{"name": full})
		return nil, false
	}
	projName, repo, ok := strings.Cut(full, "/")
	if !ok {
		writeErr(w, http.StatusBadRequest, codeNameInvalid, "repository name must be <project>/<repository>", map[string]string{"name": full})
		return nil, false
	}
	pr := auth.FromContext(r.Context())
	p, err := m.d.Store.GetProjectByName(r.Context(), projName)
	if errors.Is(err, store.ErrNotFound) {
		if !pr.Authenticated() {
			deny(w, r)
		} else {
			writeErr(w, http.StatusNotFound, codeNameUnknown, "project not found", map[string]string{"name": full})
		}
		return nil, false
	}
	if err != nil {
		m.internal(w, r, err)
		return nil, false
	}
	if !m.d.Auth.Can(r.Context(), pr, p, action) {
		deny(w, r)
		return nil, false
	}
	return &repoCtx{project: p, full: full, repo: repo}, true
}

// ---------- catalog / tags ----------

func pageParams(r *http.Request) (n int, last string, ok bool) {
	q := r.URL.Query()
	last = q.Get("last")
	n = -1
	if s := q.Get("n"); s != "" {
		v, err := strconv.Atoi(s)
		if err != nil || v < 0 {
			return 0, "", false
		}
		n = v
	}
	return n, last, true
}

// paginate returns items (sorted) after last, at most n (n<0: all), and
// whether more remain.
func paginate(items []string, n int, last string) ([]string, bool) {
	start := 0
	if last != "" {
		for start < len(items) && items[start] <= last {
			start++
		}
	}
	items = items[start:]
	if n >= 0 && len(items) > n {
		return items[:n], true
	}
	return items, false
}

func setNextLink(w http.ResponseWriter, path string, n int, last string) {
	v := url.Values{}
	v.Set("n", strconv.Itoa(n))
	v.Set("last", last)
	w.Header().Set("Link", "<"+path+"?"+v.Encode()+`>; rel="next"`)
}

func (m *Module) catalog(w http.ResponseWriter, r *http.Request) {
	n, last, ok := pageParams(r)
	if !ok {
		writeErr(w, http.StatusBadRequest, codeUnsupported, "invalid n", nil)
		return
	}
	ctx := r.Context()
	repos, err := m.d.Store.ListDockerRepositories(ctx)
	if err != nil {
		m.internal(w, r, err)
		return
	}
	pr := auth.FromContext(ctx)
	allowed := map[int64]bool{}
	var names []string
	for _, rp := range repos {
		ok, seen := allowed[rp.ProjectID]
		if !seen {
			p, err := m.d.Store.GetProject(ctx, rp.ProjectID)
			ok = err == nil && (m.d.Auth.Can(ctx, pr, p, auth.ActionRead) || m.d.Auth.Can(ctx, pr, p, auth.ActionPull))
			allowed[rp.ProjectID] = ok
		}
		if ok {
			names = append(names, rp.FullName())
		}
	}
	sort.Strings(names)
	page, more := paginate(names, n, last)
	if more {
		setNextLink(w, "/v2/_catalog", n, page[len(page)-1])
	}
	if page == nil {
		page = []string{}
	}
	app.WriteJSON(w, http.StatusOK, map[string]any{"repositories": page})
}

func (m *Module) tagsList(w http.ResponseWriter, r *http.Request, rc *repoCtx, _ string) {
	n, last, ok := pageParams(r)
	if !ok {
		writeErr(w, http.StatusBadRequest, codeUnsupported, "invalid n", nil)
		return
	}
	ctx := r.Context()
	exists, err := m.repoExists(ctx, rc)
	if err != nil {
		m.internal(w, r, err)
		return
	}
	if !exists {
		writeErr(w, http.StatusNotFound, codeNameUnknown, "repository name not known to registry", map[string]string{"name": rc.full})
		return
	}
	tags, err := m.d.Store.ListDockerRepoTags(ctx, rc.project.ID, rc.repo)
	if err != nil {
		m.internal(w, r, err)
		return
	}
	page, more := paginate(tags, n, last)
	if more {
		setNextLink(w, "/v2/"+rc.full+"/tags/list", n, page[len(page)-1])
	}
	if page == nil {
		page = []string{}
	}
	app.WriteJSON(w, http.StatusOK, map[string]any{"name": rc.full, "tags": page})
}

func (m *Module) repoExists(ctx context.Context, rc *repoCtx) (bool, error) {
	as, err := m.d.Store.ListArtifacts(ctx, store.ArtifactFilter{ProjectID: rc.project.ID, Format: store.FormatDocker, Name: rc.repo, Limit: 1})
	return len(as) > 0, err
}
