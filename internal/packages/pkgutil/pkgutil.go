// Package pkgutil holds helpers shared by the package-format modules
// (pypi, composer, goproxy): project resolution + authorization, upload
// spooling with hashing, publishing versions (quota, immutability, blobs,
// OnPush) and serving files (pull policy).
package pkgutil

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"

	"anchorage/internal/app"
	"anchorage/internal/auth"
	"anchorage/internal/stats"
	"anchorage/internal/storage"
	"anchorage/internal/store"
)

// MaxUpload is the default upper bound for a single uploaded package file.
const MaxUpload int64 = 2 << 30 // 2 GiB

var (
	// ErrConflict: the file (or, for immutable formats, the version) already exists.
	ErrConflict = errors.New("already exists")
	// ErrQuota: storing the upload would exceed the project quota.
	ErrQuota = errors.New("project quota exceeded")
	// ErrTooLarge: the upload exceeds the size limit.
	ErrTooLarge = errors.New("upload too large")
	// ErrInvalidPath: a name, version or file name is not a safe blob-key segment.
	ErrInvalidPath = errors.New("invalid name, version or file name")
)

// ValidKeyPath reports whether s (one or more "/"-separated segments) may be
// embedded in a blob key: no empty, "." or ".." segments, no ".." anywhere
// (the storage drivers reject such keys), no backslashes, NUL or control bytes.
func ValidKeyPath(s string) bool {
	if s == "" || strings.Contains(s, "..") {
		return false
	}
	for _, seg := range strings.Split(s, "/") {
		if seg == "" || seg == "." {
			return false
		}
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; c < 0x20 || c == 0x7f || c == '\\' {
			return false
		}
	}
	return true
}

// Project resolves the {project} path value, checks that the caller may
// perform action and writes the error response if not. The responses never
// reveal whether a project the caller cannot see exists:
//   - anonymous callers get 401 + Basic challenge both for a missing project
//     and for an existing one they may not access;
//   - authenticated callers get 404 both for a missing project and for one
//     they have no access to at all (neither read nor pull nor action);
//   - authenticated callers who can see the project but lack action get 403.
func Project(d *app.Deps, w http.ResponseWriter, r *http.Request, action auth.Action) (*store.Project, bool) {
	ctx := r.Context()
	pr := auth.FromContext(ctx)
	p, err := d.Store.GetProjectByName(ctx, r.PathValue("project"))
	if errors.Is(err, store.ErrNotFound) {
		if !pr.Authenticated() {
			app.Deny(w, r)
			return nil, false
		}
		app.WriteError(w, http.StatusNotFound, "project not found")
		return nil, false
	}
	if err != nil {
		InternalError(d, w, err)
		return nil, false
	}
	if d.Auth.Can(ctx, pr, p, action) {
		return p, true
	}
	if pr.Authenticated() && !d.Auth.Can(ctx, pr, p, auth.ActionRead) && !d.Auth.Can(ctx, pr, p, auth.ActionPull) {
		app.WriteError(w, http.StatusNotFound, "project not found")
		return nil, false
	}
	app.Deny(w, r)
	return nil, false
}

// Can reports whether the request principal may perform action on p.
func Can(d *app.Deps, r *http.Request, p *store.Project, action auth.Action) bool {
	return d.Auth.Can(r.Context(), auth.FromContext(r.Context()), p, action)
}

func InternalError(d *app.Deps, w http.ResponseWriter, err error) {
	if d.Log != nil {
		d.Log.Error("packages: internal error", "err", err)
	}
	app.WriteError(w, http.StatusInternalServerError, "internal error")
}

// WriteUploadError maps publish/spool errors to HTTP status codes.
func WriteUploadError(d *app.Deps, w http.ResponseWriter, err error) {
	var mbe *http.MaxBytesError
	switch {
	case errors.Is(err, ErrConflict):
		app.WriteError(w, http.StatusConflict, "file already exists: versions are immutable")
	case errors.Is(err, ErrInvalidPath):
		app.WriteError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, ErrQuota):
		app.WriteError(w, http.StatusRequestEntityTooLarge, "project quota exceeded")
	case errors.Is(err, ErrTooLarge), errors.As(err, &mbe):
		app.WriteError(w, http.StatusRequestEntityTooLarge, "upload too large")
	default:
		InternalError(d, w, err)
	}
}

// BaseURL returns the externally visible base URL (no trailing slash):
// Config.ExternalURL if set, otherwise derived from the request.
func BaseURL(d *app.Deps, r *http.Request) string {
	if d.Config != nil && d.Config.ExternalURL != "" {
		return strings.TrimRight(d.Config.ExternalURL, "/")
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if p := r.Header.Get("X-Forwarded-Proto"); p == "https" || p == "http" {
		scheme = p
	}
	return scheme + "://" + r.Host
}

// ---------- spooling ----------

// Spool is an upload copied to a temporary file while computing digests.
type Spool struct {
	f      *os.File
	Size   int64
	SHA256 string
	SHA1   string
	MD5    string
}

// NewSpool copies r (at most limit bytes) to a temp file.
func NewSpool(r io.Reader, limit int64) (*Spool, error) {
	f, err := os.CreateTemp("", "anchorage-upload-*")
	if err != nil {
		return nil, err
	}
	s := &Spool{f: f}
	h256, h1, h5 := sha256.New(), sha1.New(), md5.New()
	n, err := io.Copy(io.MultiWriter(f, h256, h1, h5), io.LimitReader(r, limit+1))
	if err != nil {
		s.Close()
		return nil, err
	}
	if n > limit {
		s.Close()
		return nil, ErrTooLarge
	}
	s.Size = n
	s.SHA256 = hex.EncodeToString(h256.Sum(nil))
	s.SHA1 = hex.EncodeToString(h1.Sum(nil))
	s.MD5 = hex.EncodeToString(h5.Sum(nil))
	return s, nil
}

// SpoolBytes spools an in-memory buffer.
func SpoolBytes(b []byte) (*Spool, error) {
	return NewSpool(bytes.NewReader(b), int64(len(b)))
}

// ReaderAt gives random access (e.g. for archive/zip).
func (s *Spool) ReaderAt() io.ReaderAt { return s.f }

// Reader rewinds and returns the spooled content.
func (s *Spool) Reader() (io.Reader, error) {
	if _, err := s.f.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	return s.f, nil
}

// Close removes the temp file.
func (s *Spool) Close() {
	if s == nil || s.f == nil {
		return
	}
	name := s.f.Name()
	s.f.Close()
	os.Remove(name)
	s.f = nil
}

// ---------- publishing ----------

// File is one file of a publication.
type File struct {
	Name  string
	Spool *Spool
}

// Publication describes files to add to a package version.
type Publication struct {
	Project *store.Project
	Format  string
	Name    string // normalized package name
	Version string
	// KeyName / KeyVersion override the name/version used in blob keys
	// (e.g. case-escaped Go module paths). Default: Name / Version.
	KeyName, KeyVersion string
	Files               []File
	// Immutable rejects the upload if the version already exists at all
	// (composer, go). Otherwise only an existing file name conflicts (pypi).
	Immutable bool
	MediaType string
	// Metadata builds the artifact metadata from the previous one (nil for a new version).
	Metadata func(prev json.RawMessage) (json.RawMessage, error)
	// Proxied marks a copy cached from an upstream repository: it is not
	// counted as an upload in the statistics.
	Proxied bool
}

// BlobKey implements contract 6: packages/<format>/<project>/<name>/<version>/<filename>.
func BlobKey(format, project, name, version, filename string) string {
	return "packages/" + format + "/" + project + "/" + name + "/" + version + "/" + filename
}

var (
	locksMu sync.Mutex
	locks   = map[string]*keyLock{}
)

type keyLock struct {
	mu   sync.Mutex
	refs int
}

// lock serializes publications of the same version within the process.
func lock(key string) func() {
	locksMu.Lock()
	l := locks[key]
	if l == nil {
		l = &keyLock{}
		locks[key] = l
	}
	l.refs++
	locksMu.Unlock()
	l.mu.Lock()
	return func() {
		l.mu.Unlock()
		locksMu.Lock()
		l.refs--
		if l.refs == 0 {
			delete(locks, key)
		}
		locksMu.Unlock()
	}
}

// Publish stores the files of pub, creating or extending the artifact,
// and calls d.OnPush. The total size is reserved in the project's quota
// ledger (store.QuotaLedger) before anything is written. Errors: ErrInvalidPath, ErrConflict, ErrQuota, or storage/db errors.
func Publish(ctx context.Context, d *app.Deps, pub Publication) (*store.Artifact, error) {
	p := pub.Project
	kn, kv := pub.KeyName, pub.KeyVersion
	if kn == "" {
		kn = pub.Name
	}
	if kv == "" {
		kv = pub.Version
	}
	if !ValidKeyPath(kn) || !ValidKeyPath(kv) || strings.Contains(kv, "/") {
		return nil, ErrInvalidPath
	}
	for _, f := range pub.Files {
		if !ValidKeyPath(f.Name) || strings.Contains(f.Name, "/") {
			return nil, ErrInvalidPath
		}
	}
	unlock := LockVersion(p.ID, pub.Format, pub.Name, pub.Version)
	defer unlock()
	for attempt := 0; ; attempt++ {
		a, err := publishLocked(ctx, d, pub, kn, kv)
		// The version was deleted by a path that does not take the version
		// lock between our read and the commit: publish it afresh.
		if errors.Is(err, errVersionGone) && attempt < 2 {
			continue
		}
		if errors.Is(err, errVersionGone) {
			return nil, ErrConflict
		}
		return a, err
	}
}

// errVersionGone: the version being extended was deleted concurrently.
var errVersionGone = errors.New("version deleted concurrently")

// LockVersion serializes writers of one package version within the process:
// Publish and DeleteVersion (and the API delete of package artifacts) hold
// it, so a delete cannot interleave with adding a file (R9-3).
func LockVersion(projectID int64, format, name, version string) func() {
	return lock(fmt.Sprintf("%d\x00%s\x00%s\x00%s", projectID, format, name, version))
}

// publishLocked is one Publish attempt; the caller holds the version lock.
func publishLocked(ctx context.Context, d *app.Deps, pub Publication, kn, kv string) (*store.Artifact, error) {
	p := pub.Project
	var prevMeta json.RawMessage
	var prevSize int64
	var prevDigest string
	var prevID int64
	prev, err := d.Store.FindArtifact(ctx, p.ID, pub.Format, pub.Name, pub.Version)
	switch {
	case err == nil:
		if pub.Immutable {
			return nil, ErrConflict
		}
		files, err := d.Store.ListArtifactFiles(ctx, prev.ID)
		if err != nil {
			return nil, err
		}
		for _, f := range files {
			prevSize += f.Size
			for _, nf := range pub.Files {
				if f.Filename == nf.Name {
					return nil, ErrConflict
				}
			}
		}
		prevMeta, prevDigest, prevID = prev.Metadata, prev.Digest, prev.ID
	case errors.Is(err, store.ErrNotFound):
	default:
		return nil, err
	}

	var addSize int64
	for _, f := range pub.Files {
		addSize += f.Spool.Size
	}
	// Reserve the spooled size before writing to storage, so concurrent
	// uploads (packages and docker) cannot jointly exceed the quota. The
	// reservation is released once the artifact row counts the bytes, or on
	// any error.
	res, err := d.Store.Quota().Reserve(ctx, p, addSize)
	if err != nil {
		var qe *store.QuotaError
		if errors.As(err, &qe) {
			return nil, ErrQuota
		}
		return nil, err
	}
	defer res.Release()

	meta := json.RawMessage(`{}`)
	if pub.Metadata != nil {
		if meta, err = pub.Metadata(prevMeta); err != nil {
			return nil, err
		}
	}

	var stored []string
	cleanup := func() {
		for _, k := range stored {
			_ = d.Blobs.Delete(context.WithoutCancel(ctx), k)
		}
	}
	for _, f := range pub.Files {
		key := BlobKey(pub.Format, p.Name, kn, kv, f.Name)
		rd, err := f.Spool.Reader()
		if err != nil {
			cleanup()
			return nil, err
		}
		if err := d.Blobs.Put(ctx, key, rd, f.Spool.Size); err != nil {
			cleanup()
			return nil, fmt.Errorf("store blob: %w", err)
		}
		stored = append(stored, key)
	}

	digest := prevDigest
	if digest == "" && len(pub.Files) > 0 {
		digest = "sha256:" + pub.Files[0].Spool.SHA256
	}
	a := &store.Artifact{ID: prevID, ProjectID: p.ID, Format: pub.Format, Name: pub.Name, Version: pub.Version,
		Digest: digest, Size: prevSize + addSize, MediaType: pub.MediaType, Metadata: meta,
		PushedBy: auth.FromContext(ctx).Name}
	files := make([]*store.ArtifactFile, len(pub.Files))
	for i, f := range pub.Files {
		files[i] = &store.ArtifactFile{Filename: f.Name, BlobKey: stored[i], SHA256: f.Spool.SHA256, Size: f.Spool.Size}
	}
	// Artifact row and file rows are committed together, so concurrent
	// readers never see a version without its files.
	if err := d.Store.PublishArtifact(ctx, a, files); err != nil {
		cleanup()
		if errors.Is(err, store.ErrConflict) {
			return nil, ErrConflict
		}
		if errors.Is(err, store.ErrNotFound) {
			return nil, errVersionGone
		}
		return nil, err
	}
	res.Release()
	d.OnPush(ctx, p, a)
	if !pub.Proxied {
		d.Stats.Add(p.ID, stats.PackagesPublished, 1)
		d.Stats.Add(p.ID, stats.Uploads, 1)
		d.Stats.Add(p.ID, stats.UploadBytes, addSize)
	}
	return a, nil
}

// DeleteVersion removes an artifact, its files and blobs, and audits it.
// It holds the same version lock as Publish, so a file being added to the
// version either lands before the delete (and is deleted with it) or after
// it (as a new version holding only that file).
func DeleteVersion(ctx context.Context, d *app.Deps, p *store.Project, a *store.Artifact) error {
	unlock := LockVersion(p.ID, a.Format, a.Name, a.Version)
	defer unlock()
	files, err := d.Store.ListArtifactFiles(ctx, a.ID)
	if err != nil {
		return err
	}
	if err := d.Store.DeleteArtifact(ctx, a.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	for _, f := range files {
		if err := d.Blobs.Delete(ctx, f.BlobKey); err != nil && d.Log != nil {
			d.Log.Warn("packages: delete blob", "key", f.BlobKey, "err", err)
		}
	}
	d.Store.Audit(ctx, store.AuditEntry{Username: auth.FromContext(ctx).Name, ProjectID: &p.ID, Action: "delete",
		Resource: a.Format + ":" + p.Name + "/" + a.Name + "@" + a.Version})
	return nil
}

// FindFile returns the named file of an artifact (store.ErrNotFound if absent).
func FindFile(ctx context.Context, d *app.Deps, a *store.Artifact, filename string) (*store.ArtifactFile, error) {
	files, err := d.Store.ListArtifactFiles(ctx, a.ID)
	if err != nil {
		return nil, err
	}
	for _, f := range files {
		if f.Filename == filename {
			return f, nil
		}
	}
	return nil, store.ErrNotFound
}

// ServeFile applies the pull policy (412 on block), records the download
// (d.Usage) and streams the blob. Every package format serves files through
// it: PyPI files, Composer dist (hosted and proxy-dist), Go .zip / .mod.
func ServeFile(d *app.Deps, w http.ResponseWriter, r *http.Request, p *store.Project, a *store.Artifact, f *store.ArtifactFile, contentType string) {
	ctx := r.Context()
	if d.Policy != nil {
		if err := d.Policy.CheckPull(ctx, p, a.ID); err != nil {
			app.WriteError(w, http.StatusPreconditionFailed, err.Error())
			return
		}
	}
	var rc io.ReadCloser
	var info storage.Info
	s := storage.DirectS3(d.Blobs)
	var err error
	stream := s != nil && storage.FullDownload(r)
	if stream {
		rc, info, err = s.OpenStream(ctx, f.BlobKey)
	} else {
		rc, err = d.Blobs.Get(ctx, f.BlobKey)
	}
	if errors.Is(err, storage.ErrNotFound) {
		app.WriteError(w, http.StatusNotFound, "file content missing")
		return
	}
	if err != nil {
		InternalError(d, w, err)
		return
	}
	defer rc.Close()
	// Package consumption (Packages section "used by" / recent downloads).
	// Only a full download counts: a GET answered 200. HEAD probes, Range
	// requests (206) and revalidations (304) are not downloads (R11-10).
	// Queued without blocking as soon as the status is written (before the
	// body, so the event is queued by the time the client has the file).
	// The statistics count the same full downloads and their bytes.
	if r.Method == http.MethodGet {
		sw := &statusWriter{ResponseWriter: w, onStatus: func(code int) {
			if code == http.StatusOK && d.Usage != nil {
				d.Usage.RecordDownload(a.ID, auth.FromContext(ctx))
			}
		}}
		w = sw
		defer func() {
			if sw.code == http.StatusOK {
				d.Stats.Add(p.ID, stats.Downloads, 1)
				d.Stats.Add(p.ID, stats.DownloadBytes, sw.n)
			}
		}()
	}
	h := w.Header()
	h.Set("Content-Type", contentType)
	h.Set("ETag", `"`+f.SHA256+`"`)
	h.Set("X-Checksum-SHA256", f.SHA256)
	if rs, ok := rc.(io.ReadSeeker); ok {
		http.ServeContent(w, r, f.Filename, f.CreatedAt, rs)
		return
	}
	if match := r.Header.Get("If-None-Match"); match != "" && strings.Contains(match, `"`+f.SHA256+`"`) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	size := f.Size
	if stream {
		if info.Size >= 0 {
			size = info.Size
		}
		h.Set("Accept-Ranges", "bytes")
		if !f.CreatedAt.IsZero() {
			h.Set("Last-Modified", f.CreatedAt.UTC().Format(http.TimeFormat))
		}
	}
	h.Set("Content-Length", fmt.Sprint(size))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = io.Copy(w, rc)
	}
}

// statusWriter calls onStatus once with the response status code and
// counts the body bytes written.
type statusWriter struct {
	http.ResponseWriter
	onStatus func(int)
	done     bool
	code     int
	n        int64
}

func (s *statusWriter) status(code int) {
	if !s.done {
		s.done = true
		s.code = code
		s.onStatus(code)
	}
}

func (s *statusWriter) WriteHeader(code int) {
	if code >= 200 { // 1xx informational responses are not final
		s.status(code)
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusWriter) Write(b []byte) (int, error) {
	s.status(http.StatusOK)
	n, err := s.ResponseWriter.Write(b)
	s.n += int64(n)
	return n, err
}

func (s *statusWriter) Unwrap() http.ResponseWriter { return s.ResponseWriter }
