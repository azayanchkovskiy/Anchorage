// Package goproxy implements the GOPROXY protocol per project, plus uploads.
//
//	GET    /repository/go/{project}/{module}/@v/list
//	GET    /repository/go/{project}/{module}/@v/{version}.info|.mod|.zip
//	GET    /repository/go/{project}/{module}/@latest
//	PUT    /repository/go/{project}/{module}/@v/{version}.zip    module zip upload
//	DELETE /repository/go/{project}/{module}/@v/{version}
//
// {module} and {version} are case-encoded ("!" + lowercase for uppercase).
// When the project has GoProxyURL set, modules that are not hosted in the
// project are served from that upstream module proxy and their zips cached
// on first download (see proxy.go).
package goproxy

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"anchorage/internal/app"
	"anchorage/internal/auth"
	"anchorage/internal/packages/pkgutil"
	"anchorage/internal/store"
)

const (
	maxZip   int64 = 500 << 20 // same limit as the go command
	maxGoMod int64 = 16 << 20
)

type Module struct {
	d        *app.Deps
	px       *proxy
	scanWarn sync.Once
}

func New(d *app.Deps) *Module { return &Module{d: d, px: newProxy()} }

func (m *Module) Register(mux *http.ServeMux) {
	const p = "/repository/go/{project}/{path...}"
	mux.HandleFunc("GET "+p, m.get)
	mux.HandleFunc("PUT "+p, m.put)
	mux.HandleFunc("DELETE "+p, m.del)
}

type request struct {
	module  string // decoded module path
	kind    string // list | info | mod | zip | latest | version (bare, DELETE only)
	version string // decoded version
}

func parsePath(raw string) (request, error) {
	var rq request
	var modEsc, rest string
	if s, ok := strings.CutSuffix(raw, "/@latest"); ok {
		modEsc, rq.kind = s, "latest"
	} else {
		i := strings.LastIndex(raw, "/@v/")
		if i < 0 {
			return rq, errors.New("not a module proxy path")
		}
		modEsc, rest = raw[:i], raw[i+len("/@v/"):]
		switch {
		case rest == "list":
			rq.kind = "list"
		case strings.HasSuffix(rest, ".info"), strings.HasSuffix(rest, ".mod"), strings.HasSuffix(rest, ".zip"):
			dot := strings.LastIndex(rest, ".")
			rq.kind, rest = rest[dot+1:], rest[:dot]
		default:
			rq.kind = "version"
		}
	}
	mod, err := UnescapePath(modEsc)
	if err != nil {
		return rq, err
	}
	if err := CheckModulePath(mod); err != nil {
		return rq, err
	}
	rq.module = mod
	if rest != "" && rq.kind != "list" {
		if rq.version, err = UnescapePath(rest); err != nil {
			return rq, err
		}
		if !ValidVersion(rq.version) {
			return rq, fmt.Errorf("invalid version %q", rq.version)
		}
	}
	return rq, nil
}

func textError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	io.WriteString(w, msg+"\n")
}

type goMeta struct {
	Time    time.Time `json:"time"`
	H1      string    `json:"h1"`
	GoModH1 string    `json:"gomod_h1"`
	Files   int       `json:"files"`
	// Proxied marks a copy cached from the upstream module proxy (Upstream
	// is the zip URL it was downloaded from).
	Proxied  bool   `json:"proxied,omitempty"`
	Upstream string `json:"upstream,omitempty"`
}

func (m *Module) get(w http.ResponseWriter, r *http.Request) {
	p, ok := pkgutil.Project(m.d, w, r, auth.ActionPull)
	if !ok {
		return
	}
	rq, err := parsePath(r.PathValue("path"))
	if err != nil || rq.kind == "version" {
		textError(w, http.StatusNotFound, "not found")
		return
	}
	ctx := r.Context()
	arts, proxy, err := m.resolve(ctx, p, rq.module)
	if err != nil {
		pkgutil.InternalError(m.d, w, err)
		return
	}
	var a *store.Artifact
	for _, x := range arts {
		if x.Version == rq.version {
			a = x
		}
	}
	switch {
	case rq.kind == "list" && proxy:
		m.proxyList(w, r, p, rq, arts)
	case rq.kind == "latest" && proxy:
		m.proxyLatest(w, r, p, rq, arts)
	case rq.kind == "list" || rq.kind == "latest":
		if len(arts) == 0 {
			textError(w, http.StatusNotFound, "module "+rq.module+" not found")
			return
		}
		if rq.kind == "latest" {
			writeLatest(w, arts)
			return
		}
		var all []string
		for _, a := range arts {
			all = append(all, a.Version)
		}
		SortVersions(all)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		for _, v := range all {
			if !IsPseudo(v) {
				io.WriteString(w, v+"\n")
			}
		}
	case a == nil && proxy:
		switch rq.kind {
		case "info":
			m.proxyInfo(w, r, p, rq)
		case "mod":
			m.proxyMod(w, r, p, rq)
		default:
			m.proxyZip(w, r, p, rq)
		}
	case a == nil:
		textError(w, http.StatusNotFound, rq.module+"@"+rq.version+" not found")
	case rq.kind == "info":
		writeInfo(w, a)
	case rq.kind == "zip":
		m.serveZip(w, r, p, a)
	default:
		f, err := pkgutil.FindFile(ctx, m.d, a, rq.version+".mod")
		if err != nil {
			textError(w, http.StatusNotFound, "file not found")
			return
		}
		pkgutil.ServeFile(m.d, w, r, p, a, f, "text/plain; charset=utf-8")
	}
}

// writeLatest writes the .info of the latest of the stored versions arts.
func writeLatest(w http.ResponseWriter, arts []*store.Artifact) {
	byVer := map[string]*store.Artifact{}
	var all []string
	for _, a := range arts {
		byVer[a.Version] = a
		all = append(all, a.Version)
	}
	SortVersions(all)
	writeInfo(w, byVer[latest(all)])
}

// latest picks the highest release, else the highest pre-release, else the highest pseudo-version.
func latest(sorted []string) string {
	var pre, pseudo string
	for i := len(sorted) - 1; i >= 0; i-- {
		v := sorted[i]
		sv, _ := parseSemver(v)
		switch {
		case IsPseudo(v):
			if pseudo == "" {
				pseudo = v
			}
		case sv.pre != "":
			if pre == "" {
				pre = v
			}
		default:
			return v
		}
	}
	if pre != "" {
		return pre
	}
	return pseudo
}

func writeInfo(w http.ResponseWriter, a *store.Artifact) {
	t := a.CreatedAt
	var md goMeta
	if json.Unmarshal(a.Metadata, &md) == nil && !md.Time.IsZero() {
		t = md.Time
	}
	app.WriteJSON(w, http.StatusOK, map[string]string{"Version": a.Version, "Time": t.UTC().Format(time.RFC3339)})
}

func (m *Module) find(w http.ResponseWriter, r *http.Request, p *store.Project, rq request) (*store.Artifact, bool) {
	a, err := m.d.Store.FindArtifact(r.Context(), p.ID, store.FormatGo, rq.module, rq.version)
	if errors.Is(err, store.ErrNotFound) {
		textError(w, http.StatusNotFound, rq.module+"@"+rq.version+" not found")
		return nil, false
	}
	if err != nil {
		pkgutil.InternalError(m.d, w, err)
		return nil, false
	}
	return a, true
}

func (m *Module) del(w http.ResponseWriter, r *http.Request) {
	p, ok := pkgutil.Project(m.d, w, r, auth.ActionDelete)
	if !ok {
		return
	}
	rq, err := parsePath(r.PathValue("path"))
	if err != nil || rq.version == "" {
		textError(w, http.StatusBadRequest, "expected {module}/@v/{version}")
		return
	}
	a, ok := m.find(w, r, p, rq)
	if !ok {
		return
	}
	if err := pkgutil.DeleteVersion(r.Context(), m.d, p, a); err != nil {
		pkgutil.InternalError(m.d, w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (m *Module) put(w http.ResponseWriter, r *http.Request) {
	d := m.d
	p, ok := pkgutil.Project(d, w, r, auth.ActionPush)
	if !ok {
		return
	}
	rq, err := parsePath(r.PathValue("path"))
	if err != nil {
		textError(w, http.StatusBadRequest, err.Error())
		return
	}
	if rq.kind != "zip" {
		textError(w, http.StatusMethodNotAllowed, "upload with PUT {module}/@v/{version}.zip")
		return
	}
	if err := CheckPathMajor(rq.module, rq.version); err != nil {
		textError(w, http.StatusBadRequest, err.Error())
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxZip)
	spool, err := pkgutil.NewSpool(r.Body, maxZip)
	if err != nil {
		pkgutil.WriteUploadError(d, w, err)
		return
	}
	defer spool.Close()
	zr, err := pkgutil.OpenZip(spool.ReaderAt(), spool.Size)
	if errors.Is(err, pkgutil.ErrZipTooManyEntries) {
		textError(w, http.StatusRequestEntityTooLarge, err.Error())
		return
	}
	if err != nil {
		textError(w, http.StatusBadRequest, "body is not a valid zip archive")
		return
	}
	gomod, h1, n, err := inspectZip(zr, rq.module, rq.version)
	if err != nil {
		textError(w, http.StatusBadRequest, "invalid module zip: "+err.Error())
		return
	}
	if gomod == nil {
		gomod = []byte("module " + rq.module + "\n")
	} else if mp := modulePathFromGoMod(gomod); mp != rq.module {
		textError(w, http.StatusBadRequest, fmt.Sprintf("go.mod declares module %q, expected %q", mp, rq.module))
		return
	}
	modSpool, err := pkgutil.SpoolBytes(gomod)
	if err != nil {
		pkgutil.InternalError(d, w, err)
		return
	}
	defer modSpool.Close()
	md := goMeta{Time: time.Now().UTC().Truncate(time.Second), H1: h1,
		GoModH1: hash1([]hashedFile{{"go.mod", sha256.Sum256(gomod)}}), Files: n}
	_, err = pkgutil.Publish(r.Context(), d, pkgutil.Publication{
		Project: p, Format: store.FormatGo, Name: rq.module, Version: rq.version,
		KeyName: EscapePath(rq.module), KeyVersion: EscapePath(rq.version),
		Files: []pkgutil.File{
			{Name: rq.version + ".zip", Spool: spool},
			{Name: rq.version + ".mod", Spool: modSpool},
		},
		Immutable: true, MediaType: "application/zip",
		Metadata: func(json.RawMessage) (json.RawMessage, error) { return json.Marshal(md) },
	})
	if err != nil {
		if errors.Is(err, pkgutil.ErrConflict) {
			textError(w, http.StatusConflict, rq.module+"@"+rq.version+" already exists: versions are immutable")
			return
		}
		pkgutil.WriteUploadError(d, w, err)
		return
	}
	app.WriteJSON(w, http.StatusCreated, map[string]any{"module": rq.module, "version": rq.version, "h1": h1, "gomod_h1": md.GoModH1})
}

// inspectZip validates the module zip layout and returns the root go.mod
// (nil if absent), the h1 hash of the zip and the number of files.
func inspectZip(zr *zip.Reader, mod, ver string) ([]byte, string, int, error) {
	prefix := mod + "@" + ver + "/"
	var gomod []byte
	var hashes []hashedFile
	seen := map[string]bool{}
	files := 0
	var total uint64
	for _, f := range zr.File {
		if !strings.HasPrefix(f.Name, prefix) {
			return nil, "", 0, fmt.Errorf("entry %q is not under %q", f.Name, prefix)
		}
		rel := f.Name[len(prefix):]
		if strings.Contains(f.Name, "\\") || strings.Contains(f.Name, "\n") {
			return nil, "", 0, fmt.Errorf("entry %q has an invalid name", f.Name)
		}
		for _, el := range strings.Split(strings.TrimSuffix(rel, "/"), "/") {
			if el == "." || el == ".." || (el == "" && rel != "") {
				return nil, "", 0, fmt.Errorf("entry %q has an invalid path", f.Name)
			}
		}
		lower := strings.ToLower(f.Name)
		if seen[lower] {
			return nil, "", 0, fmt.Errorf("duplicate entry %q (case-insensitive)", f.Name)
		}
		seen[lower] = true
		isDir := strings.HasSuffix(f.Name, "/")
		if !isDir {
			files++
			if !f.Mode().IsRegular() {
				return nil, "", 0, fmt.Errorf("entry %q is not a regular file", f.Name)
			}
		}
		total += f.UncompressedSize64
		if total > 4*uint64(maxZip) {
			return nil, "", 0, errors.New("uncompressed size too large")
		}
		// The root go.mod is buffered in memory: refuse a large one before
		// decompressing it (R15: a deflate bomb declared as go.mod).
		if rel == "go.mod" && f.UncompressedSize64 > uint64(maxGoMod) {
			return nil, "", 0, errors.New("go.mod too large")
		}
		rc, err := f.Open()
		if err != nil {
			return nil, "", 0, fmt.Errorf("entry %q: %w", f.Name, err)
		}
		h := sha256.New()
		var dst io.Writer = h
		var buf strings.Builder
		if rel == "go.mod" {
			dst = io.MultiWriter(h, &capWriter{w: &buf, left: maxGoMod + 1})
		}
		_, err = io.Copy(dst, io.LimitReader(rc, int64(f.UncompressedSize64)+1))
		rc.Close()
		if err != nil {
			return nil, "", 0, fmt.Errorf("entry %q: %w", f.Name, err)
		}
		if rel == "go.mod" {
			if int64(buf.Len()) > maxGoMod {
				return nil, "", 0, errors.New("go.mod too large")
			}
			gomod = []byte(buf.String())
		}
		var sum [32]byte
		copy(sum[:], h.Sum(nil))
		hashes = append(hashes, hashedFile{f.Name, sum})
	}
	if files == 0 {
		return nil, "", 0, errors.New("archive contains no files")
	}
	return gomod, hash1(hashes), files, nil
}

// capWriter writes at most left bytes to w and fails afterwards.
type capWriter struct {
	w    io.Writer
	left int64
}

var errCapExceeded = errors.New("too large")

func (c *capWriter) Write(p []byte) (int, error) {
	if int64(len(p)) > c.left {
		return 0, errCapExceeded
	}
	c.left -= int64(len(p))
	return c.w.Write(p)
}
