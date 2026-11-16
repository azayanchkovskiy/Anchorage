// Package ui serves the embedded single-page web interface.
//
// Routes: GET / (exactly) and GET /ui/ serve index.html; static assets are
// served from GET /ui/static/ (including the bundled OFL fonts and their
// licenses under /ui/static/fonts/, and the favicons: favicon.svg,
// favicon-32.png, apple-touch-icon.png; an SVG is served with a sandboxing
// CSP). The SPA talks to /api/v1 with HTTP Basic credentials kept in
// sessionStorage.
//
// Caching: at startup a content hash of the embedded static files is
// computed; index.html and app.css are rewritten so that every reference to
// /ui/static/... carries "?v=<hash>". index.html is served with
// "Cache-Control: no-cache"; a static asset requested with the current v is
// "public, max-age=31536000, immutable", any other request for it (no v, an
// old v) is "no-cache". Static files carry a strong ETag (content hash), so
// revalidation answers 304.
//
// Documentation (public, no authentication): GET /ui/docs returns the page
// list as JSON [{slug, title, file}], GET /ui/docs/{slug} returns the raw
// markdown of one page. The SPA renders it into DOM nodes itself. Both take
// ?lang=en for English titles / markdown (a missing translation falls back to
// Russian); any other lang value means the default, Russian. The list's file
// is always the Russian base name (the English file has the same one).
package ui

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"anchorage/docs"
	"anchorage/internal/app"
)

//go:embed static/index.html static/i18n.js static/app.js static/admin-*.js static/upstream.js static/app.css static/fonts static/favicon.svg static/favicon-32.png static/apple-touch-icon.png
var files embed.FS

const indexCSP = "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

const (
	cacheImmutable  = "public, max-age=31536000, immutable"
	cacheRevalidate = "no-cache"
)

// staticTypes pins the content type of asset kinds that Go's mime table (or
// the host's) may not know or may map differently; with nosniff a wrong type
// would break the font.
var staticTypes = map[string]string{
	".woff2": "font/woff2",
	".svg":   "image/svg+xml",
	".png":   "image/png",
	".txt":   "text/plain; charset=utf-8",
	".js":    "text/javascript; charset=utf-8",
	".css":   "text/css; charset=utf-8",
	".html":  "text/html; charset=utf-8",
}

// asset is one prepared static file.
type asset struct {
	body  []byte
	ctype string
	etag  string
}

// bundle is the static content prepared once at startup.
type bundle struct {
	version string            // content hash of all embedded static files
	index   []byte            // index.html with versioned asset URLs
	assets  map[string]*asset // path below /ui/static/ -> file
}

// staticRefRe matches a same-origin static reference in index.html (href /
// src attributes) or app.css (url()), without a query yet.
var staticRefRe = regexp.MustCompile(`(/ui/static/[A-Za-z0-9._/-]+)(["')])`)

// versionRefs appends ?v=<version> to every /ui/static/ reference.
func versionRefs(b []byte, version string) []byte {
	return staticRefRe.ReplaceAll(b, []byte("${1}?v="+version+"${2}"))
}

func newBundle(fsys fs.FS) (*bundle, error) {
	var names []string
	if err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			names = append(names, p)
		}
		return nil
	}); err != nil {
		return nil, err
	}
	sort.Strings(names)
	raw := make(map[string][]byte, len(names))
	h := sha256.New()
	for _, n := range names {
		b, err := fs.ReadFile(fsys, n)
		if err != nil {
			return nil, err
		}
		raw[n] = b
		h.Write([]byte(n))
		h.Write([]byte{0})
		h.Write(b)
		h.Write([]byte{0})
	}
	bu := &bundle{version: hex.EncodeToString(h.Sum(nil))[:16], assets: make(map[string]*asset, len(names))}
	for _, n := range names {
		b := raw[n]
		switch n {
		case "index.html":
			b = versionRefs(b, bu.version)
			bu.index = b
		case "app.css":
			b = versionRefs(b, bu.version)
		}
		ct, ok := staticTypes[path.Ext(n)]
		if !ok {
			ct = mime.TypeByExtension(path.Ext(n))
		}
		if ct == "" {
			ct = "application/octet-stream"
		}
		sum := sha256.Sum256(b)
		bu.assets[n] = &asset{body: b, ctype: ct, etag: `"` + hex.EncodeToString(sum[:16]) + `"`}
	}
	if bu.index == nil {
		return nil, fs.ErrNotExist
	}
	return bu, nil
}

type Module struct {
	d *app.Deps
	b *bundle
}

func New(d *app.Deps) *Module {
	static, err := fs.Sub(files, "static")
	if err != nil {
		panic("ui: " + err.Error())
	}
	b, err := newBundle(static)
	if err != nil {
		panic("ui: embedded static files: " + err.Error()) // build-time content: cannot fail at run time
	}
	return &Module{d: d, b: b}
}

// Version is the content hash used in the static asset URLs.
func (m *Module) Version() string { return m.b.version }

func (m *Module) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /{$}", m.serveIndex)
	mux.HandleFunc("GET /ui/", m.serveIndex)
	mux.HandleFunc("GET /ui/static/", m.serveStatic)
	mux.HandleFunc("GET /ui/docs", listDocs)
	mux.HandleFunc("GET /ui/docs/{slug}", getDoc)
}

func securityHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "same-origin")
}

func (m *Module) serveStatic(w http.ResponseWriter, r *http.Request) {
	securityHeaders(w)
	name := strings.TrimPrefix(r.URL.Path, "/ui/static/")
	a, ok := m.b.assets[name]
	if !ok || name == "index.html" {
		w.Header().Set("Cache-Control", cacheRevalidate)
		http.NotFound(w, r) // includes directories: no listings
		return
	}
	h := w.Header()
	if v := r.URL.Query().Get("v"); v != "" && v == m.b.version {
		h.Set("Cache-Control", cacheImmutable)
	} else {
		h.Set("Cache-Control", cacheRevalidate)
	}
	h.Set("Content-Type", a.ctype)
	h.Set("ETag", a.etag)
	if path.Ext(name) == ".svg" {
		// An image, never a document: no script, no external loads if it is
		// opened directly.
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; sandbox")
	}
	// ServeContent answers If-None-Match with 304 using the ETag set above
	// and handles HEAD and Range.
	http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(a.body))
}

func (m *Module) serveIndex(w http.ResponseWriter, r *http.Request) {
	securityHeaders(w)
	h := w.Header()
	h.Set("Content-Security-Policy", indexCSP)
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", cacheRevalidate)
	h.Set("ETag", m.b.assets["index.html"].etag)
	http.ServeContent(w, r, "index.html", time.Time{}, bytes.NewReader(m.b.index))
}

type docEntry struct {
	Slug  string `json:"slug"`
	Title string `json:"title"`
	// File is the base name of the source markdown file; the SPA uses it to
	// turn relative links between pages (e.g. "CLIENTS.md#go") into routes.
	File string `json:"file"`
}

func listDocs(w http.ResponseWriter, r *http.Request) {
	lang := docs.NormalizeLang(r.URL.Query().Get("lang"))
	out := make([]docEntry, 0, len(docs.Pages))
	for _, p := range docs.Pages {
		out = append(out, docEntry{Slug: p.Slug, Title: p.TitleFor(lang), File: path.Base(p.File)})
	}
	securityHeaders(w)
	w.Header().Set("Cache-Control", "no-cache")
	app.WriteJSON(w, http.StatusOK, out)
}

func getDoc(w http.ResponseWriter, r *http.Request) {
	_, body, ok := docs.LookupLang(r.PathValue("slug"), docs.NormalizeLang(r.URL.Query().Get("lang")))
	securityHeaders(w)
	if !ok {
		app.WriteError(w, http.StatusNotFound, "документ не найден")
		return
	}
	h := w.Header()
	h.Set("Content-Type", "text/markdown; charset=utf-8")
	h.Set("Cache-Control", "no-cache")
	// The markdown is data for the SPA, never a document to render directly.
	h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; sandbox")
	_, _ = w.Write(body)
}
