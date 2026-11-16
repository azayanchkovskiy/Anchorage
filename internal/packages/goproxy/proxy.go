package goproxy

// Caching proxy mode, enabled per project by store.Project.GoProxyURL
// (typically https://proxy.golang.org; off by default):
//
//   - Hosted module paths are canonical: a module with an uploaded (not
//     proxied) version in the project, and every module below the path of
//     a hosted module ("corp.example/lib/sub" when "corp.example/lib" is
//     hosted), is never looked up upstream (dependency confusion); copies
//     cached from the upstream before are not served for it.
//   - @v/list and @latest of other modules come from the upstream, cached
//     in memory for docTTL; when the upstream is unreachable the versions
//     stored in the project are served instead.
//   - .info and .mod of versions not stored in the project are fetched
//     from the upstream and kept (they are immutable) in memory and in blob
//     storage (proxy/go/<project>/...), so they survive restarts and
//     upstream outages.
//   - A .zip is downloaded once (per-version lock), validated like an
//     upload (module zip layout, size limits) and its go.mod checked
//     against the upstream .mod, then published with the .mod as a regular
//     go artifact (quota, OnPush / scan-on-push, pull policy,
//     prevent_vulnerable with a synchronous first scan) and served from
//     storage. Checksums are not verified against sum.golang.org here: the
//     go command does that itself (GOSUMDB).
//
// Only https upstreams on public addresses are contacted (upstream.NewClient).

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"anchorage/internal/app"
	"anchorage/internal/auth"
	"anchorage/internal/packages/pkgutil"
	"anchorage/internal/store"
	"anchorage/internal/upstream"
)

const (
	docTTL          = 5 * time.Minute
	negativeTTL     = time.Minute
	maxListDoc      = 8 << 20
	maxInfoDoc      = 64 << 10
	memCacheBytes   = 64 << 20
	metaTimeout     = 60 * time.Second
	zipIdleTimeout  = 60 * time.Second
	maxZipDuration  = time.Hour
	upstreamAgent   = "Anchorage"
	cacheBlobPrefix = "proxy/go/"
)

var (
	errNotFound = errors.New("not found upstream")
	errUpstream = errors.New("upstream error")
	errScheme   = errors.New("upstream URL must use https")
)

type proxy struct {
	// client dials public addresses only; tests replace it.
	client      *http.Client
	ttl         time.Duration
	idleTimeout time.Duration
	now         func() time.Time

	mu    sync.Mutex
	mem   map[string]*memDoc
	bytes int64
	locks keyedMutex
}

// memDoc is one upstream document (or a "not found" answer).
type memDoc struct {
	data     []byte
	notFound bool
	at       time.Time
}

func newProxy() *proxy {
	return &proxy{client: upstream.NewClient(true, 30*time.Second), ttl: docTTL, idleTimeout: zipIdleTimeout,
		now: time.Now, mem: map[string]*memDoc{}}
}

func upstreamBase(p *store.Project) string {
	return strings.TrimRight(strings.TrimSpace(p.GoProxyURL), "/")
}

func upstreamErrStatus(err error) int {
	var ne net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) {
		return http.StatusGatewayTimeout
	}
	return http.StatusBadGateway
}

// PurgeProjectCache deletes the persisted Go proxy cache of a project
// (proxy/go/<project>/). Cached module zips are regular artifacts.
func PurgeProjectCache(ctx context.Context, d *app.Deps, project string) error {
	if project == "" || strings.ContainsAny(project, "/\\") || !pkgutil.ValidKeyPath(project) {
		return fmt.Errorf("invalid project name %q", project)
	}
	pfx := cacheBlobPrefix + project + "/"
	keys, err := d.Blobs.List(ctx, pfx)
	if err != nil {
		return err
	}
	var firstErr error
	for _, k := range keys {
		if !strings.HasPrefix(k, pfx) {
			continue
		}
		if err := d.Blobs.Delete(ctx, k); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// ---------- upstream documents ----------

func (px *proxy) memGet(key string) *memDoc {
	px.mu.Lock()
	defer px.mu.Unlock()
	return px.mem[key]
}

func (px *proxy) memPut(key string, doc *memDoc) {
	px.mu.Lock()
	defer px.mu.Unlock()
	if old := px.mem[key]; old != nil {
		px.bytes -= int64(len(old.data))
	}
	px.mem[key] = doc
	px.bytes += int64(len(doc.data))
	for px.bytes > memCacheBytes && len(px.mem) > 1 {
		var oldest string
		var ot time.Time
		for k, d := range px.mem {
			if k != key && (oldest == "" || d.at.Before(ot)) {
				oldest, ot = k, d.at
			}
		}
		px.bytes -= int64(len(px.mem[oldest].data))
		delete(px.mem, oldest)
	}
}

// doc returns the upstream document file ("@v/list", "@latest",
// "@v/<version>.info|.mod") of module mod: errNotFound when the upstream
// does not know it. Mutable documents (list, latest) are cached in memory
// for px.ttl; immutable ones (.info, .mod) are kept in memory and blob
// storage. Concurrent fetches of the same document are coalesced.
func (px *proxy) doc(ctx context.Context, d *app.Deps, p *store.Project, mod, file string, mutable bool, limit int64) ([]byte, error) {
	base := upstreamBase(p)
	rel := EscapePath(mod) + "/" + file
	key := fmt.Sprintf("%d\x00%s\x00%s", p.ID, base, rel)
	fresh := func(md *memDoc) bool {
		if md == nil {
			return false
		}
		age := px.now().Sub(md.at)
		if md.notFound {
			return age < negativeTTL
		}
		return !mutable || age < px.ttl
	}
	result := func(md *memDoc) ([]byte, error) {
		if md.notFound {
			return nil, errNotFound
		}
		return md.data, nil
	}
	if md := px.memGet(key); fresh(md) {
		return result(md)
	}
	unlock := px.locks.lock("doc\x00" + key)
	defer unlock()
	if md := px.memGet(key); fresh(md) {
		return result(md)
	}
	bkey := cacheBlobPrefix + p.Name + "/" + rel
	persist := !mutable && pkgutil.ValidKeyPath(bkey)
	if persist {
		if b := px.loadBlob(ctx, d, bkey, limit); b != nil {
			px.memPut(key, &memDoc{data: b, at: px.now()})
			return b, nil
		}
	}
	b, err := px.fetch(ctx, base+"/"+rel, limit)
	if errors.Is(err, errNotFound) {
		px.memPut(key, &memDoc{notFound: true, at: px.now()})
		return nil, err
	}
	if err != nil {
		return nil, err
	}
	px.memPut(key, &memDoc{data: b, at: px.now()})
	if persist {
		if err := d.Blobs.Put(context.WithoutCancel(ctx), bkey, bytes.NewReader(b), int64(len(b))); err != nil && d.Log != nil {
			d.Log.Warn("go proxy: cannot persist upstream document", "key", bkey, "err", err)
		}
	}
	return b, nil
}

func (px *proxy) loadBlob(ctx context.Context, d *app.Deps, bkey string, limit int64) []byte {
	rc, err := d.Blobs.Get(ctx, bkey)
	if err != nil {
		return nil
	}
	defer rc.Close()
	b, err := io.ReadAll(io.LimitReader(rc, limit+1))
	if err != nil || int64(len(b)) > limit {
		return nil
	}
	return b
}

func (px *proxy) get(ctx context.Context, raw string) (*http.Response, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "https" {
		return nil, errScheme
	}
	if u.Host == "" || u.User != nil {
		return nil, errors.New("invalid upstream URL")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", upstreamAgent)
	resp, err := px.client.Do(req)
	if err != nil {
		return nil, err
	}
	switch resp.StatusCode {
	case http.StatusOK:
		return resp, nil
	case http.StatusNotFound, http.StatusGone:
		resp.Body.Close()
		return nil, errNotFound
	}
	resp.Body.Close()
	return nil, fmt.Errorf("%w: GET %s: HTTP %d", errUpstream, u.Redacted(), resp.StatusCode)
}

// fetch reads a small upstream document (at most limit bytes).
func (px *proxy) fetch(ctx context.Context, raw string, limit int64) ([]byte, error) {
	// Not tied to the first caller: coalesced waiters share the result.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), metaTimeout)
	defer cancel()
	resp, err := px.get(ctx, raw)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%w: document too large", errUpstream)
	}
	return b, nil
}

type idleReader struct {
	r     io.Reader
	timer *time.Timer
	d     time.Duration
}

func (ir *idleReader) Read(p []byte) (int, error) {
	n, err := ir.r.Read(p)
	if n > 0 {
		ir.timer.Reset(ir.d)
	}
	return n, err
}

// download fetches a module zip into a spool (at most maxZip bytes).
func (px *proxy) download(ctx context.Context, raw string) (*pkgutil.Spool, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), maxZipDuration)
	defer cancel()
	idle := px.idleTimeout
	var stalled atomic.Bool
	timer := time.AfterFunc(idle, func() { stalled.Store(true); cancel() })
	defer timer.Stop()
	resp, err := px.get(ctx, raw)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.ContentLength > maxZip {
		return nil, fmt.Errorf("%w: module zip too large", errUpstream)
	}
	timer.Reset(idle)
	sp, err := pkgutil.NewSpool(&idleReader{r: resp.Body, timer: timer, d: idle}, maxZip)
	if err != nil {
		if timer.Stop(); stalled.Load() {
			err = fmt.Errorf("%w: no data received for %s", errUpstream, idle)
		}
		return nil, err
	}
	return sp, nil
}

// ---------- resolution ----------

func isProxied(a *store.Artifact) bool {
	var md goMeta
	return json.Unmarshal(a.Metadata, &md) == nil && md.Proxied
}

func hostedOnly(arts []*store.Artifact) []*store.Artifact {
	var out []*store.Artifact
	for _, a := range arts {
		if !isProxied(a) {
			out = append(out, a)
		}
	}
	return out
}

// resolve returns the stored versions of mod that may be served and
// whether the upstream may be consulted for it. A hosted module (or a
// module below a hosted module path) is served from its uploaded versions
// only; otherwise every stored version (uploaded or cached) is served.
func (m *Module) resolve(ctx context.Context, p *store.Project, mod string) ([]*store.Artifact, bool, error) {
	arts, err := m.d.Store.ListArtifacts(ctx, store.ArtifactFilter{ProjectID: p.ID, Format: store.FormatGo, Name: mod})
	if err != nil {
		return nil, false, err
	}
	if hosted := hostedOnly(arts); len(hosted) > 0 {
		return hosted, false, nil
	}
	if upstreamBase(p) == "" {
		return arts, false, nil
	}
	for parent := mod; ; {
		i := strings.LastIndex(parent, "/")
		if i <= 0 {
			break
		}
		parent = parent[:i]
		pa, err := m.d.Store.ListArtifacts(ctx, store.ArtifactFilter{ProjectID: p.ID, Format: store.FormatGo, Name: parent})
		if err != nil {
			return nil, false, err
		}
		if len(hostedOnly(pa)) > 0 {
			return nil, false, nil // below a hosted module path: private
		}
	}
	return arts, true, nil
}

func (m *Module) warn(msg string, p *store.Project, mod string, err error) {
	if m.d.Log != nil {
		m.d.Log.Warn("go proxy: "+msg, "project", p.Name, "module", mod, "err", err)
	}
}

// proxyList serves @v/list: the upstream's versions plus the stored ones.
func (m *Module) proxyList(w http.ResponseWriter, r *http.Request, p *store.Project, rq request, arts []*store.Artifact) {
	b, err := m.px.doc(r.Context(), m.d, p, rq.module, "@v/list", true, maxListDoc)
	if err != nil && !errors.Is(err, errNotFound) {
		m.warn("upstream list unavailable", p, rq.module, err)
		if len(arts) == 0 {
			textError(w, upstreamErrStatus(err), "upstream unavailable")
			return
		}
	}
	seen := map[string]bool{}
	var all []string
	add := func(v string) {
		if ValidVersion(v) && !IsPseudo(v) && !seen[v] {
			seen[v] = true
			all = append(all, v)
		}
	}
	for _, line := range strings.Split(string(b), "\n") {
		// Lines may carry extra fields after the version.
		if f := strings.Fields(line); len(f) > 0 {
			add(f[0])
		}
	}
	for _, a := range arts {
		add(a.Version)
	}
	if errors.Is(err, errNotFound) && len(arts) == 0 {
		textError(w, http.StatusNotFound, "module "+rq.module+" not found")
		return
	}
	SortVersions(all)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	for _, v := range all {
		io.WriteString(w, v+"\n")
	}
}

type upInfo struct {
	Version string
	Time    string
}

func parseInfo(b []byte) (upInfo, time.Time, error) {
	var in upInfo
	if err := json.Unmarshal(b, &in); err != nil {
		return in, time.Time{}, fmt.Errorf("%w: invalid info document", errUpstream)
	}
	if !ValidVersion(in.Version) {
		return in, time.Time{}, fmt.Errorf("%w: invalid version %q in info document", errUpstream, in.Version)
	}
	t, _ := time.Parse(time.RFC3339Nano, in.Time)
	return in, t, nil
}

func writeUpInfo(w http.ResponseWriter, version string, t time.Time) {
	out := map[string]string{"Version": version}
	if !t.IsZero() {
		out["Time"] = t.UTC().Format(time.RFC3339)
	}
	app.WriteJSON(w, http.StatusOK, out)
}

// proxyLatest serves @latest from the upstream, else the latest stored version.
func (m *Module) proxyLatest(w http.ResponseWriter, r *http.Request, p *store.Project, rq request, arts []*store.Artifact) {
	b, err := m.px.doc(r.Context(), m.d, p, rq.module, "@latest", true, maxInfoDoc)
	var in upInfo
	var t time.Time
	if err == nil {
		in, t, err = parseInfo(b)
	}
	if err == nil {
		writeUpInfo(w, in.Version, t)
		return
	}
	if !errors.Is(err, errNotFound) {
		m.warn("upstream @latest unavailable", p, rq.module, err)
	}
	if len(arts) > 0 {
		writeLatest(w, arts)
		return
	}
	if errors.Is(err, errNotFound) {
		textError(w, http.StatusNotFound, "module "+rq.module+" not found")
		return
	}
	textError(w, upstreamErrStatus(err), "upstream unavailable")
}

// proxyInfo serves the .info of a version not stored in the project.
func (m *Module) proxyInfo(w http.ResponseWriter, r *http.Request, p *store.Project, rq request) {
	b, err := m.px.doc(r.Context(), m.d, p, rq.module, "@v/"+EscapePath(rq.version)+".info", false, maxInfoDoc)
	var in upInfo
	var t time.Time
	if err == nil {
		in, t, err = parseInfo(b)
		if err == nil && in.Version != rq.version {
			err = fmt.Errorf("%w: info document is for %s", errUpstream, in.Version)
		}
	}
	switch {
	case errors.Is(err, errNotFound):
		textError(w, http.StatusNotFound, rq.module+"@"+rq.version+" not found")
	case err != nil:
		m.warn("upstream info unavailable", p, rq.module, err)
		textError(w, upstreamErrStatus(err), "upstream unavailable")
	default:
		writeUpInfo(w, rq.version, t)
	}
}

// upstreamMod returns the upstream .mod of a version (immutable, cached).
func (m *Module) upstreamMod(ctx context.Context, p *store.Project, rq request) ([]byte, error) {
	b, err := m.px.doc(ctx, m.d, p, rq.module, "@v/"+EscapePath(rq.version)+".mod", false, maxGoMod)
	if err != nil {
		return nil, err
	}
	if mp := modulePathFromGoMod(b); mp != rq.module {
		return nil, fmt.Errorf("%w: .mod declares module %q", errUpstream, mp)
	}
	return b, nil
}

// proxyMod serves the .mod of a version not stored in the project (the go
// command reads the go.mod of every version in the build graph, but
// downloads zips only of the versions it builds).
func (m *Module) proxyMod(w http.ResponseWriter, r *http.Request, p *store.Project, rq request) {
	b, err := m.upstreamMod(r.Context(), p, rq)
	switch {
	case errors.Is(err, errNotFound):
		textError(w, http.StatusNotFound, rq.module+"@"+rq.version+" not found")
	case err != nil:
		m.warn("upstream .mod unavailable", p, rq.module, err)
		textError(w, upstreamErrStatus(err), "upstream unavailable")
	default:
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Write(b)
	}
}

// proxyZip downloads a module zip once, validates and stores it, then
// serves the stored copy.
func (m *Module) proxyZip(w http.ResponseWriter, r *http.Request, p *store.Project, rq request) {
	d := m.d
	ctx := r.Context()
	if err := CheckPathMajor(rq.module, rq.version); err != nil {
		textError(w, http.StatusNotFound, rq.module+"@"+rq.version+" not found: "+err.Error())
		return
	}
	unlock := m.px.locks.lock(fmt.Sprintf("zip\x00%d\x00%s\x00%s", p.ID, rq.module, rq.version))
	defer unlock()
	if a, err := d.Store.FindArtifact(ctx, p.ID, store.FormatGo, rq.module, rq.version); err == nil {
		m.serveZip(w, r, p, a) // downloaded meanwhile by a concurrent request
		return
	} else if !errors.Is(err, store.ErrNotFound) {
		pkgutil.InternalError(d, w, err)
		return
	}
	fail := func(what string, err error) {
		if errors.Is(err, errNotFound) {
			textError(w, http.StatusNotFound, rq.module+"@"+rq.version+" not found")
			return
		}
		m.warn(what, p, rq.module, err)
		textError(w, upstreamErrStatus(err), "upstream "+what)
	}
	mod, err := m.upstreamMod(ctx, p, rq)
	if err != nil {
		fail(".mod unavailable", err)
		return
	}
	zipURL := upstreamBase(p) + "/" + EscapePath(rq.module) + "/@v/" + EscapePath(rq.version) + ".zip"
	spool, err := m.px.download(ctx, zipURL)
	if err != nil {
		fail("zip download failed", err)
		return
	}
	defer spool.Close()
	zr, err := pkgutil.OpenZip(spool.ReaderAt(), spool.Size)
	if err != nil {
		fail("zip is invalid", fmt.Errorf("%w: %v", errUpstream, err))
		return
	}
	gomod, h1, n, err := inspectZip(zr, rq.module, rq.version)
	if err == nil && gomod != nil && !bytes.Equal(gomod, mod) {
		err = errors.New("go.mod in the zip differs from the .mod file")
	}
	if err != nil {
		fail("zip is invalid", fmt.Errorf("%w: %v", errUpstream, err))
		return
	}
	modTime := time.Now().UTC().Truncate(time.Second)
	if b, err := m.px.doc(ctx, d, p, rq.module, "@v/"+EscapePath(rq.version)+".info", false, maxInfoDoc); err == nil {
		if in, t, err := parseInfo(b); err == nil && in.Version == rq.version && !t.IsZero() {
			modTime = t.UTC()
		}
	}
	modSpool, err := pkgutil.SpoolBytes(mod)
	if err != nil {
		pkgutil.InternalError(d, w, err)
		return
	}
	defer modSpool.Close()
	md := goMeta{Time: modTime, H1: h1, GoModH1: hash1([]hashedFile{{"go.mod", sha256.Sum256(mod)}}), Files: n,
		Proxied: true, Upstream: zipURL}
	host := "upstream"
	if u, err := url.Parse(upstreamBase(p)); err == nil && u.Hostname() != "" {
		host = u.Hostname()
	}
	caller := auth.FromContext(ctx).Name
	pctx := auth.WithPrincipal(ctx, &auth.Principal{Kind: auth.Kind("proxy"), Name: "proxy:" + host})
	_, err = pkgutil.Publish(pctx, d, pkgutil.Publication{
		Project: p, Format: store.FormatGo, Name: rq.module, Version: rq.version,
		KeyName: EscapePath(rq.module), KeyVersion: EscapePath(rq.version),
		Files: []pkgutil.File{
			{Name: rq.version + ".zip", Spool: spool},
			{Name: rq.version + ".mod", Spool: modSpool},
		},
		Immutable: true, Proxied: true, MediaType: "application/zip",
		Metadata: func(json.RawMessage) (json.RawMessage, error) { return json.Marshal(md) },
	})
	if err != nil && !errors.Is(err, pkgutil.ErrConflict) {
		pkgutil.WriteUploadError(d, w, err)
		return
	}
	if err == nil {
		d.Store.Audit(ctx, store.AuditEntry{Username: caller, ProjectID: &p.ID, Action: "proxy_fetch",
			Resource: store.FormatGo + ":" + p.Name + "/" + rq.module + "@" + rq.version, Detail: zipURL})
	}
	a, err := d.Store.FindArtifact(ctx, p.ID, store.FormatGo, rq.module, rq.version)
	if err != nil {
		pkgutil.InternalError(d, w, err)
		return
	}
	m.serveZip(w, r, p, a)
}

// serveZip serves the zip of a stored version: prevent_vulnerable is
// enforced for proxied versions not scanned yet, then the pull policy
// (pkgutil.ServeFile).
func (m *Module) serveZip(w http.ResponseWriter, r *http.Request, p *store.Project, a *store.Artifact) {
	f, err := pkgutil.FindFile(r.Context(), m.d, a, a.Version+".zip")
	if err != nil {
		textError(w, http.StatusNotFound, "file not found")
		return
	}
	if !m.ensureScanned(w, r, p, a) {
		return
	}
	pkgutil.ServeFile(m.d, w, r, p, a, f, "application/zip")
}

// syncScanner is implemented by scan.Service.
type syncScanner interface {
	ScanNow(ctx context.Context, artifactID int64) error
}

// ensureScanned makes prevent_vulnerable effective for the first download
// of a proxied version (same rules as the npm and Composer proxies).
func (m *Module) ensureScanned(w http.ResponseWriter, r *http.Request, p *store.Project, a *store.Artifact) bool {
	if !p.PreventVulnerable || !isProxied(a) {
		return true
	}
	if _, err := m.d.Store.LatestScanReportWithStatus(r.Context(), a.ID, store.ScanSuccess); err == nil {
		return true
	}
	sn, ok := m.d.Scans.(syncScanner)
	if !ok || (m.d.Config != nil && !m.d.Config.Scanner.Enabled) {
		m.scanWarn.Do(func() {
			if m.d.Log != nil {
				m.d.Log.Warn("go proxy: vulnerability scanning is disabled; prevent_vulnerable cannot block modules downloaded through the proxy for the first time",
					"project", p.Name)
			}
		})
		return true
	}
	if err := sn.ScanNow(r.Context(), a.ID); err != nil {
		if m.d.Log != nil {
			m.d.Log.Warn("go proxy: synchronous scan failed", "project", p.Name, "module", a.Name, "version", a.Version, "err", err)
		}
		w.Header().Set("Retry-After", "30")
		textError(w, http.StatusServiceUnavailable, fmt.Sprintf(
			"%s@%s is being scanned for vulnerabilities (project blocks vulnerable packages) and the scan has not completed; retry in 30 seconds",
			a.Name, a.Version))
		return false
	}
	return true
}

// ---------- keyed mutex ----------

type keyedMutex struct {
	mu sync.Mutex
	m  map[string]*refMutex
}

type refMutex struct {
	mu   sync.Mutex
	refs int
}

func (k *keyedMutex) lock(key string) func() {
	k.mu.Lock()
	if k.m == nil {
		k.m = map[string]*refMutex{}
	}
	l := k.m[key]
	if l == nil {
		l = &refMutex{}
		k.m[key] = l
	}
	l.refs++
	k.mu.Unlock()
	l.mu.Lock()
	return func() {
		l.mu.Unlock()
		k.mu.Lock()
		l.refs--
		if l.refs == 0 {
			delete(k.m, key)
		}
		k.mu.Unlock()
	}
}
