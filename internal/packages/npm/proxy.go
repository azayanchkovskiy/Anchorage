package npm

// Caching proxy mode, enabled per project by store.Project.NpmProxyURL
// (typically https://registry.npmjs.org):
//
//   - Hosted names are canonical: a name with a hosted version in the
//     project (or ever published there and not unpublished as a whole), and
//     every name of a scope with hosted packages, is never looked up
//     upstream (dependency confusion); versions cached from the upstream
//     before are not served for it.
//   - Packuments of other names are fetched from the upstream in the
//     abbreviated format, cached in memory for packumentTTL and in blob
//     storage (proxy/npm/<project>/...) as a stale fallback when the
//     upstream is unreachable; refreshes are conditional (ETag /
//     Last-Modified) and concurrent fetches of a name are coalesced. Every
//     dist.tarball is rewritten to Anchorage.
//   - A tarball is downloaded once (per-version lock), its integrity
//     (sha512, else sha1 shasum) verified against the upstream packument and
//     published as a regular npm artifact (quota, OnPush / scan-on-push,
//     pull policy, prevent_vulnerable with a synchronous first scan).
//
// Only https upstreams on public addresses are contacted; tarballs are
// fetched from the upstream host or another host of npm_proxy.allowed_hosts.

import (
	"bytes"
	"context"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"anchorage/internal/app"
	"anchorage/internal/auth"
	"anchorage/internal/packages/pkgutil"
	"anchorage/internal/store"
	"anchorage/internal/upstream"
)

const (
	packumentTTL   = 2 * time.Minute
	negativeTTL    = time.Minute
	retryStale     = time.Minute
	maxUpstreamDoc = 64 << 20
	memCacheBytes  = 128 << 20
	// Upstream waits are kept short so a stalled or unreachable upstream
	// (e.g. a registry.npmjs.org outage) makes the proxy serve a stale copy
	// or return an error quickly, before the ingress times the backend out
	// and turns the hang into a 504 for the client. metaTimeout bounds the
	// whole metadata fetch; tarIdleTimeout cuts a tarball that stops making
	// progress; maxTarDuration is the overall cap for a large, slow-but-live
	// download and stays generous.
	metaTimeout     = 15 * time.Second
	tarIdleTimeout  = 20 * time.Second
	maxTarDuration  = time.Hour
	maxRedirects    = 5
	upstreamAgent   = "Anchorage"
	cacheBlobPrefix = "proxy/npm/"
)

var (
	errForbiddenAddr = errors.New("upstream address is not allowed (private, loopback or link-local)")
	errScheme        = errors.New("upstream URL must use https")
	errUpstream      = errors.New("upstream error")
)

type proxy struct {
	client      *http.Client
	ttl         time.Duration
	idleTimeout time.Duration
	now         func() time.Time

	// Test hooks: allow plain http and private/loopback targets.
	allowHTTP, allowPrivate bool

	mu    sync.Mutex
	mem   map[string]*upDoc
	bytes int64
	neg   map[string]time.Time
	locks keyedMutex
}

// upDoc is one cached upstream packument.
type upDoc struct {
	Upstream     string          `json:"upstream"`
	ETag         string          `json:"etag,omitempty"`
	LastModified string          `json:"last_modified,omitempty"`
	FetchedAt    time.Time       `json:"fetched_at"`
	Raw          json.RawMessage `json:"raw"`

	parsed   *upPackument
	staleErr error
}

// upPackument is the part of an upstream packument Anchorage uses.
type upPackument struct {
	DistTags map[string]string
	Versions map[string]map[string]any
	Time     map[string]time.Time
	Modified time.Time
}

func parseUpstream(raw []byte, name string) (*upPackument, error) {
	var doc struct {
		Name     string                    `json:"name"`
		DistTags map[string]string         `json:"dist-tags"`
		Versions map[string]map[string]any `json:"versions"`
		Modified string                    `json:"modified"`
		Time     map[string]string         `json:"time"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("%w: invalid packument: %v", errUpstream, err)
	}
	if doc.Name != "" && doc.Name != name {
		return nil, fmt.Errorf("%w: packument is for %q", errUpstream, doc.Name)
	}
	up := &upPackument{DistTags: map[string]string{}, Versions: map[string]map[string]any{}, Time: map[string]time.Time{}}
	for v, man := range doc.Versions {
		// Only strict semver versions (they become blob keys and URLs).
		if !ValidVersion(v) || man == nil {
			continue
		}
		delete(man, "_resolved")
		if dist, ok := man["dist"].(map[string]any); ok {
			// Registry signatures / attestations refer to the upstream's keys.
			delete(dist, "signatures")
			delete(dist, "attestations")
		}
		up.Versions[v] = man
	}
	for tag, v := range doc.DistTags {
		if _, ok := up.Versions[v]; ok && validTag(tag) {
			up.DistTags[tag] = v
		}
	}
	for v, s := range doc.Time {
		if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
			up.Time[v] = t
		}
	}
	if t, err := time.Parse(time.RFC3339Nano, doc.Modified); err == nil {
		up.Modified = t
	}
	return up, nil
}

func newProxy() *proxy {
	px := &proxy{ttl: packumentTTL, idleTimeout: tarIdleTimeout, now: time.Now, mem: map[string]*upDoc{}, neg: map[string]time.Time{}}
	dialer := &net.Dialer{Timeout: 8 * time.Second, KeepAlive: 30 * time.Second, Control: px.checkDial}
	tr := &http.Transport{
		Proxy:                 nil, // dial targets directly so the address check applies
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		HTTP2:                 upstream.HTTP2Health(), // PING health check: a stalled connection is closed, not reused
		MaxIdleConns:          32,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second,
	}
	px.client = &http.Client{
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxRedirects {
				return fmt.Errorf("stopped after %d redirects", maxRedirects)
			}
			if err := px.checkURL(req.URL); err != nil {
				return err
			}
			req.Header.Set("User-Agent", upstreamAgent)
			return nil
		},
	}
	return px
}

func (px *proxy) checkDial(_, address string, _ syscall.RawConn) error {
	if px.allowPrivate {
		return nil
	}
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return err
	}
	if !publicAddr(ip) {
		return fmt.Errorf("%w: %s", errForbiddenAddr, ip)
	}
	return nil
}

var (
	nonPublic = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("192.0.0.0/24"),
		netip.MustParsePrefix("198.18.0.0/15"),
		netip.MustParsePrefix("240.0.0.0/4"),
		netip.MustParsePrefix("::/96"),
		netip.MustParsePrefix("fec0::/10"),
		netip.MustParsePrefix("64:ff9b::/96"),
		netip.MustParsePrefix("64:ff9b:1::/48"),
		netip.MustParsePrefix("2002::/16"),
	}
	globalUnicast6 = netip.MustParsePrefix("2000::/3")
)

// publicAddr reports whether ip is a public unicast address.
func publicAddr(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	if ip.Is6() && !globalUnicast6.Contains(ip) {
		return false
	}
	for _, p := range nonPublic {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

func (px *proxy) checkURL(u *url.URL) error {
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && px.allowHTTP:
	default:
		return errScheme
	}
	if u.Host == "" || u.User != nil {
		return errors.New("invalid upstream URL")
	}
	return nil
}

func (px *proxy) get(ctx context.Context, raw string, hdr http.Header) (*http.Response, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	if err := px.checkURL(u); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	for k, v := range hdr {
		req.Header[k] = v
	}
	req.Header.Set("User-Agent", upstreamAgent)
	return px.client.Do(req)
}

func upstreamErrStatus(err error) int {
	var ne net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) {
		return http.StatusGatewayTimeout
	}
	return http.StatusBadGateway
}

func upstreamBase(p *store.Project) string {
	return strings.TrimRight(strings.TrimSpace(p.NpmProxyURL), "/")
}

// escapedName is the registry path of a package ("@scope%2fname").
func escapedName(name string) string {
	if s := Scope(name); s != "" {
		return s + "%2f" + url.PathEscape(baseName(name))
	}
	return url.PathEscape(name)
}

func blobKey(project, name string) string {
	return cacheBlobPrefix + project + "/packuments/" + strings.ReplaceAll(escapedName(name), "%", "_") + ".json"
}

// PurgeProjectCache deletes the persisted npm proxy packument cache of a
// project (proxy/npm/<project>/). Cached tarballs are regular artifacts.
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

// ---------- packuments ----------

func memKey(p *store.Project, upstream, name string) string {
	return fmt.Sprintf("%d\x00%s\x00%s", p.ID, upstream, name)
}

func (px *proxy) memGet(key string) *upDoc {
	px.mu.Lock()
	defer px.mu.Unlock()
	return px.mem[key]
}

func (px *proxy) memPut(key string, doc *upDoc) {
	px.mu.Lock()
	defer px.mu.Unlock()
	if old := px.mem[key]; old != nil {
		px.bytes -= int64(len(old.Raw))
	}
	px.mem[key] = doc
	px.bytes += int64(len(doc.Raw))
	for px.bytes > memCacheBytes && len(px.mem) > 1 {
		var oldest string
		var ot time.Time
		for k, d := range px.mem {
			if k != key && (oldest == "" || d.FetchedAt.Before(ot)) {
				oldest, ot = k, d.FetchedAt
			}
		}
		px.bytes -= int64(len(px.mem[oldest].Raw))
		delete(px.mem, oldest)
	}
}

func (px *proxy) memDel(key string) {
	px.mu.Lock()
	defer px.mu.Unlock()
	if old := px.mem[key]; old != nil {
		px.bytes -= int64(len(old.Raw))
		delete(px.mem, key)
	}
}

func (px *proxy) negHas(key string) bool {
	px.mu.Lock()
	defer px.mu.Unlock()
	t, ok := px.neg[key]
	return ok && px.now().Sub(t) < negativeTTL
}

func (px *proxy) negSet(key string, on bool) {
	px.mu.Lock()
	defer px.mu.Unlock()
	if !on {
		delete(px.neg, key)
		return
	}
	if len(px.neg) > 10000 {
		px.neg = map[string]time.Time{}
	}
	px.neg[key] = px.now()
}

// packument returns the upstream packument of name: nil (no error) when the
// upstream does not know it. On upstream failure a stale copy is returned
// (staleErr set); err only when there is none.
func (px *proxy) packument(ctx context.Context, d *app.Deps, p *store.Project, name string) (*upDoc, error) {
	upstream := upstreamBase(p)
	key := memKey(p, upstream, name)
	if px.negHas(key) {
		return nil, nil
	}
	if doc := px.memGet(key); doc != nil && px.now().Sub(doc.FetchedAt) < px.ttl {
		return doc, nil
	}
	unlock := px.locks.lock("doc\x00" + key)
	defer unlock()
	if px.negHas(key) {
		return nil, nil
	}
	cur := px.memGet(key)
	if cur != nil && px.now().Sub(cur.FetchedAt) < px.ttl {
		return cur, nil
	}
	bkey := blobKey(p.Name, name)
	if cur == nil {
		cur = px.loadBlob(ctx, d, bkey, upstream, name)
	}
	fresh, notFound, err := px.fetch(ctx, upstream, name, cur)
	if err != nil {
		if cur != nil {
			sc := *cur
			sc.FetchedAt = px.now().Add(-px.ttl + min(px.ttl, retryStale))
			sc.staleErr = err
			px.memPut(key, &sc)
			if d.Log != nil {
				d.Log.Warn("npm proxy: upstream unavailable, serving stale metadata", "project", p.Name, "package", name, "err", err)
			}
			return &sc, nil
		}
		return nil, err
	}
	if notFound {
		px.negSet(key, true)
		px.memDel(key)
		if cur != nil {
			_ = d.Blobs.Delete(context.WithoutCancel(ctx), bkey)
		}
		return nil, nil
	}
	px.memPut(key, fresh)
	if cur == nil || !bytes.Equal(cur.Raw, fresh.Raw) {
		if b, err := json.Marshal(fresh); err == nil {
			if err := d.Blobs.Put(context.WithoutCancel(ctx), bkey, bytes.NewReader(b), int64(len(b))); err != nil && d.Log != nil {
				d.Log.Warn("npm proxy: cannot persist packument cache", "key", bkey, "err", err)
			}
		}
	}
	return fresh, nil
}

func (px *proxy) loadBlob(ctx context.Context, d *app.Deps, bkey, upstream, name string) *upDoc {
	rc, err := d.Blobs.Get(ctx, bkey)
	if err != nil {
		return nil
	}
	defer rc.Close()
	b, err := io.ReadAll(io.LimitReader(rc, 2*maxUpstreamDoc))
	if err != nil {
		return nil
	}
	var doc upDoc
	if err := json.Unmarshal(b, &doc); err != nil || doc.Upstream != upstream || len(doc.Raw) == 0 {
		return nil
	}
	if doc.parsed, err = parseUpstream(doc.Raw, name); err != nil {
		return nil
	}
	return &doc
}

func (px *proxy) fetch(ctx context.Context, upstream, name string, prev *upDoc) (*upDoc, bool, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), metaTimeout)
	defer cancel()
	hdr := http.Header{"Accept": {abbreviatedType + "; q=1.0, application/json; q=0.8"}}
	if prev != nil {
		if prev.ETag != "" {
			hdr.Set("If-None-Match", prev.ETag)
		}
		if prev.LastModified != "" {
			hdr.Set("If-Modified-Since", prev.LastModified)
		}
	}
	resp, err := px.get(ctx, upstream+"/"+escapedName(name), hdr)
	if err != nil {
		return nil, false, err
	}
	defer resp.Body.Close()
	now := px.now()
	switch {
	case resp.StatusCode == http.StatusNotModified && prev != nil:
		c := *prev
		c.FetchedAt, c.staleErr = now, nil
		return &c, false, nil
	case resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone:
		return nil, true, nil
	case resp.StatusCode != http.StatusOK:
		return nil, false, fmt.Errorf("%w: GET %s: HTTP %d", errUpstream, name, resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxUpstreamDoc+1))
	if err != nil {
		return nil, false, err
	}
	if len(b) > maxUpstreamDoc {
		return nil, false, fmt.Errorf("%w: packument too large", errUpstream)
	}
	parsed, err := parseUpstream(b, name)
	if err != nil {
		return nil, false, err
	}
	var compact bytes.Buffer
	if json.Compact(&compact, b) == nil {
		b = compact.Bytes()
	}
	return &upDoc{Upstream: upstream, ETag: resp.Header.Get("ETag"), LastModified: resp.Header.Get("Last-Modified"),
		FetchedAt: now, Raw: b, parsed: parsed}, false, nil
}

// ---------- tarballs ----------

// tarballHostAllowed: the upstream host itself or a host of
// npm_proxy.allowed_hosts.
func (m *Module) tarballHostAllowed(p *store.Project, u *url.URL) bool {
	if base, err := url.Parse(upstreamBase(p)); err == nil && strings.EqualFold(base.Host, u.Host) {
		return true
	}
	return m.d.Config != nil && m.d.Config.NpmProxyHostAllowed(u.Hostname())
}

func (m *Module) proxyTarball(w http.ResponseWriter, r *http.Request, p *store.Project, name, version string) {
	d := m.d
	ctx := r.Context()
	unlock := m.px.locks.lock(fmt.Sprintf("tgz\x00%d\x00%s\x00%s", p.ID, name, version))
	defer unlock()
	if a, err := d.Store.FindArtifact(ctx, p.ID, store.FormatNpm, name, version); err == nil {
		m.serveArtifact(w, r, p, a) // downloaded meanwhile by a concurrent request
		return
	} else if !errors.Is(err, store.ErrNotFound) {
		pkgutil.InternalError(d, w, err)
		return
	}
	up, err := m.px.packument(ctx, d, p, name)
	if err == nil && up != nil && up.staleErr != nil && up.parsed.Versions[version] == nil {
		err = up.staleErr
	}
	if err != nil {
		if d.Log != nil {
			d.Log.Warn("npm proxy: upstream packument unavailable", "project", p.Name, "package", name, "version", version, "err", err)
		}
		app.WriteError(w, upstreamErrStatus(err), "upstream unavailable")
		return
	}
	if up == nil || up.parsed.Versions[version] == nil {
		app.WriteError(w, http.StatusNotFound, "version not found: "+name+"@"+version)
		return
	}
	uv := up.parsed.Versions[version]
	dist, _ := uv["dist"].(map[string]any)
	rawURL, _ := dist["tarball"].(string)
	integrity, _ := dist["integrity"].(string)
	shasum, _ := dist["shasum"].(string)
	ref, err := url.Parse(rawURL)
	if err != nil || rawURL == "" {
		app.WriteError(w, http.StatusBadGateway, "upstream version has no tarball")
		return
	}
	if base, err := url.Parse(upstreamBase(p) + "/"); err == nil {
		ref = base.ResolveReference(ref)
	}
	// The public registry still lists some tarballs with http:// URLs.
	if ref.Scheme == "http" && !m.px.allowHTTP {
		ref.Scheme = "https"
	}
	if !m.tarballHostAllowed(p, ref) {
		if d.Log != nil {
			d.Log.Warn("npm proxy: tarball host not allowed", "project", p.Name, "package", name, "url", ref.String())
		}
		app.WriteError(w, http.StatusBadGateway, "upstream tarball host is not allowed (npm_proxy.allowed_hosts)")
		return
	}
	if integrity == "" && shasum == "" {
		app.WriteError(w, http.StatusBadGateway, "upstream version has no integrity checksum")
		return
	}
	spool, status, err := m.px.download(ctx, ref.String())
	if err != nil {
		if d.Log != nil {
			d.Log.Warn("npm proxy: tarball download failed", "project", p.Name, "package", name, "version", version, "url", ref.String(), "err", err)
		}
		app.WriteError(w, status, "upstream download failed")
		return
	}
	defer spool.Close()
	sum, err := spoolSHA512(spool)
	if err != nil {
		pkgutil.InternalError(d, w, err)
		return
	}
	ok := false
	if integrity != "" {
		ok = integrityMatches(integrity, sum, spool.SHA1)
	} else {
		ok = strings.EqualFold(strings.TrimSpace(shasum), spool.SHA1)
	}
	if !ok {
		if d.Log != nil {
			d.Log.Warn("npm proxy: integrity mismatch", "project", p.Name, "package", name, "version", version)
		}
		app.WriteError(w, http.StatusBadGateway, "upstream tarball integrity mismatch")
		return
	}
	rd, err := spool.Reader()
	if err != nil {
		pkgutil.InternalError(d, w, err)
		return
	}
	info, err := readTarball(rd)
	if err != nil {
		app.WriteError(w, http.StatusBadGateway, "upstream tarball is invalid: "+err.Error())
		return
	}
	md := buildMeta(name, version, info, "sha512-"+base64.StdEncoding.EncodeToString(sum), spool.SHA1)
	// Serve the upstream's manifest (what clients resolved against).
	man := make(map[string]any, len(uv))
	for k, val := range uv {
		if k != "dist" {
			man[k] = val
		}
	}
	man["name"], man["version"] = name, version
	md.Manifest = man
	if dep, _ := uv["deprecated"].(string); dep != "" {
		md.Deprecated = dep
	}
	md.Frameworks = DetectFrameworks(name, mergeForDetect(info.PackageJSON, uv))
	md.Proxied, md.Upstream = true, ref.String()

	host := ref.Hostname()
	if u, err := url.Parse(upstreamBase(p)); err == nil && u.Hostname() != "" {
		host = u.Hostname()
	}
	caller := auth.FromContext(ctx).Name
	pctx := auth.WithPrincipal(ctx, &auth.Principal{Kind: auth.Kind("proxy"), Name: "proxy:" + host})
	a, err := pkgutil.Publish(pctx, d, pkgutil.Publication{
		Project: p, Format: store.FormatNpm, Name: name, Version: version,
		Files:     []pkgutil.File{{Name: md.Filename, Spool: spool}},
		Immutable: true, Proxied: true, MediaType: tarballType,
		Metadata: func(json.RawMessage) (json.RawMessage, error) { return json.Marshal(md) },
	})
	if err != nil && !errors.Is(err, pkgutil.ErrConflict) {
		pkgutil.WriteUploadError(d, w, err)
		return
	}
	if err == nil {
		if ferr := d.Store.SetPackageFrameworks(ctx, a.ID, md.Frameworks); ferr != nil && d.Log != nil {
			d.Log.Warn("npm: store frameworks", "package", name, "err", ferr)
		}
		d.Store.Audit(ctx, store.AuditEntry{Username: caller, ProjectID: &p.ID, Action: "proxy_fetch",
			Resource: store.FormatNpm + ":" + p.Name + "/" + name + "@" + version, Detail: ref.String()})
	}
	a, err = d.Store.FindArtifact(ctx, p.ID, store.FormatNpm, name, version)
	if err != nil {
		pkgutil.InternalError(d, w, err)
		return
	}
	m.serveArtifact(w, r, p, a)
}

// mergeForDetect combines package.json fields with the upstream manifest
// for framework detection.
func mergeForDetect(pj map[string]any, uv map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range uv {
		out[k] = v
	}
	for k, v := range pj {
		if _, ok := out[k]; !ok {
			out[k] = v
		}
	}
	return out
}

func spoolSHA512(s *pkgutil.Spool) ([]byte, error) {
	rd, err := s.Reader()
	if err != nil {
		return nil, err
	}
	h := sha512.New()
	if _, err := io.Copy(h, rd); err != nil {
		return nil, err
	}
	return h.Sum(nil), nil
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

// download fetches a tarball into a spool; status is the HTTP status to
// report on error.
func (px *proxy) download(ctx context.Context, raw string) (*pkgutil.Spool, int, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), maxTarDuration)
	defer cancel()
	idle := px.idleTimeout
	var stalled atomic.Bool
	timer := time.AfterFunc(idle, func() { stalled.Store(true); cancel() })
	defer timer.Stop()
	resp, err := px.get(ctx, raw, nil)
	if err != nil {
		return nil, upstreamErrStatus(err), err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, http.StatusNotFound, fmt.Errorf("%w: HTTP 404", errUpstream)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, http.StatusBadGateway, fmt.Errorf("%w: HTTP %d", errUpstream, resp.StatusCode)
	}
	if resp.ContentLength > MaxTarball {
		return nil, http.StatusBadGateway, fmt.Errorf("%w: tarball too large", errUpstream)
	}
	timer.Reset(idle)
	sp, err := pkgutil.NewSpool(&idleReader{r: resp.Body, timer: timer, d: idle}, MaxTarball)
	if err != nil {
		if timer.Stop(); stalled.Load() {
			err = fmt.Errorf("%w: no data received for %s", errUpstream, idle)
		}
		return nil, http.StatusBadGateway, err
	}
	return sp, 0, nil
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
