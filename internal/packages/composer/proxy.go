package composer

// Caching proxy mode (Nexus-style "proxy repository"), enabled per project by
// store.Project.ComposerProxyURL (typically https://repo.packagist.org):
//
//   - Hosted packages are canonical: if a package name has at least one
//     hosted (uploaded, not proxied) version in the project, only the hosted
//     versions are served and the upstream is never asked for that name
//     (protection against dependency confusion). proxy-dist answers 404 for
//     versions of such a name that are not hosted.
//   - p2/{vendor}/{package}.json (and ~dev.json) of other names fetches the
//     upstream p2 file, expands it (Composer 2 "minified" format), merges it
//     with versions already cached from the upstream and rewrites every
//     upstream dist.url to .../proxy-dist/{vendor}/{package}/{version}.zip.
//     Raw upstream documents are cached in a byte-bounded in-memory LRU and in
//     blob storage (proxy/composer/<project>/p2/...) for metadataTTL;
//     refreshes use If-Modified-Since, concurrent fetches are coalesced, and a
//     stale copy is served when the upstream is unreachable. Upstream 404s
//     are only remembered in memory (negCacheTTL). The rendered response is
//     cached too (gzip, ETag / Last-Modified, 304).
//   - proxy-dist/... serves the cached artifact, or downloads the upstream
//     dist once (per-version lock), verifies its sha1 and publishes it as a
//     regular composer artifact (quota, OnPush/scan-on-push, pull policy).
//     With prevent_vulnerable the artifact is scanned synchronously before
//     it is served for the first time. Dev versions (dev-*, *-dev) are
//     re-downloaded when the upstream dist reference / shasum changes.
//
// Anyone with pull on the project can trigger upstream fetches (anonymous
// callers too on public projects), just like a Nexus proxy repository.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path"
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
	metadataTTL     = 10 * time.Minute
	maxUpstreamMeta = 64 << 20
	// Kept short so a stalled or unreachable Packagist/upstream makes the
	// proxy serve a stale copy or error quickly, before the ingress times the
	// backend out and returns a 504 to the client. metaTimeout bounds the
	// whole metadata request; distIdleTimeout cuts a dist download that stops
	// making progress (a large, live-but-slow download keeps sending data).
	metaTimeout     = 15 * time.Second // whole metadata request
	distIdleTimeout = 20 * time.Second // dist download without any progress
	maxDistDuration = 2 * time.Hour    // safety net for one dist download
	maxRedirects    = 5
	retryStale      = time.Minute
	userAgent       = "Anchorage"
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
	metaTimeout time.Duration // whole metadata request (metaTimeout)
	now         func() time.Time

	// Test hooks (unexported): allow plain http and private/loopback targets.
	allowHTTP, allowPrivate bool

	mem    *lru        // raw upstream documents (*p2Cache) and rendered responses (*rendered)
	neg    negCache    // upstream 404s
	flight flightGroup // coalesces upstream fetches and response rendering
	render chan struct{}
	locks  keyedMutex

	warnMu sync.Mutex
	warned map[string]struct{} // unsafe upstream versions already logged
}

// p2Cache is one cached upstream p2 file.
type p2Cache struct {
	Upstream     string          `json:"upstream"`
	LastModified string          `json:"last_modified,omitempty"`
	FetchedAt    time.Time       `json:"fetched_at"`
	Changed      time.Time       `json:"changed"` // when the content last changed (as seen by Anchorage)
	Hash         string          `json:"hash"`    // sha256 of Raw
	Raw          json.RawMessage `json:"raw"`     // upstream p2 document as received
	notFound     bool            // upstream answered 404 (never persisted)
	// staleErr is the upstream error that made this (older) copy be served
	// instead of fresh metadata (never persisted). A version missing from a
	// stale copy is not proof that the upstream lacks it.
	staleErr error
}

func (c *p2Cache) size() int64 { return int64(len(c.Raw)) + 512 }

// modified is the Last-Modified time of the upstream content.
func (c *p2Cache) modified() time.Time {
	if t, err := http.ParseTime(c.LastModified); err == nil {
		return t
	}
	return c.Changed
}

// versions expands the upstream versions of name. Versions whose
// "version" or "version_normalized" is not SafeProxyVersion are left out
// (R8-1); their versions are returned in dropped.
func (c *p2Cache) versions(name string) (vs []map[string]any, dropped []string) {
	all, _, err := parseP2(c.Raw, name)
	if err != nil {
		return nil, nil
	}
	vs = all[:0:0]
	for _, v := range all {
		if safeUpstreamVersion(v) {
			vs = append(vs, v)
			continue
		}
		s, _ := v["version"].(string)
		dropped = append(dropped, s)
	}
	return vs, dropped
}

// safeUpstreamVersion reports whether an upstream version object has a
// safe "version" and (if set) "version_normalized".
func safeUpstreamVersion(v map[string]any) bool {
	ver, _ := v["version"].(string)
	if !SafeProxyVersion(ver) {
		return false
	}
	if n, ok := v["version_normalized"]; ok && n != nil {
		ns, _ := n.(string)
		if !SafeProxyVersion(ns) {
			return false
		}
	}
	return true
}

// upstreamVersions returns the safe upstream versions of name in c and logs
// the dropped ones once per project, package and upstream document.
func (m *Module) upstreamVersions(p *store.Project, name string, c *p2Cache) []map[string]any {
	vs, dropped := c.versions(name)
	if len(dropped) > 0 && m.px.warnOnce(fmt.Sprintf("%d\x00%s\x00%s", p.ID, name, c.Hash)) && m.d.Log != nil {
		if len(dropped) > 10 {
			dropped = dropped[:10]
		}
		quoted := make([]string, len(dropped))
		for i, v := range dropped {
			quoted[i] = fmt.Sprintf("%q", v)
		}
		m.d.Log.Warn("composer proxy: ignoring upstream versions with unsafe characters",
			"project", p.Name, "package", name, "versions", strings.Join(quoted, ", "))
	}
	return vs
}

// warnOnce reports whether key was not seen before (bounded set).
func (px *proxy) warnOnce(key string) bool {
	px.warnMu.Lock()
	defer px.warnMu.Unlock()
	if _, ok := px.warned[key]; ok {
		return false
	}
	if px.warned == nil || len(px.warned) >= negCacheMax {
		px.warned = map[string]struct{}{}
	}
	px.warned[key] = struct{}{}
	return true
}

func newProxy() *proxy {
	px := &proxy{ttl: metadataTTL, idleTimeout: distIdleTimeout, metaTimeout: metaTimeout, now: time.Now,
		mem: newLRU(memCacheBytes), render: make(chan struct{}, renderConcurrency)}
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
		ExpectContinueTimeout: time.Second,
	}
	// No client-wide Timeout: it would also cover reading the body, so big
	// dists could never be downloaded. Metadata requests use a context
	// timeout, dists an idle (no progress) timeout (see download).
	px.client = &http.Client{
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxRedirects {
				return fmt.Errorf("stopped after %d redirects", maxRedirects)
			}
			if err := px.checkURL(req.URL); err != nil {
				return err
			}
			req.Header.Set("User-Agent", userAgent)
			return nil
		},
	}
	return px
}

// checkDial runs for every connection (including redirects and DNS
// rebinding): only public unicast addresses may be dialled.
func (px *proxy) checkDial(network, address string, _ syscall.RawConn) error {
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
		netip.MustParsePrefix("100.64.0.0/10"), // CGNAT
		netip.MustParsePrefix("192.0.0.0/24"),
		netip.MustParsePrefix("198.18.0.0/15"),
		netip.MustParsePrefix("240.0.0.0/4"),
		netip.MustParsePrefix("::/96"),          // IPv4-compatible (deprecated), e.g. ::127.0.0.1
		netip.MustParsePrefix("fec0::/10"),      // site-local (deprecated)
		netip.MustParsePrefix("64:ff9b::/96"),   // NAT64 (could reach private IPv4)
		netip.MustParsePrefix("64:ff9b:1::/48"), // local-use NAT64
		netip.MustParsePrefix("2002::/16"),      // 6to4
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
		return false // only global unicast IPv6 is reachable on the Internet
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
	req.Header.Set("User-Agent", userAgent)
	return px.client.Do(req)
}

// ---------- metadata ----------

func upstreamBase(p *store.Project) string {
	return strings.TrimRight(strings.TrimSpace(p.ComposerProxyURL), "/")
}

func p2File(name string, dev bool) string {
	if dev {
		return name + "~dev.json"
	}
	return name + ".json"
}

func cacheBlobPrefix(project string) string { return "proxy/composer/" + project + "/" }

func cacheBlobKey(p *store.Project, name string, dev bool) string {
	return cacheBlobPrefix(p.Name) + "p2/" + p2File(name, dev)
}

// PurgeProjectCache deletes the persisted proxy metadata cache of a project
// (blob prefix proxy/composer/<project>/). Call it when the project is
// deleted or its proxy is turned off. Cached artifacts are regular
// artifacts and are not affected.
func PurgeProjectCache(ctx context.Context, d *app.Deps, project string) error {
	if project == "" || strings.ContainsAny(project, "/\\") || !pkgutil.ValidKeyPath(project) {
		return fmt.Errorf("invalid project name %q", project)
	}
	keys, err := d.Blobs.List(ctx, cacheBlobPrefix(project))
	if err != nil {
		return err
	}
	var firstErr error
	for _, k := range keys {
		if !strings.HasPrefix(k, cacheBlobPrefix(project)) {
			continue
		}
		if err := d.Blobs.Delete(ctx, k); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func metaKey(p *store.Project, bkey string) string { return fmt.Sprintf("m\x00%d\x00%s", p.ID, bkey) }

func (px *proxy) memP2(key, upstream string) *p2Cache {
	if v, ok := px.mem.get(key); ok {
		if c, _ := v.(*p2Cache); c != nil && c.Upstream == upstream {
			return c
		}
	}
	return nil
}

// upstreamP2 returns the cached upstream p2 document of name, or nil if the
// upstream does not know the package. On upstream failure a stale cached
// copy is returned (with a warning); err is set only if there is none.
// Concurrent callers share one upstream request.
func (px *proxy) upstreamP2(ctx context.Context, d *app.Deps, p *store.Project, name string, dev bool) (*p2Cache, error) {
	upstream := upstreamBase(p)
	bkey := cacheBlobKey(p, name, dev)
	key := metaKey(p, bkey)
	if px.neg.has(key+"\x00"+upstream, px.now()) {
		return nil, nil
	}
	if c := px.memP2(key, upstream); c != nil && px.now().Sub(c.FetchedAt) < px.ttl {
		return c, nil
	}
	v, err := px.flight.do(key+"\x00"+upstream, func() (any, error) {
		return px.refreshP2(ctx, d, p, key, bkey, upstream, name, dev)
	})
	c, _ := v.(*p2Cache)
	return c, err
}

func (px *proxy) refreshP2(ctx context.Context, d *app.Deps, p *store.Project, key, bkey, upstream, name string, dev bool) (*p2Cache, error) {
	c := px.memP2(key, upstream)
	if c == nil {
		if c = px.loadBlob(ctx, d, bkey, upstream); c != nil {
			px.mem.put(key, c, c.size())
		}
	}
	if c != nil && px.now().Sub(c.FetchedAt) < px.ttl {
		return c, nil
	}

	fresh, err := px.fetchP2(ctx, upstream, name, dev, c)
	if err != nil {
		if c != nil {
			// Retry the upstream at most once per retryStale.
			sc := *c
			sc.FetchedAt = px.now().Add(-px.ttl + min(px.ttl, retryStale))
			sc.staleErr = err
			px.mem.put(key, &sc, sc.size())
			if d.Log != nil {
				d.Log.Warn("composer proxy: upstream unavailable, serving stale metadata", "project", p.Name, "package", name, "err", err)
			}
			return &sc, nil
		}
		if d.Log != nil {
			d.Log.Warn("composer proxy: upstream unavailable", "project", p.Name, "package", name, "err", err)
		}
		return nil, err
	}
	if fresh.notFound {
		// Unknown names are remembered only briefly and only in memory, so
		// random names cannot fill the blob storage.
		px.neg.add(key+"\x00"+upstream, px.now())
		px.mem.remove(key)
		if c != nil { // the package disappeared upstream
			_ = d.Blobs.Delete(context.WithoutCancel(ctx), bkey)
		}
		return nil, nil
	}
	px.mem.put(key, fresh, fresh.size())
	if c == nil || c.Hash != fresh.Hash {
		if b, err := json.Marshal(fresh); err == nil {
			if err := d.Blobs.Put(context.WithoutCancel(ctx), bkey, bytes.NewReader(b), int64(len(b))); err != nil && d.Log != nil {
				d.Log.Warn("composer proxy: cannot persist metadata cache", "key", bkey, "err", err)
			}
		}
	}
	return fresh, nil
}

func (px *proxy) loadBlob(ctx context.Context, d *app.Deps, bkey, upstream string) *p2Cache {
	rc, err := d.Blobs.Get(ctx, bkey)
	if err != nil {
		return nil
	}
	defer rc.Close()
	b, err := io.ReadAll(io.LimitReader(rc, 2*maxUpstreamMeta))
	if err != nil {
		return nil
	}
	var c p2Cache
	// Documents written by older versions (expanded "versions", no "raw")
	// are ignored and re-fetched.
	if err := json.Unmarshal(b, &c); err != nil || c.Upstream != upstream || len(c.Raw) == 0 || c.Hash == "" {
		return nil
	}
	return &c
}

// fetchP2 fetches the upstream p2 file; prev (may be nil) enables a
// conditional request.
func (px *proxy) fetchP2(ctx context.Context, upstream, name string, dev bool, prev *p2Cache) (*p2Cache, error) {
	timeout := px.metaTimeout
	if timeout <= 0 {
		timeout = metaTimeout
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
	defer cancel()
	hdr := http.Header{"Accept": {"application/json"}}
	if prev != nil && prev.LastModified != "" {
		hdr.Set("If-Modified-Since", prev.LastModified)
	}
	resp, err := px.get(ctx, upstream+"/p2/"+p2File(name, dev), hdr)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	now := px.now()
	switch {
	case resp.StatusCode == http.StatusNotModified && prev != nil:
		c := *prev
		c.FetchedAt = now
		c.staleErr = nil // revalidated: fresh again
		return &c, nil
	case resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone:
		return &p2Cache{Upstream: upstream, FetchedAt: now, notFound: true}, nil
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("%w: GET p2/%s: HTTP %d", errUpstream, p2File(name, dev), resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxUpstreamMeta+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxUpstreamMeta {
		return nil, fmt.Errorf("%w: metadata too large", errUpstream)
	}
	_, ok, err := parseP2(b, name)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errUpstream, err)
	}
	if !ok {
		return &p2Cache{Upstream: upstream, FetchedAt: now, notFound: true}, nil
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, b); err == nil {
		b = compact.Bytes()
	}
	sum := sha256.Sum256(b)
	c := &p2Cache{Upstream: upstream, LastModified: resp.Header.Get("Last-Modified"), FetchedAt: now,
		Changed: now, Hash: hex.EncodeToString(sum[:]), Raw: b}
	if prev != nil && prev.Hash == c.Hash {
		c.Changed = prev.Changed
	}
	return c, nil
}

// parseP2 decodes a p2 document and returns the expanded versions of name.
func parseP2(b []byte, name string) ([]map[string]any, bool, error) {
	var doc struct {
		Packages map[string][]any `json:"packages"`
		Minified string           `json:"minified"`
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		return nil, false, err
	}
	raw, ok := doc.Packages[name]
	if !ok {
		return nil, false, nil
	}
	versions := make([]map[string]any, 0, len(raw))
	for _, v := range raw {
		if m, ok := v.(map[string]any); ok {
			versions = append(versions, m)
		}
	}
	if doc.Minified == "composer/2.0" {
		versions = expandMinified(versions)
	}
	return versions, true, nil
}

// expandMinified ports Composer\MetadataMinifier\MetadataMinifier::expand:
// the first version is complete, every following one lists only the keys
// that changed relative to the previous (expanded) one; "__unset" removes a key.
func expandMinified(versions []map[string]any) []map[string]any {
	out := make([]map[string]any, 0, len(versions))
	var cur map[string]any
	for _, v := range versions {
		if cur == nil {
			cur = make(map[string]any, len(v))
			for k, val := range v {
				if s, ok := val.(string); ok && s == "__unset" {
					continue
				}
				cur[k] = val
			}
		} else {
			next := make(map[string]any, len(cur)+len(v))
			for k, val := range cur {
				next[k] = val
			}
			for k, val := range v {
				if s, ok := val.(string); ok && s == "__unset" {
					delete(next, k)
				} else {
					next[k] = val
				}
			}
			cur = next
		}
		out = append(out, cur)
	}
	return out
}

// versionKey is the normalized version of an upstream version object.
func versionKey(v map[string]any) string {
	if n, ok := v["version_normalized"].(string); ok && n != "" {
		return n
	}
	ver, _ := v["version"].(string)
	if n, err := NormalizeVersion(ver); err == nil {
		return n
	}
	return ver
}

func (m *Module) proxyDistURL(base string, p *store.Project, name, version string) string {
	return base + "/repository/composer/" + url.PathEscape(p.Name) + "/proxy-dist/" + name + "/" + url.PathEscape(version) + ".zip"
}

// rewriteUpstream copies an upstream version (never mutating the cached,
// possibly shared maps) and points its dist at Anchorage.
func (m *Module) rewriteUpstream(base string, p *store.Project, name string, v map[string]any) map[string]any {
	out := make(map[string]any, len(v)+1)
	for k, val := range v {
		out[k] = val
	}
	out["name"] = name
	ver, _ := v["version"].(string)
	if dist, ok := v["dist"].(map[string]any); ok && ver != "" {
		nd := make(map[string]any, len(dist))
		for k, val := range dist {
			if k == "mirrors" {
				continue
			}
			nd[k] = val
		}
		nd["url"] = m.proxyDistURL(base, p, name, ver)
		out["dist"] = nd
	}
	return out
}

// ---------- dist ----------

func looksDev(v string) bool {
	return strings.HasPrefix(v, "dev-") || strings.HasSuffix(strings.ToLower(v), "-dev")
}

// devStale reports whether a stored (proxied) dev version no longer matches
// the upstream version object (new commit on the branch).
func devStale(up map[string]any, md *meta) bool {
	dist, _ := up["dist"].(map[string]any)
	ref, _ := dist["reference"].(string)
	sum, _ := dist["shasum"].(string)
	sum = strings.ToLower(strings.TrimSpace(sum))
	return (ref != "" && ref != md.Reference) || (sum != "" && sum != strings.ToLower(md.SHA1))
}

// findUpstreamVersion looks up version in the (cached) upstream metadata.
// It returns (nil, nil) only when the upstream genuinely does not have the
// version: the package is unknown upstream (404) or the version is absent
// from fresh metadata. If any document could not be fetched, or only a
// stale copy (served because the upstream failed) was available, the
// upstream error is returned instead, so callers answer 502/504, not 404.
func (m *Module) findUpstreamVersion(ctx context.Context, p *store.Project, name, version string) (map[string]any, error) {
	dev := looksDev(version)
	var firstErr error
	for _, d := range []bool{dev, !dev} {
		c, err := m.px.upstreamP2(ctx, m.d, p, name, d)
		if err == nil && c != nil && c.staleErr != nil {
			err = c.staleErr
		}
		if err != nil && firstErr == nil {
			firstErr = err
		}
		if c == nil {
			continue
		}
		for _, v := range m.upstreamVersions(p, name, c) {
			if s, _ := v["version"].(string); s == version {
				return v, nil
			}
		}
	}
	return nil, firstErr
}

// upstreamErrStatus maps an upstream failure to the HTTP status reported to
// the client: 504 for timeouts, 502 otherwise. Never 404.
func upstreamErrStatus(err error) int {
	var ne net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) {
		return http.StatusGatewayTimeout
	}
	return http.StatusBadGateway
}

func artifactMeta(a *store.Artifact) *meta {
	var md meta
	if err := json.Unmarshal(a.Metadata, &md); err != nil {
		return &meta{}
	}
	return &md
}

// hasHosted reports whether any of arts was uploaded (not proxied).
func hasHosted(arts []*store.Artifact) bool {
	for _, a := range arts {
		if !artifactMeta(a).Proxied {
			return true
		}
	}
	return false
}

func (m *Module) proxyDist(w http.ResponseWriter, r *http.Request) {
	d := m.d
	file := r.PathValue("file")
	if path.Ext(file) != ".zip" {
		app.WriteError(w, http.StatusNotFound, "not found")
		return
	}
	p, ok := pkgutil.Project(d, w, r, auth.ActionPull)
	if !ok {
		return
	}
	version := strings.TrimSuffix(file, ".zip")
	name := strings.ToLower(r.PathValue("vendor") + "/" + r.PathValue("package"))
	// Upstream versions outside the safe alphabet are never fetched nor
	// served (R8-1); hosted versions are a subset of it.
	if !ValidName(name) || !SafeProxyVersion(version) {
		app.WriteError(w, http.StatusNotFound, "not found")
		return
	}
	arts, err := d.Store.ListArtifacts(r.Context(), store.ArtifactFilter{ProjectID: p.ID, Format: store.FormatComposer, Name: name})
	if err != nil {
		pkgutil.InternalError(d, w, err)
		return
	}
	reserved, _, err := d.Store.ComposerNameState(r.Context(), p.ID, name)
	if err != nil {
		pkgutil.InternalError(d, w, err)
		return
	}
	if reserved || hasHosted(arts) {
		// Hosted names are canonical: never fetch them from the upstream
		// (dependency confusion), and do not serve versions cached from it.
		// The reservation outlives the last hosted version (R6-1).
		for _, a := range arts {
			if a.Version == version && !artifactMeta(a).Proxied {
				m.serveArtifact(w, r, p, a)
				return
			}
		}
		app.WriteError(w, http.StatusNotFound, "version not found (package "+name+" is hosted in this project; upstream versions are not served)")
		return
	}
	if handled, _ := m.serveCached(w, r, p, name, version, false); handled {
		return
	}
	if p.ComposerProxyURL == "" {
		app.WriteError(w, http.StatusNotFound, "version not found")
		return
	}

	// One download per version: concurrent first requests wait here and
	// then find the stored artifact.
	unlock := m.px.locks.lock(fmt.Sprintf("dist\x00%d\x00%s\x00%s", p.ID, name, version))
	defer unlock()
	handled, stale := m.serveCached(w, r, p, name, version, true)
	if handled {
		return
	}
	v, err := m.findUpstreamVersion(r.Context(), p, name, version)
	if err != nil {
		// Details (upstream URL, dial error) go to the log only (R9-4).
		if d.Log != nil {
			d.Log.Warn("composer proxy: upstream metadata unavailable", "project", p.Name, "package", name, "version", version, "err", err)
		}
		app.WriteError(w, upstreamErrStatus(err), "upstream unavailable")
		return
	}
	if v == nil {
		app.WriteError(w, http.StatusNotFound, "version not found")
		return
	}
	dist, _ := v["dist"].(map[string]any)
	distURL, _ := dist["url"].(string)
	if dt, _ := dist["type"].(string); distURL == "" || (dt != "" && dt != "zip") {
		app.WriteError(w, http.StatusNotFound, "version has no zip dist")
		return
	}
	ref, err := url.Parse(distURL)
	if err != nil {
		app.WriteError(w, http.StatusBadGateway, "invalid upstream dist url")
		return
	}
	if base, err := url.Parse(upstreamBase(p) + "/"); err == nil {
		ref = base.ResolveReference(ref)
	}
	distURL = ref.String()
	shasum, _ := dist["shasum"].(string)
	shasum = strings.ToLower(strings.TrimSpace(shasum))

	spool, status, err := m.px.download(r.Context(), distURL)
	if err != nil {
		if d.Log != nil {
			d.Log.Warn("composer proxy: dist download failed", "project", p.Name, "package", name, "version", version, "url", distURL, "err", err)
		}
		app.WriteError(w, status, "upstream download failed")
		return
	}
	defer spool.Close()
	if shasum != "" && shasum != spool.SHA1 {
		if d.Log != nil {
			d.Log.Warn("composer proxy: sha1 mismatch", "project", p.Name, "package", name, "version", version, "want", shasum, "got", spool.SHA1)
		}
		app.WriteError(w, http.StatusBadGateway, "upstream dist sha1 mismatch")
		return
	}
	if _, err := pkgutil.OpenZip(spool.ReaderAt(), spool.Size); err != nil {
		app.WriteError(w, http.StatusBadGateway, "upstream dist is not a valid zip archive")
		return
	}

	norm := versionKey(v)
	cj := make(map[string]any, len(v))
	for k, val := range v {
		switch k {
		case "version", "version_normalized", "dist":
			continue
		}
		cj[k] = val
	}
	cj["name"] = name
	reference, _ := dist["reference"].(string)
	keyVersion := version
	if strings.Contains(keyVersion, "/") { // e.g. dev-feature/x
		keyVersion = url.PathEscape(keyVersion)
	}
	_, pkgName, _ := strings.Cut(name, "/")
	host := ref.Hostname()
	if u, err := url.Parse(upstreamBase(p)); err == nil && u.Hostname() != "" {
		host = u.Hostname()
	}
	caller := auth.FromContext(r.Context()).Name
	pctx := auth.WithPrincipal(r.Context(), &auth.Principal{Kind: auth.Kind("proxy"), Name: "proxy:" + host})
	if stale != nil {
		// A dev branch moved upstream: replace the cached copy (stable
		// versions stay immutable).
		if err := pkgutil.DeleteVersion(context.WithoutCancel(pctx), d, p, stale); err != nil {
			pkgutil.InternalError(d, w, err)
			return
		}
	}
	_, err = pkgutil.Publish(pctx, d, pkgutil.Publication{
		Project: p, Format: store.FormatComposer, Name: name, Version: version, KeyVersion: keyVersion,
		Files:     []pkgutil.File{{Name: pkgName + "-" + keyVersion + ".zip", Spool: spool}},
		Immutable: true, Proxied: true, MediaType: "application/zip",
		Metadata: func(json.RawMessage) (json.RawMessage, error) {
			return json.Marshal(meta{Composer: cj, VersionNormalized: norm, SHA1: spool.SHA1, Dev: IsDev(norm),
				Proxied: true, Upstream: distURL, Reference: reference})
		},
	})
	if err != nil && !errors.Is(err, pkgutil.ErrConflict) {
		pkgutil.WriteUploadError(d, w, err)
		return
	}
	if err == nil {
		action := "proxy_fetch"
		if stale != nil {
			action = "proxy_refresh"
		}
		d.Store.Audit(r.Context(), store.AuditEntry{Username: caller, ProjectID: &p.ID, Action: action,
			Resource: store.FormatComposer + ":" + p.Name + "/" + name + "@" + version, Detail: distURL})
	}
	a, err := d.Store.FindArtifact(r.Context(), p.ID, store.FormatComposer, name, version)
	if err != nil {
		pkgutil.InternalError(d, w, err) // just published (or conflicting copy): must exist
		return
	}
	m.serveArtifact(w, r, p, a)
}

// serveCached serves a stored artifact of name@version and reports whether
// it handled the request. A proxied dev version whose upstream reference
// changed is not served: it is returned as stale so that it gets replaced.
//
// pkgutil.Publish commits the artifact row and its file rows in one
// transaction, so an artifact without files can only be a leftover of a
// publication interrupted before that change. Without the per-version lock
// (locked=false) such an artifact is "not handled" and the caller waits for
// the lock; under the lock it is returned as stale to be replaced.
func (m *Module) serveCached(w http.ResponseWriter, r *http.Request, p *store.Project, name, version string, locked bool) (bool, *store.Artifact) {
	a, err := m.d.Store.FindArtifact(r.Context(), p.ID, store.FormatComposer, name, version)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		pkgutil.InternalError(m.d, w, err)
		return true, nil
	}
	files, err := m.d.Store.ListArtifactFiles(r.Context(), a.ID)
	if err != nil {
		pkgutil.InternalError(m.d, w, err)
		return true, nil
	}
	if len(files) == 0 {
		if !locked {
			return false, nil
		}
		if artifactMeta(a).Proxied {
			return false, a
		}
	}
	if looksDev(version) && p.ComposerProxyURL != "" {
		if md := artifactMeta(a); md.Proxied {
			// Upstream errors: keep serving the cached copy.
			if uv, err := m.findUpstreamVersion(r.Context(), p, name, version); err == nil && uv != nil && devStale(uv, md) {
				return false, a
			}
		}
	}
	m.serveArtifact(w, r, p, a)
	return true, nil
}

// serveArtifact serves the zip of a stored artifact: prevent_vulnerable is
// enforced for proxied artifacts that have not been scanned yet, then the
// pull policy applies (ServeFile).
func (m *Module) serveArtifact(w http.ResponseWriter, r *http.Request, p *store.Project, a *store.Artifact) {
	files, err := m.d.Store.ListArtifactFiles(r.Context(), a.ID)
	if err != nil {
		pkgutil.InternalError(m.d, w, err)
		return
	}
	if len(files) == 0 {
		// The artifact row exists but its file is not recorded yet: a
		// publication is in progress. Not a 404 (clients would give up).
		w.Header().Set("Retry-After", "1")
		app.WriteError(w, http.StatusServiceUnavailable, a.Name+"@"+a.Version+" is being published; retry shortly")
		return
	}
	if !m.ensureScanned(w, r, p, a) {
		return
	}
	pkgutil.ServeFile(m.d, w, r, p, a, files[0], "application/zip")
}

// syncScanner is implemented by scan.Service.
type syncScanner interface {
	ScanNow(ctx context.Context, artifactID int64) error
}

// ensureScanned makes prevent_vulnerable effective for the first download
// of a proxied version: without a successful scan report the artifact is
// scanned synchronously. It reports false (after writing 503 + Retry-After)
// if the scan failed or did not finish in time; the pending scan continues
// in the background.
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
				m.d.Log.Warn("composer proxy: vulnerability scanning is disabled; prevent_vulnerable cannot block packages downloaded through the proxy for the first time",
					"project", p.Name)
			}
		})
		return true
	}
	if err := sn.ScanNow(r.Context(), a.ID); err != nil {
		if m.d.Log != nil {
			m.d.Log.Warn("composer proxy: synchronous scan failed", "project", p.Name, "package", a.Name, "version", a.Version, "err", err)
		}
		// The details (scanner errors may contain internal URLs) go to the
		// log only.
		w.Header().Set("Retry-After", "30")
		app.WriteError(w, http.StatusServiceUnavailable, fmt.Sprintf(
			"%s@%s is being scanned for vulnerabilities (project blocks vulnerable packages) and the scan has not completed; retry in 30 seconds",
			a.Name, a.Version))
		return false
	}
	return true
}

// idleReader cancels the download (via the timer) when no data arrives for d.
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

// download fetches a dist archive into a spool; status is the HTTP status
// to report on error. Connection, TLS handshake and response headers have
// their own timeouts (transport); the body may take as long as it keeps
// making progress (idleTimeout), up to maxDistDuration.
func (px *proxy) download(ctx context.Context, raw string) (*pkgutil.Spool, int, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), maxDistDuration)
	defer cancel()
	idle := px.idleTimeout
	if idle <= 0 {
		idle = distIdleTimeout
	}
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
	if resp.ContentLength > pkgutil.MaxUpload {
		return nil, http.StatusBadGateway, fmt.Errorf("%w: dist too large", errUpstream)
	}
	timer.Reset(idle)
	sp, err := pkgutil.NewSpool(&idleReader{r: resp.Body, timer: timer, d: idle}, pkgutil.MaxUpload)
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
