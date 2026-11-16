// Package watch checks upstream watches (store.UpstreamWatch) for new
// versions and notifies about them (notify event upstream_new_version):
//
//   - images, policy semver: the upstream tag list has a tag of the same
//     shape newer than the current one (1.27 → 1.28, 1.27-alpine →
//     1.28-alpine; pre-releases only when the current tag is one);
//   - images, policy digest: the watched tag (latest, stable, …) points to
//     a new digest upstream;
//   - packages with an upstream (PyPI JSON API, Packagist p2, npm
//     packument, Go module proxy @v/list): a newer version than the newest
//     one stored in the project (or the recorded current version);
//   - packages hosted in Anchorage (no upstream): a newer version was
//     published in a public / internal project than the one the project
//     uses (its robots' downloads, package_usage).
//
// Each new version is notified once per watch (store.ClaimWatchNotification,
// safe with several replicas). Image watches may import the new version
// automatically (imports.Service). Checks run from the lifecycle workers
// every watch.interval (jittered per watch); requests to one upstream host
// are spaced by watch.host_interval.
package watch

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"anchorage/internal/app"
	"anchorage/internal/imports"
	"anchorage/internal/notify"
	"anchorage/internal/store"
	"anchorage/internal/upstream"
)

// Notifier receives new-version events (notify.Service).
type Notifier interface {
	NewVersion(projectID int64, info *notify.UpstreamInfo)
}

// Checker checks watches.
type Checker struct {
	d   *app.Deps
	log *slog.Logger

	// Imports runs automatic imports (nil: auto_import is ignored).
	Imports *imports.Service
	// Notify receives the events (nil: notify.For(d)).
	Notify Notifier
	// HTTP is the upstream client (default: public addresses only).
	HTTP *http.Client
	// AllowImageHost / AllowPackageHost override the configured allow
	// lists (tests).
	AllowImageHost   func(host string) bool
	AllowPackageHost func(format, host string) bool
	Limiter          *upstream.HostLimiter
	// Interval overrides watch.interval (0: config).
	Interval time.Duration
	Now      func() time.Time
	// CheckTimeout bounds one check (default 2m).
	CheckTimeout time.Duration

	mu      sync.Mutex
	running bool
}

// New creates a checker.
func New(d *app.Deps, imp *imports.Service) *Checker {
	log := d.Log
	if log == nil {
		log = slog.Default()
	}
	c := &Checker{d: d, log: log.With("component", "watch"), Imports: imp, HTTP: upstream.NewClient(true, 30*time.Second),
		Now: time.Now, CheckTimeout: 2 * time.Minute}
	hi := time.Second
	if d.Config != nil {
		hi = d.Config.WatchHostInterval()
	}
	c.Limiter = &upstream.HostLimiter{Interval: hi}
	return c
}

var attached sync.Map // *app.Deps -> *Checker

// Attach makes c the checker returned by For(d).
func Attach(d *app.Deps, c *Checker) { attached.Store(d, c) }

// For returns the checker attached to d (nil if none).
func For(d *app.Deps) *Checker {
	if v, ok := attached.Load(d); ok {
		return v.(*Checker)
	}
	return nil
}

func (c *Checker) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// interval is the configured check interval (0: disabled).
func (c *Checker) interval() time.Duration {
	if c.Interval > 0 {
		return c.Interval
	}
	if c.d.Config != nil {
		return c.d.Config.WatchInterval()
	}
	return 6 * time.Hour
}

func (c *Checker) notifier() Notifier {
	if c.Notify != nil {
		return c.Notify
	}
	return notify.For(c.d)
}

// ImageHostAllowed reports whether an image watch may query host.
func (c *Checker) ImageHostAllowed(host string) bool {
	if c.AllowImageHost != nil {
		return c.AllowImageHost(host)
	}
	if c.Imports != nil {
		return c.Imports.HostAllowed(host)
	}
	if c.d.Config != nil {
		return upstream.HostAllowed(c.d.Config.ImportRegistries(), host)
	}
	return false
}

// PackageHostAllowed reports whether a package watch of format may query
// host: watch.package_hosts plus the composer_proxy / npm_proxy / go_proxy
// lists.
func (c *Checker) PackageHostAllowed(format, host string) bool {
	if c.AllowPackageHost != nil {
		return c.AllowPackageHost(format, host)
	}
	cfg := c.d.Config
	if cfg == nil {
		return false
	}
	if upstream.HostAllowed(cfg.WatchPackageHosts(), host) {
		return true
	}
	switch format {
	case store.FormatComposer:
		return cfg.ComposerProxyHostAllowed(host)
	case store.FormatNpm:
		return cfg.NpmProxyHostAllowed(host)
	case store.FormatGo:
		return cfg.GoProxyHostAllowed(host)
	}
	return false
}

// CheckPackageUpstream validates a package upstream base URL (https, an
// allowed host, no credentials or query).
func (c *Checker) CheckPackageUpstream(format, raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("upstream must be an https URL without credentials, e.g. %s", upstream.DefaultPackageUpstream[format])
	}
	if !c.PackageHostAllowed(format, u.Hostname()) {
		return "", fmt.Errorf("upstream host %s is not allowed (watch.package_hosts)", u.Hostname())
	}
	return strings.TrimRight(u.Scheme+"://"+u.Host+u.EscapedPath(), "/"), nil
}

// jitter spreads checks: watch id maps to a factor in [0.9, 1.1).
func jitter(id int64, iv time.Duration) time.Duration {
	f := 0.9 + 0.2*float64((uint64(id)*2654435761)%1000)/1000
	return time.Duration(float64(iv) * f)
}

// RunDue checks every enabled watch whose (jittered) interval elapsed
// and returns how many were checked. Concurrent calls return 0.
func (c *Checker) RunDue(ctx context.Context) int {
	iv := c.interval()
	if iv <= 0 {
		return 0
	}
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return 0
	}
	c.running = true
	c.mu.Unlock()
	defer func() { c.mu.Lock(); c.running = false; c.mu.Unlock() }()
	now := c.now()
	n := 0
	for batch := 0; batch < 100; batch++ {
		ws, err := c.d.Store.DueWatches(ctx, now.Add(-iv*9/10), 200)
		if err != nil {
			if ctx.Err() == nil {
				c.log.Error("watch list", "err", err)
			}
			return n
		}
		progressed := false
		for _, w := range ws {
			if ctx.Err() != nil {
				return n
			}
			if w.LastChecked != nil && now.Sub(*w.LastChecked) < jitter(w.ID, iv) {
				continue
			}
			progressed = true
			if _, err := c.Check(ctx, w); err != nil && ctx.Err() == nil {
				c.log.Info("watch check", "watch", w.ID, "name", w.Name, "err", err)
			}
			n++
		}
		if !progressed || len(ws) < 200 {
			return n
		}
	}
	return n
}

// Result is the outcome of one check.
type Result struct {
	Watch    *store.UpstreamWatch `json:"watch"`
	New      string               `json:"new"`      // newer version / new digest found ("" if none)
	Notified bool                 `json:"notified"` // this check sent the notification
	ImportID int64                `json:"import_id,omitempty"`
}

// Check checks one watch now, records the outcome, notifies a new version
// (once per version) and starts the automatic import. The returned error
// is also recorded as the watch's last_error.
func (c *Checker) Check(ctx context.Context, w *store.UpstreamWatch) (*Result, error) {
	to := c.CheckTimeout
	if to <= 0 {
		to = 2 * time.Minute
	}
	cctx, cancel := context.WithTimeout(ctx, to)
	defer cancel()
	res := &Result{Watch: w}
	var info *notify.UpstreamInfo
	var err error
	switch w.Kind {
	case store.WatchImage:
		info, err = c.checkImage(cctx, w)
	case store.WatchPackage:
		info, err = c.checkPackage(cctx, w)
	default:
		err = fmt.Errorf("unknown watch kind %q", w.Kind)
	}
	w.LastError = ""
	if err != nil {
		w.LastError = err.Error()
	}
	db := context.WithoutCancel(ctx)
	if rerr := c.d.Store.RecordWatchCheck(db, w); rerr != nil {
		return res, rerr
	}
	if err != nil || info == nil {
		return res, err
	}
	key := info.New
	if info.Policy == store.PolicyDigest {
		key = info.NewDigest
	}
	res.New = key
	ok, err := c.d.Store.ClaimWatchNotification(db, w.ID, key)
	if err != nil || !ok {
		return res, err
	}
	w.LastNotified = key
	res.Notified = true
	if w.AutoImport && w.Kind == store.WatchImage && c.Imports != nil {
		if id, err := c.autoImport(db, w, info); err != nil {
			c.log.Error("watch auto import", "watch", w.ID, "err", err)
		} else {
			res.ImportID = id
			info.AutoImport = true
		}
	}
	c.notifier().NewVersion(w.ProjectID, info)
	c.d.Store.Audit(db, store.AuditEntry{Username: "system", ProjectID: &w.ProjectID, Action: "upstream_new_version",
		Resource: w.Format + ":" + w.Name, Detail: fmt.Sprintf("%s: %s → %s", w.Upstream, w.Current, info.New+shortDigestSuffix(info))})
	return res, nil
}

func shortDigestSuffix(u *notify.UpstreamInfo) string {
	if u.Policy == store.PolicyDigest && len(u.NewDigest) > 19 {
		return "@" + u.NewDigest[7:19]
	}
	return ""
}

func (c *Checker) registry() *upstream.Registry {
	return &upstream.Registry{HTTP: c.HTTP, UserAgent: "Anchorage-watch"}
}

func (c *Checker) checkImage(ctx context.Context, w *store.UpstreamWatch) (*notify.UpstreamInfo, error) {
	ref, err := upstream.ParseRef(w.Upstream + ":" + firstNonEmpty(w.Current, "latest"))
	if err != nil {
		return nil, err
	}
	if !c.ImageHostAllowed(ref.Registry) && !c.ImageHostAllowed(ref.Host) {
		return nil, fmt.Errorf("registry %s is not allowed (imports.allowed_registries)", ref.Registry)
	}
	if err := c.Limiter.Wait(ctx, ref.Host); err != nil {
		return nil, err
	}
	reg := c.registry()
	info := &notify.UpstreamInfo{WatchID: w.ID, Kind: w.Kind, Format: w.Format, Name: w.Name, Upstream: w.Upstream, Policy: w.Policy,
		Current: w.Current, CurrentDigest: w.CurrentDigest}
	if w.Policy == store.PolicyDigest {
		dg, err := reg.HeadDigest(ctx, ref, ref.Tag)
		if err != nil {
			return nil, err
		}
		w.Latest, w.LatestDigest = w.Current, dg
		w.LatestLink = upstream.ImageLink(ref, w.Current)
		if w.CurrentDigest == "" {
			w.CurrentDigest = dg // first check: the baseline
			return nil, nil
		}
		if dg == w.CurrentDigest {
			return nil, nil
		}
		info.New, info.NewDigest, info.UpstreamLink = w.Current, dg, w.LatestLink
		return info, nil
	}
	tags, err := reg.Tags(ctx, ref)
	if err != nil {
		return nil, err
	}
	newest := upstream.NewestTag(w.Current, tags)
	if newest == "" {
		w.Latest, w.LatestDigest, w.LatestLink = "", "", ""
		return nil, nil
	}
	w.Latest, w.LatestLink = newest, upstream.ImageLink(ref, newest)
	info.New, info.UpstreamLink = newest, w.LatestLink
	return info, nil
}

func firstNonEmpty(a ...string) string {
	for _, s := range a {
		if s != "" {
			return s
		}
	}
	return ""
}

// newest returns the greatest version of list ("" if none), stable
// versions preferred.
func newest(list []string) string {
	best, bestPre := "", ""
	for _, v := range list {
		if !upstream.IsVersion(v) {
			continue
		}
		if upstream.IsPrerelease(v) {
			if bestPre == "" || upstream.CompareVersions(v, bestPre) > 0 {
				bestPre = v
			}
			continue
		}
		if best == "" || upstream.CompareVersions(v, best) > 0 {
			best = v
		}
	}
	return firstNonEmpty(best, bestPre)
}

func maxVersion(a, b string) string {
	switch {
	case a == "":
		return b
	case b == "":
		return a
	case upstream.CompareVersions(b, a) > 0:
		return b
	}
	return a
}

func (c *Checker) checkPackage(ctx context.Context, w *store.UpstreamWatch) (*notify.UpstreamInfo, error) {
	var versions []string
	// The version the project has: the recorded one or a newer one
	// stored (proxied / published) in the project or, for hosted packages,
	// downloaded by the project's robots.
	have, err := c.d.Store.PackageVersionsInProject(ctx, w.ProjectID, w.Format, w.Name)
	if err != nil {
		return nil, err
	}
	if w.Upstream == "" {
		used, err := c.d.Store.PackageVersionsUsedBy(ctx, w.ProjectID, w.Format, w.Name)
		if err != nil {
			return nil, err
		}
		have = append(have, used...)
		if versions, err = c.d.Store.SharedPackageVersions(ctx, w.ProjectID, w.Format, w.Name); err != nil {
			return nil, err
		}
	} else {
		u, perr := url.Parse(w.Upstream)
		if perr != nil || u.Scheme != "https" || !c.PackageHostAllowed(w.Format, u.Hostname()) {
			return nil, fmt.Errorf("upstream %s is not allowed (watch.package_hosts)", w.Upstream)
		}
		if err := c.Limiter.Wait(ctx, u.Host); err != nil {
			return nil, err
		}
		versions, err = upstream.PackageVersions(ctx, c.HTTP, w.Format, w.Upstream, w.Name)
		if err != nil {
			return nil, err
		}
	}
	cur := w.Current
	for _, v := range have {
		if upstream.IsVersion(v) && (!upstream.IsPrerelease(v) || cur == "" || upstream.IsPrerelease(cur)) {
			cur = maxVersion(cur, v)
		}
	}
	if cur == "" {
		// Nothing to compare with yet: the newest version is the baseline.
		w.Current = newest(versions)
		w.Latest = w.Current
		return nil, nil
	}
	w.Current = cur
	n := upstream.NewestVersion(cur, versions)
	w.Latest, w.LatestLink = n, upstream.PackageLink(w.Format, w.Upstream, w.Name, n)
	if n == "" {
		return nil, nil
	}
	return &notify.UpstreamInfo{WatchID: w.ID, Kind: w.Kind, Format: w.Format, Name: w.Name, Upstream: w.Upstream, Policy: store.PolicySemver,
		Current: cur, New: n, UpstreamLink: w.LatestLink}, nil
}

// autoImport starts the import of the new version into the watched
// repository.
func (c *Checker) autoImport(ctx context.Context, w *store.UpstreamWatch, info *notify.UpstreamInfo) (int64, error) {
	p, err := c.d.Store.GetProject(ctx, w.ProjectID)
	if err != nil {
		return 0, err
	}
	src := w.Upstream + ":" + info.New
	j, err := c.Imports.Submit(ctx, p, imports.Request{Source: src, TargetRepository: w.Name, TargetTag: info.New, Watch: true, WatchID: &w.ID},
		imports.SystemPrincipal)
	if err != nil {
		return 0, err
	}
	return j.ID, nil
}
