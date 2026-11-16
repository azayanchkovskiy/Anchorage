// Package stats collects usage statistics (downloads, uploads, HTTP
// requests, errors, unfinished uploads) for the overview page.
//
// Counting costs a few atomic additions per event: HTTP requests go to a
// fixed array of counters (route family × outcome), project events to a
// map of atomic counters keyed by (project, metric) that only takes a
// write lock the first time a key is seen. A background loop flushes the
// counters every FlushInterval (and at every hour boundary, so a flush
// period never spans two hours) into store.stats_hourly with an additive
// upsert: several instances behind a load balancer each add their own
// counts. Close flushes what is left on shutdown.
package stats

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"anchorage/internal/store"
)

// Metric names stored in stats_hourly.metric. Project metrics carry the
// project ID; Requests/Errors/Rejected are global and stored per route
// family as "<metric>.<family>" (e.g. "requests.docker").
const (
	// Downloads: docker manifest GETs answered with content and package
	// file downloads (200). DownloadBytes adds the bytes of manifests,
	// blobs (200 and 206) and package files.
	Downloads     = "downloads"
	DownloadBytes = "download_bytes"
	BlobDownloads = "blob_downloads" // docker blob GETs answered 200
	// ImagesPushed counts manifests pushed by tag, PackagesPublished
	// package publications (proxy caching excluded); Uploads is their sum.
	// UploadBytes adds the bytes of completed blob uploads, pushed
	// manifests and published package files.
	Uploads           = "uploads"
	UploadBytes       = "upload_bytes"
	ImagesPushed      = "images_pushed"
	PackagesPublished = "packages_published"
	BlobUploads       = "blob_uploads" // completed docker blob uploads
	// Unfinished docker uploads: sessions that ended without a blob
	// (cancelled, digest mismatch, quota, …) and sessions removed by the
	// garbage collector after they were abandoned.
	UploadsFailed    = "uploads_failed"
	UploadsAbandoned = "uploads_abandoned"

	Requests = "requests"
	Errors   = "errors"   // 5xx
	Rejected = "rejected" // 4xx except 401
)

// Families are the route families of HTTP requests.
var Families = []string{"docker", "pypi", "composer", "go", "npm", "api", "ui"}

const (
	famDocker = iota
	famPyPI
	famComposer
	famGo
	famNpm
	famAPI
	famUI
	numFamilies
)

const (
	outRequests = iota
	outErrors
	outRejected
	numOutcomes
)

var outcomeMetric = [numOutcomes]string{Requests, Errors, Rejected}

// Family returns the route family index of path, or -1 for paths that
// are not counted (health checks).
func Family(path string) int {
	switch {
	case path == "/v2" || strings.HasPrefix(path, "/v2/"):
		return famDocker
	case strings.HasPrefix(path, "/repository/"):
		rest := path[len("/repository/"):]
		kind, _, _ := strings.Cut(rest, "/")
		switch kind {
		case "pypi":
			return famPyPI
		case "composer":
			return famComposer
		case "go":
			return famGo
		case "npm":
			return famNpm
		}
		return famUI
	case path == "/api" || strings.HasPrefix(path, "/api/"):
		return famAPI
	case path == "/healthz":
		return -1
	}
	return famUI
}

// FlushInterval is how often counters are written to the database.
var FlushInterval = 30 * time.Second

// maxPending bounds the points kept for a retry after a failed flush.
const maxPending = 20000

type key struct {
	project int64
	metric  string
}

// Collector counts events in memory and flushes them to the store. All
// methods are safe for concurrent use; a nil *Collector ignores events.
type Collector struct {
	st  *store.Store
	log *slog.Logger

	req [numFamilies][numOutcomes]atomic.Int64

	mu   sync.RWMutex
	proj map[key]*atomic.Int64

	flushMu     sync.Mutex
	periodStart time.Time
	pending     []store.StatPoint

	startOnce sync.Once
	closeOnce sync.Once
	stop      chan struct{}
	done      chan struct{}

	// Now is the clock (tests); set before the first event.
	Now func() time.Time
}

// New returns a collector writing to st. Start runs the flush loop.
func New(st *store.Store, log *slog.Logger) *Collector {
	if log == nil {
		log = slog.Default()
	}
	return &Collector{st: st, log: log.With("component", "stats"), proj: map[key]*atomic.Int64{},
		stop: make(chan struct{}), done: make(chan struct{}), Now: time.Now}
}

func (c *Collector) now() time.Time { return c.Now() }

// Add adds n to the project's metric (projectID 0: no project).
func (c *Collector) Add(projectID int64, metric string, n int64) {
	if c == nil || n == 0 {
		return
	}
	k := key{projectID, metric}
	c.mu.RLock()
	v := c.proj[k]
	c.mu.RUnlock()
	if v == nil {
		c.mu.Lock()
		if v = c.proj[k]; v == nil {
			v = new(atomic.Int64)
			c.proj[k] = v
		}
		c.mu.Unlock()
	}
	v.Add(n)
}

// Request counts an HTTP request to path answered with status: every
// request, 5xx as errors, other 4xx except 401 (the normal challenge of
// registry clients) as rejected.
func (c *Collector) Request(path string, status int) {
	if c == nil {
		return
	}
	f := Family(path)
	if f < 0 {
		return
	}
	r := &c.req[f]
	r[outRequests].Add(1)
	switch {
	case status >= 500:
		r[outErrors].Add(1)
	case status >= 400 && status != 401:
		r[outRejected].Add(1)
	}
}

// Snapshot returns the counters not yet flushed, summed by metric
// (request metrics summed over the families; tests and diagnostics).
func (c *Collector) Snapshot() map[string]int64 {
	out := map[string]int64{}
	for f := range c.req {
		for o := range c.req[f] {
			if v := c.req[f][o].Load(); v != 0 {
				out[outcomeMetric[o]] += v
			}
		}
	}
	c.mu.RLock()
	for k, v := range c.proj {
		if n := v.Load(); n != 0 {
			out[k.metric] += n
		}
	}
	c.mu.RUnlock()
	return out
}

// Flush writes the counters collected so far to the database. Counters of
// the current period are attributed to the hour the period started in.
// On a database error the points are kept (bounded) and retried with the
// next flush.
func (c *Collector) Flush(ctx context.Context) error {
	if c == nil {
		return nil
	}
	c.flushMu.Lock()
	defer c.flushMu.Unlock()
	now := c.now()
	hour := c.periodStart
	if hour.IsZero() {
		hour = now
	}
	hour = hour.UTC().Truncate(time.Hour)
	c.periodStart = now
	points := c.pending
	c.pending = nil
	for f := range c.req {
		for o := range c.req[f] {
			if v := c.req[f][o].Swap(0); v != 0 {
				points = append(points, store.StatPoint{Hour: hour, Metric: outcomeMetric[o] + "." + Families[f], Value: v})
			}
		}
	}
	c.mu.RLock()
	for k, v := range c.proj {
		if n := v.Swap(0); n != 0 {
			points = append(points, store.StatPoint{Hour: hour, ProjectID: k.project, Metric: k.metric, Value: n})
		}
	}
	c.mu.RUnlock()
	if len(points) == 0 {
		return nil
	}
	if err := c.st.AddStats(ctx, points); err != nil {
		if len(points) > maxPending {
			c.log.Warn("stats: dropping counters that could not be written", "points", len(points)-maxPending)
			points = points[len(points)-maxPending:]
		}
		c.pending = points
		return err
	}
	return nil
}

// Start runs the flush loop in a goroutine (once). Close stops it.
func (c *Collector) Start() {
	if c == nil {
		return
	}
	c.startOnce.Do(func() {
		c.flushMu.Lock()
		if c.periodStart.IsZero() {
			c.periodStart = c.now()
		}
		c.flushMu.Unlock()
		go c.run()
	})
}

// nextFlush is the delay until the next flush: FlushInterval, or less to
// flush right at the next hour boundary.
func nextFlush(now time.Time, every time.Duration) time.Duration {
	d := every
	if b := now.Truncate(time.Hour).Add(time.Hour).Sub(now); b < d {
		d = b
	}
	if d < time.Second {
		d = time.Second
	}
	return d
}

func (c *Collector) run() {
	defer close(c.done)
	for {
		t := time.NewTimer(nextFlush(time.Now(), FlushInterval))
		select {
		case <-c.stop:
			t.Stop()
			return
		case <-t.C:
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		err := c.Flush(ctx)
		cancel()
		if errors.Is(err, sql.ErrConnDone) || err != nil && strings.Contains(err.Error(), "database is closed") {
			return // the store is gone (tests that do not Close the server)
		}
		if err != nil {
			c.log.Warn("stats flush", "err", err)
		}
	}
}

// Close stops the flush loop and writes the remaining counters. Call it
// after the HTTP server and the background workers have stopped and before
// the database is closed.
func (c *Collector) Close(ctx context.Context) error {
	if c == nil {
		return nil
	}
	c.closeOnce.Do(func() {
		close(c.stop)
		c.startOnce.Do(func() { close(c.done) }) // never started
	})
	select {
	case <-c.done:
	case <-ctx.Done():
		return ctx.Err()
	}
	return c.Flush(ctx)
}
