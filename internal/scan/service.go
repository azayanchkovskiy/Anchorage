// Package scan implements vulnerability scanning of artifacts (Harbor-style
// pluggable scanners): OSV.dev for PyPI/Composer/Go/npm packages and Trivy for
// docker/OCI images, a persistent scan queue with worker goroutines, and the
// "prevent vulnerable artifacts from being pulled" project policy.
package scan

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"anchorage/internal/app"
	"anchorage/internal/auth"
	"anchorage/internal/store"
)

// Scanner is a pluggable vulnerability scanner.
type Scanner interface {
	Name() string
	Supports(a *store.Artifact) bool
	Scan(ctx context.Context, a *store.Artifact) ([]store.Vulnerability, error)
}

// InventoryScanner is optionally implemented by scanners that also report
// the package inventory of the artifact in the same run (Trivy: the PHP / Go
// / Python packages inside an image). The inventory replaces the stored one
// after each successful scan (marked truncated when the scanner had to drop
// packages).
type InventoryScanner interface {
	ScanInventory(ctx context.Context, a *store.Artifact) ([]store.Vulnerability, store.ImageInventory, error)
}

// HealthChecker is optionally implemented by scanners to report availability.
type HealthChecker interface {
	Health(ctx context.Context) error
}

// Notifier receives scan events for notifications. Implementations queue
// the event and return at once.
type Notifier interface {
	// ScanFinished is called after a report turned successful.
	ScanFinished(reportID int64)
	// PullBlocked is called when the pull policy refused a download.
	PullBlocked(projectID, artifactID int64, reason, principal string)
}

// ErrDisabled is returned by Schedule when scanning is turned off in config.
var ErrDisabled = errors.New("vulnerability scanning is disabled")

// ErrNotScannable is returned by Schedule (and so by ScanNow and the scan
// API) for docker manifests that are not container images
// (store.IsDockerNonImage: BuildKit attestations, OCI referrers such as
// signatures and SBOMs, Helm charts and other OCI artifacts). They are never
// scanned; an image index is scanned through one of its platforms instead
// (see TrivyScanner).
var ErrNotScannable = errors.New("not a container image (attestation, signature, SBOM or other OCI artifact): not scanned")

// ErrShuttingDown is returned by ScanNow once the server or the service is
// stopping.
var ErrShuttingDown = errors.New("server is shutting down")

// errSyncTimeout is the cause of a ScanNow context that hit SyncTimeout.
var errSyncTimeout = errors.New("synchronous scan timeout")

type Service struct {
	d   *app.Deps
	log *slog.Logger

	// Scanners are tried in order; the first that Supports an artifact is used.
	// May be replaced before Start (tests).
	Scanners      []Scanner
	SweepInterval time.Duration // how often pending reports are re-queued
	ScanTimeout   time.Duration // per-artifact scan timeout
	KeepReports   int           // finished reports kept per artifact
	SyncTimeout   time.Duration // ScanNow timeout (default SyncScanTimeout)
	// ShutdownCtx, when set, is cancelled when the server starts shutting
	// down: ScanNow then stops waiting at once (the HTTP request it serves
	// must not hold the graceful shutdown), the scan itself goes on until
	// the service stops.
	ShutdownCtx context.Context

	queue   chan int64 // report IDs
	schedMu sync.Mutex // serialises Schedule (dedupe of pending reports)
	mu      sync.Mutex
	queued  map[int64]bool // report IDs sitting in queue or being processed

	runCtx  context.Context // set by Start (guarded by mu)
	stopped bool            // Start is returning; no new ScanNow scans (guarded by mu)
	syncWG  sync.WaitGroup  // ScanNow scans; Add only under mu while !stopped

	// Notify, when set, is told about finished scans and blocked pulls
	// (internal/notify). Its methods must not block.
	Notify Notifier

	healthMu sync.Mutex
	health   []ScannerInfo
	healthAt time.Time
}

const queueSize = 256

// SyncScanTimeout bounds ScanNow.
const SyncScanTimeout = 90 * time.Second

func NewService(d *app.Deps) *Service {
	log := d.Log
	if log == nil {
		log = slog.Default()
	}
	s := &Service{
		d:             d,
		log:           log.With("component", "scan"),
		SweepInterval: 15 * time.Second,
		ScanTimeout:   15 * time.Minute,
		KeepReports:   5,
		queue:         make(chan int64, queueSize),
		queued:        map[int64]bool{},
	}
	osvURL, trivyPath := "", ""
	var trivyMax int64
	if d.Config != nil {
		osvURL, trivyPath, trivyMax = d.Config.Scanner.OSVURL, d.Config.Scanner.TrivyPath, d.Config.Scanner.TrivyMaxReportBytes
	}
	trivy := NewTrivyScanner(trivyPath, d.Store, d.Blobs)
	trivy.MaxOutput = trivyMax // 0: DefaultMaxTrivyOutput
	s.Scanners = []Scanner{
		NewOSVScanner(osvURL, d.Store, d.Blobs),
		trivy,
	}
	return s
}

func (s *Service) enabled() bool { return s.d.Config == nil || s.d.Config.Scanner.Enabled }

func (s *Service) workers() int {
	if s.d.Config != nil && s.d.Config.Scanner.Workers > 0 {
		return s.d.Config.Scanner.Workers
	}
	return 1
}

func (s *Service) scannerFor(a *store.Artifact) Scanner {
	for _, sc := range s.Scanners {
		if sc.Supports(a) {
			return sc
		}
	}
	return nil
}

// Start recovers interrupted scans, runs the workers and the sweeper, and
// blocks until ctx is cancelled.
func (s *Service) Start(ctx context.Context) {
	s.mu.Lock()
	s.runCtx = ctx
	s.mu.Unlock()
	if n, err := s.d.Store.ResetRunningScans(ctx); err != nil {
		s.log.Error("reset running scans", "err", err)
	} else if n > 0 {
		s.log.Info("re-queued interrupted scans", "count", n)
	}
	var wg sync.WaitGroup
	for i := 0; i < s.workers(); i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case id := <-s.queue:
					s.process(ctx, id)
				}
			}
		}()
	}
	interval := s.SweepInterval
	if interval <= 0 {
		interval = 15 * time.Second
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	s.sweep(ctx)
	for {
		select {
		case <-ctx.Done():
			wg.Wait()
			s.mu.Lock()
			s.stopped = true // no syncWG.Add after this point
			s.mu.Unlock()
			s.syncWG.Wait()
			return
		case <-t.C:
			s.sweep(ctx)
		}
	}
}

// sweep pushes pending reports that are not queued yet (queue overflow,
// restart recovery) into the queue.
func (s *Service) sweep(ctx context.Context) {
	reps, err := s.d.Store.ListPendingScans(ctx)
	if err != nil {
		if ctx.Err() == nil {
			s.log.Error("list pending scans", "err", err)
		}
		return
	}
	for _, r := range reps {
		if r.Status == store.ScanPending && !s.trySend(r.ID) {
			return // queue full; next sweep continues
		}
	}
}

// trySend queues a report without blocking. It reports false if the queue is full.
func (s *Service) trySend(id int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.queued[id] {
		return true
	}
	select {
	case s.queue <- id:
		s.queued[id] = true
		return true
	default:
		return false
	}
}

// Enqueue schedules a scan of the artifact (app.ScanQueue). It never blocks
// on a full queue: the pending report stays in the database and is picked
// up by the sweeper.
func (s *Service) Enqueue(artifactID int64) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := s.Schedule(ctx, artifactID); err != nil && !errors.Is(err, ErrDisabled) && !errors.Is(err, ErrNotScannable) {
		s.log.Error("enqueue scan", "artifact", artifactID, "err", err)
	}
}

// Schedule creates (or reuses, if one is already pending) a pending report
// for the artifact and queues it. Auxiliary docker manifests are refused
// with ErrNotScannable.
func (s *Service) Schedule(ctx context.Context, artifactID int64) (*store.ScanReport, error) {
	if !s.enabled() {
		return nil, ErrDisabled
	}
	s.schedMu.Lock()
	defer s.schedMu.Unlock()
	a, err := s.d.Store.GetArtifact(ctx, artifactID)
	if err != nil {
		return nil, err
	}
	if store.IsDockerNonImage(a) {
		return nil, ErrNotScannable
	}
	if r, err := s.d.Store.LatestScanReportWithStatus(ctx, artifactID, store.ScanPending); err == nil {
		s.trySend(r.ID)
		return r, nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	r := &store.ScanReport{ArtifactID: a.ID, Status: store.ScanPending}
	sc := s.scannerFor(a)
	if sc == nil {
		t := time.Now().UTC()
		r.Status, r.Error, r.StartedAt, r.FinishedAt = store.ScanError, fmt.Sprintf("no scanner supports format %q", a.Format), &t, &t
		return r, s.d.Store.CreateScanReport(ctx, r)
	}
	r.Scanner = sc.Name()
	if err := s.d.Store.CreateScanReport(ctx, r); err != nil {
		return nil, err
	}
	s.trySend(r.ID)
	return r, nil
}

// ScanNow scans the artifact synchronously (used by the Composer and npm proxies so that
// prevent_vulnerable applies to the first download of a proxied version).
// It schedules a scan (or reuses a pending one), starts it right away
// (bypassing the queue) and waits at most SyncTimeout for the result. It
// returns nil once the scan finished successfully, and an error if it failed
// or did not finish in time; a scan that is still running keeps running in
// the background. ErrDisabled is returned when scanning is turned off.
func (s *Service) ScanNow(ctx context.Context, artifactID int64) error {
	if !s.enabled() {
		return ErrDisabled
	}
	timeout := s.SyncTimeout
	if timeout <= 0 {
		timeout = SyncScanTimeout
	}
	var shutdown <-chan struct{}
	if s.ShutdownCtx != nil {
		if s.ShutdownCtx.Err() != nil {
			return ErrShuttingDown
		}
		shutdown = s.ShutdownCtx.Done()
	}
	ctx, cancel := context.WithTimeoutCause(ctx, timeout, errSyncTimeout)
	defer cancel()
	r, err := s.Schedule(ctx, artifactID)
	if err != nil {
		return err
	}
	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		return ErrShuttingDown
	}
	base := s.runCtx
	if base == nil {
		base = context.Background()
	}
	stopped := base.Done() // nil for Background
	if r.Status != store.ScanPending {
		s.mu.Unlock()
	} else {
		s.queued[r.ID] = true // keep the sweeper from queueing it meanwhile
		// The scan runs detached from the caller: if the caller gives up,
		// it still completes (process is a no-op if a worker already
		// claimed the report). Add happens under mu before Start sets
		// stopped, so it never races with syncWG.Wait.
		s.syncWG.Add(1)
		s.mu.Unlock()
		go func() { defer s.syncWG.Done(); s.process(base, r.ID) }()
	}
	for {
		cur, err := s.d.Store.GetScanReport(context.WithoutCancel(ctx), r.ID)
		if err != nil {
			return fmt.Errorf("scan report %d: %w", r.ID, err)
		}
		switch cur.Status {
		case store.ScanSuccess:
			return nil
		case store.ScanError:
			return fmt.Errorf("scan failed: %s", cur.Error)
		}
		select {
		case <-ctx.Done():
			if errors.Is(context.Cause(ctx), errSyncTimeout) {
				return fmt.Errorf("scan did not finish within %s", timeout)
			}
			return fmt.Errorf("stopped waiting for the scan: %w", context.Cause(ctx))
		case <-shutdown:
			return ErrShuttingDown
		case <-stopped:
			return ErrShuttingDown
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func (s *Service) process(ctx context.Context, id int64) {
	defer func() {
		s.mu.Lock()
		delete(s.queued, id)
		s.mu.Unlock()
	}()
	db := context.WithoutCancel(ctx) // finish bookkeeping even during shutdown
	ok, err := s.d.Store.ClaimScanReport(db, id)
	if err != nil || !ok {
		if err != nil {
			s.log.Error("claim scan", "report", id, "err", err)
		}
		return
	}
	r, err := s.d.Store.GetScanReport(db, id)
	if err != nil {
		return
	}
	a, err := s.d.Store.GetArtifact(db, r.ArtifactID)
	if err != nil {
		s.finish(db, r, nil, fmt.Errorf("load artifact: %w", err))
		return
	}
	if store.IsDockerNonImage(a) {
		// A report queued before such manifests were refused: drop it
		// rather than record a "scan error" for something not scannable.
		if err := s.d.Store.DeleteScanReport(db, r.ID); err != nil {
			s.log.Error("drop scan report of a non-image manifest", "report", r.ID, "err", err)
		}
		return
	}
	sc := s.scannerFor(a)
	if sc == nil {
		s.finish(db, r, nil, fmt.Errorf("no scanner supports format %q", a.Format))
		return
	}
	r.Scanner = sc.Name()
	timeout := s.ScanTimeout
	if timeout <= 0 {
		timeout = 15 * time.Minute
	}
	sctx, cancel := context.WithTimeout(ctx, timeout)
	start := time.Now()
	var vulns []store.Vulnerability
	var pkgs store.ImageInventory
	inv, hasInventory := sc.(InventoryScanner)
	if hasInventory {
		vulns, pkgs, err = inv.ScanInventory(sctx, a)
	} else {
		vulns, err = sc.Scan(sctx, a)
	}
	cancel()
	if err != nil && ctx.Err() != nil {
		// Shutting down: leave the report pending so it is retried on restart.
		r.Status, r.StartedAt = store.ScanPending, nil
		_ = s.d.Store.UpdateScanReport(db, r)
		return
	}
	if err == nil && hasInventory {
		// Stored before the report turns "success", so a reader that sees
		// the finished scan also sees its inventory.
		if ierr := s.d.Store.ReplaceImageInventory(db, a.ID, pkgs); ierr != nil {
			s.log.Error("store image package inventory", "artifact", a.ID, "err", ierr)
		}
	}
	s.finish(db, r, vulns, err)
	s.log.Info("scan finished", "artifact", a.ID, "name", a.Name, "version", a.Version, "scanner", r.Scanner,
		"status", r.Status, "vulnerabilities", len(vulns), "dur", time.Since(start).Round(time.Millisecond).String(), "err", r.Error)
}

func (s *Service) finish(ctx context.Context, r *store.ScanReport, vulns []store.Vulnerability, scanErr error) {
	t := time.Now().UTC()
	r.FinishedAt = &t
	if r.StartedAt == nil {
		r.StartedAt = &t
	}
	if scanErr == nil {
		for i := range vulns {
			vulns[i].Severity = NormalizeSeverity(vulns[i].Severity)
		}
		r.MaxScore = FillScores(vulns)
		if err := s.d.Store.ReplaceVulnerabilities(ctx, r.ID, vulns); err != nil {
			scanErr = fmt.Errorf("store vulnerabilities: %w", err)
		}
	}
	if scanErr != nil {
		r.Status, r.Error, r.Summary, r.MaxScore = store.ScanError, scanErr.Error(), map[string]int{}, nil
	} else {
		r.Status, r.Error, r.Summary = store.ScanSuccess, "", Summarize(vulns)
	}
	if err := s.d.Store.UpdateScanReport(ctx, r); err != nil {
		s.log.Error("update scan report", "report", r.ID, "err", err)
	} else if r.Status == store.ScanSuccess && s.Notify != nil {
		s.Notify.ScanFinished(r.ID)
	}
	if s.KeepReports > 0 {
		_ = s.d.Store.PruneScanReports(ctx, r.ArtifactID, s.KeepReports)
	}
}

// Summarize counts findings per severity (all levels present, zero if none).
func Summarize(vulns []store.Vulnerability) map[string]int {
	m := map[string]int{}
	for _, sev := range Severities {
		m[sev] = 0
	}
	for _, v := range vulns {
		m[NormalizeSeverity(v.Severity)]++
	}
	return m
}

// CountAtLeast returns how many findings in summary are >= threshold.
func CountAtLeast(summary map[string]int, threshold string) int {
	minRank := SeverityRank(threshold)
	n := 0
	for sev, c := range summary {
		if SeverityRank(sev) >= minRank && NormalizeSeverity(sev) == sev {
			n += c
		}
	}
	return n
}

// CheckPull implements app.PullPolicy: when the project prevents vulnerable
// artifacts, pulls are blocked if the latest successful report has findings
// at or above the project severity threshold. Unscanned artifacts are
// allowed (as in Harbor).
func (s *Service) CheckPull(ctx context.Context, p *store.Project, artifactID int64) error {
	if p == nil || !p.PreventVulnerable {
		return nil
	}
	r, err := s.d.Store.LatestScanReportWithStatus(ctx, artifactID, store.ScanSuccess)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		// fail closed: the policy could not be evaluated
		return fmt.Errorf("%w: cannot evaluate scan results: %v", app.ErrBlockedByPolicy, err)
	}
	threshold := NormalizeSeverity(p.SeverityThreshold)
	if threshold == SevUnknown {
		threshold = SevHigh
	}
	if n := CountAtLeast(r.Summary, threshold); n > 0 {
		if s.Notify != nil {
			s.Notify.PullBlocked(p.ID, artifactID, fmt.Sprintf("%d уязвимостей уровня %s и выше", n, threshold), auth.FromContext(ctx).Name)
		}
		return fmt.Errorf("%w: %d vulnerabilities >= %s", app.ErrBlockedByPolicy, n, threshold)
	}
	return nil
}
