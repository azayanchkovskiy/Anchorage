package scan

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"anchorage/internal/store"
)

// gateScanner waits for release (or ctx) and then returns err.
type gateScanner struct {
	release chan struct{}
	err     error
}

func (b *gateScanner) Name() string                  { return "blocking" }
func (b *gateScanner) Supports(*store.Artifact) bool { return true }
func (b *gateScanner) Scan(ctx context.Context, _ *store.Artifact) ([]store.Vulnerability, error) {
	select {
	case <-b.release:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return []store.Vulnerability{{VulnID: "X-1", Severity: SevHigh}}, b.err
}

func TestScanNow(t *testing.T) {
	e := newEnv(t)
	// Works without the workers running, and the result is visible to CheckPull.
	a := e.artifact(store.FormatPyPI, "jinja2", "2.4.1", `{"requires_dist":["markupsafe==0.23"]}`)
	if err := e.svc.ScanNow(e.ctx, a.ID); err != nil {
		t.Fatalf("ScanNow: %v", err)
	}
	r, err := e.d.Store.LatestScanReport(e.ctx, a.ID)
	if err != nil || r.Status != store.ScanSuccess || r.Summary[SevCritical] != 1 {
		t.Fatalf("report: %+v %v", r, err)
	}
	p := *e.proj
	p.PreventVulnerable, p.SeverityThreshold = true, SevHigh
	if err := e.svc.CheckPull(e.ctx, &p, a.ID); err == nil {
		t.Fatal("CheckPull allowed a vulnerable artifact after ScanNow")
	}

	// Scan errors are reported.
	bad := &gateScanner{release: make(chan struct{}), err: errors.New("osv down")}
	close(bad.release)
	e.svc.Scanners = []Scanner{bad}
	b := e.artifact(store.FormatPyPI, "x", "1", `{}`)
	if err := e.svc.ScanNow(e.ctx, b.ID); err == nil || !strings.Contains(err.Error(), "osv down") {
		t.Fatalf("failing scan: %v", err)
	}

	// Timeout: ScanNow gives up, the scan keeps running and completes.
	slow := &gateScanner{release: make(chan struct{})}
	e.svc.Scanners = []Scanner{slow}
	e.svc.SyncTimeout = 200 * time.Millisecond
	c := e.artifact(store.FormatPyPI, "y", "1", `{}`)
	start := time.Now()
	if err := e.svc.ScanNow(e.ctx, c.ID); err == nil || !strings.Contains(err.Error(), "did not finish") {
		t.Fatalf("slow scan: %v", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("ScanNow took %s", d)
	}
	close(slow.release)
	if r := e.waitReport(c.ID); r.Status != store.ScanSuccess || r.Summary[SevHigh] != 1 {
		t.Fatalf("background scan: %+v", r)
	}
	// A finished scan is reported immediately afterwards (new report). The
	// 200ms timeout above was only for the slow case: under a loaded -race run
	// a normal scan can take longer, so give it the regular budget again.
	e.svc.SyncTimeout = SyncScanTimeout
	if err := e.svc.ScanNow(e.ctx, c.ID); err != nil {
		t.Fatalf("rescan: %v", err)
	}

	e.d.Config.Scanner.Enabled = false
	if err := e.svc.ScanNow(e.ctx, c.ID); !errors.Is(err, ErrDisabled) {
		t.Fatalf("disabled: %v", err)
	}
}

// The Composer proxy finds ScanNow through this interface on app.Deps.Scans.
var _ interface {
	ScanNow(context.Context, int64) error
} = (*Service)(nil)

// R6-4: a request waiting on a synchronous scan stops waiting when the
// server shuts down, and ScanNow after the service stopped starts nothing.
func TestScanNowShutdown(t *testing.T) {
	e := newEnv(t)
	slow := &gateScanner{release: make(chan struct{})}
	defer close(slow.release)
	e.svc.Scanners = []Scanner{slow}
	shutdown, stopServer := context.WithCancel(context.Background())
	e.svc.ShutdownCtx = shutdown
	runCtx, stopService := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.svc.Start(runCtx); close(done) }()
	// Wait until Start has registered its context: a detached scan started
	// before that runs on context.Background(), is never cancelled by
	// stopService and makes Start's syncWG.Wait (and <-done) hang.
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		e.svc.mu.Lock()
		started := e.svc.runCtx != nil
		e.svc.mu.Unlock()
		if started {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("scan service did not start")
		}
	}

	a := e.artifact(store.FormatPyPI, "z", "1", `{}`)
	errc := make(chan error, 1)
	go func() { errc <- e.svc.ScanNow(e.ctx, a.ID) }()
	time.Sleep(200 * time.Millisecond)
	stopServer()
	select {
	case err := <-errc:
		if !errors.Is(err, ErrShuttingDown) {
			t.Fatalf("ScanNow during shutdown: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ScanNow kept waiting after shutdown started")
	}
	if err := e.svc.ScanNow(e.ctx, a.ID); !errors.Is(err, ErrShuttingDown) {
		t.Fatalf("ScanNow after shutdown: %v", err)
	}

	// After the service stopped no detached scan is started (no
	// syncWG.Add after Wait).
	e.svc.ShutdownCtx = nil
	stopService()
	<-done
	b := e.artifact(store.FormatPyPI, "w", "1", `{}`)
	if err := e.svc.ScanNow(e.ctx, b.ID); !errors.Is(err, ErrShuttingDown) {
		t.Fatalf("ScanNow after the service stopped: %v", err)
	}

	// A cancelled request is reported as such, not as a timeout.
	e2 := newEnv(t)
	slow2 := &gateScanner{release: make(chan struct{})}
	defer close(slow2.release)
	e2.svc.Scanners = []Scanner{slow2}
	c := e2.artifact(store.FormatPyPI, "v", "1", `{}`)
	rctx, cancel := context.WithTimeout(e2.ctx, 200*time.Millisecond)
	defer cancel()
	if err := e2.svc.ScanNow(rctx, c.ID); err == nil || strings.Contains(err.Error(), "did not finish") {
		t.Fatalf("cancelled request: %v", err)
	}
}
