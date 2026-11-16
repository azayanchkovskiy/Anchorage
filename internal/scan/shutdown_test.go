package scan

import (
	"context"
	"testing"
	"time"

	"anchorage/internal/store"
)

// blockingScanner blocks until its context is cancelled.
type blockingScanner struct{ started chan struct{} }

func (blockingScanner) Name() string                  { return "blocking" }
func (blockingScanner) Supports(*store.Artifact) bool { return true }
func (b blockingScanner) Scan(ctx context.Context, _ *store.Artifact) ([]store.Vulnerability, error) {
	close(b.started)
	<-ctx.Done()
	return nil, ctx.Err()
}

// Start must return only after the workers (including one in the middle of
// a scan) and the sweeper have exited; the interrupted scan stays pending.
func TestStartReturnsAfterWorkersExit(t *testing.T) {
	e := newEnv(t)
	bs := blockingScanner{started: make(chan struct{})}
	e.svc.Scanners = []Scanner{bs}
	a := e.artifact(store.FormatPyPI, "x", "1.0", `{}`)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.svc.Start(ctx); close(done) }()
	e.svc.Enqueue(a.ID)
	select {
	case <-bs.started:
	case <-time.After(10 * time.Second):
		t.Fatal("scan did not start")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Start did not return after cancel")
	}
	// Workers are gone: the store is no longer touched after Start returned,
	// and the interrupted report was put back to pending for the next start.
	r, err := e.d.Store.LatestScanReport(e.ctx, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if r.Status != store.ScanPending {
		t.Fatalf("interrupted report status %q, want pending", r.Status)
	}
}
