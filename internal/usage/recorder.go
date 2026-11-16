// Package usage records package consumption: every package file download
// (PyPI file, Composer dist, Go .zip/.mod) becomes a package_usage row
// (artifact, consumer project, principal, first/last seen, count).
//
// Recording must not slow down downloads: RecordDownload only does a
// non-blocking send to a bounded channel; a single writer goroutine
// aggregates the events and writes them in batches. When the channel is
// full the event is dropped and counted (Dropped).
package usage

import (
	"context"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"anchorage/internal/auth"
	"anchorage/internal/store"
)

// DefaultBuffer is the default channel capacity.
const DefaultBuffer = 4096

// maxBatch bounds the events written in one transaction.
const maxBatch = 512

// Recorder implements app.UsageRecorder.
type Recorder struct {
	st  *store.Store
	log *slog.Logger

	ch      chan store.UsageEvent
	mu      sync.RWMutex // guards closed vs. sends on ch
	closed  bool
	start   sync.Once
	done    chan struct{}
	dropped atomic.Int64
	written atomic.Int64
	pending atomic.Int64 // queued, not yet processed

	now func() time.Time
}

// New returns a recorder with a channel of buffer events (DefaultBuffer if
// <= 0). The writer goroutine starts with the first event; Close stops it.
func New(st *store.Store, log *slog.Logger, buffer int) *Recorder {
	if buffer <= 0 {
		buffer = DefaultBuffer
	}
	if log == nil {
		log = slog.Default()
	}
	return &Recorder{st: st, log: log.With("component", "usage"), ch: make(chan store.UsageEvent, buffer),
		done: make(chan struct{}), now: time.Now}
}

// Attribute maps a principal to (consumer project, principal kind,
// principal name): a project robot consumes on behalf of its project;
// users, system robots and anonymous callers have no consumer project. The
// kind keeps an anonymous download apart from a user named "anonymous".
func Attribute(p *auth.Principal) (consumerProjectID int64, kind, principal string) {
	if p == nil || p.Kind == auth.KindAnonymous {
		return 0, store.PrincipalAnonymous, auth.Anonymous.Name
	}
	if p.Kind == auth.KindRobot {
		if p.Robot != nil && p.Robot.ProjectID != nil {
			return *p.Robot.ProjectID, store.PrincipalRobot, p.Name
		}
		return 0, store.PrincipalRobot, p.Name
	}
	return 0, store.PrincipalUser, p.Name
}

// RecordDownload queues a download of artifactID by p. It never blocks.
func (r *Recorder) RecordDownload(artifactID int64, p *auth.Principal) {
	consumer, kind, name := Attribute(p)
	ev := store.UsageEvent{ArtifactID: artifactID, ConsumerProjectID: consumer, PrincipalKind: kind, Principal: name, At: r.now()}
	r.start.Do(func() { go r.run() })
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.closed {
		r.dropped.Add(1)
		return
	}
	r.pending.Add(1)
	select {
	case r.ch <- ev:
	default:
		r.pending.Add(-1)
		if n := r.dropped.Add(1); n == 1 || n%1000 == 0 {
			r.log.Warn("usage queue full, dropping download events", "dropped_total", n)
		}
	}
}

// Dropped returns the number of events dropped (queue full or closed).
func (r *Recorder) Dropped() int64 { return r.dropped.Load() }

// Written returns the number of events handed to the database.
func (r *Recorder) Written() int64 { return r.written.Load() }

func (r *Recorder) run() {
	defer close(r.done)
	batch := make([]store.UsageEvent, 0, maxBatch)
	for ev := range r.ch {
		batch = append(batch[:0], ev)
	drain:
		for len(batch) < maxBatch {
			select {
			case e, ok := <-r.ch:
				if !ok {
					break drain
				}
				batch = append(batch, e)
			default:
				break drain
			}
		}
		r.write(batch)
	}
}

func (r *Recorder) write(batch []store.UsageEvent) {
	defer r.pending.Add(-int64(len(batch)))
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := r.st.RecordUsage(ctx, batch); err != nil {
		r.log.Warn("record package usage", "events", len(batch), "err", err)
		return
	}
	r.written.Add(int64(len(batch)))
}

// Close stops accepting events and waits (bounded by ctx) until the queued
// ones are written. Call it after the HTTP server has drained and before
// the database is closed.
func (r *Recorder) Close(ctx context.Context) error {
	r.start.Do(func() { go r.run() })
	r.mu.Lock()
	if !r.closed {
		r.closed = true
		close(r.ch)
	}
	r.mu.Unlock()
	select {
	case <-r.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Flush waits until every event queued so far has been processed (tests,
// or callers that want the numbers to be current).
func (r *Recorder) Flush(ctx context.Context) error {
	for r.pending.Load() > 0 {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Millisecond):
		}
	}
	return nil
}
