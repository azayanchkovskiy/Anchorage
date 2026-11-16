package store

import (
	"context"
	"fmt"
	"sync"
	"time"
)

// UploadStaleAfter is how long an unfinished docker upload counts towards the
// project quota (and the default age after which GC removes it).
const UploadStaleAfter = 24 * time.Hour

// QuotaUsage is the project usage that quotas are enforced against:
// package artifacts plus docker blobs, manifests and recent uploads.
// It does not include in-process reservations (see QuotaLedger.Usage).
func (s *Store) QuotaUsage(ctx context.Context, projectID int64) (int64, error) {
	return s.ProjectQuotaUsage(ctx, projectID, time.Now().Add(-UploadStaleAfter), "")
}

// QuotaError reports that an operation would exceed the project quota.
type QuotaError struct {
	Quota, Used, Requested int64
}

func (e *QuotaError) Error() string {
	return fmt.Sprintf("project quota exceeded: quota %d bytes, used %d, requested %d", e.Quota, e.Used, e.Requested)
}

// QuotaLedger tracks bytes that are being written but are not yet visible in
// the database (in-flight docker chunks, package files being stored), so
// that concurrent writers of one project cannot jointly exceed its quota.
//
// The check "persisted usage + reserved + n <= quota" and the reservation
// itself happen under a per-project lock (Lock), which is also the lock
// docker uses to serialize commits, mounts and manifest writes. Holders of
// a Reservation must Release it once the bytes are persisted (they are
// then counted by ProjectQuotaUsage) or discarded. Between persisting and
// releasing the bytes are counted twice, which errs on the safe side.
//
// The ledger is in-process: it protects a single Anchorage instance.
type QuotaLedger struct {
	s        *Store
	mu       sync.Mutex // guards locks and reserved
	locks    map[int64]*sync.Mutex
	reserved map[int64]int64
}

var ledgers sync.Map // *Store -> *QuotaLedger

// Quota returns the store's quota ledger (one per Store).
func (s *Store) Quota() *QuotaLedger {
	if l, ok := ledgers.Load(s); ok {
		return l.(*QuotaLedger)
	}
	l, _ := ledgers.LoadOrStore(s, &QuotaLedger{s: s, locks: map[int64]*sync.Mutex{}, reserved: map[int64]int64{}})
	return l.(*QuotaLedger)
}

// Lock acquires the project's quota lock and returns its unlock function.
// It is not reentrant: Reserve and Reservation.Grow take it themselves.
// Every project has its own lock (a handful of bytes per project ever
// locked), so projects never wait for each other.
func (l *QuotaLedger) Lock(projectID int64) func() {
	l.mu.Lock()
	m := l.locks[projectID]
	if m == nil {
		m = &sync.Mutex{}
		l.locks[projectID] = m
	}
	l.mu.Unlock()
	m.Lock()
	return m.Unlock
}

// Reserved returns the bytes currently reserved for the project.
func (l *QuotaLedger) Reserved(projectID int64) int64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.reserved[projectID]
}

func (l *QuotaLedger) add(projectID, n int64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if v := l.reserved[projectID] + n; v > 0 {
		l.reserved[projectID] = v
	} else {
		delete(l.reserved, projectID)
	}
}

// Usage returns persisted quota usage (ProjectQuotaUsage, not counting
// docker upload excludeUpload) plus all reservations of the project. For a
// consistent check-then-write the caller holds Lock(projectID).
func (l *QuotaLedger) Usage(ctx context.Context, projectID int64, excludeUpload string) (int64, error) {
	// Read reservations BEFORE the persisted usage: a concurrent writer
	// commits its rows and only then releases its reservation, so this order
	// can at worst count those bytes twice (briefly conservative), never zero
	// times. The reverse order let the bytes slip between the two reads.
	reserved := l.Reserved(projectID)
	u, err := l.s.ProjectQuotaUsage(ctx, projectID, time.Now().Add(-UploadStaleAfter), excludeUpload)
	if err != nil {
		return 0, err
	}
	return u + reserved, nil
}

// Reserve reserves n bytes for project p. It fails with *QuotaError when
// usage + reservations + n exceeds p.EffectiveQuota(). Projects without a quota
// get a no-op reservation.
func (l *QuotaLedger) Reserve(ctx context.Context, p *Project, n int64) (*Reservation, error) {
	r := &Reservation{l: l, p: p}
	if p.EffectiveQuota() <= 0 {
		r.l = nil
		return r, nil
	}
	if n > 0 {
		if _, err := r.Grow(ctx, n, n); err != nil {
			return nil, err
		}
	}
	return r, nil
}

// Reservation is a number of bytes reserved against a project quota.
type Reservation struct {
	l  *QuotaLedger // nil: project has no quota, nothing is tracked
	p  *Project
	mu sync.Mutex
	n  int64
}

// Size returns the bytes currently held.
func (r *Reservation) Size() int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.n
}

// Grow adds between lo and hi bytes to the reservation: as much of hi as
// the remaining quota allows, but at least lo (otherwise *QuotaError and
// nothing is reserved). It returns the number of bytes added.
func (r *Reservation) Grow(ctx context.Context, lo, hi int64) (int64, error) {
	if hi < lo {
		hi = lo
	}
	if r.l == nil {
		r.mu.Lock()
		r.n += hi
		r.mu.Unlock()
		return hi, nil
	}
	unlock := r.l.Lock(r.p.ID)
	defer unlock()
	used, err := r.l.Usage(ctx, r.p.ID, "")
	if err != nil {
		return 0, err
	}
	q := r.p.EffectiveQuota()
	avail := q - used
	if avail < lo {
		return 0, &QuotaError{Quota: q, Used: used, Requested: lo}
	}
	add := hi
	if avail < add {
		add = avail
	}
	r.mu.Lock()
	r.n += add
	r.mu.Unlock()
	r.l.add(r.p.ID, add)
	return add, nil
}

// Release returns all reserved bytes. It is idempotent and nil-safe.
func (r *Reservation) Release() {
	if r == nil {
		return
	}
	r.mu.Lock()
	n := r.n
	r.n = 0
	r.mu.Unlock()
	if r.l != nil && n != 0 {
		r.l.add(r.p.ID, -n)
	}
}
