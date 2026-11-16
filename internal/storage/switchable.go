package storage

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
)

// Switchable is the Driver the server uses: it forwards to the active
// backend and can be re-pointed at runtime.
//
// While a migration to another backend runs (BeginMigration .. Commit or
// Abort) it works in dual mode:
//   - Get/Stat read the target first and fall back to the current backend;
//   - Put writes to both (streamed once, through a pipe) and fails if
//     either write fails;
//   - Delete removes the key from both;
//   - List returns the union of both.
//
// Writes in dual mode and the migration copier (LockKey) serialize on a
// per-key lock, so a copy can never resurrect a key deleted or overwrite a
// key written concurrently.
type Switchable struct {
	gate  sync.RWMutex // held exclusively only while swapping the state
	cur   atomic.Pointer[swState]
	locks keyLocks
}

type swState struct {
	primary Driver
	target  Driver // nil unless migrating
	writes  sync.WaitGroup
}

// NewSwitchable wraps d.
func NewSwitchable(d Driver) *Switchable {
	s := &Switchable{}
	s.cur.Store(&swState{primary: d})
	return s
}

// Current returns the active backend and, during a migration, its target.
func (s *Switchable) Current() (primary, target Driver) {
	st := s.cur.Load()
	return st.primary, st.target
}

// swap installs ns and returns the previous state. Writes started before the
// swap are counted on the previous state's WaitGroup.
func (s *Switchable) swap(ns *swState) *swState {
	s.gate.Lock()
	old := s.cur.Swap(ns)
	s.gate.Unlock()
	return old
}

// enterWrite registers a write on the current state.
func (s *Switchable) enterWrite() *swState {
	s.gate.RLock()
	st := s.cur.Load()
	st.writes.Add(1)
	s.gate.RUnlock()
	return st
}

// Replace points the switchable at d (same data, e.g. new credentials).
// It refuses while a migration runs.
func (s *Switchable) Replace(d Driver) error {
	s.gate.Lock()
	defer s.gate.Unlock()
	if s.cur.Load().target != nil {
		return errors.New("storage: migration in progress")
	}
	s.cur.Store(&swState{primary: d})
	return nil
}

// BeginMigration enters dual mode with target and waits until every write
// that started in single mode has finished (so a listing taken afterwards
// sees all of them). On ctx cancellation dual mode stays on; call Abort.
func (s *Switchable) BeginMigration(ctx context.Context, target Driver) error {
	if target == nil {
		return errors.New("storage: nil migration target")
	}
	s.gate.Lock()
	cur := s.cur.Load()
	if cur.target != nil {
		s.gate.Unlock()
		return errors.New("storage: migration already in progress")
	}
	s.cur.Store(&swState{primary: cur.primary, target: target})
	s.gate.Unlock()
	return waitWrites(ctx, cur)
}

func waitWrites(ctx context.Context, st *swState) error {
	done := make(chan struct{})
	go func() { st.writes.Wait(); close(done) }()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Commit makes the migration target the active backend. Writes already in
// flight finish on both backends.
func (s *Switchable) Commit() error {
	s.gate.Lock()
	defer s.gate.Unlock()
	cur := s.cur.Load()
	if cur.target == nil {
		return errors.New("storage: no migration in progress")
	}
	s.cur.Store(&swState{primary: cur.target})
	return nil
}

// Abort leaves dual mode and keeps the current backend.
func (s *Switchable) Abort() {
	s.gate.Lock()
	defer s.gate.Unlock()
	cur := s.cur.Load()
	if cur.target != nil {
		s.cur.Store(&swState{primary: cur.primary})
	}
}

// LockKey takes the per-key lock used by dual-mode writes; the migration
// copier holds it while copying the key.
func (s *Switchable) LockKey(key string) (unlock func()) { return s.locks.lock(key) }

func (s *Switchable) Name() string { return s.cur.Load().primary.Name() }

func (s *Switchable) Put(ctx context.Context, key string, r io.Reader, size int64) error {
	st := s.enterWrite()
	defer st.writes.Done()
	if st.target == nil {
		return st.primary.Put(ctx, key, r, size)
	}
	defer s.locks.lock(key)()
	return dualPut(ctx, st.target, st.primary, key, r, size)
}

// dualPut streams r into a and b at once. The write to b reads from a pipe
// fed by a's reader; a failure on either side aborts the other.
func dualPut(ctx context.Context, a, b Driver, key string, r io.Reader, size int64) error {
	pr, pw := io.Pipe()
	errB := make(chan error, 1)
	go func() {
		err := b.Put(ctx, key, pr, size)
		if err != nil {
			pr.CloseWithError(err)
		} else {
			// b is done; let a finish even if it reads past what b needed.
			_, _ = io.Copy(io.Discard, pr)
		}
		errB <- err
	}()
	errA := a.Put(ctx, key, io.TeeReader(r, pw), size)
	if errA != nil {
		pw.CloseWithError(errA)
	} else {
		pw.Close()
	}
	eb := <-errB
	if errA != nil {
		return errA
	}
	if eb != nil {
		return fmt.Errorf("storage: write to current backend: %w", eb)
	}
	return nil
}

func (s *Switchable) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	st := s.cur.Load()
	if st.target != nil {
		rc, err := st.target.Get(ctx, key)
		if !errors.Is(err, ErrNotFound) {
			return rc, err
		}
	}
	return st.primary.Get(ctx, key)
}

func (s *Switchable) Stat(ctx context.Context, key string) (Info, error) {
	st := s.cur.Load()
	if st.target != nil {
		info, err := st.target.Stat(ctx, key)
		if !errors.Is(err, ErrNotFound) {
			return info, err
		}
	}
	return st.primary.Stat(ctx, key)
}

func (s *Switchable) Delete(ctx context.Context, key string) error {
	st := s.enterWrite()
	defer st.writes.Done()
	if st.target == nil {
		return st.primary.Delete(ctx, key)
	}
	defer s.locks.lock(key)()
	return errors.Join(st.target.Delete(ctx, key), st.primary.Delete(ctx, key))
}

func (s *Switchable) List(ctx context.Context, prefix string) ([]string, error) {
	st := s.cur.Load()
	keys, err := st.primary.List(ctx, prefix)
	if err != nil || st.target == nil {
		return keys, err
	}
	more, err := st.target.List(ctx, prefix)
	if err != nil {
		return nil, err
	}
	seen := make(map[string]struct{}, len(keys))
	for _, k := range keys {
		seen[k] = struct{}{}
	}
	for _, k := range more {
		if _, ok := seen[k]; !ok {
			keys = append(keys, k)
		}
	}
	return keys, nil
}

// keyLocks is a set of per-key mutexes, created on demand.
type keyLocks struct {
	mu sync.Mutex
	m  map[string]*keyLock
}

type keyLock struct {
	mu   sync.Mutex
	refs int
}

func (k *keyLocks) lock(key string) func() {
	k.mu.Lock()
	if k.m == nil {
		k.m = map[string]*keyLock{}
	}
	l := k.m[key]
	if l == nil {
		l = &keyLock{}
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
