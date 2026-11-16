package storage

import (
	"bytes"
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func newFS(t *testing.T) *FS {
	t.Helper()
	d, err := NewFS(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func put(t *testing.T, d Driver, key, val string) {
	t.Helper()
	if err := d.Put(context.Background(), key, strings.NewReader(val), int64(len(val))); err != nil {
		t.Fatalf("Put %s: %v", key, err)
	}
}

func TestSwitchableConformance(t *testing.T) {
	testDriver(t, NewSwitchable(newFS(t)))
}

func TestSwitchableDualModeConformance(t *testing.T) {
	s := NewSwitchable(newFS(t))
	if err := s.BeginMigration(context.Background(), newFS(t)); err != nil {
		t.Fatal(err)
	}
	testDriver(t, s)
}

func TestSwitchableMigrationSemantics(t *testing.T) {
	ctx := context.Background()
	src, dst := newFS(t), newFS(t)
	put(t, src, "old/only", "from-source")
	put(t, src, "both", "source-version")
	put(t, dst, "both", "target-version")

	s := NewSwitchable(src)
	if s.Name() != "filesystem" {
		t.Fatalf("Name = %q", s.Name())
	}
	if err := s.BeginMigration(ctx, dst); err != nil {
		t.Fatal(err)
	}
	if err := s.BeginMigration(ctx, dst); err == nil {
		t.Fatal("second BeginMigration must fail")
	}
	if err := s.Replace(src); err == nil {
		t.Fatal("Replace during migration must fail")
	}

	// Reads: target first, then fallback.
	mustRead(t, s, "both", []byte("target-version"))
	mustRead(t, s, "old/only", []byte("from-source"))
	if info, err := s.Stat(ctx, "old/only"); err != nil || info.Size != int64(len("from-source")) {
		t.Fatalf("Stat fallback: %+v %v", info, err)
	}

	// Writes go to both (also with unknown size).
	data := bytes.Repeat([]byte("x"), 1<<20+17)
	if err := s.Put(ctx, "new/key", io.MultiReader(bytes.NewReader(data)), -1); err != nil {
		t.Fatal(err)
	}
	mustRead(t, src, "new/key", data)
	mustRead(t, dst, "new/key", data)

	// List is the union.
	keys, err := s.List(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(keys)
	if want := []string{"both", "new/key", "old/only"}; !slices.Equal(keys, want) {
		t.Fatalf("List = %v, want %v", keys, want)
	}

	// Deletes hit both.
	if err := s.Delete(ctx, "both"); err != nil {
		t.Fatal(err)
	}
	for _, d := range []Driver{src, dst} {
		if _, err := d.Stat(ctx, "both"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("%v: both still present: %v", d, err)
		}
	}

	// Commit flips to the target; the old backend is left intact.
	if err := s.Commit(); err != nil {
		t.Fatal(err)
	}
	if p, tg := s.Current(); p != Driver(dst) || tg != nil {
		t.Fatal("Commit did not switch to the target")
	}
	if _, err := s.Get(ctx, "old/only"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("after commit, reads must not fall back: %v", err)
	}
	put(t, s, "after", "x")
	if _, err := src.Stat(ctx, "after"); !errors.Is(err, ErrNotFound) {
		t.Fatal("after commit, writes must go to the new backend only")
	}
	mustRead(t, src, "old/only", []byte("from-source"))
	if err := s.Commit(); err == nil {
		t.Fatal("Commit without migration must fail")
	}
}

func TestSwitchableAbort(t *testing.T) {
	ctx := context.Background()
	src, dst := newFS(t), newFS(t)
	s := NewSwitchable(src)
	if err := s.BeginMigration(ctx, dst); err != nil {
		t.Fatal(err)
	}
	put(t, s, "k", "v")
	s.Abort()
	if p, tg := s.Current(); p != Driver(src) || tg != nil {
		t.Fatal("Abort must keep the current backend")
	}
	mustRead(t, src, "k", []byte("v"))
	put(t, s, "k2", "v")
	if _, err := dst.Stat(ctx, "k2"); !errors.Is(err, ErrNotFound) {
		t.Fatal("after abort, writes must not reach the target")
	}
}

// failDriver fails every Put after reading a few bytes.
type failDriver struct{ Driver }

var errBoom = errors.New("boom")

func (f failDriver) Put(ctx context.Context, key string, r io.Reader, size int64) error {
	buf := make([]byte, 3)
	_, _ = io.ReadFull(r, buf)
	return errBoom
}

func TestSwitchableDualPutFailure(t *testing.T) {
	ctx := context.Background()
	data := strings.Repeat("payload", 100000)
	for name, tc := range map[string]struct{ primary, target Driver }{
		"target fails":  {newFS(t), failDriver{newFS(t)}},
		"primary fails": {failDriver{newFS(t)}, newFS(t)},
	} {
		t.Run(name, func(t *testing.T) {
			s := NewSwitchable(tc.primary)
			if err := s.BeginMigration(ctx, tc.target); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- s.Put(ctx, "k", strings.NewReader(data), -1) }()
			select {
			case err := <-done:
				if !errors.Is(err, errBoom) {
					t.Fatalf("Put: %v, want boom", err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("dual Put deadlocked")
			}
			for _, d := range []Driver{tc.primary, tc.target} {
				if _, err := d.Stat(ctx, "k"); !errors.Is(err, ErrNotFound) {
					t.Fatalf("partial object left behind: %v", err)
				}
			}
		})
	}
}

// slowDriver blocks Put until release is closed.
type slowDriver struct {
	Driver
	started chan struct{}
	release chan struct{}
}

func (s *slowDriver) Put(ctx context.Context, key string, r io.Reader, size int64) error {
	close(s.started)
	<-s.release
	return s.Driver.Put(ctx, key, r, size)
}

// BeginMigration waits for writes that started in single mode.
func TestSwitchableBeginWaitsForWrites(t *testing.T) {
	ctx := context.Background()
	slow := &slowDriver{Driver: newFS(t), started: make(chan struct{}), release: make(chan struct{})}
	s := NewSwitchable(slow)
	go func() { _ = s.Put(ctx, "k", strings.NewReader("v"), 1) }()
	<-slow.started
	began := make(chan error, 1)
	go func() { began <- s.BeginMigration(ctx, newFS(t)) }()
	select {
	case <-began:
		t.Fatal("BeginMigration returned while a write was in flight")
	case <-time.After(100 * time.Millisecond):
	}
	close(slow.release)
	if err := <-began; err != nil {
		t.Fatal(err)
	}
	if _, err := slow.Stat(ctx, "k"); err != nil {
		t.Fatalf("in-flight write lost: %v", err)
	}
	// A cancelled wait reports the context error.
	s2 := NewSwitchable(&slowDriver{Driver: newFS(t), started: make(chan struct{}), release: make(chan struct{})})
	go func() { _ = s2.Put(ctx, "k", strings.NewReader("v"), 1) }()
	time.Sleep(20 * time.Millisecond)
	cctx, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	if err := s2.BeginMigration(cctx, newFS(t)); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("BeginMigration: %v", err)
	}
}

func TestKeyLocks(t *testing.T) {
	var k keyLocks
	var mu sync.Mutex
	inside := 0
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			unlock := k.lock("same")
			mu.Lock()
			inside++
			if inside != 1 {
				t.Error("two holders of the same key lock")
			}
			mu.Unlock()
			time.Sleep(time.Millisecond)
			mu.Lock()
			inside--
			mu.Unlock()
			unlock()
		}()
	}
	wg.Wait()
	if len(k.m) != 0 {
		t.Fatalf("key locks leaked: %d", len(k.m))
	}
}
