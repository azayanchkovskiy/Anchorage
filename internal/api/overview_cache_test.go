package api

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"anchorage/internal/store"
)

func TestOverviewCacheVisibilityAndWrites(t *testing.T) {
	e, arts := ecoFixture(t)
	ctx := t.Context()
	s := e.d.Store
	check := func(c cred, want int64) {
		t.Helper()
		var list []ecosystemView
		if code := e.do(c, "GET", "/api/v1/ecosystems", nil, &list); code != 200 || len(list) == 0 || list[0].Versions != want {
			t.Fatalf("want %d versions, got %d %+v", want, code, list)
		}
	}
	check(alice, 5)
	a := arts["privpkg:acme/secret@1.0.0"]
	if _, err := s.DB.ExecContext(ctx, "DELETE FROM artifacts WHERE id=?", a.ID); err != nil {
		t.Fatal(err)
	}
	check(alice, 5)
	check(bob, 3)
	check(anon, 0)
	b := e.addArtifact("privpkg", store.FormatComposer, "acme/new", "2.0.0", false)
	check(alice, 5)
	e.addArtifact("privpkg", store.FormatComposer, "acme/new", "2.1.0", false)
	check(alice, 6)
	if err := s.DeleteArtifact(ctx, b.ID); err != nil {
		t.Fatal(err)
	}
	check(alice, 5)
	next := *b
	next.ID = 0
	next.Version = "3.0.0"
	if err := s.PublishArtifact(ctx, &next, []*store.ArtifactFile{{Filename: "new.zip", BlobKey: "test"}}); err != nil {
		t.Fatal(err)
	}
	check(alice, 6)
	if err := s.RemoveMember(ctx, a.ProjectID, e.userID(alice.user)); err != nil {
		t.Fatal(err)
	}
	check(alice, 3)
}

func TestOverviewCacheBounds(t *testing.T) {
	var c overviewCache
	k := scopeKey([]int64{9, 3}, 0)
	if k != scopeKey([]int64{3, 9}, 0) || k == scopeKey([]int64{3, 8}, 0) {
		t.Fatal("invalid visibility key")
	}
	calls := 0
	load := func() ([]versionSummary, error) { calls++; return []versionSummary{{versions: int64(calls)}}, nil }
	check := func(key overviewKey, want int) {
		t.Helper()
		v, err := c.get(t.Context(), key, load)
		if err != nil || v[0].versions != int64(want) {
			t.Fatalf("got %v %v", v, err)
		}
	}
	check(k, 1)
	check(k, 1)
	c.entries[k].expires = time.Now()
	check(k, 2)
	for i := 1; i <= overviewScopes; i++ {
		check(scopeKey([]int64{int64(i)}, 1), i+2)
	}
	if len(c.entries) != overviewScopes || c.entries[k] != nil {
		t.Fatal("eviction")
	}
	_, err := c.get(t.Context(), k, func() ([]versionSummary, error) { return nil, store.ErrConflict })
	if err != store.ErrConflict || c.entries[k] != nil {
		t.Fatal("cached error")
	}
	_, err = c.get(t.Context(), k, func() ([]versionSummary, error) { return []versionSummary{{latest: make([]int64, overviewIDs+1)}}, nil })
	if err != nil || c.entries[k] != nil {
		t.Fatal("oversize entry")
	}
}

func TestOverviewCacheConcurrent(t *testing.T) {
	var c overviewCache
	var calls atomic.Int32
	started, release := make(chan struct{}), make(chan struct{})
	load := func() ([]versionSummary, error) {
		if calls.Add(1) == 1 {
			close(started)
		}
		<-release
		return []versionSummary{{versions: 7}}, nil
	}
	done := make(chan error, 10)
	for range 10 {
		go func() {
			v, err := c.get(t.Context(), overviewKey{}, load)
			if err == nil && v[0].versions != 7 {
				err = store.ErrConflict
			}
			done <- err
		}()
	}
	<-started
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := c.get(ctx, overviewKey{}, load)
	v, otherErr := c.get(t.Context(), overviewKey{revision: 1}, func() ([]versionSummary, error) { return []versionSummary{{versions: 8}}, nil })
	close(release)
	if err != context.Canceled || otherErr != nil || v[0].versions != 8 {
		t.Fatal("cancellation or revision isolation")
	}
	for range 10 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	if calls.Load() != 1 {
		t.Fatal(calls.Load())
	}
}

type overviewWaitContext struct {
	context.Context
	waiting chan struct{}
}

func (c overviewWaitContext) Done() <-chan struct{} {
	select {
	case <-c.waiting:
	default:
		close(c.waiting)
	}
	return c.Context.Done()
}

func TestOverviewCacheFailedLeader(t *testing.T) {
	for _, failure := range []error{store.ErrConflict, context.Canceled} {
		var c overviewCache
		ctx := overviewWaitContext{t.Context(), make(chan struct{})}
		started := make(chan struct{})
		done := make(chan error, 1)
		go func() {
			_, err := c.get(t.Context(), overviewKey{}, func() ([]versionSummary, error) {
				close(started)
				<-ctx.waiting
				return nil, failure
			})
			done <- err
		}()
		<-started
		load := func() ([]versionSummary, error) { return []versionSummary{{versions: 1}}, nil }
		_, err := c.get(ctx, overviewKey{}, load)
		if <-done != failure || failure == store.ErrConflict && err != failure || failure == context.Canceled && err != nil {
			t.Fatalf("leader %v waiter %v", failure, err)
		}
		if _, err = c.get(t.Context(), overviewKey{}, load); err != nil {
			t.Fatal(err)
		}
	}
}

func TestOverviewCacheLiveFindings(t *testing.T) {
	e, arts := ecoFixture(t)
	check := func(want int64) {
		t.Helper()
		var list []ecosystemView
		if code := e.do(alice, "GET", "/api/v1/ecosystems", nil, &list); code != 200 || len(list) == 0 || list[0].Vulnerable != want {
			t.Fatalf("want %d vulnerable packages, got %d %+v", want, code, list)
		}
	}
	check(0)
	report := &store.ScanReport{ArtifactID: arts["privpkg:acme/secret@1.0.0"].ID, Scanner: "osv", Status: store.ScanSuccess, Summary: map[string]int{"HIGH": 1}}
	if err := e.d.Store.CreateScanReport(t.Context(), report); err != nil {
		t.Fatal(err)
	}
	check(1)
	if err := e.d.Store.DeleteScanReport(t.Context(), report.ID); err != nil {
		t.Fatal(err)
	}
	check(0)
}
