package stats

import (
	"context"
	"sync"
	"testing"
	"time"

	"anchorage/internal/store"
	"anchorage/internal/store/storetest"
)

func openStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := storetest.Open(t)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

// totals sums stats_hourly by metric (request metrics folded over the
// families) for all hours.
func totals(t *testing.T, st *store.Store, last time.Time) map[string]int64 {
	t.Helper()
	days, err := st.StatsByDay(context.Background(), last, 60, nil)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]int64{}
	for _, d := range days {
		out[d.Metric] += d.Value
	}
	return out
}

func TestFamily(t *testing.T) {
	for path, want := range map[string]int{
		"/v2":                                    famDocker,
		"/v2/":                                   famDocker,
		"/v2/proj/app/manifests/latest":          famDocker,
		"/v2x":                                   famUI,
		"/repository/pypi/libs/simple/":          famPyPI,
		"/repository/composer/php/packages.json": famComposer,
		"/repository/go/mods/example.com/@v/list": famGo,
		"/repository/npm/js/left-pad":             famNpm,
		"/repository/other/x":                     famUI,
		"/api/v1/projects":                        famAPI,
		"/api":                                    famAPI,
		"/":                                       famUI,
		"/ui/static/app.js":                       famUI,
		"/healthz":                                -1,
	} {
		if got := Family(path); got != want {
			t.Errorf("Family(%q) = %d, want %d", path, got, want)
		}
	}
}

func TestRequestOutcomes(t *testing.T) {
	c := New(nil, nil)
	for _, s := range []int{200, 201, 304, 401, 403, 404, 412, 500, 503} {
		c.Request("/v2/p/r/blobs/x", s)
	}
	c.Request("/healthz", 500) // not counted
	c.Request("/api/v1/me", 200)
	got := c.Snapshot()
	if got[Requests] != 10 || got[Errors] != 2 || got[Rejected] != 3 {
		t.Fatalf("snapshot = %v", got)
	}
	if c.req[famDocker][outRequests].Load() != 9 || c.req[famAPI][outRequests].Load() != 1 {
		t.Fatal("families not separated")
	}
	var nilc *Collector // a nil collector ignores everything
	nilc.Add(1, Downloads, 1)
	nilc.Request("/v2/", 500)
	if err := nilc.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := nilc.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// Concurrent events and flushes lose nothing.
func TestConcurrentAddAndFlush(t *testing.T) {
	st := openStore(t)
	c := New(st, nil)
	ctx := context.Background()
	const workers, per = 16, 500
	var wg sync.WaitGroup
	stop := make(chan struct{})
	flushed := make(chan struct{})
	go func() {
		defer close(flushed)
		for {
			select {
			case <-stop:
				return
			default:
				if err := c.Flush(ctx); err != nil {
					t.Error(err)
					return
				}
			}
		}
	}()
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < per; i++ {
				c.Add(int64(w%4+1), Downloads, 1)
				c.Add(int64(w%4+1), DownloadBytes, 10)
				c.Request("/v2/p/r/manifests/x", 200+300*(i%2)) // half 500
			}
		}(w)
	}
	wg.Wait()
	close(stop)
	<-flushed
	if err := c.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	got := totals(t, st, time.Now())
	n := int64(workers * per)
	if got[Downloads] != n || got[DownloadBytes] != 10*n || got["requests.docker"] != n || got["errors.docker"] != n/2 {
		t.Fatalf("totals = %v", got)
	}
	if s := c.Snapshot(); len(s) != 0 {
		t.Fatalf("left after flush: %v", s)
	}
}

// Two instances on one database add up; each flush is attributed to the
// hour its period started in.
func TestTwoInstancesAdditive(t *testing.T) {
	st := openStore(t)
	ctx := context.Background()
	h := time.Date(2026, 10, 24, 10, 0, 0, 0, time.UTC)
	clock := h.Add(59*time.Minute + 50*time.Second)
	now := func() time.Time { return clock }
	a, b := New(st, nil), New(st, nil)
	a.Now, b.Now = now, now
	for _, c := range []*Collector{a, b} {
		if err := c.Flush(ctx); err != nil { // nothing yet; the period starts at 10:59:50
			t.Fatal(err)
		}
		c.Add(7, ImagesPushed, 1)
		c.Request("/repository/npm/x/y", 404)
	}
	clock = h.Add(time.Hour) // the flush at the hour boundary
	for _, c := range []*Collector{a, b} {
		if err := c.Flush(ctx); err != nil {
			t.Fatal(err)
		}
	}
	a.Add(7, ImagesPushed, 5) // next period: hour 11
	clock = h.Add(time.Hour + 30*time.Second)
	if err := a.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if err := b.Close(ctx); err != nil {
		t.Fatal(err)
	}
	hours, err := st.StatsByHour(ctx, h, h.Add(time.Hour), store.ProjectSet{7})
	if err != nil {
		t.Fatal(err)
	}
	byHour := map[int]int64{}
	for _, x := range hours {
		byHour[x.Hour.Hour()] += x.Value
	}
	if byHour[10] != 2 || byHour[11] != 5 {
		t.Fatalf("by hour = %v", byHour)
	}
	got := totals(t, st, h.Add(time.Hour))
	if got["requests.npm"] != 2 || got["rejected.npm"] != 2 {
		t.Fatalf("totals = %v", got)
	}
}

// A failed flush keeps the counters for the next one.
func TestFlushRetry(t *testing.T) {
	st := openStore(t)
	c := New(st, nil)
	ctx := context.Background()
	c.Add(1, Uploads, 3)
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if err := c.Flush(cctx); err == nil {
		t.Fatal("flush with a cancelled context succeeded")
	}
	c.Add(1, Uploads, 1)
	if err := c.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	if got := totals(t, st, time.Now()); got[Uploads] != 4 {
		t.Fatalf("totals = %v", got)
	}
}

func TestNextFlush(t *testing.T) {
	h := time.Date(2026, 1, 1, 10, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		at   time.Time
		want time.Duration
	}{
		{h, 30 * time.Second},
		{h.Add(59*time.Minute + 50*time.Second), 10 * time.Second},
		{h.Add(time.Hour - 100*time.Millisecond), time.Second},
	} {
		if got := nextFlush(c.at, 30*time.Second); got != c.want {
			t.Errorf("nextFlush(%v) = %v, want %v", c.at, got, c.want)
		}
	}
}
