package lifecycle

import (
	"context"
	"testing"
	"time"

	"anchorage/internal/app"
	"anchorage/internal/config"
	"anchorage/internal/store"
	"anchorage/internal/store/storetest"
)

// The retention worker deletes statistics older than stats.retention
// (default 30 days), at start and with every pass.
func TestStatsRetention(t *testing.T) {
	st, err := storetest.Open(t)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	var pts []store.StatPoint
	for _, d := range []int{0, 29, 31, 45, 100} {
		pts = append(pts, store.StatPoint{Hour: days(d), ProjectID: 1, Metric: "downloads", Value: 1})
	}
	if err := st.AddStats(ctx, pts); err != nil {
		t.Fatal(err)
	}
	count := func() (n int) {
		t.Helper()
		if err := st.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM stats_hourly`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	cfg := config.Default()
	cfg.Stats.Retention = "1080h" // 45 days
	w := &Workers{D: &app.Deps{Config: cfg, Store: st}, Now: func() time.Time { return now }}
	if n, err := w.StatsRetention(ctx); err != nil || n != 1 || count() != 4 {
		t.Fatalf("45 days: deleted %d (%v), left %d", n, err, count())
	}
	w.D.Config = config.Default() // 720h
	if n, err := w.StatsRetention(ctx); err != nil || n != 2 || count() != 2 {
		t.Fatalf("30 days: deleted %d (%v), left %d", n, err, count())
	}
}
