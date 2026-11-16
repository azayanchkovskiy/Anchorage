package store

import (
	"context"
	"testing"
	"time"
)

// AddStats is an additive upsert (several writers add to one row); the
// day buckets of StatsByDay end with the given hour; DeleteStatsBefore
// removes old hours in day-sized statements.
func TestStatsHourly(t *testing.T) {
	st, err := openTestStore(t)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	last := time.Date(2026, 10, 24, 15, 0, 0, 0, time.UTC)

	if since, err := st.StatsSince(ctx); err != nil || !since.IsZero() {
		t.Fatalf("empty since = %v, %v", since, err)
	}
	add := func(pts ...StatPoint) {
		t.Helper()
		if err := st.AddStats(ctx, pts); err != nil {
			t.Fatal(err)
		}
	}
	// Same key twice in one batch and again in a second batch.
	add(StatPoint{Hour: last.Add(25 * time.Minute), ProjectID: 1, Metric: "downloads", Value: 2},
		StatPoint{Hour: last, ProjectID: 1, Metric: "downloads", Value: 3},
		StatPoint{Hour: last, ProjectID: 2, Metric: "downloads", Value: 10},
		StatPoint{Hour: last, Metric: "requests.docker", Value: 7},
		StatPoint{Hour: last, ProjectID: 1, Metric: "zero", Value: 0})
	add(StatPoint{Hour: last, ProjectID: 1, Metric: "downloads", Value: 5},
		StatPoint{Hour: last.Add(-23 * time.Hour), ProjectID: 1, Metric: "downloads", Value: 100},    // still day 0
		StatPoint{Hour: last.Add(-24 * time.Hour), ProjectID: 1, Metric: "downloads", Value: 1000},   // day 1
		StatPoint{Hour: last.Add(-50 * 24 * time.Hour), ProjectID: 1, Metric: "downloads", Value: 9}, // day 50
		StatPoint{Hour: last.Add(time.Hour), ProjectID: 1, Metric: "downloads", Value: 99999},        // future: ignored
	)
	days, err := st.StatsByDay(ctx, last, 60, ProjectSet{1})
	if err != nil {
		t.Fatal(err)
	}
	got := map[int]int64{}
	for _, d := range days {
		if d.Metric != "downloads" {
			t.Fatalf("project 1 row with metric %q", d.Metric)
		}
		got[d.Ago] += d.Value
	}
	if want := map[int]int64{0: 110, 1: 1000, 50: 9}; len(got) != len(want) || got[0] != want[0] || got[1] != want[1] || got[50] != want[50] {
		t.Fatalf("by day = %v, want %v", got, want)
	}
	all, err := st.StatsByDay(ctx, last, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	tot := map[string]int64{}
	for _, d := range all {
		tot[d.Metric] += d.Value
	}
	if tot["downloads"] != 120 || tot["requests.docker"] != 7 || len(tot) != 2 {
		t.Fatalf("global day = %v", tot)
	}
	if none, err := st.StatsByDay(ctx, last, 60, ProjectSet{}); err != nil || len(none) != 0 {
		t.Fatalf("empty set = %v, %v", none, err)
	}
	hours, err := st.StatsByHour(ctx, last.Add(-time.Hour), last, ProjectSet{1, 2})
	if err != nil {
		t.Fatal(err)
	}
	if len(hours) != 1 || !hours[0].Hour.Equal(last) || hours[0].Value != 20 {
		t.Fatalf("by hour = %+v", hours)
	}

	since, err := st.StatsSince(ctx)
	if err != nil || !since.Equal(last.Add(-50*24*time.Hour)) {
		t.Fatalf("since = %v, %v", since, err)
	}
	n, err := st.DeleteStatsBefore(ctx, last.Add(-23*time.Hour))
	if err != nil || n != 2 {
		t.Fatalf("delete = %d, %v", n, err)
	}
	if since, _ = st.StatsSince(ctx); !since.Equal(last.Add(-23 * time.Hour)) {
		t.Fatalf("since after delete = %v", since)
	}
	if n, err = st.DeleteStatsBefore(ctx, last.Add(-23*time.Hour)); err != nil || n != 0 {
		t.Fatalf("second delete = %d, %v", n, err)
	}
}

// Many keys in one call span several upsert statements.
func TestStatsAddManyKeys(t *testing.T) {
	st, err := openTestStore(t)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	h := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var pts []StatPoint
	for i := 0; i < 3*statsChunk+7; i++ {
		pts = append(pts, StatPoint{Hour: h, ProjectID: int64(i), Metric: "uploads", Value: 1})
	}
	for range 2 {
		if err := st.AddStats(ctx, pts); err != nil {
			t.Fatal(err)
		}
	}
	var rows, sum int64
	if err := st.DB.QueryRowContext(ctx, `SELECT COUNT(*), CAST(SUM(value) AS BIGINT) FROM stats_hourly`).Scan(&rows, &sum); err != nil {
		t.Fatal(err)
	}
	if rows != int64(len(pts)) || sum != 2*int64(len(pts)) {
		t.Fatalf("rows %d sum %d", rows, sum)
	}
}

func TestCountOpenDockerUploads(t *testing.T) {
	st, err := openTestStore(t)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	var ids []int64
	for _, n := range []string{"a", "b"} {
		p := &Project{Name: n}
		if err := st.CreateProject(ctx, p); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, p.ID)
	}
	for i, pid := range []int64{ids[0], ids[0], ids[1]} {
		u := &DockerUpload{UUID: "u" + string(rune('0'+i)), ProjectID: pid, Repository: "r", CreatedBy: "x"}
		if err := st.CreateDockerUpload(ctx, u); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := st.DB.ExecContext(ctx, `UPDATE docker_uploads SET updated_unix = updated_unix - 7200 WHERE uuid = 'u0'`); err != nil {
		t.Fatal(err)
	}
	cut := time.Now().Add(-time.Hour)
	for _, c := range []struct {
		set         ProjectSet
		open, stale int64
	}{{nil, 3, 1}, {ProjectSet{ids[0]}, 2, 1}, {ProjectSet{ids[1]}, 1, 0}, {ProjectSet{}, 0, 0}} {
		open, stale, err := st.CountOpenDockerUploads(ctx, c.set, cut)
		if err != nil || open != c.open || stale != c.stale {
			t.Fatalf("%v: open %d stale %d err %v; want %d %d", c.set, open, stale, err, c.open, c.stale)
		}
	}
}
