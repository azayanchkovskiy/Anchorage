package api

import (
	"context"
	"testing"
	"time"

	"anchorage/internal/auth"
	"anchorage/internal/config"
	"anchorage/internal/store"
)

type statsResp struct {
	Scope           string     `json:"scope"`
	Requests        bool       `json:"requests"`
	CollectingSince *time.Time `json:"collecting_since"`
	RetentionHours  int64      `json:"retention_hours"`
	Windows         map[string]struct {
		Totals   map[string]int64            `json:"totals"`
		Previous map[string]int64            `json:"previous"`
		ByFamily map[string]map[string]int64 `json:"by_family"`
	} `json:"windows"`
	Hourly struct {
		Start time.Time          `json:"start"`
		Step  int64              `json:"step"`
		Data  map[string][]int64 `json:"data"`
	} `json:"hourly"`
	Daily struct {
		Start time.Time          `json:"start"`
		Step  int64              `json:"step"`
		Data  map[string][]int64 `json:"data"`
	} `json:"daily"`
	Open  int64 `json:"incomplete_uploads_open"`
	Stale int64 `json:"incomplete_uploads_stale"`
}

func sum(xs []int64) (n int64) {
	for _, x := range xs {
		n += x
	}
	return n
}

// statsEnv seeds statistics of a public and a private project plus global
// request counters. The clock is fixed (upload sessions carry the real
// time, so it is the real time of the test start).
func statsEnv(t *testing.T, retention string) (*env, time.Time, int64, int64) {
	e := newEnvWith(t, func(c *config.Config) { c.Stats.Retention = retention })
	ctx := context.Background()
	now := time.Now().UTC()
	old := statsNow
	statsNow = func() time.Time { return now }
	t.Cleanup(func() { statsNow = old })
	pub := &store.Project{Name: "pub", Public: true}
	priv := &store.Project{Name: "priv"}
	for _, p := range []*store.Project{pub, priv} {
		if err := e.d.Store.CreateProject(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	h, _ := auth.HashPassword("Ops1234567")
	if err := e.d.Store.CreateUser(ctx, &store.User{Username: "ops", PasswordHash: h, SystemRole: store.SysDevOps}); err != nil {
		t.Fatal(err)
	}
	last := now.Truncate(time.Hour)
	at := func(hoursAgo int) time.Time { return last.Add(-time.Duration(hoursAgo) * time.Hour) }
	pts := []store.StatPoint{
		// pub: this hour, 23h ago (still the day window), 2 days ago
		// (week), 20 days ago (month), 40 days ago (previous month).
		{Hour: at(0), ProjectID: pub.ID, Metric: "downloads", Value: 3},
		{Hour: at(0), ProjectID: pub.ID, Metric: "download_bytes", Value: 3000},
		{Hour: at(23), ProjectID: pub.ID, Metric: "downloads", Value: 2},
		{Hour: at(24), ProjectID: pub.ID, Metric: "downloads", Value: 100}, // previous day
		{Hour: at(48), ProjectID: pub.ID, Metric: "uploads", Value: 4},
		{Hour: at(48), ProjectID: pub.ID, Metric: "images_pushed", Value: 4},
		{Hour: at(20 * 24), ProjectID: pub.ID, Metric: "uploads_failed", Value: 1},
		{Hour: at(20 * 24), ProjectID: pub.ID, Metric: "uploads_abandoned", Value: 2},
		{Hour: at(40 * 24), ProjectID: pub.ID, Metric: "downloads", Value: 1000},
		// priv: hidden from alice.
		{Hour: at(1), ProjectID: priv.ID, Metric: "downloads", Value: 50},
		// global request counters.
		{Hour: at(0), Metric: "requests.docker", Value: 10},
		{Hour: at(0), Metric: "errors.docker", Value: 1},
		{Hour: at(2), Metric: "requests.api", Value: 5},
		{Hour: at(2), Metric: "rejected.api", Value: 2},
	}
	if err := e.d.Store.AddStats(ctx, pts); err != nil {
		t.Fatal(err)
	}
	for i, pid := range []int64{pub.ID, priv.ID} {
		if err := e.d.Store.CreateDockerUpload(ctx, &store.DockerUpload{UUID: "up-" + string(rune('a'+i)), ProjectID: pid, Repository: "r", CreatedBy: "x"}); err != nil {
			t.Fatal(err)
		}
	}
	return e, last, pub.ID, priv.ID
}

func TestStatsOverviewAccessAndWindows(t *testing.T) {
	e, last, _, _ := statsEnv(t, "")
	e.expect(anon, "GET", "/api/v1/stats/overview", nil, 401)

	var a statsResp
	if code := e.do(admin, "GET", "/api/v1/stats/overview", nil, &a); code != 200 {
		t.Fatalf("admin: %d", code)
	}
	if a.Scope != "global" || !a.Requests || a.RetentionHours != 720 {
		t.Fatalf("admin scope %q requests %v retention %d", a.Scope, a.Requests, a.RetentionHours)
	}
	day, week, month := a.Windows["day"], a.Windows["week"], a.Windows["month"]
	if day.Totals["downloads"] != 55 || day.Totals["download_bytes"] != 3000 || day.Totals["requests"] != 15 ||
		day.Totals["errors"] != 1 || day.Totals["rejected"] != 2 || day.Totals["uploads"] != 0 {
		t.Fatalf("day = %v", day.Totals)
	}
	if day.ByFamily["docker"]["requests"] != 10 || day.ByFamily["api"]["rejected"] != 2 || len(day.ByFamily) != 7 {
		t.Fatalf("by family = %v", day.ByFamily)
	}
	if week.Totals["downloads"] != 155 || week.Totals["uploads"] != 4 || week.Totals["images_pushed"] != 4 {
		t.Fatalf("week = %v", week.Totals)
	}
	if month.Totals["incomplete_uploads"] != 3 || month.Totals["uploads_failed"] != 1 || month.Totals["downloads"] != 155 {
		t.Fatalf("month = %v", month.Totals)
	}
	// Retention 30 days: the previous day and week are covered (data is
	// collected since 40 days ago), the previous month is not.
	if day.Previous == nil || day.Previous["downloads"] != 100 || week.Previous == nil || month.Previous != nil {
		t.Fatalf("previous: day %v week %v month %v", day.Previous, week.Previous, month.Previous)
	}
	// Series: 24 hourly buckets ending with the current hour, 30 daily.
	if !a.Hourly.Start.Equal(last.Add(-23*time.Hour)) || a.Hourly.Step != 3600 || len(a.Hourly.Data["downloads"]) != 24 {
		t.Fatalf("hourly %v %d %d", a.Hourly.Start, a.Hourly.Step, len(a.Hourly.Data["downloads"]))
	}
	hd := a.Hourly.Data["downloads"]
	if hd[23] != 3 || hd[22] != 50 || hd[0] != 2 || sum(hd) != 55 || a.Hourly.Data["requests"][23] != 10 {
		t.Fatalf("hourly downloads %v", hd)
	}
	dd := a.Daily.Data["downloads"]
	if len(dd) != 30 || dd[29] != 55 || dd[28] != 100 || sum(dd) != 155 || a.Daily.Step != 86400 ||
		!a.Daily.Start.Equal(last.Add(-(30*24-1)*time.Hour)) {
		t.Fatalf("daily downloads %v start %v", dd, a.Daily.Start)
	}
	if inc := a.Daily.Data["incomplete_uploads"]; inc[29-20] != 3 {
		t.Fatalf("daily incomplete %v", inc)
	}
	if a.Open != 2 || a.Stale != 0 {
		t.Fatalf("open %d stale %d", a.Open, a.Stale)
	}

	// DevOps: global, with requests (audit capability).
	var o statsResp
	e.do(cred{"ops", "Ops1234567"}, "GET", "/api/v1/stats/overview", nil, &o)
	if o.Scope != "global" || !o.Requests || o.Windows["day"].Totals["downloads"] != 55 {
		t.Fatalf("ops: %+v", o)
	}

	// alice: only the public project, no request counters.
	var u statsResp
	if code := e.do(alice, "GET", "/api/v1/stats/overview", nil, &u); code != 200 {
		t.Fatalf("alice: %d", code)
	}
	ud := u.Windows["day"]
	if u.Scope != "projects" || u.Requests || ud.Totals["downloads"] != 5 || ud.ByFamily != nil {
		t.Fatalf("alice: scope %q requests %v day %v fam %v", u.Scope, u.Requests, ud.Totals, ud.ByFamily)
	}
	for _, k := range []string{"requests", "errors", "rejected"} {
		if _, ok := ud.Totals[k]; ok {
			t.Fatalf("alice sees %s", k)
		}
		if _, ok := u.Hourly.Data[k]; ok {
			t.Fatalf("alice sees the %s series", k)
		}
	}
	if u.Open != 1 {
		t.Fatalf("alice open uploads %d", u.Open)
	}
}

// With 60 days of retention the previous month is covered, but only once
// collection started before it began.
func TestStatsOverviewPreviousMonth(t *testing.T) {
	e, _, _, _ := statsEnv(t, "1440h")
	var a statsResp
	e.do(admin, "GET", "/api/v1/stats/overview", nil, &a)
	if a.RetentionHours != 1440 {
		t.Fatalf("retention %d", a.RetentionHours)
	}
	// Collection started 40 days ago: inside the previous month window
	// (30..59 days ago), so that window is only partly collected.
	if a.Windows["month"].Previous != nil || a.Windows["week"].Previous == nil {
		t.Fatalf("previous month %v", a.Windows["month"].Previous)
	}
	// Older data: the previous month is complete.
	if err := e.d.Store.AddStats(context.Background(), []store.StatPoint{
		{Hour: statsNow().Add(-70 * 24 * time.Hour), ProjectID: 1, Metric: "downloads", Value: 1}}); err != nil {
		t.Fatal(err)
	}
	a = statsResp{}
	e.do(admin, "GET", "/api/v1/stats/overview", nil, &a)
	if p := a.Windows["month"].Previous; p == nil || p["downloads"] != 1000 {
		t.Fatalf("previous month %v", p)
	}
}

func TestPreviousCovered(t *testing.T) {
	last := time.Date(2026, 10, 24, 15, 0, 0, 0, time.UTC)
	d := 24 * time.Hour
	for _, c := range []struct {
		days      int
		retention time.Duration
		since     time.Time
		want      bool
	}{
		{1, 30 * d, last.Add(-47 * time.Hour), true},  // previous day starts 47h back
		{1, 30 * d, last.Add(-46 * time.Hour), false}, // collected only part of it
		{1, 30 * d, time.Time{}, false},               // nothing collected
		{7, 30 * d, last.Add(-20 * d), true},
		{30, 30 * d, last.Add(-100 * d), false}, // retention keeps only one month
		{30, 60 * d, last.Add(-100 * d), true},
		{30, 59 * d, last.Add(-100 * d), false},
	} {
		if got := previousCovered(c.days, c.retention, c.since, last); got != c.want {
			t.Errorf("previousCovered(%d, %v, %v) = %v", c.days, c.retention, c.since, got)
		}
	}
}
