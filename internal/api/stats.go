package api

import (
	"net/http"
	"strings"
	"time"

	"anchorage/internal/app"
	"anchorage/internal/auth"
	"anchorage/internal/config"
	"anchorage/internal/stats"
	"anchorage/internal/store"
)

// ---------- GET /api/v1/stats/overview ----------
//
// Usage statistics of the overview page, read from stats_hourly (written by
// internal/stats). Windows are rolling and end with the current hour:
// "day" = the last 24 hours, "week" = 7×24 hours, "month" = 30×24 hours.
//
// Access: any signed-in principal. Callers that read every project
// (auth.Principal.ReadsAll: administrators, DevOps, InfoSec, DevSecOps) get
// global totals, including the counters of deleted projects; everybody else
// gets the sum over the projects they may read. HTTP request counters
// (requests, errors, rejected) belong to no project and are shown only to
// holders of the audit capability (auth.CapAudit: the same people who read
// the whole audit log).

// statsNow is the clock of the statistics endpoint (tests).
var statsNow = time.Now

// staleUploadAge: an open upload session not updated for this long counts
// as stalled in incomplete_uploads_stale.
const staleUploadAge = time.Hour

var statsWindows = []struct {
	name string
	days int
}{{"day", 1}, {"week", 7}, {"month", 30}}

// project metrics reported per window (stats_hourly names).
var statsProjectMetrics = []string{
	stats.Downloads, stats.DownloadBytes, stats.BlobDownloads,
	stats.Uploads, stats.UploadBytes, stats.ImagesPushed, stats.PackagesPublished, stats.BlobUploads,
	stats.UploadsFailed, stats.UploadsAbandoned,
}

const incompleteUploads = "incomplete_uploads"

// statsOpsMetrics are the request outcomes (stored per route family).
var statsOpsMetrics = []string{stats.Requests, stats.Errors, stats.Rejected}

// statsSeriesMetrics are the series returned for the sparklines.
var statsSeriesMetrics = []string{stats.Downloads, stats.Uploads, incompleteUploads, stats.Requests, stats.Errors}

type statsWindowView struct {
	Totals map[string]int64 `json:"totals"`
	// Previous holds the totals of the window before (same length), or
	// null when it is not fully covered by the collected statistics.
	Previous map[string]int64            `json:"previous"`
	ByFamily map[string]map[string]int64 `json:"by_family,omitempty"`
}

type statsSeriesView struct {
	Start time.Time          `json:"start"` // start of the first bucket
	Step  int64              `json:"step"`  // bucket length, seconds
	Data  map[string][]int64 `json:"data"`
}

type statsOverview struct {
	Scope           string                      `json:"scope"` // "global" or "projects"
	Requests        bool                        `json:"requests"`
	GeneratedAt     time.Time                   `json:"generated_at"`
	CollectingSince *time.Time                  `json:"collecting_since"`
	RetentionHours  int64                       `json:"retention_hours"`
	Windows         map[string]*statsWindowView `json:"windows"`
	Hourly          statsSeriesView             `json:"hourly"`
	Daily           statsSeriesView             `json:"daily"`
	OpenUploads     int64                       `json:"incomplete_uploads_open"`
	StaleUploads    int64                       `json:"incomplete_uploads_stale"`
}

// metricKey maps a stored metric to (reported metric, family): request
// metrics "requests.docker" → ("requests", "docker").
func metricKey(m string) (string, string) {
	base, fam, ok := strings.Cut(m, ".")
	if !ok {
		return m, ""
	}
	return base, fam
}

// previousCovered reports whether the window of `days` days before the
// current one lies within the kept statistics: the retention covers both
// windows and collection had started before the earlier one began.
func previousCovered(days int, retention time.Duration, since, last time.Time) bool {
	if retention < time.Duration(2*days)*24*time.Hour {
		return false
	}
	prevStart := last.Add(-time.Duration(2*days*24-1) * time.Hour)
	return !since.IsZero() && !since.After(prevStart)
}

func (m *Module) statsOverview(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	if !p.Authenticated() {
		deny(w, r)
		return
	}
	ctx := r.Context()
	out := statsOverview{Scope: "global", Requests: p.Has(auth.CapAudit), Windows: map[string]*statsWindowView{}}
	// ps restricts the project counters (nil: all rows, global).
	var ps store.ProjectSet
	if !p.ReadsAll() {
		_, ids, _, err := m.readableProjects(ctx, p)
		if err != nil {
			m.internal(w, r, err)
			return
		}
		ps = store.ProjectSet(ids)
		if ps == nil {
			ps = store.ProjectSet{}
		}
		out.Scope = "projects"
	}
	now := statsNow().UTC()
	last := now.Truncate(time.Hour)
	out.GeneratedAt = now
	retention := config.DefaultStatsRetention
	if m.d.Config != nil {
		retention = m.d.Config.StatsRetention()
	}
	out.RetentionHours = int64(retention / time.Hour)
	since, err := m.d.Store.StatsSince(ctx)
	if err != nil {
		m.internal(w, r, err)
		return
	}
	if !since.IsZero() {
		out.CollectingSince = &since
	}
	days, err := m.d.Store.StatsByDay(ctx, last, 60, ps)
	if err != nil {
		m.internal(w, r, err)
		return
	}
	hours, err := m.d.Store.StatsByHour(ctx, last.Add(-23*time.Hour), last, ps)
	if err != nil {
		m.internal(w, r, err)
		return
	}

	// perDay[ago][metric], request metrics folded over the families.
	perDay := make([]map[string]int64, 60)
	famDay := make([]map[string]map[string]int64, 60)
	for i := range perDay {
		perDay[i] = map[string]int64{}
		famDay[i] = map[string]map[string]int64{}
	}
	isOps := map[string]bool{}
	for _, k := range statsOpsMetrics {
		isOps[k] = true
	}
	visible := func(metric string) bool { return !isOps[metric] || out.Requests }
	for _, d := range days {
		if d.Ago < 0 || d.Ago >= 60 {
			continue
		}
		base, fam := metricKey(d.Metric)
		if !visible(base) {
			continue
		}
		perDay[d.Ago][base] += d.Value
		if fam != "" {
			if famDay[d.Ago][fam] == nil {
				famDay[d.Ago][fam] = map[string]int64{}
			}
			famDay[d.Ago][fam][base] += d.Value
		}
	}
	metrics := append([]string(nil), statsProjectMetrics...)
	if out.Requests {
		metrics = append(metrics, statsOpsMetrics...)
	}
	sum := func(from, to int) map[string]int64 {
		t := map[string]int64{}
		for _, k := range metrics {
			t[k] = 0
		}
		for i := from; i < to; i++ {
			for k, v := range perDay[i] {
				t[k] += v
			}
		}
		t[incompleteUploads] = t[stats.UploadsFailed] + t[stats.UploadsAbandoned]
		return t
	}
	for _, win := range statsWindows {
		v := &statsWindowView{Totals: sum(0, win.days)}
		if previousCovered(win.days, retention, since, last) {
			v.Previous = sum(win.days, 2*win.days)
		}
		if out.Requests {
			v.ByFamily = map[string]map[string]int64{}
			for _, f := range stats.Families {
				fv := map[string]int64{}
				for _, k := range statsOpsMetrics {
					fv[k] = 0
				}
				for i := 0; i < win.days; i++ {
					for k, n := range famDay[i][f] {
						fv[k] += n
					}
				}
				v.ByFamily[f] = fv
			}
		}
		out.Windows[win.name] = v
	}

	seriesMetrics := []string{}
	for _, k := range statsSeriesMetrics {
		if visible(k) {
			seriesMetrics = append(seriesMetrics, k)
		}
	}
	newSeries := func(n int) map[string][]int64 {
		d := map[string][]int64{}
		for _, k := range seriesMetrics {
			d[k] = make([]int64, n)
		}
		return d
	}
	// Hourly: 24 buckets, the last one is the current hour.
	out.Hourly = statsSeriesView{Start: last.Add(-23 * time.Hour), Step: 3600, Data: newSeries(24)}
	for _, h := range hours {
		i := int(h.Hour.Sub(out.Hourly.Start) / time.Hour)
		if i < 0 || i >= 24 {
			continue
		}
		base, _ := metricKey(h.Metric)
		switch base {
		case stats.UploadsFailed, stats.UploadsAbandoned:
			base = incompleteUploads
		}
		if s, ok := out.Hourly.Data[base]; ok {
			s[i] += h.Value
		}
	}
	// Daily: 30 buckets of 24 hours, oldest first, ending with the
	// current hour (bucket i is ago 29-i).
	out.Daily = statsSeriesView{Start: last.Add(-(30*24 - 1) * time.Hour), Step: 86400, Data: newSeries(30)}
	for ago := 0; ago < 30; ago++ {
		for k, s := range out.Daily.Data {
			v := perDay[ago][k]
			if k == incompleteUploads {
				v = perDay[ago][stats.UploadsFailed] + perDay[ago][stats.UploadsAbandoned]
			}
			s[29-ago] = v
		}
	}

	if out.OpenUploads, out.StaleUploads, err = m.d.Store.CountOpenDockerUploads(ctx, ps, now.Add(-staleUploadAge)); err != nil {
		m.internal(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	app.WriteJSON(w, http.StatusOK, out)
}
