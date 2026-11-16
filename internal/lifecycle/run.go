package lifecycle

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"anchorage/internal/app"
	"anchorage/internal/config"
	"anchorage/internal/store"
)

// SystemUser is the audit user name of background jobs.
const SystemUser = "system"

// lastRunKey stores the time of the last scheduled lifecycle run.
const lastRunKey = "lifecycle_last_run"

// Effective returns the project's stored setting and the policy that
// applies to it.
func Effective(ctx context.Context, st *store.Store, projectID int64) (*store.ProjectLifecycle, store.LifecyclePolicy, error) {
	set, err := st.OpsSettings(ctx)
	if err != nil {
		return nil, store.LifecyclePolicy{}, err
	}
	pl, err := st.ProjectLifecycle(ctx, projectID, set.LifecycleDefault)
	if err != nil {
		return nil, store.LifecyclePolicy{}, err
	}
	return pl, pl.Effective(set.LifecycleDefault), nil
}

// Preview computes what policy would delete in the project now.
func Preview(ctx context.Context, st *store.Store, projectID int64, p store.LifecyclePolicy) (*Plan, error) {
	ms, err := st.DockerManifestsForLifecycle(ctx, projectID)
	if err != nil {
		return nil, err
	}
	return Compute(ms, p, time.Now().UTC()), nil
}

// Apply deletes what policy selects in the project. The plan is computed
// again under the project's push lock, so a manifest pushed or re-tagged
// meanwhile is judged on fresh data. Manifests go through the same path as
// a registry manifest DELETE (artifact row removed: tags, scan reports and
// blob links follow) and each top-level one is audited as lifecycle_delete
// by actor. Index children of the plan are deleted explicitly after their
// parents, in increasing nesting depth: the docker_delete_index_children
// trigger removes direct children only (SQLite does not run triggers
// recursively), so children of a nested index would otherwise be orphaned.
// A child the trigger already removed counts as deleted. It returns the
// applied plan.
func Apply(ctx context.Context, d *app.Deps, proj *store.Project, p store.LifecyclePolicy, actor string) (*Plan, error) {
	unlock := d.Store.Quota().Lock(proj.ID)
	defer unlock()
	plan, err := Preview(ctx, d.Store, proj.ID, p)
	if err != nil {
		return nil, err
	}
	order := append([]*Item{}, plan.Delete...)
	sort.SliceStable(order, func(i, j int) bool { return order[i].Depth < order[j].Depth })
	deleted, children := 0, 0
	for _, it := range order {
		if err := ctx.Err(); err != nil {
			return plan, err
		}
		err := d.Store.DeleteArtifact(ctx, it.ID)
		if it.Child {
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				return plan, fmt.Errorf("delete %s@%s: %w", it.Repository, it.Digest, err)
			}
			children++ // deleted now or already by the trigger
			continue
		}
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return plan, fmt.Errorf("delete %s@%s: %w", it.Repository, it.Digest, err)
		}
		deleted++
		detail := fmt.Sprintf("последний push %s; правило: хранить %d дн., минимум %d", it.PushedAt.UTC().Format(time.RFC3339), p.KeepDays, p.KeepMin)
		if len(it.Tags) > 0 {
			detail = "теги: " + strings.Join(it.Tags, ", ") + "; " + detail
		}
		d.Store.Audit(ctx, store.AuditEntry{Username: actor, ProjectID: &proj.ID, Action: "lifecycle_delete",
			Resource: "docker:" + proj.Name + "/" + it.Repository + "@" + it.Digest, Detail: detail})
	}
	if len(plan.Delete) > 0 {
		d.Store.Audit(ctx, store.AuditEntry{Username: actor, ProjectID: &proj.ID, Action: "lifecycle_run", Resource: "project:" + proj.Name,
			Detail: fmt.Sprintf("удалено манифестов: %d (с дочерними: %d), оставлено: %d, освободится ≈%d байт после GC",
				deleted, deleted+children, plan.Keep, plan.FreedBytes)})
	}
	return plan, nil
}

// ProjectSummary is the per-project result of a lifecycle run.
type ProjectSummary struct {
	Project    string                `json:"project"`
	Policy     store.LifecyclePolicy `json:"policy"`
	Deleted    int                   `json:"deleted"`
	Kept       int                   `json:"kept"`
	FreedBytes int64                 `json:"freed_bytes"`
	Items      []*Item               `json:"items,omitempty"` // dry run: what would be deleted
	Error      string                `json:"error,omitempty"`
}

// RunAll applies (or with dryRun only computes) the effective policy of
// every project that has docker images and an enabled policy.
func RunAll(ctx context.Context, d *app.Deps, dryRun bool, actor string) ([]*ProjectSummary, error) {
	set, err := d.Store.OpsSettings(ctx)
	if err != nil {
		return nil, err
	}
	withDocker, err := d.Store.ListProjectsWithDocker(ctx)
	if err != nil {
		return nil, err
	}
	projects, err := d.Store.ListProjects(ctx)
	if err != nil {
		return nil, err
	}
	out := []*ProjectSummary{}
	for _, proj := range projects {
		if !withDocker[proj.ID] {
			continue
		}
		if err := ctx.Err(); err != nil {
			return out, err
		}
		pl, err := d.Store.ProjectLifecycle(ctx, proj.ID, set.LifecycleDefault)
		if err != nil {
			return out, err
		}
		pol := pl.Effective(set.LifecycleDefault)
		if !pol.Enabled {
			continue
		}
		sum := &ProjectSummary{Project: proj.Name, Policy: pol}
		var plan *Plan
		if dryRun {
			plan, err = Preview(ctx, d.Store, proj.ID, pol)
		} else {
			plan, err = Apply(ctx, d, proj, pol, actor)
		}
		if err != nil {
			sum.Error = err.Error()
		}
		if plan != nil {
			sum.Deleted, sum.Kept, sum.FreedBytes = len(plan.Delete), plan.Keep, plan.FreedBytes
			if dryRun {
				sum.Items = plan.Delete
			}
		}
		out = append(out, sum)
	}
	return out, nil
}

// RetentionResult counts rows removed by Retention.
type RetentionResult struct {
	Audit           int64 `json:"audit"`
	ScanReports     int64 `json:"scan_reports"`
	NotificationLog int64 `json:"notification_log"`
}

// Retention deletes audit entries, scan reports (except the newest and the
// newest successful one per artifact) and notification log entries older
// than the configured number of days (0 = keep forever), and audits the
// counts when anything was removed.
func Retention(ctx context.Context, st *store.Store, now time.Time) (RetentionResult, error) {
	var res RetentionResult
	set, err := st.OpsSettings(ctx)
	if err != nil {
		return res, err
	}
	days := func(n int) time.Time { return now.Add(-time.Duration(n) * 24 * time.Hour) }
	if set.AuditRetentionDays > 0 {
		if res.Audit, err = st.DeleteAuditBefore(ctx, days(set.AuditRetentionDays)); err != nil {
			return res, err
		}
	}
	if set.ScanReportRetentionDays > 0 {
		if res.ScanReports, err = st.DeleteScanReportsBefore(ctx, days(set.ScanReportRetentionDays)); err != nil {
			return res, err
		}
	}
	if set.NotificationLogRetentionDays > 0 {
		if res.NotificationLog, err = st.DeleteNotifyLogBefore(ctx, days(set.NotificationLogRetentionDays)); err != nil {
			return res, err
		}
	}
	if res.Audit+res.ScanReports+res.NotificationLog > 0 {
		st.Audit(ctx, store.AuditEntry{Username: SystemUser, Action: "retention", Resource: "system",
			Detail: fmt.Sprintf("удалено: записей аудита %d, отчётов сканирования %d, записей журнала уведомлений %d",
				res.Audit, res.ScanReports, res.NotificationLog)})
	}
	return res, nil
}

// Workers runs the retention job every RetentionInterval and the
// scheduled lifecycle run every lifecycle_interval_hours (checked every
// CheckInterval; the last run time is kept in the database so restarts do
// not run it early). It blocks until ctx is cancelled.
type Workers struct {
	D                 *app.Deps
	RetentionInterval time.Duration // default 1h
	CheckInterval     time.Duration // default 10m
	Now               func() time.Time
	// Watch, if set, checks upstream watches for new versions every
	// WatchTick (default 5m; each watch is checked once per watch.interval,
	// see internal/watch).
	Watch     interface{ RunDue(context.Context) int }
	WatchTick time.Duration
}

func (w *Workers) now() time.Time {
	if w.Now != nil {
		return w.Now()
	}
	return time.Now()
}

// Run blocks until ctx is cancelled.
func (w *Workers) Run(ctx context.Context) {
	ri, ci := w.RetentionInterval, w.CheckInterval
	if ri <= 0 {
		ri = time.Hour
	}
	if ci <= 0 {
		ci = 10 * time.Minute
	}
	rt, ct := time.NewTicker(ri), time.NewTicker(ci)
	defer rt.Stop()
	defer ct.Stop()
	wt, stopWatch := w.watchTicker()
	defer stopWatch()
	w.retention(ctx)
	w.Tick(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-rt.C:
			w.retention(ctx)
		case <-ct.C:
			w.Tick(ctx)
		case <-wt:
			w.Watch.RunDue(ctx)
		}
	}
}

func (w *Workers) retention(ctx context.Context) {
	if _, err := Retention(ctx, w.D.Store, w.now()); err != nil && ctx.Err() == nil && w.D.Log != nil {
		w.D.Log.Error("retention", "err", err)
	}
	if _, err := w.StatsRetention(ctx); err != nil && ctx.Err() == nil && w.D.Log != nil {
		w.D.Log.Error("stats retention", "err", err)
	}
}

// StatsRetention deletes the hourly statistics older than stats.retention
// (config, default 30 days). Run runs it at start and with every retention
// pass. It returns the number of rows removed.
func (w *Workers) StatsRetention(ctx context.Context) (int64, error) {
	keep := config.DefaultStatsRetention
	if w.D.Config != nil {
		keep = w.D.Config.StatsRetention()
	}
	return w.D.Store.DeleteStatsBefore(ctx, w.now().Add(-keep))
}

// Tick runs the scheduled lifecycle if lifecycle_interval_hours elapsed
// since the last run. It reports whether it ran.
func (w *Workers) Tick(ctx context.Context) bool {
	set, err := w.D.Store.OpsSettings(ctx)
	if err != nil {
		return false
	}
	now := w.now().UTC()
	last := w.D.Store.SettingTime(ctx, lastRunKey)
	if !last.IsZero() && now.Sub(last) < time.Duration(set.LifecycleIntervalHours)*time.Hour {
		return false
	}
	if err := w.D.Store.SetSetting(ctx, lastRunKey, now.Truncate(time.Second)); err != nil {
		return false
	}
	res, err := RunAll(ctx, w.D, false, SystemUser)
	if w.D.Log != nil {
		if err != nil && ctx.Err() == nil {
			w.D.Log.Error("lifecycle", "err", err)
		}
		n := 0
		for _, r := range res {
			n += r.Deleted
		}
		if n > 0 {
			w.D.Log.Info("lifecycle", "deleted_manifests", n, "projects", len(res))
		}
	}
	return true
}

// watchTicker returns the channel of the upstream watch checks (nil, never
// ready, without Watch) and its stop function.
func (w *Workers) watchTicker() (<-chan time.Time, func()) {
	if w.Watch == nil {
		return nil, func() {}
	}
	iv := w.WatchTick
	if iv <= 0 {
		iv = 5 * time.Minute
	}
	t := time.NewTicker(iv)
	return t.C, t.Stop
}
