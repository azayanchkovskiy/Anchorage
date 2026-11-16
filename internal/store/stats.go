package store

import (
	"context"
	"database/sql"
	"strings"
	"time"
)

// Usage statistics (migration 140): hourly counters written by
// internal/stats.
//
// One row per (hour, project, metric). project_id 0 holds counters that
// belong to no project (HTTP requests, errors) and events whose project is
// unknown; it is a plain 0 rather than NULL so that the primary key can be
// the conflict target of the additive upsert on both SQLite and PostgreSQL.
// There is no foreign key: the counters of a deleted project stay in the
// global totals. Rows older than stats.retention (config, default 30 days)
// are removed by the retention worker (lifecycle.Workers).
func init() {
	RegisterMigration(140, "stats_hourly", `
CREATE TABLE stats_hourly (
  hour_start INTEGER NOT NULL,
  project_id INTEGER NOT NULL DEFAULT 0,
  metric TEXT NOT NULL,
  value INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (hour_start, project_id, metric)
);
CREATE INDEX stats_hourly_project ON stats_hourly(project_id, hour_start);
`)
}

// StatPoint is a counter increment of one hour.
type StatPoint struct {
	Hour      time.Time // start of the hour (truncated by AddStats)
	ProjectID int64     // 0 = global / unknown project
	Metric    string
	Value     int64
}

// statsChunk bounds the rows of one upsert statement (4 parameters each).
const statsChunk = 250

// AddStats adds the points to the hourly counters (additive upsert, so
// several instances may write the same hour). Points with the same key are
// summed first: PostgreSQL refuses to update a row twice in one statement.
// Each chunk of statsChunk rows is one statement outside a transaction, so
// on PostgreSQL the writers do not take the global transaction lock.
func (s *Store) AddStats(ctx context.Context, points []StatPoint) error {
	type key struct {
		hour, project int64
		metric        string
	}
	sum := map[key]int64{}
	var order []key
	for _, p := range points {
		if p.Value == 0 || p.Metric == "" {
			continue
		}
		k := key{p.Hour.UTC().Truncate(time.Hour).Unix(), p.ProjectID, p.Metric}
		if _, ok := sum[k]; !ok {
			order = append(order, k)
		}
		sum[k] += p.Value
	}
	for len(order) > 0 {
		n := min(len(order), statsChunk)
		args := make([]any, 0, 4*n)
		for _, k := range order[:n] {
			args = append(args, k.hour, k.project, k.metric, sum[k])
		}
		q := `INSERT INTO stats_hourly(hour_start, project_id, metric, value) VALUES (?,?,?,?)` +
			strings.Repeat(`,(?,?,?,?)`, n-1) +
			` ON CONFLICT(hour_start, project_id, metric) DO UPDATE SET value = stats_hourly.value + excluded.value`
		if _, err := s.DB.ExecContext(ctx, q, args...); err != nil {
			return err
		}
		order = order[n:]
	}
	return nil
}

// StatsDay is the sum of a metric over 24 hours, Ago 24-hour periods back
// from the hour `last` given to StatsByDay (Ago 0 = the 24 hours ending
// with that hour).
type StatsDay struct {
	Ago    int
	Metric string
	Value  int64
}

// StatsByDay sums the counters of the hours in (last-days*24h, last] by
// 24-hour period and metric, restricted to projects in set (nil: every row
// including project 0; otherwise project 0 is not in the set).
func (s *Store) StatsByDay(ctx context.Context, last time.Time, days int, set ProjectSet) ([]StatsDay, error) {
	lh := last.UTC().Truncate(time.Hour).Unix()
	from := lh - int64(days)*86400 + 3600
	cond, cargs := set.in(s.dialect, "project_id")
	q := `SELECT (CAST(? AS BIGINT) - hour_start) / 86400 AS ago, metric, CAST(SUM(value) AS BIGINT) FROM stats_hourly
		WHERE hour_start >= ? AND hour_start <= ? AND ` + cond + ` GROUP BY 1, metric`
	rows, err := s.DB.QueryContext(ctx, q, append([]any{lh, from, lh}, cargs...)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []StatsDay
	for rows.Next() {
		var d StatsDay
		if err := rows.Scan(&d.Ago, &d.Metric, &d.Value); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// StatsHour is the sum of a metric in one hour.
type StatsHour struct {
	Hour   time.Time
	Metric string
	Value  int64
}

// StatsByHour sums the counters of the hours in [from, to] by hour and
// metric, restricted like StatsByDay.
func (s *Store) StatsByHour(ctx context.Context, from, to time.Time, set ProjectSet) ([]StatsHour, error) {
	cond, cargs := set.in(s.dialect, "project_id")
	q := `SELECT hour_start, metric, CAST(SUM(value) AS BIGINT) FROM stats_hourly
		WHERE hour_start >= ? AND hour_start <= ? AND ` + cond + ` GROUP BY hour_start, metric`
	rows, err := s.DB.QueryContext(ctx, q, append([]any{from.UTC().Truncate(time.Hour).Unix(), to.UTC().Truncate(time.Hour).Unix()}, cargs...)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []StatsHour
	for rows.Next() {
		var h StatsHour
		var hs int64
		if err := rows.Scan(&hs, &h.Metric, &h.Value); err != nil {
			return nil, err
		}
		h.Hour = time.Unix(hs, 0).UTC()
		out = append(out, h)
	}
	return out, rows.Err()
}

// StatsSince returns the start of the oldest hour with statistics (zero
// when there are none).
func (s *Store) StatsSince(ctx context.Context) (time.Time, error) {
	var v sql.NullInt64
	if err := s.DB.QueryRowContext(ctx, `SELECT MIN(hour_start) FROM stats_hourly`).Scan(&v); err != nil {
		return time.Time{}, err
	}
	if !v.Valid {
		return time.Time{}, nil
	}
	return time.Unix(v.Int64, 0).UTC(), nil
}

// DeleteStatsBefore removes the hourly statistics of hours starting before
// `before`. It deletes at most one day of hours per statement (each one a
// single statement outside a transaction: on PostgreSQL it does not take
// the global transaction lock, and no statement runs long), oldest first.
func (s *Store) DeleteStatsBefore(ctx context.Context, before time.Time) (int64, error) {
	cutoff := before.UTC().Unix()
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		oldest, err := s.StatsSince(ctx)
		if err != nil || oldest.IsZero() || oldest.Unix() >= cutoff {
			return total, err
		}
		upTo := min(cutoff, oldest.Unix()+86400)
		res, err := s.DB.ExecContext(ctx, `DELETE FROM stats_hourly WHERE hour_start < ?`, upTo)
		if err != nil {
			return total, err
		}
		n, _ := res.RowsAffected()
		total += n
	}
}

// CountOpenDockerUploads returns the number of docker upload sessions in
// the projects of set (nil: all) and how many of them were last updated
// before staleBefore.
func (s *Store) CountOpenDockerUploads(ctx context.Context, set ProjectSet, staleBefore time.Time) (open, stale int64, err error) {
	cond, cargs := set.in(s.dialect, "project_id")
	err = s.DB.QueryRowContext(ctx, `SELECT COUNT(*), CAST(IFNULL(SUM(CASE WHEN updated_unix < ? THEN 1 ELSE 0 END), 0) AS BIGINT)
		FROM docker_uploads WHERE `+cond, append([]any{staleBefore.Unix()}, cargs...)...).Scan(&open, &stale)
	return open, stale, err
}
