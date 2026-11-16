package store

import (
	"context"
	"database/sql"
	"strings"
	"time"
)

// VulnReportFilter selects findings of the latest successful scan of each
// artifact for the vulnerability export.
type VulnReportFilter struct {
	ProjectIDs []int64  // required; empty = nothing
	Formats    []string // required; e.g. CategoryFormats("images")
	MinScore   float64  // > 0: only findings with score >= MinScore
	Severities []string // any of (normalized levels); empty = all
	Limit      int      // max rows (0 = 100000)
	// LatestOnly keeps only the freshest artifact of each package / image
	// repository: per (project, format, name) the tagged one pushed last
	// (docker), else simply the last pushed. Old versions don't inflate counts.
	LatestOnly bool
}

// VulnReportRow is one finding of one artifact.
type VulnReportRow struct {
	ProjectID        int64
	Project          string
	ArtifactID       int64
	Format           string
	Name             string
	Version          string
	Digest           string
	ScannedAt        *time.Time
	VulnID           string
	Severity         string
	Score            *float64
	ScoreSource      string
	Package          string
	InstalledVersion string
	FixedVersion     string
	Title            string
	URL              string
}

func (f *VulnReportFilter) where() (string, []any) {
	var b strings.Builder
	var args []any
	b.WriteString(`a.project_id IN (?` + strings.Repeat(",?", len(f.ProjectIDs)-1) + `)`)
	for _, id := range f.ProjectIDs {
		args = append(args, id)
	}
	b.WriteString(` AND a.format IN (?` + strings.Repeat(",?", len(f.Formats)-1) + `)`)
	for _, x := range f.Formats {
		args = append(args, x)
	}
	if f.MinScore > 0 {
		b.WriteString(` AND v.score >= ?`)
		args = append(args, f.MinScore)
	}
	if len(f.Severities) > 0 {
		b.WriteString(` AND v.severity IN (?` + strings.Repeat(",?", len(f.Severities)-1) + `)`)
		for _, s := range f.Severities {
			args = append(args, s)
		}
	}
	if f.LatestOnly {
		b.WriteString(` AND a.id IN (SELECT id FROM (SELECT a2.id, ROW_NUMBER() OVER (
			PARTITION BY a2.project_id, a2.format, a2.name
			ORDER BY EXISTS (SELECT 1 FROM docker_tags t WHERE t.artifact_id=a2.id) DESC, a2.created_at DESC, a2.id DESC) AS rn
			FROM artifacts a2) r WHERE rn=1)`)
	}
	return b.String(), args
}

const latestSuccessCTE = `WITH latest AS (SELECT MAX(id) AS rid FROM scan_reports WHERE status='success' GROUP BY artifact_id) `

// VulnReport returns matching findings ordered by project, artifact name,
// version and descending score. truncated is true when Limit cut the list.
func (s *Store) VulnReport(ctx context.Context, f VulnReportFilter) (rows []*VulnReportRow, truncated bool, err error) {
	if len(f.ProjectIDs) == 0 || len(f.Formats) == 0 {
		return []*VulnReportRow{}, false, nil
	}
	limit := f.Limit
	if limit <= 0 {
		limit = 100000
	}
	cond, args := f.where()
	q := latestSuccessCTE + `SELECT p.id, p.name, a.id, a.format, a.name, a.version, a.digest, r.finished_at,
		v.vuln_id, v.severity, v.score, v.score_source, v.package, v.installed_version, v.fixed_version, v.title, v.url
		FROM latest l JOIN scan_reports r ON r.id=l.rid JOIN artifacts a ON a.id=r.artifact_id JOIN projects p ON p.id=a.project_id
		JOIN vulnerabilities v ON v.report_id=r.id
		WHERE ` + cond + `
		ORDER BY p.name, a.name, a.created_at DESC, a.id, v.score IS NULL, v.score DESC, v.vuln_id, v.package
		LIMIT ?`
	rs, err := s.DB.QueryContext(ctx, q, append(args, limit+1)...)
	if err != nil {
		return nil, false, err
	}
	defer rs.Close()
	out := []*VulnReportRow{}
	for rs.Next() {
		r := &VulnReportRow{}
		var fin sql.NullTime
		var score sql.NullFloat64
		if err := rs.Scan(&r.ProjectID, &r.Project, &r.ArtifactID, &r.Format, &r.Name, &r.Version, &r.Digest, &fin,
			&r.VulnID, &r.Severity, &score, &r.ScoreSource, &r.Package, &r.InstalledVersion, &r.FixedVersion, &r.Title, &r.URL); err != nil {
			return nil, false, err
		}
		if fin.Valid {
			t := fin.Time
			r.ScannedAt = &t
		}
		if score.Valid {
			v := score.Float64
			r.Score = &v
		}
		out = append(out, r)
	}
	if err := rs.Err(); err != nil {
		return nil, false, err
	}
	if len(out) > limit {
		return out[:limit], true, nil
	}
	return out, false, nil
}

// VulnSummaryRow aggregates the matching findings of one artifact.
type VulnSummaryRow struct {
	ProjectID  int64
	Project    string
	ArtifactID int64
	Format     string
	Name       string
	Version    string
	Digest     string
	ScannedAt  *time.Time
	Counts     map[string]int
	Total      int
	MaxScore   *float64
}

// VulnSummary returns per-artifact counts of the findings VulnReport would
// export (artifacts without matching findings are omitted).
func (s *Store) VulnSummary(ctx context.Context, f VulnReportFilter) ([]*VulnSummaryRow, error) {
	if len(f.ProjectIDs) == 0 || len(f.Formats) == 0 {
		return []*VulnSummaryRow{}, nil
	}
	limit := f.Limit
	if limit <= 0 {
		limit = 5000
	}
	cond, args := f.where()
	q := latestSuccessCTE + `SELECT p.id, p.name, a.id, a.format, a.name, a.version, a.digest, r.finished_at,
		SUM(CASE WHEN v.severity='CRITICAL' THEN 1 ELSE 0 END), SUM(CASE WHEN v.severity='HIGH' THEN 1 ELSE 0 END), SUM(CASE WHEN v.severity='MEDIUM' THEN 1 ELSE 0 END),
		SUM(CASE WHEN v.severity='LOW' THEN 1 ELSE 0 END), SUM(CASE WHEN v.severity NOT IN ('CRITICAL','HIGH','MEDIUM','LOW') THEN 1 ELSE 0 END),
		COUNT(*), MAX(v.score)
		FROM latest l JOIN scan_reports r ON r.id=l.rid JOIN artifacts a ON a.id=r.artifact_id JOIN projects p ON p.id=a.project_id
		JOIN vulnerabilities v ON v.report_id=r.id
		WHERE ` + cond + `
		GROUP BY a.id, p.id, r.id
		ORDER BY MAX(v.score) IS NULL, MAX(v.score) DESC, p.name, a.name, a.id
		LIMIT ?`
	rs, err := s.DB.QueryContext(ctx, q, append(args, limit)...)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	out := []*VulnSummaryRow{}
	for rs.Next() {
		r := &VulnSummaryRow{}
		var fin sql.NullTime
		var c, h, m, l, u int
		var maxScore sql.NullFloat64
		if err := rs.Scan(&r.ProjectID, &r.Project, &r.ArtifactID, &r.Format, &r.Name, &r.Version, &r.Digest, &fin,
			&c, &h, &m, &l, &u, &r.Total, &maxScore); err != nil {
			return nil, err
		}
		if fin.Valid {
			t := fin.Time
			r.ScannedAt = &t
		}
		r.Counts = map[string]int{"CRITICAL": c, "HIGH": h, "MEDIUM": m, "LOW": l, "UNKNOWN": u}
		if maxScore.Valid {
			v := maxScore.Float64
			r.MaxScore = &v
		}
		out = append(out, r)
	}
	if err := rs.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// DockerTagsOf returns the tags of each of the given manifest artifacts.
func (s *Store) DockerTagsOf(ctx context.Context, artifactIDs []int64) (map[int64][]string, error) {
	out := map[int64][]string{}
	for len(artifactIDs) > 0 {
		chunk := artifactIDs
		if len(chunk) > 500 {
			chunk = chunk[:500]
		}
		artifactIDs = artifactIDs[len(chunk):]
		args := make([]any, len(chunk))
		for i, id := range chunk {
			args[i] = id
		}
		rows, err := s.DB.QueryContext(ctx, `SELECT artifact_id, tag FROM docker_tags WHERE artifact_id IN (?`+strings.Repeat(",?", len(chunk)-1)+`) ORDER BY tag`, args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var id int64
			var tag string
			if err := rows.Scan(&id, &tag); err != nil {
				rows.Close()
				return nil, err
			}
			out[id] = append(out[id], tag)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}
