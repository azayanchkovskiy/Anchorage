package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"time"
)

func init() {
	RegisterMigration(400, "scan", `
CREATE TABLE scan_reports (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  artifact_id INTEGER NOT NULL REFERENCES artifacts(id) ON DELETE CASCADE,
  scanner TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL,
  error TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMP NOT NULL,
  started_at TIMESTAMP,
  finished_at TIMESTAMP,
  summary TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX scan_reports_artifact ON scan_reports(artifact_id, id);
CREATE INDEX scan_reports_status ON scan_reports(status);
CREATE TABLE vulnerabilities (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  report_id INTEGER NOT NULL REFERENCES scan_reports(id) ON DELETE CASCADE,
  vuln_id TEXT NOT NULL,
  package TEXT NOT NULL DEFAULT '',
  installed_version TEXT NOT NULL DEFAULT '',
  fixed_version TEXT NOT NULL DEFAULT '',
  severity TEXT NOT NULL DEFAULT 'UNKNOWN',
  title TEXT NOT NULL DEFAULT '',
  url TEXT NOT NULL DEFAULT ''
);
CREATE INDEX vulnerabilities_report ON vulnerabilities(report_id);
`)
}

// Scan report statuses.
const (
	ScanPending = "pending"
	ScanRunning = "running"
	ScanSuccess = "success"
	ScanError   = "error"
)

// ScanReport is one scan run of an artifact. Summary maps severity
// (CRITICAL, HIGH, MEDIUM, LOW, UNKNOWN) to the number of findings.
type ScanReport struct {
	ID         int64          `json:"id"`
	ArtifactID int64          `json:"artifact_id"`
	Scanner    string         `json:"scanner"`
	Status     string         `json:"status"`
	Error      string         `json:"error,omitempty"`
	CreatedAt  time.Time      `json:"created_at"`
	StartedAt  *time.Time     `json:"started_at,omitempty"`
	FinishedAt *time.Time     `json:"finished_at,omitempty"`
	Summary    map[string]int `json:"summary"`
	// MaxScore is the highest CVSS base score among the findings (migration
	// 501), nil when unknown or the report has no findings.
	MaxScore *float64 `json:"max_score"`
}

// Vulnerability is one finding of a scan report.
type Vulnerability struct {
	ID               int64  `json:"-"`
	ReportID         int64  `json:"-"`
	VulnID           string `json:"id"`
	Package          string `json:"package"`
	InstalledVersion string `json:"installed_version"`
	FixedVersion     string `json:"fixed_version,omitempty"`
	Severity         string `json:"severity"`
	Title            string `json:"title,omitempty"`
	URL              string `json:"url,omitempty"`
	// Score is the CVSS base score 0-10 (nil = unknown); ScoreSource tells
	// where it came from: "cvss_v3", "cvss_v2", "nvd", "ghsa", ... or
	// "severity" for a representative score derived from the level.
	Score       *float64 `json:"score"`
	ScoreSource string   `json:"score_source,omitempty"`
}

const scanReportCols = `id, artifact_id, scanner, status, error, created_at, started_at, finished_at, summary, max_score`

func scanScanReport(row interface{ Scan(...any) error }) (*ScanReport, error) {
	r := &ScanReport{}
	var st, fin sql.NullTime
	var sum string
	var maxScore sql.NullFloat64
	if err := row.Scan(&r.ID, &r.ArtifactID, &r.Scanner, &r.Status, &r.Error, &r.CreatedAt, &st, &fin, &sum, &maxScore); err != nil {
		return nil, notFound(err)
	}
	if maxScore.Valid {
		v := maxScore.Float64
		r.MaxScore = &v
	}
	if st.Valid {
		t := st.Time
		r.StartedAt = &t
	}
	if fin.Valid {
		t := fin.Time
		r.FinishedAt = &t
	}
	r.Summary = map[string]int{}
	_ = json.Unmarshal([]byte(sum), &r.Summary)
	return r, nil
}

func scanSummaryJSON(m map[string]int) string {
	if m == nil {
		return "{}"
	}
	b, _ := json.Marshal(m)
	return string(b)
}

func (s *Store) CreateScanReport(ctx context.Context, r *ScanReport) error {
	r.CreatedAt = now()
	if r.Status == "" {
		r.Status = ScanPending
	}
	if r.Summary == nil {
		r.Summary = map[string]int{}
	}
	err := s.DB.QueryRowContext(ctx, `INSERT INTO scan_reports(artifact_id,scanner,status,error,created_at,started_at,finished_at,summary) VALUES(?,?,?,?,?,?,?,?) RETURNING id`,
		r.ArtifactID, r.Scanner, r.Status, r.Error, r.CreatedAt, r.StartedAt, r.FinishedAt, scanSummaryJSON(r.Summary)).Scan(&r.ID)
	if err != nil {
		return err
	}
	return nil
}

// UpdateScanReport stores scanner, status, error, timestamps and summary.
func (s *Store) UpdateScanReport(ctx context.Context, r *ScanReport) error {
	res, err := s.DB.ExecContext(ctx, `UPDATE scan_reports SET scanner=?, status=?, error=?, started_at=?, finished_at=?, summary=?, max_score=? WHERE id=?`,
		r.Scanner, r.Status, r.Error, r.StartedAt, r.FinishedAt, scanSummaryJSON(r.Summary), r.MaxScore, r.ID)
	return affected(res, err)
}

// ClaimScanReport atomically moves a pending report to running. It returns
// false if the report is no longer pending (claimed by someone else or gone).
func (s *Store) ClaimScanReport(ctx context.Context, id int64) (bool, error) {
	res, err := s.DB.ExecContext(ctx, `UPDATE scan_reports SET status=?, started_at=? WHERE id=? AND status=?`, ScanRunning, now(), id, ScanPending)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

func (s *Store) GetScanReport(ctx context.Context, id int64) (*ScanReport, error) {
	return scanScanReport(s.DB.QueryRowContext(ctx, `SELECT `+scanReportCols+` FROM scan_reports WHERE id=?`, id))
}

// LatestScanReport returns the newest report (any status) of the artifact.
func (s *Store) LatestScanReport(ctx context.Context, artifactID int64) (*ScanReport, error) {
	return scanScanReport(s.DB.QueryRowContext(ctx, `SELECT `+scanReportCols+` FROM scan_reports WHERE artifact_id=? ORDER BY id DESC LIMIT 1`, artifactID))
}

// LatestScanReportWithStatus returns the newest report of the artifact
// having one of the given statuses.
func (s *Store) LatestScanReportWithStatus(ctx context.Context, artifactID int64, statuses ...string) (*ScanReport, error) {
	q := `SELECT ` + scanReportCols + ` FROM scan_reports WHERE artifact_id=?`
	args := []any{artifactID}
	if len(statuses) > 0 {
		q += ` AND status IN (` + scanPlaceholders(len(statuses)) + `)`
		for _, st := range statuses {
			args = append(args, st)
		}
	}
	q += ` ORDER BY id DESC LIMIT 1`
	return scanScanReport(s.DB.QueryRowContext(ctx, q, args...))
}

// LatestScanReports returns the newest report for each of the given
// artifacts (artifacts without reports are absent from the map).
func (s *Store) LatestScanReports(ctx context.Context, artifactIDs []int64) (map[int64]*ScanReport, error) {
	out := map[int64]*ScanReport{}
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
		rows, err := s.DB.QueryContext(ctx, `SELECT `+scanReportCols+` FROM scan_reports WHERE id IN (
			SELECT MAX(id) FROM scan_reports WHERE artifact_id IN (`+scanPlaceholders(len(chunk))+`) GROUP BY artifact_id)`, args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			r, err := scanScanReport(rows)
			if err != nil {
				rows.Close()
				return nil, err
			}
			out[r.ArtifactID] = r
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// ListPendingScans returns reports in pending or running state, oldest first
// (used to recover the queue after a restart).
func (s *Store) ListPendingScans(ctx context.Context) ([]*ScanReport, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+scanReportCols+` FROM scan_reports WHERE status IN (?,?) ORDER BY id`, ScanPending, ScanRunning)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*ScanReport
	for rows.Next() {
		r, err := scanScanReport(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ResetRunningScans moves reports stuck in "running" back to "pending"
// (call once at startup, before workers run).
func (s *Store) ResetRunningScans(ctx context.Context) (int64, error) {
	res, err := s.DB.ExecContext(ctx, `UPDATE scan_reports SET status=?, started_at=NULL WHERE status=?`, ScanPending, ScanRunning)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// PruneScanReports keeps only the newest `keep` finished reports of an artifact.
func (s *Store) PruneScanReports(ctx context.Context, artifactID int64, keep int) error {
	_, err := s.DB.ExecContext(ctx, `DELETE FROM scan_reports WHERE artifact_id=? AND status IN (?,?) AND id NOT IN (
		SELECT id FROM scan_reports WHERE artifact_id=? AND status IN (?,?) ORDER BY id DESC LIMIT ?)`,
		artifactID, ScanSuccess, ScanError, artifactID, ScanSuccess, ScanError, keep)
	return err
}

func (s *Store) ListVulnerabilities(ctx context.Context, reportID int64) ([]*Vulnerability, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id, report_id, vuln_id, package, installed_version, fixed_version, severity, title, url, score, score_source
		FROM vulnerabilities WHERE report_id=? ORDER BY id`, reportID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Vulnerability
	for rows.Next() {
		v := &Vulnerability{}
		var score sql.NullFloat64
		if err := rows.Scan(&v.ID, &v.ReportID, &v.VulnID, &v.Package, &v.InstalledVersion, &v.FixedVersion, &v.Severity, &v.Title, &v.URL, &score, &v.ScoreSource); err != nil {
			return nil, err
		}
		if score.Valid {
			f := score.Float64
			v.Score = &f
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// ReplaceVulnerabilities atomically replaces all findings of a report.
func (s *Store) ReplaceVulnerabilities(ctx context.Context, reportID int64, vulns []Vulnerability) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM vulnerabilities WHERE report_id=?`, reportID); err != nil {
		return err
	}
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO vulnerabilities(report_id,vuln_id,package,installed_version,fixed_version,severity,title,url,score,score_source) VALUES(?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, v := range vulns {
		if _, err := stmt.ExecContext(ctx, reportID, v.VulnID, v.Package, v.InstalledVersion, v.FixedVersion, v.Severity, v.Title, v.URL, v.Score, v.ScoreSource); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func scanPlaceholders(n int) string {
	if n <= 0 {
		return ""
	}
	return strings.TrimSuffix(strings.Repeat("?,", n), ",")
}

// DeleteScanReport removes one report (its findings cascade).
func (s *Store) DeleteScanReport(ctx context.Context, id int64) error {
	_, err := s.DB.ExecContext(ctx, `DELETE FROM scan_reports WHERE id=?`, id)
	return err
}
