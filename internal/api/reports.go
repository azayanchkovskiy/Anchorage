package api

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"anchorage/internal/app"
	"anchorage/internal/auth"
	"anchorage/internal/store"
)

// Vulnerability reports (export for information security):
//
//	GET /api/v1/reports/vulnerabilities?type=images|packages&project=&min_score=&severity=&format=csv|json
//	GET /api/v1/reports/vulnerabilities/summary?type=...&project=&min_score=&severity=
//
// Rows come from the latest successful scan of each artifact in the
// projects the caller can read. CSV is UTF-8 with BOM and ";" separator
// (opens directly in Excel with Russian regional settings); cells starting
// with = + - @ (or a tab / CR) are prefixed with an apostrophe so they are
// never evaluated as formulas.

// maxReportRows bounds one export (header X-Anchorage-Truncated: true when cut).
const maxReportRows = 100000

type reportRow struct {
	Project          string     `json:"project"`
	Kind             string     `json:"kind"` // image | package
	Ecosystem        string     `json:"ecosystem"`
	Name             string     `json:"name"`
	Version          string     `json:"version"`
	Tags             []string   `json:"tags"`
	Digest           string     `json:"digest"`
	VulnID           string     `json:"vuln_id"`
	Severity         string     `json:"severity"`
	Score            *float64   `json:"score"`
	ScoreSource      string     `json:"score_source,omitempty"`
	Package          string     `json:"package"`
	InstalledVersion string     `json:"installed_version"`
	FixedVersion     string     `json:"fixed_version"`
	Title            string     `json:"title"`
	URL              string     `json:"url"`
	ScannedAt        *time.Time `json:"scanned_at"`
}

func reportEcosystem(format string) string {
	if format == store.FormatDocker {
		return "docker"
	}
	for _, e := range store.Ecosystems {
		if e.Format == format {
			return e.ID
		}
	}
	return format
}

func reportKind(format string) string {
	if format == store.FormatDocker {
		return "image"
	}
	return "package"
}

var reportSeverities = map[string]string{"CRITICAL": "CRITICAL", "HIGH": "HIGH", "MEDIUM": "MEDIUM", "MODERATE": "MEDIUM", "LOW": "LOW", "UNKNOWN": "UNKNOWN"}

// reportFilter parses the common query parameters. It writes the error
// response and returns ok=false on failure.
func (m *Module) reportFilter(w http.ResponseWriter, r *http.Request) (f store.VulnReportFilter, typ string, ok bool) {
	p := principal(r)
	if !p.Authenticated() {
		deny(w, r)
		return f, "", false
	}
	q := r.URL.Query()
	typ = strings.ToLower(strings.TrimSpace(q.Get("type")))
	if typ == "" {
		typ = store.CategoryImages
	}
	f.Formats = store.CategoryFormats(typ)
	if f.Formats == nil {
		badRequest(w, "type: допустимо images или packages")
		return f, "", false
	}
	if v := strings.TrimSpace(q.Get("min_score")); v != "" {
		s, err := strconv.ParseFloat(strings.ReplaceAll(v, ",", "."), 64)
		if err != nil || s < 0 || s > 10 {
			badRequest(w, "min_score: число от 0 до 10")
			return f, "", false
		}
		f.MinScore = s
	}
	// versions=latest (default): only the freshest version of each package
	// and the freshest image of each repository; versions=all: every version.
	switch v := strings.ToLower(strings.TrimSpace(q.Get("versions"))); v {
	case "", "latest":
		f.LatestOnly = true
	case "all":
	default:
		badRequest(w, "versions: допустимо latest или all")
		return f, "", false
	}
	seen := map[string]bool{}
	for _, sv := range strings.Split(q.Get("severity"), ",") {
		sv = strings.ToUpper(strings.TrimSpace(sv))
		if sv == "" {
			continue
		}
		n, ok := reportSeverities[sv]
		if !ok {
			badRequest(w, "severity: допустимо CRITICAL, HIGH, MEDIUM, LOW, UNKNOWN (через запятую)")
			return f, "", false
		}
		if !seen[n] {
			seen[n] = true
			f.Severities = append(f.Severities, n)
		}
	}
	if name := strings.TrimSpace(q.Get("project")); name != "" {
		proj, err := m.d.Store.GetProjectByName(r.Context(), name)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			m.internal(w, r, err)
			return f, "", false
		}
		if err != nil || !m.visible(r.Context(), p, proj) || !m.d.Auth.Can(r.Context(), p, proj, auth.ActionRead) {
			notFound(w, "project")
			return f, "", false
		}
		f.ProjectIDs = []int64{proj.ID}
		return f, typ, true
	}
	projects, err := m.d.Store.ListProjects(r.Context())
	if err != nil {
		m.internal(w, r, err)
		return f, "", false
	}
	for _, proj := range projects {
		if m.visible(r.Context(), p, proj) && m.d.Auth.Can(r.Context(), p, proj, auth.ActionRead) {
			f.ProjectIDs = append(f.ProjectIDs, proj.ID)
		}
	}
	return f, typ, true
}

func (m *Module) vulnReport(w http.ResponseWriter, r *http.Request) {
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "csv"
	}
	if format != "csv" && format != "json" {
		badRequest(w, "format: допустимо csv или json")
		return
	}
	f, typ, ok := m.reportFilter(w, r)
	if !ok {
		return
	}
	f.Limit = maxReportRows
	rows, truncated, err := m.d.Store.VulnReport(r.Context(), f)
	if err != nil {
		m.internal(w, r, err)
		return
	}
	var dockerIDs []int64
	seen := map[int64]bool{}
	for _, row := range rows {
		if row.Format == store.FormatDocker && !seen[row.ArtifactID] {
			seen[row.ArtifactID] = true
			dockerIDs = append(dockerIDs, row.ArtifactID)
		}
	}
	tags, err := m.d.Store.DockerTagsOf(r.Context(), dockerIDs)
	if err != nil {
		m.internal(w, r, err)
		return
	}
	out := make([]reportRow, 0, len(rows))
	for _, row := range rows {
		t := tags[row.ArtifactID]
		if t == nil {
			t = []string{}
		}
		out = append(out, reportRow{Project: row.Project, Kind: reportKind(row.Format), Ecosystem: reportEcosystem(row.Format), Name: row.Name,
			Version: row.Version, Tags: t, Digest: row.Digest, VulnID: row.VulnID, Severity: row.Severity, Score: row.Score,
			ScoreSource: row.ScoreSource, Package: row.Package, InstalledVersion: row.InstalledVersion, FixedVersion: row.FixedVersion,
			Title: row.Title, URL: row.URL, ScannedAt: row.ScannedAt})
	}
	filename := "vulnerabilities-" + typ + "-" + time.Now().UTC().Format("2006-01-02") + "." + format
	h := w.Header()
	h.Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	if truncated {
		h.Set("X-Anchorage-Truncated", "true")
	}
	m.audit(r, nil, "export_vulnerabilities", "report:"+typ, strconv.Itoa(len(out))+" строк, "+format)
	if format == "json" {
		h.Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(out)
		return
	}
	h.Set("Content-Type", "text/csv; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_ = writeVulnCSV(w, out)
}

// csvHeader is the header row of the CSV export.
var csvHeader = []string{"Проект", "Тип", "Экосистема", "Имя", "Версия", "Теги", "Digest", "Уязвимость", "Уровень", "CVSS",
	"Источник оценки", "Пакет", "Установленная версия", "Исправлено в", "Описание", "Ссылка", "Дата сканирования (UTC)"}

// csvCell neutralises spreadsheet formulas (CSV injection).
func csvCell(s string) string {
	if s == "" {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + s
	}
	return s
}

// writeVulnCSV writes rows as UTF-8 CSV with BOM, ";" separator and CRLF
// line ends; scores use a decimal comma.
func writeVulnCSV(w interface{ Write([]byte) (int, error) }, rows []reportRow) error {
	if _, err := w.Write([]byte("\xEF\xBB\xBF")); err != nil {
		return err
	}
	cw := csv.NewWriter(w)
	cw.Comma = ';'
	cw.UseCRLF = true
	if err := cw.Write(csvHeader); err != nil {
		return err
	}
	kinds := map[string]string{"image": "образ", "package": "пакет"}
	for _, r := range rows {
		score := ""
		if r.Score != nil {
			score = strings.Replace(strconv.FormatFloat(*r.Score, 'f', 1, 64), ".", ",", 1)
		}
		scanned := ""
		if r.ScannedAt != nil {
			scanned = r.ScannedAt.UTC().Format("2006-01-02 15:04:05")
		}
		rec := []string{r.Project, kinds[r.Kind], r.Ecosystem, r.Name, r.Version, strings.Join(r.Tags, ", "), r.Digest, r.VulnID,
			r.Severity, score, r.ScoreSource, r.Package, r.InstalledVersion, r.FixedVersion, r.Title, r.URL, scanned}
		for i := range rec {
			rec[i] = csvCell(rec[i])
		}
		if err := cw.Write(rec); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

type summaryRow struct {
	ArtifactID int64          `json:"artifact_id"`
	Project    string         `json:"project"`
	Kind       string         `json:"kind"`
	Ecosystem  string         `json:"ecosystem"`
	Name       string         `json:"name"`
	Version    string         `json:"version"`
	Digest     string         `json:"digest"`
	Tags       []string       `json:"tags"`
	Counts     map[string]int `json:"counts"`
	Total      int            `json:"total"`
	MaxScore   *float64       `json:"max_score"`
	ScannedAt  *time.Time     `json:"scanned_at"`
}

func (m *Module) vulnReportSummary(w http.ResponseWriter, r *http.Request) {
	f, _, ok := m.reportFilter(w, r)
	if !ok {
		return
	}
	f.Limit = 5000
	rows, err := m.d.Store.VulnSummary(r.Context(), f)
	if err != nil {
		m.internal(w, r, err)
		return
	}
	var ids []int64
	for _, row := range rows {
		if row.Format == store.FormatDocker {
			ids = append(ids, row.ArtifactID)
		}
	}
	tags, err := m.d.Store.DockerTagsOf(r.Context(), ids)
	if err != nil {
		m.internal(w, r, err)
		return
	}
	items := []summaryRow{}
	vulns := 0
	for _, row := range rows {
		t := tags[row.ArtifactID]
		if t == nil {
			t = []string{}
		}
		vulns += row.Total
		items = append(items, summaryRow{ArtifactID: row.ArtifactID, Project: row.Project, Kind: reportKind(row.Format), Ecosystem: reportEcosystem(row.Format),
			Name: row.Name, Version: row.Version, Digest: row.Digest, Tags: t, Counts: row.Counts, Total: row.Total, MaxScore: row.MaxScore,
			ScannedAt: row.ScannedAt})
	}
	app.WriteJSON(w, http.StatusOK, map[string]any{"items": items, "artifacts": len(items), "vulnerabilities": vulns})
}
