package store

// Migration 501: CVSS base scores of findings and the highest score of a
// report. Findings stored before have NULL scores (shown as unknown until
// the artifact is rescanned).
func init() {
	RegisterMigration(501, "ops_vuln_scores", `
ALTER TABLE vulnerabilities ADD COLUMN score REAL;
ALTER TABLE vulnerabilities ADD COLUMN score_source TEXT NOT NULL DEFAULT '';
ALTER TABLE scan_reports ADD COLUMN max_score REAL;
`)
}
