package store

import (
	"context"
	"time"
)

// Helpers for the package formats (pypi, composer, go). No tables of their
// own: packages use the core artifacts / artifact_files tables.

// Migration 103 (core range, R11-10): artifacts looked up by format and name
// across projects (ecosystems API, usage joins); artifacts_lookup starts
// with project_id and does not serve them.
func init() {
	RegisterMigration(103, "artifacts_format_name", `
CREATE INDEX artifacts_format_name ON artifacts(format, name, project_id);
`)
}

// ListPackageNames returns the distinct artifact names of a format in a project, sorted.
func (s *Store) ListPackageNames(ctx context.Context, projectID int64, format string) ([]string, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT DISTINCT name FROM artifacts WHERE project_id=? AND format=? ORDER BY name`, projectID, format)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// ListFormatArtifacts returns all artifacts of format in the given projects
// (none when projectIDs is empty), optionally filtered by a name substring
// (query) or an exact name. Metadata is not loaded.
func (s *Store) ListFormatArtifacts(ctx context.Context, format string, projectIDs []int64, query, name string) ([]*Artifact, error) {
	var out []*Artifact
	for len(projectIDs) > 0 {
		chunk := projectIDs
		if len(chunk) > 500 {
			chunk = chunk[:500]
		}
		projectIDs = projectIDs[len(chunk):]
		q := `SELECT id, project_id, format, name, version, digest, size, media_type, '{}', pushed_by, created_at, updated_at
			FROM artifacts WHERE format=? AND project_id IN (` + scanPlaceholders(len(chunk)) + `)`
		args := []any{format}
		for _, id := range chunk {
			args = append(args, id)
		}
		if query != "" {
			q += ` AND name LIKE ? ESCAPE '\'`
			args = append(args, "%"+LikeEscape(query)+"%")
		}
		if name != "" {
			q += ` AND name=?`
			args = append(args, name)
		}
		rows, err := s.DB.QueryContext(ctx, q, args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			a, err := scanArtifact(rows)
			if err != nil {
				rows.Close()
				return nil, err
			}
			out = append(out, a)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (s *Store) VisitPackageVersions(ctx context.Context, format string, projectIDs []int64, query string, visit func(Artifact)) error {
	v := Artifact{Format: format}
	for len(projectIDs) > 0 {
		n := min(len(projectIDs), 500)
		q := `SELECT id,project_id,name,version,size,created_at,updated_at FROM artifacts WHERE format=? AND project_id IN (` + scanPlaceholders(n) + `)`
		args := make([]any, n+1)
		args[0] = format
		for i, id := range projectIDs[:n] {
			args[i+1] = id
		}
		projectIDs = projectIDs[n:]
		if query != "" {
			q += ` AND name LIKE ? ESCAPE '\'`
			args = append(args, "%"+LikeEscape(query)+"%")
		}
		rows, err := s.DB.QueryContext(ctx, q, args...)
		if err != nil {
			return err
		}
		for rows.Next() {
			if err := rows.Scan(&v.ID, &v.ProjectID, &v.Name, &v.Version, &v.Size, &v.CreatedAt, &v.UpdatedAt); err != nil {
				rows.Close()
				return err
			}
			visit(v)
		}
		if err := rows.Err(); err != nil {
			return err
		}
	}
	return nil
}

type PackageVersion struct {
	ID        int64
	Name      string
	Version   string
	CreatedAt time.Time
}

func (s *Store) ListFormatVersions(ctx context.Context, format string, projectIDs []int64) ([][]PackageVersion, error) {
	db := s.versionReaders
	if db == nil {
		db = s.DB
	}
	var blocks [][]PackageVersion
	var v PackageVersion
	for len(projectIDs) > 0 {
		n := min(len(projectIDs), 500)
		args := make([]any, n+1)
		args[0] = format
		for i, id := range projectIDs[:n] {
			args[i+1] = id
		}
		projectIDs = projectIDs[n:]
		rows, err := db.QueryContext(ctx, `SELECT id, name, version, created_at FROM artifacts WHERE format=? AND project_id IN (`+scanPlaceholders(n)+`)`, args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			if err := rows.Scan(&v.ID, &v.Name, &v.Version, &v.CreatedAt); err != nil {
				rows.Close()
				return nil, err
			}
			if len(blocks) == 0 || len(blocks[len(blocks)-1]) == cap(blocks[len(blocks)-1]) {
				blocks = append(blocks, make([]PackageVersion, 0, 512))
			}
			last := len(blocks) - 1
			blocks[last] = append(blocks[last], v)
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	return blocks, nil
}

// LatestSuccessfulScanReports returns the newest successful report of each
// artifact (artifacts without one are absent).
func (s *Store) LatestSuccessfulScanReports(ctx context.Context, artifactIDs []int64) (map[int64]*ScanReport, error) {
	out := map[int64]*ScanReport{}
	for len(artifactIDs) > 0 {
		chunk := artifactIDs
		if len(chunk) > 500 {
			chunk = chunk[:500]
		}
		artifactIDs = artifactIDs[len(chunk):]
		args := []any{ScanSuccess}
		for _, id := range chunk {
			args = append(args, id)
		}
		rows, err := s.DB.QueryContext(ctx, `SELECT `+scanReportCols+` FROM scan_reports WHERE id IN (
			SELECT MAX(id) FROM scan_reports WHERE status=? AND artifact_id IN (`+scanPlaceholders(len(chunk))+`) GROUP BY artifact_id)`, args...)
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
