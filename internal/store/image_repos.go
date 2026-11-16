package store

import (
	"context"
	"time"
)

// Image repositories of a project (the «Образы» list, Harbor-style): one row
// per docker repository name, aggregated over its top-level images
// (dockerTopLevelSQL: an index stands for its platforms, attestations and
// referrers are not counted).

// ImageRepository is one docker repository of a project.
type ImageRepository struct {
	Name string `json:"name"`
	// ArtifactCount is the number of top-level images (tagged or not).
	ArtifactCount int64 `json:"artifact_count"`
	// TagCount is the number of tags of the repository.
	TagCount int64 `json:"tag_count"`
	// Size is the sum of the top-level image totals (an index: its manifest
	// plus its stored platform manifests, as DockerIndexTotals). Layers
	// shared between images are counted once per image (no deduplication).
	Size int64 `json:"size"`
	// UpdatedAt / PushedBy: the most recently pushed top-level image.
	UpdatedAt time.Time `json:"updated_at"`
	PushedBy  string    `json:"pushed_by"`
	// LatestID / LatestDigest: the most recently pushed tagged top-level
	// image (the most recent untagged one when nothing is tagged).
	LatestID     int64  `json:"-"`
	LatestDigest string `json:"-"`
	// MaxScore is the highest CVSS score of the latest scan report of each
	// top-level image of the repository (nil: unknown / no findings).
	MaxScore *float64 `json:"max_score"`
}

// RepositoryFilter selects image repositories of a project.
type RepositoryFilter struct {
	ProjectID int64
	Query     string // substring of the name (ASCII case-insensitive)
	Name      string // exact name
	// Sort: "name" (default, ascending), "updated" (newest first), "size"
	// (largest first); ties by name.
	Sort   string
	Limit  int
	Offset int
}

// repoTopSQL returns the top-level images of f as an SQL row source
// (columns of artifacts) and its arguments.
func (s *Store) repoTopSQL(f RepositoryFilter) (string, []any) {
	top, targs := dockerTopLevelSQL(s.dialect, f.ProjectID)
	q := `SELECT id, name, version, size, updated_at, metadata FROM artifacts WHERE project_id = ? AND format = 'docker' AND ` + top
	args := append([]any{f.ProjectID}, targs...)
	if f.Name != "" {
		q += ` AND name = ?`
		args = append(args, f.Name)
	}
	if f.Query != "" {
		q += ` AND name LIKE ? ESCAPE '\'`
		args = append(args, "%"+LikeEscape(f.Query)+"%")
	}
	return q, args
}

// CountImageRepositories counts the repositories matching f.
func (s *Store) CountImageRepositories(ctx context.Context, f RepositoryFilter) (int64, error) {
	top, args := s.repoTopSQL(f)
	var n int64
	err := s.DB.QueryRowContext(ctx, `SELECT COUNT(DISTINCT name) FROM (`+top+`) t`, args...).Scan(&n)
	return n, err
}

// ListImageRepositories returns one page of the repositories matching f in
// a single aggregated query.
func (s *Store) ListImageRepositories(ctx context.Context, f RepositoryFilter) ([]*ImageRepository, error) {
	top, args := s.repoTopSQL(f)
	// kids: summed size of the stored platform manifests of each index
	// (attestation entries excluded), as DockerIndexTotals.
	kids := s.dialect.pick(`SELECT p.id, SUM(c.size) AS ks
	    FROM tl p JOIN json_each(p.metadata, '$.manifests') pm
	    JOIN artifacts c ON c.project_id = ? AND c.format = 'docker' AND c.name = p.name
	                    AND c.version = json_extract(pm.value, '$.digest')
	   WHERE COALESCE(json_extract(pm.value, '$.annotations."`+DockerRefTypeAnnotation+`"'), '') <> '`+DockerAttestationRefType+`'
	     AND NOT (COALESCE(json_extract(pm.value, '$.platform.os'), '') = 'unknown' AND COALESCE(json_extract(pm.value, '$.platform.architecture'), '') = 'unknown')
	   GROUP BY p.id`,
		`SELECT p.id, CAST(SUM(c.size) AS BIGINT) AS ks
	    FROM tl p CROSS JOIN LATERAL anchorage_json_array(p.metadata, 'manifests') pm
	    JOIN artifacts c ON c.project_id = ? AND c.format = 'docker' AND c.name = p.name
	                    AND c.version = pm ->> 'digest'
	   WHERE COALESCE(pm -> 'annotations' ->> '`+DockerRefTypeAnnotation+`', '') <> '`+DockerAttestationRefType+`'
	     AND NOT (COALESCE(pm -> 'platform' ->> 'os', '') = 'unknown' AND COALESCE(pm -> 'platform' ->> 'architecture', '') = 'unknown')
	   GROUP BY p.id`)
	args = append(args, f.ProjectID, f.ProjectID)
	order := `r.name`
	switch f.Sort {
	case "updated":
		order = `la.updated_at DESC, la.id DESC, r.name`
	case "size":
		order = `r.sz DESC, r.name`
	}
	q := `WITH tl AS (` + top + `),
kids AS (` + kids + `),
ranked AS (
  SELECT t.id, t.name, t.size + COALESCE(k.ks, 0) AS total,
         ROW_NUMBER() OVER (PARTITION BY t.name ORDER BY t.updated_at DESC, t.id DESC) AS rn_any,
         ROW_NUMBER() OVER (PARTITION BY t.name ORDER BY
           CASE WHEN EXISTS (SELECT 1 FROM docker_tags dt WHERE dt.artifact_id = t.id) THEN 0 ELSE 1 END, t.updated_at DESC, t.id DESC) AS rn_tag,
         (SELECT sr.max_score FROM scan_reports sr WHERE sr.artifact_id = t.id ORDER BY sr.id DESC LIMIT 1) AS score
    FROM tl t LEFT JOIN kids k ON k.id = t.id
),
repos AS (
  SELECT name, COUNT(*) AS n, SUM(total) AS sz,
         MAX(CASE WHEN rn_any = 1 THEN id END) AS any_id,
         MAX(CASE WHEN rn_tag = 1 THEN id END) AS tag_id,
         MAX(score) AS ms
    FROM ranked GROUP BY name
)
SELECT r.name, r.n, ` + s.dialect.pick(`r.sz`, `CAST(r.sz AS BIGINT)`) + `, COALESCE(tc.n, 0), r.ms,
       la.updated_at, la.pushed_by, lt.id, lt.version
  FROM repos r
  JOIN artifacts la ON la.id = r.any_id
  JOIN artifacts lt ON lt.id = r.tag_id
  LEFT JOIN (SELECT repository, COUNT(*) AS n FROM docker_tags WHERE project_id = ? GROUP BY repository) tc ON tc.repository = r.name
 ORDER BY ` + order
	if f.Limit > 0 {
		q += ` LIMIT ? OFFSET ?`
		args = append(args, f.Limit, f.Offset)
	}
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*ImageRepository{}
	for rows.Next() {
		r := &ImageRepository{}
		if err := rows.Scan(&r.Name, &r.ArtifactCount, &r.Size, &r.TagCount, &r.MaxScore, &r.UpdatedAt, &r.PushedBy, &r.LatestID, &r.LatestDigest); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
