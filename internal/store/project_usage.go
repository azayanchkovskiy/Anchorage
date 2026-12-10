package store

import (
	"context"
	"time"
)

// Batch forms of QuotaUsage and CountArtifacts, keyed by project ID. The
// projects list (GET /api/v1/projects) renders one row per project; calling
// the per-project methods there is an N+1 (several queries per project). The
// batch methods below compute the same numbers for all projects at once with
// a fixed number of GROUP BY queries, and the handler picks out the projects
// the caller may see. A project with no artifacts is simply absent from the
// result (usage 0, zero counts).

// UsageByProject returns ProjectQuotaUsage for every project, keyed by project
// ID, in three aggregate queries. It mirrors ProjectQuotaUsage +
// DockerProjectUsage exactly, only grouped by project_id (blob dedup by digest
// stays within each project). The upload window is the same as QuotaUsage
// (UploadStaleAfter); no upload is excluded.
func (s *Store) UsageByProject(ctx context.Context) (map[int64]int64, error) {
	out := map[int64]int64{}
	add := func(id, n int64) { out[id] += n }

	// Non-docker artifacts: plain size sum.
	if err := s.sumByProject(ctx, `SELECT project_id, COALESCE(SUM(size), 0) FROM artifacts WHERE format<>? GROUP BY project_id`,
		[]any{FormatDocker}, add); err != nil {
		return nil, err
	}

	// Docker blobs, manifest bodies and non-foreign layers, deduplicated by
	// digest within each project.
	blobQ := `WITH refs(project_id, digest, size) AS (
		  SELECT project_id, digest, size FROM docker_blob_links
		  UNION ALL
		  SELECT project_id, digest, CAST(COALESCE(json_extract(metadata,'$.manifest_size'), 0) AS INTEGER)
		    FROM artifacts WHERE format=?1
		  UNION ALL
		  SELECT a.project_id, json_extract(l.value,'$.digest'),
		         CAST(COALESCE((SELECT MAX(b.size) FROM docker_blob_links b WHERE b.digest=json_extract(l.value,'$.digest')),
		                       json_extract(l.value,'$.size'), 0) AS INTEGER)
		    FROM artifacts a, json_each(a.metadata,'$.layers') l
		    WHERE a.format=?1 AND json_type(l.value,'$.urls') IS NULL
		)
		SELECT project_id, COALESCE(SUM(sz), 0) FROM (SELECT project_id, MAX(size) AS sz FROM refs WHERE digest IS NOT NULL GROUP BY project_id, digest) GROUP BY project_id`
	if s.dialect == dialectPostgres {
		blobQ = `WITH refs(project_id, digest, size) AS (
		  SELECT project_id, digest, size FROM docker_blob_links
		  UNION ALL
		  SELECT project_id, digest, COALESCE(CAST(metadata::jsonb ->> 'manifest_size' AS BIGINT), 0)
		    FROM artifacts WHERE format=?1
		  UNION ALL
		  SELECT a.project_id, l ->> 'digest',
		         COALESCE((SELECT MAX(b.size) FROM docker_blob_links b WHERE b.digest = l ->> 'digest'),
		                  CAST(l ->> 'size' AS BIGINT), 0)
		    FROM artifacts a, anchorage_json_array(a.metadata, 'layers') l
		    WHERE a.format=?1 AND l -> 'urls' IS NULL
		)
		SELECT project_id, CAST(COALESCE(SUM(sz), 0) AS BIGINT) FROM (SELECT project_id, MAX(size) AS sz FROM refs WHERE digest IS NOT NULL GROUP BY project_id, digest) m GROUP BY project_id`
	}
	if err := s.sumByProject(ctx, blobQ, []any{FormatDocker}, add); err != nil {
		return nil, err
	}

	// Recent docker uploads still counting toward the quota.
	since := time.Now().Add(-UploadStaleAfter).Unix()
	if err := s.sumByProject(ctx, `SELECT project_id, COALESCE(SUM(size), 0) FROM docker_uploads WHERE updated_unix>=? GROUP BY project_id`,
		[]any{since}, add); err != nil {
		return nil, err
	}
	return out, nil
}

// sumByProject runs query (it must select project_id and a single integer in
// that order) and calls add for every row.
func (s *Store) sumByProject(ctx context.Context, query string, args []any, add func(id, n int64)) error {
	rows, err := s.DB.QueryContext(ctx, query, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id, n int64
		if err := rows.Scan(&id, &n); err != nil {
			return err
		}
		add(id, n)
	}
	return rows.Err()
}

// CountArtifactsByProject counts artifacts by format for every project in one
// GROUP BY query (same rules as CountArtifacts: docker counts top-level images
// only). Projects with no artifacts are absent from the map; use
// ZeroArtifactCounts for those.
func (s *Store) CountArtifactsByProject(ctx context.Context) (map[int64]*ArtifactCounts, error) {
	out := map[int64]*ArtifactCounts{}
	top, _ := dockerTopLevelSQL(s.dialect, 0)
	rows, err := s.DB.QueryContext(ctx, `SELECT project_id, format, COUNT(*), COUNT(DISTINCT name) FROM artifacts WHERE `+top+` GROUP BY project_id, format`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var pid int64
		var f string
		var n, names int64
		if err := rows.Scan(&pid, &f, &n, &names); err != nil {
			return nil, err
		}
		c := out[pid]
		if c == nil {
			c = ZeroArtifactCounts()
			out[pid] = c
		}
		c.ByFormat[f] = n
		if f == FormatDocker {
			c.Images += n
			c.Repositories = names
		} else {
			c.Packages += n
		}
	}
	return out, rows.Err()
}

// ZeroArtifactCounts is an all-zero ArtifactCounts with every format present.
func ZeroArtifactCounts() *ArtifactCounts {
	return &ArtifactCounts{ByFormat: map[string]int64{FormatDocker: 0, FormatPyPI: 0, FormatComposer: 0, FormatGo: 0, FormatNpm: 0}}
}
