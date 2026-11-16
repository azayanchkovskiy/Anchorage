package store

import (
	"context"
	"encoding/json"
	"sort"
	"strings"
)

// npm registry state (migrations 304, 305; internal/packages/npm):
//
//   - projects.npm_proxy_url: upstream registry of the project's npm proxy
//     ("" = hosted only).
//   - npm_packages: one row per package name that has (or had) hosted
//     versions in the project. hosted = 1 is sticky: deleting single
//     versions keeps the name reserved, so the upstream is never consulted
//     for it (dependency confusion). Unpublishing the whole package removes
//     the row (and its dist-tags).
//   - npm_dist_tags: dist-tags of hosted packages (tag -> version).
//   - package_frameworks: framework markers of package versions (e.g.
//     "vue"), deleted with the artifact.
func init() {
	RegisterMigration(304, "npm", `
CREATE TABLE npm_packages (
  project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  hosted INTEGER NOT NULL DEFAULT 0,
  updated_at TIMESTAMP NOT NULL,
  PRIMARY KEY (project_id, name)
);
CREATE TABLE npm_dist_tags (
  project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  tag TEXT NOT NULL,
  version TEXT NOT NULL,
  updated_at TIMESTAMP NOT NULL,
  PRIMARY KEY (project_id, name, tag)
);
CREATE TABLE package_frameworks (
  artifact_id INTEGER NOT NULL REFERENCES artifacts(id) ON DELETE CASCADE,
  framework TEXT NOT NULL,
  PRIMARY KEY (artifact_id, framework)
);
CREATE INDEX package_frameworks_framework ON package_frameworks(framework, artifact_id);
`)
	// The column has a migration of its own, so a schema rebuilt without
	// it (tests downgrading the projects table) gets it back.
	RegisterMigration(305, "projects_npm_proxy_url", `
ALTER TABLE projects ADD COLUMN npm_proxy_url TEXT NOT NULL DEFAULT '';
`)
}

// Package frameworks (package_frameworks.framework).
const FrameworkVue = "vue"

// Frameworks lists the known framework markers in display order.
var Frameworks = []string{FrameworkVue}

// NpmReserve marks name as hosted in the project (sticky, see npm_packages).
func (s *Store) NpmReserve(ctx context.Context, projectID int64, name string) error {
	_, err := s.DB.ExecContext(ctx, `INSERT INTO npm_packages(project_id, name, hosted, updated_at) VALUES(?,?,1,?)
		ON CONFLICT(project_id, name) DO UPDATE SET hosted = 1, updated_at = excluded.updated_at`, projectID, name, now())
	return err
}

// NpmHosted reports whether name is reserved for hosted versions in the project.
func (s *Store) NpmHosted(ctx context.Context, projectID int64, name string) (bool, error) {
	var n int
	err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM npm_packages WHERE project_id=? AND name=? AND hosted=1`, projectID, name).Scan(&n)
	return n > 0, err
}

// NpmScopeHosted reports whether any package of scope (e.g. "@company") is
// hosted in the project: the whole scope is then private and never proxied.
func (s *Store) NpmScopeHosted(ctx context.Context, projectID int64, scope string) (bool, error) {
	if scope == "" {
		return false, nil
	}
	var n int
	err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM npm_packages WHERE project_id=? AND hosted=1 AND name LIKE ? ESCAPE '\'`,
		projectID, LikeEscape(scope+"/")+"%").Scan(&n)
	return n > 0, err
}

// NpmRelease removes the reservation and the dist-tags of name (the whole
// package was unpublished).
func (s *Store) NpmRelease(ctx context.Context, projectID int64, name string) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM npm_dist_tags WHERE project_id=? AND name=?`, projectID, name); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM npm_packages WHERE project_id=? AND name=?`, projectID, name); err != nil {
		return err
	}
	return tx.Commit()
}

// NpmDistTags returns the dist-tags of name in the project (tag -> version).
func (s *Store) NpmDistTags(ctx context.Context, projectID int64, name string) (map[string]string, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT tag, version FROM npm_dist_tags WHERE project_id=? AND name=?`, projectID, name)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var tag, v string
		if err := rows.Scan(&tag, &v); err != nil {
			return nil, err
		}
		out[tag] = v
	}
	return out, rows.Err()
}

// NpmDistTagsByProject returns the dist-tags of name in each of the given
// projects that has any (project ID -> tag -> version).
func (s *Store) NpmDistTagsByProject(ctx context.Context, projectIDs []int64, name string) (map[int64]map[string]string, error) {
	out := map[int64]map[string]string{}
	for len(projectIDs) > 0 {
		chunk := projectIDs[:min(len(projectIDs), 500)]
		projectIDs = projectIDs[len(chunk):]
		args := []any{name}
		for _, id := range chunk {
			args = append(args, id)
		}
		rows, err := s.DB.QueryContext(ctx, `SELECT project_id, tag, version FROM npm_dist_tags WHERE name=? AND project_id IN (`+scanPlaceholders(len(chunk))+`)`, args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var pid int64
			var tag, v string
			if err := rows.Scan(&pid, &tag, &v); err != nil {
				rows.Close()
				return nil, err
			}
			if out[pid] == nil {
				out[pid] = map[string]string{}
			}
			out[pid][tag] = v
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// SetNpmDistTag points tag of name at version.
func (s *Store) SetNpmDistTag(ctx context.Context, projectID int64, name, tag, version string) error {
	_, err := s.DB.ExecContext(ctx, `INSERT INTO npm_dist_tags(project_id, name, tag, version, updated_at) VALUES(?,?,?,?,?)
		ON CONFLICT(project_id, name, tag) DO UPDATE SET version = excluded.version, updated_at = excluded.updated_at`,
		projectID, name, tag, version, now())
	return err
}

// DeleteNpmDistTag removes a dist-tag (ErrNotFound if it does not exist).
func (s *Store) DeleteNpmDistTag(ctx context.Context, projectID int64, name, tag string) error {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM npm_dist_tags WHERE project_id=? AND name=? AND tag=?`, projectID, name, tag)
	return affected(res, err)
}

// DeleteNpmDistTagsOf removes the dist-tags of name that point at version.
func (s *Store) DeleteNpmDistTagsOf(ctx context.Context, projectID int64, name, version string) error {
	_, err := s.DB.ExecContext(ctx, `DELETE FROM npm_dist_tags WHERE project_id=? AND name=? AND version=?`, projectID, name, version)
	return err
}

// SetPackageFrameworks replaces the framework markers of an artifact. An
// artifact deleted meanwhile is ignored.
func (s *Store) SetPackageFrameworks(ctx context.Context, artifactID int64, frameworks []string) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM artifacts WHERE id=?`, artifactID).Scan(&n); err != nil || n == 0 {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM package_frameworks WHERE artifact_id=?`, artifactID); err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, f := range frameworks {
		if f == "" || seen[f] {
			continue
		}
		seen[f] = true
		if _, err := tx.ExecContext(ctx, `INSERT INTO package_frameworks(artifact_id, framework) VALUES(?,?)`, artifactID, f); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// PackageFrameworks returns the framework markers of the given artifacts
// (artifacts without any are absent), each list sorted.
func (s *Store) PackageFrameworks(ctx context.Context, artifactIDs []int64) (map[int64][]string, error) {
	out := map[int64][]string{}
	for len(artifactIDs) > 0 {
		chunk := artifactIDs[:min(len(artifactIDs), 500)]
		artifactIDs = artifactIDs[len(chunk):]
		args := make([]any, len(chunk))
		for i, id := range chunk {
			args[i] = id
		}
		rows, err := s.DB.QueryContext(ctx, `SELECT artifact_id, framework FROM package_frameworks WHERE artifact_id IN (`+scanPlaceholders(len(chunk))+`)`, args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var id int64
			var f string
			if err := rows.Scan(&id, &f); err != nil {
				rows.Close()
				return nil, err
			}
			out[id] = append(out[id], f)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return nil, err
		}
	}
	for _, l := range out {
		sort.Strings(l)
	}
	return out, nil
}

// SetArtifactMetadata replaces the metadata of an artifact (e.g. an npm
// deprecation message). ErrNotFound if the artifact does not exist.
func (s *Store) SetArtifactMetadata(ctx context.Context, id int64, meta json.RawMessage) error {
	if len(meta) == 0 {
		meta = json.RawMessage(`{}`)
	}
	res, err := s.DB.ExecContext(ctx, `UPDATE artifacts SET metadata=?, updated_at=? WHERE id=?`, string(meta), now(), id)
	return affected(res, err)
}

// NpmHostedNames returns the hosted npm package names of a project that
// contain query (case-insensitive), sorted, at most limit.
func (s *Store) NpmHostedNames(ctx context.Context, projectID int64, query string, limit int) ([]string, error) {
	q := `SELECT name FROM npm_packages WHERE project_id=? AND hosted=1`
	args := []any{projectID}
	if query = strings.TrimSpace(query); query != "" {
		q += ` AND LOWER(name) LIKE ? ESCAPE '\'`
		args = append(args, "%"+LikeEscape(strings.ToLower(query))+"%")
	}
	q += ` ORDER BY name LIMIT ?`
	args = append(args, limit)
	rows, err := s.DB.QueryContext(ctx, q, args...)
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
