package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Migration 502: per-project image lifecycle (retention) policy.
func init() {
	RegisterMigration(502, "ops_project_lifecycle", `
CREATE TABLE project_lifecycle (
  project_id INTEGER PRIMARY KEY REFERENCES projects(id) ON DELETE CASCADE,
  mode TEXT NOT NULL DEFAULT 'inherit' CHECK (mode IN ('inherit','custom','disabled')),
  keep_days INTEGER NOT NULL DEFAULT 90,
  keep_min INTEGER NOT NULL DEFAULT 10,
  exclude_tags TEXT NOT NULL DEFAULT '["latest"]',
  updated_at TIMESTAMP NOT NULL
);
`)
	// Migration 506: tag-scoped rotation (include_tags). Empty = whole project.
	RegisterMigration(506, "ops_project_lifecycle_include_tags", `
ALTER TABLE project_lifecycle ADD COLUMN include_tags TEXT NOT NULL DEFAULT '[]';
`)
}

// Project lifecycle modes.
const (
	LifecycleInherit  = "inherit"  // use the global lifecycle_default
	LifecycleCustom   = "custom"   // use the project's own values (enabled)
	LifecycleDisabled = "disabled" // never delete anything in this project
)

// ProjectLifecycle is the stored lifecycle setting of a project. KeepDays,
// KeepMin, ExcludeTags and IncludeTags are used in custom mode (and kept in
// the others, so switching back restores them).
type ProjectLifecycle struct {
	ProjectID   int64    `json:"-"`
	Mode        string   `json:"mode"`
	KeepDays    int      `json:"keep_days"`
	KeepMin     int      `json:"keep_min"`
	ExcludeTags []string `json:"exclude_tags"`
	IncludeTags []string `json:"include_tags"`
}

// ValidLifecycleMode reports whether m is a known mode.
func ValidLifecycleMode(m string) bool {
	return m == LifecycleInherit || m == LifecycleCustom || m == LifecycleDisabled
}

// Policy returns the custom values as a policy (Enabled = custom mode).
func (l *ProjectLifecycle) Policy() LifecyclePolicy {
	return LifecyclePolicy{Enabled: l.Mode == LifecycleCustom, KeepDays: l.KeepDays, KeepMin: l.KeepMin,
		ExcludeTags: append([]string{}, l.ExcludeTags...), IncludeTags: append([]string{}, l.IncludeTags...)}
}

// Effective resolves the policy that applies to the project given the
// global default.
func (l *ProjectLifecycle) Effective(global LifecyclePolicy) LifecyclePolicy {
	switch l.Mode {
	case LifecycleCustom:
		return l.Policy()
	case LifecycleDisabled:
		p := l.Policy()
		p.Enabled = false
		return p
	}
	g := global
	g.ExcludeTags = append([]string{}, global.ExcludeTags...)
	g.IncludeTags = append([]string{}, global.IncludeTags...)
	return g
}

// ProjectLifecycle returns the project's setting; a project without a row
// inherits, with the values of the global default prefilled.
func (s *Store) ProjectLifecycle(ctx context.Context, projectID int64, global LifecyclePolicy) (*ProjectLifecycle, error) {
	l := &ProjectLifecycle{ProjectID: projectID}
	var tags, include string
	err := s.DB.QueryRowContext(ctx, `SELECT mode, keep_days, keep_min, exclude_tags, include_tags FROM project_lifecycle WHERE project_id=?`, projectID).
		Scan(&l.Mode, &l.KeepDays, &l.KeepMin, &tags, &include)
	if errors.Is(err, sql.ErrNoRows) {
		return &ProjectLifecycle{ProjectID: projectID, Mode: LifecycleInherit, KeepDays: global.KeepDays, KeepMin: global.KeepMin,
			ExcludeTags: append([]string{}, global.ExcludeTags...), IncludeTags: append([]string{}, global.IncludeTags...)}, nil
	}
	if err != nil {
		return nil, err
	}
	if json.Unmarshal([]byte(tags), &l.ExcludeTags) != nil || l.ExcludeTags == nil {
		l.ExcludeTags = []string{}
	}
	if json.Unmarshal([]byte(include), &l.IncludeTags) != nil || l.IncludeTags == nil {
		l.IncludeTags = []string{}
	}
	return l, nil
}

// SetProjectLifecycle validates and stores the project's setting.
func (s *Store) SetProjectLifecycle(ctx context.Context, l *ProjectLifecycle) error {
	if !ValidLifecycleMode(l.Mode) {
		return fmt.Errorf("mode: допустимо inherit, custom или disabled")
	}
	p := l.Policy()
	if err := p.Validate(); err != nil {
		return err
	}
	l.ExcludeTags, l.IncludeTags = p.ExcludeTags, p.IncludeTags
	tags, _ := json.Marshal(l.ExcludeTags)
	include, _ := json.Marshal(l.IncludeTags)
	_, err := s.DB.ExecContext(ctx, `INSERT INTO project_lifecycle(project_id,mode,keep_days,keep_min,exclude_tags,include_tags,updated_at) VALUES(?,?,?,?,?,?,?)
		ON CONFLICT(project_id) DO UPDATE SET mode=excluded.mode, keep_days=excluded.keep_days, keep_min=excluded.keep_min,
		  exclude_tags=excluded.exclude_tags, include_tags=excluded.include_tags, updated_at=excluded.updated_at`,
		l.ProjectID, l.Mode, l.KeepDays, l.KeepMin, string(tags), string(include), now())
	return err
}

// LifecycleManifest is a docker manifest as seen by the lifecycle rule.
type LifecycleManifest struct {
	ID         int64
	Repository string
	Digest     string
	MediaType  string
	Size       int64
	Metadata   json.RawMessage
	Tags       []string
	// PushedAt is the last push: the newest of the manifest's own update
	// time and the update times of its tags.
	PushedAt time.Time
}

// DockerManifestsForLifecycle lists all docker manifests of a project with
// their tags and last push time.
func (s *Store) DockerManifestsForLifecycle(ctx context.Context, projectID int64) ([]*LifecycleManifest, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id, name, digest, media_type, size, metadata, updated_at FROM artifacts
		WHERE project_id=? AND format=? ORDER BY name, id`, projectID, FormatDocker)
	if err != nil {
		return nil, err
	}
	var out []*LifecycleManifest
	byID := map[int64]*LifecycleManifest{}
	for rows.Next() {
		m := &LifecycleManifest{Tags: []string{}}
		var meta string
		if err := rows.Scan(&m.ID, &m.Repository, &m.Digest, &m.MediaType, &m.Size, &meta, &m.PushedAt); err != nil {
			rows.Close()
			return nil, err
		}
		m.Metadata = json.RawMessage(meta)
		out = append(out, m)
		byID[m.ID] = m
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	trows, err := s.DB.QueryContext(ctx, `SELECT artifact_id, tag, updated_at FROM docker_tags WHERE project_id=? ORDER BY tag`, projectID)
	if err != nil {
		return nil, err
	}
	defer trows.Close()
	for trows.Next() {
		var id int64
		var tag string
		var at time.Time
		if err := trows.Scan(&id, &tag, &at); err != nil {
			return nil, err
		}
		if m := byID[id]; m != nil {
			m.Tags = append(m.Tags, tag)
			if at.After(m.PushedAt) {
				m.PushedAt = at
			}
		}
	}
	return out, trows.Err()
}

// ListProjectsWithDocker returns IDs of projects that have docker manifests.
func (s *Store) ListProjectsWithDocker(ctx context.Context) (map[int64]bool, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT DISTINCT project_id FROM artifacts WHERE format=?`, FormatDocker)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]bool{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}
