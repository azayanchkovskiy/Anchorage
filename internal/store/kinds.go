package store

import (
	"context"
	"errors"
	"fmt"
)

// Project kinds and visibility (migration 110).
//
//   - KindService: a service's project — mainly its Docker images, plus any
//     private packages of that service. Default for existing projects.
//   - KindPackages: a shared package repository (Nexus-style hosted/proxy
//     repo) used by many services. Docker images are refused.
//
// projects.internal grants read+pull to every authenticated user (see
// auth.Service.Can); it is stored false for public projects (public ⊇ internal).
func init() {
	RegisterMigration(110, "project_kind_internal", `
ALTER TABLE projects ADD COLUMN kind TEXT NOT NULL DEFAULT 'service' CHECK (kind IN ('service','packages'));
ALTER TABLE projects ADD COLUMN internal INTEGER NOT NULL DEFAULT 0;
`)
}

const (
	KindService  = "service"
	KindPackages = "packages"
)

// ValidKind reports whether k is a known project kind.
func ValidKind(k string) bool { return k == KindService || k == KindPackages }

// ImagesAllowed reports whether Docker/OCI images may be pushed into p.
// Package repositories (KindPackages) hold packages only.
func ImagesAllowed(p *Project) bool { return p == nil || p.Kind != KindPackages }

// Artifact categories: images (docker) and packages (pypi, composer, go, npm).
const (
	CategoryImages   = "images"
	CategoryPackages = "packages"
)

// PackageFormats are the package (non-image) artifact formats.
var PackageFormats = []string{FormatPyPI, FormatComposer, FormatGo, FormatNpm}

// CategoryFormats returns the formats of category c, or nil if c is unknown.
func CategoryFormats(c string) []string {
	switch c {
	case CategoryImages:
		return []string{FormatDocker}
	case CategoryPackages:
		return PackageFormats
	}
	return nil
}

// ArtifactCounts is the per-category / per-format artifact count of a project.
type ArtifactCounts struct {
	Images   int64 `json:"images"`
	Packages int64 `json:"packages"`
	// Repositories is the number of docker repositories (distinct names of
	// the top-level images): the «Образы» tab lists repositories.
	Repositories int64            `json:"repositories"`
	ByFormat     map[string]int64 `json:"by_format"`
}

// CountArtifacts counts a project's artifacts by format (one GROUP BY query).
// ByFormat always has every format. Docker counts top-level images only
// (ArtifactFilter.TopLevel: an image index counts once, not per platform or
// attestation manifest).
func (s *Store) CountArtifacts(ctx context.Context, projectID int64) (*ArtifactCounts, error) {
	c := &ArtifactCounts{ByFormat: map[string]int64{FormatDocker: 0, FormatPyPI: 0, FormatComposer: 0, FormatGo: 0, FormatNpm: 0}}
	top, targs := dockerTopLevelSQL(s.dialect, projectID)
	rows, err := s.DB.QueryContext(ctx, `SELECT format, COUNT(*), COUNT(DISTINCT name) FROM artifacts WHERE project_id=? AND `+top+` GROUP BY format`,
		append([]any{projectID}, targs...)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var f string
		var n, names int64
		if err := rows.Scan(&f, &n, &names); err != nil {
			return nil, err
		}
		c.ByFormat[f] = n
		if f == FormatDocker {
			c.Images += n
			c.Repositories = names
		} else {
			c.Packages += n
		}
	}
	return c, rows.Err()
}

// HasImages reports whether the project holds any docker artifact.
func (s *Store) HasImages(ctx context.Context, projectID int64) (bool, error) {
	var n int
	err := s.DB.QueryRowContext(ctx, `SELECT CASE WHEN EXISTS(SELECT 1 FROM artifacts WHERE project_id=? AND format=?) THEN 1 ELSE 0 END`, projectID, FormatDocker).Scan(&n)
	return n == 1, err
}

// ErrHasImages is returned by SetProjectKind when a project holding docker
// images would become a package repository.
var ErrHasImages = errors.New("project holds docker images")

// SetProjectKind changes only the kind of project id. Switching to
// KindPackages is a single conditional UPDATE, atomic with the "no docker
// artifacts" check (R8-2): it fails with ErrHasImages if the project holds
// any image. The docker registry re-checks ImagesAllowed on a fresh project
// row under the project's quota lock (Quota().Lock) right before it writes
// a manifest or links a blob; callers switching to packages hold the same
// lock, so a push that started before the switch cannot complete after it.
func (s *Store) SetProjectKind(ctx context.Context, id int64, kind string) error {
	defer s.invalidate(ctx, nsProjects)
	if !ValidKind(kind) {
		return fmt.Errorf("invalid project kind %q", kind)
	}
	q := `UPDATE projects SET kind=? WHERE id=?`
	args := []any{kind, id}
	if kind == KindPackages {
		q += ` AND NOT EXISTS (SELECT 1 FROM artifacts WHERE project_id=? AND format=?)`
		args = append(args, id, FormatDocker)
	}
	res, err := s.DB.ExecContext(ctx, q, args...)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n > 0 {
		return err
	}
	var one int
	if err := s.DB.QueryRowContext(ctx, `SELECT 1 FROM projects WHERE id=?`, id).Scan(&one); err != nil {
		return notFound(err)
	}
	return ErrHasImages
}
