package store

import (
	"context"
	"database/sql"
	"strings"
)

// Image package inventory (migration 401): the PHP / Go / Python / npm packages
// found in a docker image by the Trivy scan (SBOM). Replaced on every
// successful scan of the image; deleted with the image.
func init() {
	RegisterMigration(401, "image_packages", `
CREATE TABLE image_packages (
  image_artifact_id INTEGER NOT NULL REFERENCES artifacts(id) ON DELETE CASCADE,
  ecosystem TEXT NOT NULL,
  name TEXT NOT NULL,
  version TEXT NOT NULL DEFAULT '',
  UNIQUE (image_artifact_id, ecosystem, name, version)
);
CREATE INDEX image_packages_name ON image_packages(ecosystem, name);
`)
}

// Package ecosystems (the Packages section of the UI groups by these).
const (
	EcosystemPHP       = "php"
	EcosystemGo        = "go"
	EcosystemPython    = "python"
	EcosystemNode      = "node"
	EcosystemTerraform = "terraform"
)

// Ecosystem describes a package ecosystem and its artifact format.
type Ecosystem struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	Format string `json:"format"`
}

// Ecosystems lists the package ecosystems in display order.
var Ecosystems = []Ecosystem{
	{ID: EcosystemPHP, Title: "PHP · Composer", Format: FormatComposer},
	{ID: EcosystemGo, Title: "Go", Format: FormatGo},
	{ID: EcosystemPython, Title: "Python · PyPI", Format: FormatPyPI},
	{ID: EcosystemNode, Title: "Node.js · npm", Format: FormatNpm},
	{ID: EcosystemTerraform, Title: "Terraform", Format: FormatTerraform},
}

// EcosystemByID returns the ecosystem with id (ok false if unknown).
func EcosystemByID(id string) (Ecosystem, bool) {
	for _, e := range Ecosystems {
		if e.ID == id {
			return e, true
		}
	}
	return Ecosystem{}, false
}

// Migration 402 (R11-3, R11-10): inventory metadata per image (package
// count, truncated flag) and a covering index for usage lookups by
// (ecosystem, name).
func init() {
	RegisterMigration(402, "image_inventories", `
CREATE TABLE image_inventories (
  image_artifact_id INTEGER PRIMARY KEY REFERENCES artifacts(id) ON DELETE CASCADE,
  packages INTEGER NOT NULL DEFAULT 0,
  truncated INTEGER NOT NULL DEFAULT 0,
  updated_at TIMESTAMP NOT NULL
);
DROP INDEX image_packages_name;
CREATE INDEX image_packages_name ON image_packages(ecosystem, name, image_artifact_id, version);
`)
}

// MaxImagePackages caps the inventory stored per image (R11-3).
const MaxImagePackages = 20000

// ImagePackage is one package of an image inventory. Name is normalized
// (PyPI: PEP 503, Composer: lowercase vendor/package, Go: module path).
type ImagePackage struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version"`
}

// ImageInventory is the package inventory of one scan. Truncated is set
// when packages were dropped (too many, or the scanner output exceeded its
// size limit).
type ImageInventory struct {
	Packages  []ImagePackage
	Truncated bool
}

// ReplaceImagePackages replaces the inventory of an image with pkgs (not
// truncated). See ReplaceImageInventory.
func (s *Store) ReplaceImagePackages(ctx context.Context, imageID int64, pkgs []ImagePackage) error {
	return s.ReplaceImageInventory(ctx, imageID, ImageInventory{Packages: pkgs})
}

// insertChunk is the number of rows per multi-row INSERT.
const insertChunk = 200

// ReplaceImageInventory atomically replaces the inventory of an image. An
// image deleted meanwhile is ignored. At most MaxImagePackages packages are
// stored (the rest is dropped and the inventory marked truncated); rows are
// inserted in chunks with prepared multi-row statements, so a large
// inventory holds the write lock briefly.
func (s *Store) ReplaceImageInventory(ctx context.Context, imageID int64, inv ImageInventory) error {
	pkgs := make([]ImagePackage, 0, len(inv.Packages))
	for _, p := range inv.Packages {
		if p.Name != "" && p.Ecosystem != "" {
			pkgs = append(pkgs, p)
		}
	}
	truncated := inv.Truncated
	if len(pkgs) > MaxImagePackages {
		pkgs, truncated = pkgs[:MaxImagePackages], true
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var exists int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM artifacts WHERE id=?`, imageID).Scan(&exists); err != nil {
		return err
	}
	if exists == 0 {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM image_packages WHERE image_artifact_id=?`, imageID); err != nil {
		return err
	}
	stmts := map[int]*sql.Stmt{}
	defer func() {
		for _, st := range stmts {
			st.Close()
		}
	}()
	for len(pkgs) > 0 {
		n := min(len(pkgs), insertChunk)
		st := stmts[n]
		if st == nil {
			q := `INSERT INTO image_packages(image_artifact_id,ecosystem,name,version) VALUES (?,?,?,?)` +
				strings.Repeat(`,(?,?,?,?)`, n-1) + ` ON CONFLICT DO NOTHING`
			if st, err = tx.PrepareContext(ctx, q); err != nil {
				return err
			}
			stmts[n] = st
		}
		args := make([]any, 0, 4*n)
		for _, p := range pkgs[:n] {
			args = append(args, imageID, p.Ecosystem, p.Name, p.Version)
		}
		if _, err := st.ExecContext(ctx, args...); err != nil {
			return err
		}
		pkgs = pkgs[n:]
	}
	var stored int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM image_packages WHERE image_artifact_id=?`, imageID).Scan(&stored); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO image_inventories(image_artifact_id,packages,truncated,updated_at) VALUES(?,?,?,?)
		ON CONFLICT(image_artifact_id) DO UPDATE SET packages=excluded.packages, truncated=excluded.truncated, updated_at=excluded.updated_at`,
		imageID, stored, truncated, now()); err != nil {
		return err
	}
	return tx.Commit()
}

// ImageUse is an image whose inventory contains a package.
type ImageUse struct {
	Name               string // package name
	Version            string // package version in the image
	ImageID            int64
	ProjectID          int64
	Repository         string
	Digest             string
	Tags               []string
	InventoryTruncated bool
}

// visibleImagesCTE selects the docker images of readable projects that
// stand for themselves: tagged manifests, and untagged ones that are not a
// child of an image index of the same repository (the index stands for
// them, so a multi-arch image is listed once). The child digests are
// collected once per query (kids), not per inventory row.
func visibleImagesCTE(d dialect, readable ProjectSet) (string, []any) {
	c1, a1 := readable.in(d, "a.project_id")
	c2, a2 := readable.in(d, "p.project_id")
	return `WITH vis AS MATERIALIZED (
		  SELECT a.id, a.project_id, a.name, a.digest, a.updated_at FROM artifacts a WHERE a.format = 'docker' AND ` + c1 + `),
		kids AS MATERIALIZED (
		  SELECT DISTINCT p.project_id, p.name, ` + d.pick(`json_extract(pm.value, '$.digest') AS digest
		  FROM artifacts p, json_each(p.metadata, '$.manifests') pm`, `pm ->> 'digest' AS digest
		  FROM artifacts p, anchorage_json_array(p.metadata, 'manifests') pm`) + `
		  WHERE p.format = 'docker' AND ` + c2 + `),
		imgs AS MATERIALIZED (
		  SELECT v.* FROM vis v
		  WHERE EXISTS (SELECT 1 FROM docker_tags t WHERE t.artifact_id = v.id)
		     OR NOT EXISTS (SELECT 1 FROM kids k WHERE k.project_id = v.project_id AND k.name = v.name AND k.digest = v.digest))
		`, append(a1, a2...)
}

// ListImageUses returns the visible images (see visibleImagesCTE) whose
// inventory has a package of ecosystem named in names (all names when nil).
func (s *Store) ListImageUses(ctx context.Context, ecosystem string, names []string, readable ProjectSet) ([]*ImageUse, error) {
	cte, cargs := visibleImagesCTE(s.dialect, readable)
	var out []*ImageUse
	err := inChunks(names, func(chunk []string) error {
		q := cte + `SELECT ip.name, ip.version, i.id, i.project_id, i.name, i.digest,
			IFNULL(` + s.dialect.pick(`(SELECT group_concat(tag, char(10)) FROM (SELECT tag FROM docker_tags t WHERE t.artifact_id = i.id ORDER BY tag))`,
			`(SELECT string_agg(tag, chr(10) ORDER BY tag) FROM docker_tags t WHERE t.artifact_id = i.id)`) + `, ''),
			IFNULL((SELECT truncated FROM image_inventories inv WHERE inv.image_artifact_id = i.id), 0)
			FROM imgs i JOIN image_packages ip ON ip.image_artifact_id = i.id
			WHERE ip.ecosystem = ?`
		args := append(append([]any(nil), cargs...), ecosystem)
		if chunk != nil {
			q += ` AND ip.name IN (` + scanPlaceholders(len(chunk)) + `)`
			for _, n := range chunk {
				args = append(args, n)
			}
		}
		q += ` ORDER BY ip.name, i.updated_at DESC, i.id DESC`
		rows, err := s.DB.QueryContext(ctx, q, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			u := &ImageUse{}
			var tags string
			if err := rows.Scan(&u.Name, &u.Version, &u.ImageID, &u.ProjectID, &u.Repository, &u.Digest, &tags, &u.InventoryTruncated); err != nil {
				return err
			}
			u.Tags = []string{}
			if tags != "" {
				u.Tags = strings.Split(tags, "\n")
			}
			out = append(out, u)
		}
		return rows.Err()
	})
	return out, err
}

// imageUseScoresSQL is the query of ImageUseScores for one chunk of n names
// (n = 0: all names). The visible images drive the join (CROSS JOIN fixes
// the order), so a caller who reads few images never touches the
// inventories of the others.
func imageUseScoresSQL(d dialect, ecosystem string, n int, readable ProjectSet) (string, []any) {
	cte, args := visibleImagesCTE(d, readable)
	q := cte + `SELECT ip.name, COUNT(DISTINCT ip.image_artifact_id)
		FROM imgs i ` + d.pick("CROSS JOIN", "JOIN") + ` image_packages ip ON ip.image_artifact_id = i.id
		WHERE ip.ecosystem = ?`
	args = append(args, ecosystem)
	if n > 0 {
		q += ` AND ip.name IN (` + scanPlaceholders(n) + `)`
	}
	return q + ` GROUP BY ip.name`, args
}

// ImageUseScores returns, per package name of ecosystem, the number of
// distinct visible images whose inventory has it (names nil = all names).
// Aggregated in SQL.
func (s *Store) ImageUseScores(ctx context.Context, ecosystem string, names []string, readable ProjectSet) (map[string]int, error) {
	out := map[string]int{}
	err := inChunks(names, func(chunk []string) error {
		q, args := imageUseScoresSQL(s.dialect, ecosystem, len(chunk), readable)
		for _, n := range chunk {
			args = append(args, n)
		}
		rows, err := s.DB.QueryContext(ctx, q, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var name string
			var n int
			if err := rows.Scan(&name, &n); err != nil {
				return err
			}
			out[name] += n
		}
		return rows.Err()
	})
	return out, err
}
