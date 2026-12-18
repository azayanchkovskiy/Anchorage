package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// Docker / OCI registry domain (migrations 200-299).
//
//   - docker_tags: tag -> manifest artifact within a repository.
//   - docker_blob_links: which repository may serve which blob (blobs are
//     stored once, content-addressed, but access is scoped per repository).
//   - docker_uploads: state of in-progress blob uploads (chunks live in blob
//     storage under docker/uploads/<uuid>/<seq>).
func init() {
	RegisterMigration(209, "docker_chunk_attempts", `CREATE TABLE docker_chunk_attempts(upload_id TEXT NOT NULL REFERENCES docker_uploads(uuid) ON DELETE CASCADE, seq INTEGER NOT NULL, attempt TEXT NOT NULL, PRIMARY KEY(upload_id,seq));`)
	RegisterMigration(208, "legacy_upload_invalidation", "SELECT 1;")
	PostgresMigration(208, `CREATE FUNCTION invalidate_upload_receipts() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN
 IF NEW.hash_state IS DISTINCT FROM OLD.hash_state AND NEW.copy_proof=OLD.copy_proof THEN NEW.copy_proof:=''; END IF;
 RETURN NEW;
 END;
 $$;
 CREATE TRIGGER invalidate_upload_receipts BEFORE UPDATE OF hash_state ON docker_uploads FOR EACH ROW EXECUTE FUNCTION invalidate_upload_receipts();`)
	RegisterMigration(207, "docker_upload_receipts", `ALTER TABLE docker_uploads ADD COLUMN copy_proof TEXT NOT NULL DEFAULT ''; ALTER TABLE docker_uploads ADD COLUMN copy_owner TEXT NOT NULL DEFAULT ''; ALTER TABLE docker_uploads ADD COLUMN copy_until INTEGER NOT NULL DEFAULT 0;`)
	RegisterMigration(200, "docker", `
CREATE TABLE docker_tags (
  project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  repository TEXT NOT NULL,
  tag TEXT NOT NULL,
  artifact_id INTEGER NOT NULL REFERENCES artifacts(id) ON DELETE CASCADE,
  updated_at TIMESTAMP NOT NULL,
  PRIMARY KEY (project_id, repository, tag)
);
CREATE INDEX docker_tags_artifact ON docker_tags(artifact_id);
CREATE TABLE docker_blob_links (
  project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  repository TEXT NOT NULL,
  digest TEXT NOT NULL,
  size INTEGER NOT NULL,
  created_at TIMESTAMP NOT NULL,
  PRIMARY KEY (project_id, repository, digest)
);
CREATE INDEX docker_blob_links_digest ON docker_blob_links(digest);
CREATE TABLE docker_uploads (
  uuid TEXT PRIMARY KEY,
  project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  repository TEXT NOT NULL,
  size INTEGER NOT NULL DEFAULT 0,
  chunks INTEGER NOT NULL DEFAULT 0,
  hash_state BLOB,
  created_unix INTEGER NOT NULL,
  updated_unix INTEGER NOT NULL
);
`)
	// When a manifest is deleted (through the registry or the REST API), the
	// repository links of its config and layers are removed unless another
	// manifest of the same repository still references them, so the bytes no
	// longer count towards the project quota. Blobs are reclaimed by GC.
	RegisterMigration(201, "docker_unlink_deleted_manifest", `
CREATE TRIGGER docker_unlink_deleted_manifest AFTER DELETE ON artifacts
WHEN OLD.format = 'docker'
BEGIN
  DELETE FROM docker_blob_links
   WHERE project_id = OLD.project_id AND repository = OLD.name
     AND digest IN (
       SELECT json_extract(OLD.metadata, '$.config')
       UNION SELECT json_extract(l.value, '$.digest') FROM json_each(OLD.metadata, '$.layers') l)
     AND NOT EXISTS (
       SELECT 1 FROM artifacts a
        WHERE a.project_id = OLD.project_id AND a.format = 'docker' AND a.name = OLD.name
          AND (json_extract(a.metadata, '$.config') = docker_blob_links.digest
               OR EXISTS (SELECT 1 FROM json_each(a.metadata, '$.layers') l2
                           WHERE json_extract(l2.value, '$.digest') = docker_blob_links.digest)));
END;
`)
	// anchorage_json_array(doc, key) yields the elements of doc.key if it is
	// an array (nothing otherwise), like json_each over an array; also used
	// by queries (unreferencedLinkSQL, DockerProjectUsage, …).
	PostgresMigration(201, `
CREATE FUNCTION anchorage_json_array(doc text, key text) RETURNS SETOF jsonb
LANGUAGE sql IMMUTABLE STRICT AS $$
  SELECT e FROM jsonb_array_elements(CASE WHEN jsonb_typeof(doc::jsonb -> key) = 'array' THEN doc::jsonb -> key END) e
$$;
CREATE FUNCTION docker_unlink_deleted_manifest() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  DELETE FROM docker_blob_links
   WHERE project_id = OLD.project_id AND repository = OLD.name
     AND digest IN (
       SELECT OLD.metadata::jsonb ->> 'config'
       UNION SELECT l ->> 'digest' FROM anchorage_json_array(OLD.metadata, 'layers') l)
     AND NOT EXISTS (
       SELECT 1 FROM artifacts a
        WHERE a.project_id = OLD.project_id AND a.format = 'docker' AND a.name = OLD.name
          AND (a.metadata::jsonb ->> 'config' = docker_blob_links.digest
               OR EXISTS (SELECT 1 FROM anchorage_json_array(a.metadata, 'layers') l2
                           WHERE l2 ->> 'digest' = docker_blob_links.digest)));
  RETURN NULL;
END $$;
CREATE TRIGGER docker_unlink_deleted_manifest AFTER DELETE ON artifacts
  FOR EACH ROW WHEN (OLD.format = 'docker') EXECUTE FUNCTION docker_unlink_deleted_manifest();
`)
	// R3: upload sessions remember who opened them (the session cap is per
	// principal); deleting an image index also deletes its child manifests
	// that are untagged and not used by another manifest of the repository
	// (their blob links then go through docker_unlink_deleted_manifest); and
	// a one-time cleanup of blob links that no manifest of their repository
	// references (left by images deleted before migration 201, mounts without
	// a manifest and failed pushes). Recent links may belong to a push in
	// progress and are kept; later ones are removed by GC.
	RegisterMigration(202, "docker_r3_cleanup", `
ALTER TABLE docker_uploads ADD COLUMN created_by TEXT NOT NULL DEFAULT '';
CREATE INDEX docker_uploads_project ON docker_uploads(project_id, updated_unix);
CREATE TRIGGER docker_delete_index_children AFTER DELETE ON artifacts
WHEN OLD.format = 'docker' AND json_type(OLD.metadata, '$.manifests') = 'array'
BEGIN
  DELETE FROM artifacts
   WHERE project_id = OLD.project_id AND format = 'docker' AND name = OLD.name
     AND digest IN (SELECT json_extract(m.value, '$.digest') FROM json_each(OLD.metadata, '$.manifests') m)
     AND NOT EXISTS (SELECT 1 FROM docker_tags t WHERE t.artifact_id = artifacts.id)
     AND NOT EXISTS (
       SELECT 1 FROM artifacts p, json_each(p.metadata, '$.manifests') pm
        WHERE p.project_id = OLD.project_id AND p.format = 'docker' AND p.name = OLD.name AND p.id <> OLD.id
          AND json_extract(pm.value, '$.digest') = artifacts.digest);
END;
DELETE FROM docker_blob_links
 WHERE created_at < datetime('now', '-1 hour') AND `+unreferencedLinkSQL(dialectSQLite)+`;
`)
	PostgresMigration(202, `
ALTER TABLE docker_uploads ADD COLUMN created_by TEXT COLLATE "C" NOT NULL DEFAULT '';
CREATE INDEX docker_uploads_project ON docker_uploads(project_id, updated_unix);
CREATE FUNCTION docker_delete_index_children() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  DELETE FROM artifacts
   WHERE project_id = OLD.project_id AND format = 'docker' AND name = OLD.name
     AND digest IN (SELECT m ->> 'digest' FROM anchorage_json_array(OLD.metadata, 'manifests') m)
     AND NOT EXISTS (SELECT 1 FROM docker_tags t WHERE t.artifact_id = artifacts.id)
     AND NOT EXISTS (
       SELECT 1 FROM artifacts p, anchorage_json_array(p.metadata, 'manifests') pm
        WHERE p.project_id = OLD.project_id AND p.format = 'docker' AND p.name = OLD.name AND p.id <> OLD.id
          AND pm ->> 'digest' = artifacts.digest);
  RETURN NULL;
END $$;
CREATE TRIGGER docker_delete_index_children AFTER DELETE ON artifacts
  FOR EACH ROW WHEN (OLD.format = 'docker' AND jsonb_typeof(OLD.metadata::jsonb -> 'manifests') = 'array')
  EXECUTE FUNCTION docker_delete_index_children();
DELETE FROM docker_blob_links
 WHERE created_at < now() - interval '1 hour' AND `+unreferencedLinkSQL(dialectPostgres)+`;
`)
}

// unreferencedLinkSQL is an SQL condition on a docker_blob_links row: no
// manifest of its repository is that digest or lists it as config, layer or
// child manifest.
func unreferencedLinkSQL(d dialect) string {
	return d.pick(unreferencedLinkSQLite, unreferencedLinkPostgres)
}

const unreferencedLinkPostgres = `NOT EXISTS (
  SELECT 1 FROM artifacts a
   WHERE a.project_id = docker_blob_links.project_id AND a.format = 'docker' AND a.name = docker_blob_links.repository
     AND (a.digest = docker_blob_links.digest
          OR a.metadata::jsonb ->> 'config' = docker_blob_links.digest
          OR EXISTS (SELECT 1 FROM anchorage_json_array(a.metadata, 'layers') l
                      WHERE l ->> 'digest' = docker_blob_links.digest)
          OR EXISTS (SELECT 1 FROM anchorage_json_array(a.metadata, 'manifests') m
                      WHERE m ->> 'digest' = docker_blob_links.digest)))`

const unreferencedLinkSQLite = `NOT EXISTS (
  SELECT 1 FROM artifacts a
   WHERE a.project_id = docker_blob_links.project_id AND a.format = 'docker' AND a.name = docker_blob_links.repository
     AND (a.digest = docker_blob_links.digest
          OR json_extract(a.metadata, '$.config') = docker_blob_links.digest
          OR EXISTS (SELECT 1 FROM json_each(a.metadata, '$.layers') l
                      WHERE json_extract(l.value, '$.digest') = docker_blob_links.digest)
          OR EXISTS (SELECT 1 FROM json_each(a.metadata, '$.manifests') m
                      WHERE json_extract(m.value, '$.digest') = docker_blob_links.digest)))`

// ---------- tags ----------

// SetDockerTag points tag at artifactID and returns the artifact the tag
// previously pointed to (0 if none).
func (s *Store) SetDockerTag(ctx context.Context, projectID int64, repo, tag string, artifactID int64) (prev int64, err error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	err = tx.QueryRowContext(ctx, `SELECT artifact_id FROM docker_tags WHERE project_id=? AND repository=? AND tag=?`, projectID, repo, tag).Scan(&prev)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO docker_tags(project_id,repository,tag,artifact_id,updated_at) VALUES(?,?,?,?,?)
		ON CONFLICT(project_id,repository,tag) DO UPDATE SET artifact_id=excluded.artifact_id, updated_at=excluded.updated_at`,
		projectID, repo, tag, artifactID, now()); err != nil {
		return 0, err
	}
	return prev, tx.Commit()
}

// DeleteDockerTag removes a tag and returns the artifact it pointed to.
func (s *Store) DeleteDockerTag(ctx context.Context, projectID int64, repo, tag string) (int64, error) {
	var id int64
	err := s.DB.QueryRowContext(ctx, `DELETE FROM docker_tags WHERE project_id=? AND repository=? AND tag=? RETURNING artifact_id`, projectID, repo, tag).Scan(&id)
	return id, notFound(err)
}

// ResolveDockerTag returns the manifest artifact a tag points to.
func (s *Store) ResolveDockerTag(ctx context.Context, projectID int64, repo, tag string) (*Artifact, error) {
	return scanArtifact(s.DB.QueryRowContext(ctx, `SELECT `+dockerPrefixCols("a.", artifactCols)+` FROM docker_tags t JOIN artifacts a ON a.id=t.artifact_id
		WHERE t.project_id=? AND t.repository=? AND t.tag=?`, projectID, repo, tag))
}

// ListDockerTags returns the tags pointing at a manifest artifact.
func (s *Store) ListDockerTags(ctx context.Context, artifactID int64) ([]string, error) {
	return s.dockerStrings(ctx, `SELECT tag FROM docker_tags WHERE artifact_id=? ORDER BY tag`, artifactID)
}

// ListDockerRepoTags returns all tags of a repository, sorted.
func (s *Store) ListDockerRepoTags(ctx context.Context, projectID int64, repo string) ([]string, error) {
	return s.dockerStrings(ctx, `SELECT tag FROM docker_tags WHERE project_id=? AND repository=? ORDER BY tag`, projectID, repo)
}

func (s *Store) dockerStrings(ctx context.Context, q string, args ...any) ([]string, error) {
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func dockerPrefixCols(p, cols string) string {
	parts := strings.Split(cols, ",")
	for i, c := range parts {
		parts[i] = p + strings.TrimSpace(c)
	}
	return strings.Join(parts, ", ")
}

// UpdateArtifactMetadata replaces only the metadata JSON of an artifact.
func (s *Store) UpdateArtifactMetadata(ctx context.Context, id int64, meta json.RawMessage) error {
	res, err := s.DB.ExecContext(ctx, `UPDATE artifacts SET metadata=? WHERE id=?`, string(meta), id)
	return affected(res, err)
}

// DockerRepository identifies one image repository.
type DockerRepository struct {
	ProjectID   int64
	ProjectName string
	Name        string // repository without the project prefix
}

// FullName returns "<project>/<name>".
func (r DockerRepository) FullName() string { return r.ProjectName + "/" + r.Name }

// ListDockerRepositories lists repositories that contain at least one manifest,
// ordered by full name.
func (s *Store) ListDockerRepositories(ctx context.Context) ([]DockerRepository, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT project_id, pname, name FROM (
		  SELECT DISTINCT a.project_id, p.name AS pname, a.name FROM artifacts a JOIN projects p ON p.id=a.project_id WHERE a.format=?) r
		ORDER BY pname || '/' || name`, FormatDocker)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DockerRepository
	for rows.Next() {
		var r DockerRepository
		if err := rows.Scan(&r.ProjectID, &r.ProjectName, &r.Name); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ---------- blob links ----------

// LinkDockerBlob links a blob to a repository. Re-linking refreshes the
// link's age, which protects it from DeleteUnreferencedDockerBlobLinks.
func (s *Store) LinkDockerBlob(ctx context.Context, projectID int64, repo, digest string, size int64) error {
	_, err := s.DB.ExecContext(ctx, linkBlobSQL, projectID, repo, digest, size, now())
	return err
}

// DockerBlobLink returns the size of a blob linked to the repository, or ErrNotFound.
func (s *Store) DockerBlobLink(ctx context.Context, projectID int64, repo, digest string) (int64, error) {
	var size int64
	err := s.DB.QueryRowContext(ctx, `SELECT size FROM docker_blob_links WHERE project_id=? AND repository=? AND digest=?`, projectID, repo, digest).Scan(&size)
	return size, notFound(err)
}

func (s *Store) UnlinkDockerBlob(ctx context.Context, projectID int64, repo, digest string) error {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM docker_blob_links WHERE project_id=? AND repository=? AND digest=?`, projectID, repo, digest)
	return affected(res, err)
}

// DeleteDockerBlobLinks removes every repository link to digest (used by GC).
func (s *Store) DeleteDockerBlobLinks(ctx context.Context, digest string) error {
	_, err := s.DB.ExecContext(ctx, `DELETE FROM docker_blob_links WHERE digest=?`, digest)
	return err
}

// DeleteUnreferencedDockerBlobLinks removes repository links created before
// `before` that no manifest of their repository references (used by GC).
// It returns the number of links removed.
func (s *Store) DeleteUnreferencedDockerBlobLinks(ctx context.Context, before time.Time) (int64, error) {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM docker_blob_links WHERE created_at < ? AND `+unreferencedLinkSQL(s.dialect), before.UTC().Truncate(time.Second))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// DockerLinkedDigests returns the distinct digests linked to any
// repository by links created before `before`.
func (s *Store) DockerLinkedDigests(ctx context.Context, before time.Time) ([]string, error) {
	return s.dockerStrings(ctx, `SELECT DISTINCT digest FROM docker_blob_links WHERE created_at < ? ORDER BY digest`, before.UTC().Truncate(time.Second))
}

// DockerRecentlyLinkedDigests returns the distinct digests linked (or
// re-linked) to any repository after since (whole seconds).
func (s *Store) DockerRecentlyLinkedDigests(ctx context.Context, since time.Time) ([]string, error) {
	return s.dockerStrings(ctx, `SELECT DISTINCT digest FROM docker_blob_links WHERE created_at > ? ORDER BY digest`, since.UTC().Truncate(time.Second))
}

// ---------- uploads ----------

type DockerUpload struct {
	LeaseOwner string `json:"-"`
	CopyProof  string `json:"-"`
	UUID       string
	ProjectID  int64
	Repository string
	CreatedBy  string // principal that opened the session
	Size       int64
	Chunks     int
	HashState  []byte // marshalled sha256 state of all bytes received so far
	CreatedAt  time.Time
	UpdatedAt  time.Time
}

func (s *Store) CreateDockerUpload(ctx context.Context, u *DockerUpload) error {
	t := time.Now().UTC()
	u.CreatedAt, u.UpdatedAt = t, t
	_, err := s.DB.ExecContext(ctx, `INSERT INTO docker_uploads(uuid,project_id,repository,created_by,size,chunks,hash_state,created_unix,updated_unix) VALUES(?,?,?,?,?,?,?,?,?)`,
		u.UUID, u.ProjectID, u.Repository, u.CreatedBy, u.Size, u.Chunks, u.HashState, t.Unix(), t.Unix())
	if isUnique(err) {
		return ErrConflict
	}
	return err
}

const dockerUploadCols = `copy_proof, uuid, project_id, repository, created_by, size, chunks, hash_state, created_unix, updated_unix`

func scanDockerUpload(row interface{ Scan(...any) error }) (*DockerUpload, error) {
	u := &DockerUpload{}
	var c, up int64
	if err := row.Scan(&u.CopyProof, &u.UUID, &u.ProjectID, &u.Repository, &u.CreatedBy, &u.Size, &u.Chunks, &u.HashState, &c, &up); err != nil {
		return nil, notFound(err)
	}
	u.CreatedAt, u.UpdatedAt = time.Unix(c, 0).UTC(), time.Unix(up, 0).UTC()
	return u, nil
}

func (s *Store) GetDockerUpload(ctx context.Context, uuid string) (*DockerUpload, error) {
	return scanDockerUpload(s.DB.QueryRowContext(ctx, `SELECT `+dockerUploadCols+` FROM docker_uploads WHERE uuid=?`, uuid))
}

// UpdateDockerUpload stores size, chunk count and hash state.
func (s *Store) UpdateDockerUpload(ctx context.Context, u *DockerUpload) error {
	u.UpdatedAt = time.Now().UTC()
	res, err := s.DB.ExecContext(ctx, `UPDATE docker_uploads SET size=?, chunks=?, hash_state=?, updated_unix=? WHERE uuid=?`,
		u.Size, u.Chunks, u.HashState, u.UpdatedAt.Unix(), u.UUID)
	return affected(res, err)
}

func (s *Store) DeleteDockerUpload(ctx context.Context, uuid string) error {
	_, err := s.DB.ExecContext(ctx, `DELETE FROM docker_uploads WHERE uuid=?`, uuid)
	return err
}

// TouchDockerUpload marks an upload as active now (a chunk is being
// received), so it counts as a live session and is not collected as empty.
func (s *Store) TouchDockerUpload(ctx context.Context, uuid string) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE docker_uploads SET updated_unix=? WHERE uuid=?`, time.Now().Unix(), uuid)
	return err
}

// CountDockerUploads returns the number of the project's upload sessions
// updated at or after since: all of them, and those opened by createdBy.
func (s *Store) CountDockerUploads(ctx context.Context, projectID int64, createdBy string, since time.Time) (total, own int, err error) {
	err = s.DB.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(CASE WHEN created_by=? THEN 1 ELSE 0 END), 0) FROM docker_uploads WHERE project_id=? AND updated_unix>=?`,
		createdBy, projectID, since.Unix()).Scan(&total, &own)
	return total, own, err
}

// ListEmptyDockerUploads returns uploads that have received no bytes and
// were not updated since before.
func (s *Store) ListEmptyDockerUploads(ctx context.Context, before time.Time) ([]*DockerUpload, error) {
	return s.listDockerUploads(ctx, `SELECT `+dockerUploadCols+` FROM docker_uploads WHERE size=0 AND updated_unix < ?`, before.Unix())
}

// DeleteIdleDockerUpload deletes an upload only if it was not updated since
// before (a concurrent PATCH touches it first). It reports whether it did.
func (s *Store) DeleteIdleDockerUpload(ctx context.Context, uuid string, before time.Time) (bool, error) {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM docker_uploads WHERE uuid=? AND updated_unix < ?`, uuid, before.Unix())
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// ListStaleDockerUploads returns uploads not updated since before.
func (s *Store) ListStaleDockerUploads(ctx context.Context, before time.Time) ([]*DockerUpload, error) {
	return s.listDockerUploads(ctx, `SELECT `+dockerUploadCols+` FROM docker_uploads WHERE updated_unix < ?`, before.Unix())
}

func (s *Store) listDockerUploads(ctx context.Context, q string, args ...any) ([]*DockerUpload, error) {
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*DockerUpload
	for rows.Next() {
		u, err := scanDockerUpload(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// ---------- quota accounting ----------

// DockerProjectUsage returns the number of bytes the project's docker
// repositories consume or are about to consume:
//
//   - every distinct digest linked to any repository of the project
//     (docker_blob_links), whether or not a manifest references it yet
//     (links of deleted manifests are removed by the
//     docker_unlink_deleted_manifest trigger, so only blobs of current
//     manifests and blobs uploaded but not yet referenced remain);
//   - every manifest body (artifact digest, metadata.manifest_size);
//   - every distinct layer referenced by the project's manifests (covers
//     layers whose repository link was deleted while a manifest still uses
//     them; non-distributable layers with "urls" are not stored and skipped);
//   - bytes received so far by uploads updated at or after uploadsSince
//     (older uploads are abandoned and will be removed by GC), except the
//     upload excludeUpload (pass "" to count all).
//
// A digest is counted once per project no matter how many repositories link
// it or how many manifests reference it.
func (s *Store) DockerProjectUsage(ctx context.Context, projectID int64, uploadsSince time.Time, excludeUpload string) (int64, error) {
	var blobs, uploads int64
	q := `WITH refs(digest, size) AS (
		  SELECT digest, size FROM docker_blob_links WHERE project_id=?1
		  UNION ALL
		  SELECT digest, CAST(COALESCE(json_extract(metadata,'$.manifest_size'), 0) AS INTEGER)
		    FROM artifacts WHERE project_id=?1 AND format=?2
		  UNION ALL
		  SELECT json_extract(l.value,'$.digest'),
		         CAST(COALESCE((SELECT MAX(b.size) FROM docker_blob_links b WHERE b.digest=json_extract(l.value,'$.digest')),
		                       json_extract(l.value,'$.size'), 0) AS INTEGER)
		    FROM artifacts a, json_each(a.metadata,'$.layers') l
		    WHERE a.project_id=?1 AND a.format=?2 AND json_type(l.value,'$.urls') IS NULL
		)
		SELECT COALESCE(SUM(sz), 0) FROM (SELECT MAX(size) AS sz FROM refs WHERE digest IS NOT NULL GROUP BY digest)`
	if s.dialect == dialectPostgres {
		q = `WITH refs(digest, size) AS (
		  SELECT digest, size FROM docker_blob_links WHERE project_id=$1
		  UNION ALL
		  SELECT digest, COALESCE(CAST(metadata::jsonb ->> 'manifest_size' AS BIGINT), 0)
		    FROM artifacts WHERE project_id=$1 AND format=$2
		  UNION ALL
		  SELECT l ->> 'digest',
		         COALESCE((SELECT MAX(b.size) FROM docker_blob_links b WHERE b.digest = l ->> 'digest'),
		                  CAST(l ->> 'size' AS BIGINT), 0)
		    FROM artifacts a, anchorage_json_array(a.metadata, 'layers') l
		    WHERE a.project_id=$1 AND a.format=$2 AND l -> 'urls' IS NULL
		)
		SELECT CAST(COALESCE(SUM(sz), 0) AS BIGINT) FROM (SELECT MAX(size) AS sz FROM refs WHERE digest IS NOT NULL GROUP BY digest) m`
	}
	err := s.DB.QueryRowContext(ctx, q, projectID, FormatDocker).Scan(&blobs)
	if err != nil {
		return 0, err
	}
	err = s.DB.QueryRowContext(ctx, `SELECT COALESCE(SUM(size), 0) FROM docker_uploads WHERE project_id=? AND updated_unix>=? AND uuid<>?`,
		projectID, uploadsSince.Unix(), excludeUpload).Scan(&uploads)
	if err != nil {
		return 0, err
	}
	return blobs + uploads, nil
}

// ProjectQuotaUsage is the quota-relevant usage of a project: the size of
// all non-docker artifacts plus DockerProjectUsage. Unlike ProjectUsage it
// does not sum docker artifact sizes (which double-count shared layers and
// miss blobs without a manifest).
func (s *Store) ProjectQuotaUsage(ctx context.Context, projectID int64, uploadsSince time.Time, excludeUpload string) (int64, error) {
	var other int64
	if err := s.DB.QueryRowContext(ctx, `SELECT COALESCE(SUM(size), 0) FROM artifacts WHERE project_id=? AND format<>?`,
		projectID, FormatDocker).Scan(&other); err != nil {
		return 0, err
	}
	d, err := s.DockerProjectUsage(ctx, projectID, uploadsSince, excludeUpload)
	if err != nil {
		return 0, err
	}
	return other + d, nil
}

// DockerProjectHasBlob reports whether digest is already accounted to the
// project: linked to any of its repositories or stored as one of its
// manifests.
func (s *Store) DockerProjectHasBlob(ctx context.Context, projectID int64, digest string) (bool, error) {
	var n int
	err := s.DB.QueryRowContext(ctx, `SELECT CASE WHEN EXISTS(SELECT 1 FROM docker_blob_links WHERE project_id=?1 AND digest=?3)
		OR EXISTS(SELECT 1 FROM artifacts WHERE project_id=?1 AND format=?2 AND digest=?3) THEN 1 ELSE 0 END`,
		projectID, FormatDocker, digest).Scan(&n)
	return n != 0, err
}

// DockerProjectBlobSize returns the size of digest if it is linked to any
// repository of the project (found=false otherwise).
func (s *Store) DockerProjectBlobSize(ctx context.Context, projectID int64, digest string) (size int64, found bool, err error) {
	var n sql.NullInt64
	err = s.DB.QueryRowContext(ctx, `SELECT MAX(size) FROM docker_blob_links WHERE project_id=? AND digest=?`, projectID, digest).Scan(&n)
	return n.Int64, n.Valid, err
}

// DockerManifestsWithLayer returns the IDs of the repository's manifest
// artifacts whose metadata lists digest as a layer.
func (s *Store) DockerManifestsWithLayer(ctx context.Context, projectID int64, repo, digest string) ([]int64, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT DISTINCT a.id FROM artifacts a, `+s.dialect.pick(`json_each(a.metadata,'$.layers') l
		WHERE a.project_id=? AND a.format=? AND a.name=? AND json_extract(l.value,'$.digest')=?`, `anchorage_json_array(a.metadata, 'layers') l
		WHERE a.project_id=? AND a.format=? AND a.name=? AND l ->> 'digest' = ?`)+` ORDER BY a.id`,
		projectID, FormatDocker, repo, digest)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// ---------- image structure (index → platforms, auxiliary manifests) ----------

// Docker manifest annotations and media types used to tell images from the
// auxiliary manifests that come with them.
const (
	// DockerRefTypeAnnotation marks an index entry (BuildKit) that is not an
	// image of its own; its value is "attestation-manifest" for provenance /
	// SBOM attestations.
	DockerRefTypeAnnotation = "vnd.docker.reference.type"
	// DockerRefDigestAnnotation names the image an attestation describes.
	DockerRefDigestAnnotation = "vnd.docker.reference.digest"
	// DockerAttestationRefType is the DockerRefTypeAnnotation of attestations.
	DockerAttestationRefType = "attestation-manifest"
	// MediaTypeInToto is the layer media type of in-toto attestations.
	MediaTypeInToto = "application/vnd.in-toto+json"
)

// dockerClassMeta is the part of a docker artifact's metadata that tells
// an image from an auxiliary manifest.
type dockerClassMeta struct {
	Subject         string `json:"subject"`
	ArtifactType    string `json:"artifact_type"`
	ConfigMediaType string `json:"config_media_type"`
	Config          string `json:"config"`
	Manifests       []struct {
		Digest string `json:"digest"`
	} `json:"manifests"`
	OS           string            `json:"os"`
	Architecture string            `json:"architecture"`
	Annotations  map[string]string `json:"annotations"`
	Layers       []struct {
		MediaType string `json:"mediaType"`
	} `json:"layers"`
}

// IsDockerAuxiliary reports whether a is a docker manifest that is not an
// image of its own but describes another one: an OCI referrer (subject set:
// signature, SBOM, attestation), a manifest annotated with
// vnd.docker.reference.type, or a BuildKit attestation manifest (in-toto
// layers; its config says platform unknown/unknown). Such manifests are not
// listed as images and not scanned. The rules match dockerStandaloneSQL.
func IsDockerAuxiliary(a *Artifact) bool {
	if a == nil || a.Format != FormatDocker {
		return false
	}
	var m dockerClassMeta
	if len(a.Metadata) == 0 || json.Unmarshal(a.Metadata, &m) != nil {
		return false
	}
	if m.Subject != "" || m.Annotations[DockerRefTypeAnnotation] != "" || (m.OS == "unknown" && m.Architecture == "unknown") {
		return true
	}
	for _, l := range m.Layers {
		if l.MediaType == MediaTypeInToto {
			return true
		}
	}
	return false
}

// Image config media types (anything else is an OCI artifact: Helm chart,
// signature, SBOM, attestation…).
const (
	MediaTypeDockerImageConfig = "application/vnd.docker.container.image.v1+json"
	MediaTypeOCIImageConfig    = "application/vnd.oci.image.config.v1+json"
)

// IsTarLayer reports whether a layer media type is a filesystem tarball
// (OCI image layer, Docker rootfs diff, compressed or not, foreign or not).
// An empty media type counts as a tarball (unknown, older clients).
func IsTarLayer(mt string) bool {
	return mt == "" || strings.Contains(mt, ".tar") || strings.Contains(mt, "rootfs.diff") || strings.Contains(mt, "image.layer.")
}

// IsDockerNonImage reports whether a is a docker manifest that is not a
// container image and must not be scanned: an auxiliary manifest
// (IsDockerAuxiliary), or an OCI artifact — artifactType set, a config that
// is not an image config, or a layer that is not a filesystem tarball
// (in-toto, JSON, Helm content…). It is decided from the manifest alone, so
// it also holds for children pushed before their index (buildx). An image
// index is not a non-image (it is scanned through a platform).
func IsDockerNonImage(a *Artifact) bool {
	if a == nil || a.Format != FormatDocker {
		return false
	}
	if IsDockerAuxiliary(a) {
		return true
	}
	var m dockerClassMeta
	if len(a.Metadata) == 0 || json.Unmarshal(a.Metadata, &m) != nil {
		return false
	}
	if len(m.Manifests) > 0 && m.Config == "" {
		return false // image index
	}
	if m.ArtifactType != "" {
		return true
	}
	if m.ConfigMediaType != "" && m.ConfigMediaType != MediaTypeDockerImageConfig && m.ConfigMediaType != MediaTypeOCIImageConfig {
		return true
	}
	for _, l := range m.Layers {
		if !IsTarLayer(l.MediaType) {
			return true
		}
	}
	return false
}

// dockerStandaloneSQL is an SQL condition on an (unqualified) docker
// artifacts row: it is not an auxiliary manifest (see IsDockerAuxiliary).
func dockerStandaloneSQL(d dialect) string {
	return d.pick(`COALESCE(json_extract(metadata, '$.subject'), '') = ''
	  AND json_extract(metadata, '$.annotations."`+DockerRefTypeAnnotation+`"') IS NULL
	  AND NOT (COALESCE(json_extract(metadata, '$.os'), '') = 'unknown' AND COALESCE(json_extract(metadata, '$.architecture'), '') = 'unknown')
	  AND NOT EXISTS (SELECT 1 FROM json_each(metadata, '$.layers') l WHERE json_extract(l.value, '$.mediaType') = '`+MediaTypeInToto+`')`,
		`COALESCE(metadata::jsonb ->> 'subject', '') = ''
	  AND (metadata::jsonb -> 'annotations' ->> '`+DockerRefTypeAnnotation+`') IS NULL
	  AND NOT (COALESCE(metadata::jsonb ->> 'os', '') = 'unknown' AND COALESCE(metadata::jsonb ->> 'architecture', '') = 'unknown')
	  AND NOT EXISTS (SELECT 1 FROM anchorage_json_array(metadata, 'layers') l WHERE l ->> 'mediaType' = '`+MediaTypeInToto+`')`)
}

// dockerTopLevelSQL is an SQL condition on an (unqualified) artifacts row:
// any non-docker artifact, or a top-level docker image — a manifest that is
// not auxiliary (dockerStandaloneSQL) and not listed by an image index of
// the same repository (tagged or not: the index stands for its platforms).
// The child digests are collected once per query (an uncorrelated NOT IN),
// limited to projectID when it is not 0.
func dockerTopLevelSQL(d dialect, projectID int64) (string, []any) {
	var args []any
	scope := ""
	if projectID != 0 {
		scope = ` AND p.project_id = ?`
		args = append(args, projectID)
	}
	kids := d.pick(`SELECT p.project_id, p.name, json_extract(pm.value, '$.digest')
	    FROM artifacts p, json_each(p.metadata, '$.manifests') pm
	   WHERE p.format = 'docker'`+scope+` AND json_extract(pm.value, '$.digest') IS NOT NULL`,
		`SELECT p.project_id, p.name, pm ->> 'digest'
	    FROM artifacts p, anchorage_json_array(p.metadata, 'manifests') pm
	   WHERE p.format = 'docker'`+scope+` AND pm ->> 'digest' IS NOT NULL`)
	return `(format <> 'docker' OR (` + dockerStandaloneSQL(d) + `
	  AND (project_id, name, digest) NOT IN (` + kids + `)))`, args
}

// FindDockerManifests returns the manifests of a repository with the given
// digests, keyed by digest (missing ones are absent).
func (s *Store) FindDockerManifests(ctx context.Context, projectID int64, repo string, digests []string) (map[string]*Artifact, error) {
	out := map[string]*Artifact{}
	err := inChunks(digests, func(chunk []string) error {
		if len(chunk) == 0 {
			return nil
		}
		args := []any{projectID, FormatDocker, repo}
		for _, d := range chunk {
			args = append(args, d)
		}
		rows, err := s.DB.QueryContext(ctx, `SELECT `+artifactCols+` FROM artifacts WHERE project_id=? AND format=? AND name=? AND version IN (`+
			scanPlaceholders(len(chunk))+`)`, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			a, err := scanArtifact(rows)
			if err != nil {
				return err
			}
			out[a.Version] = a
		}
		return rows.Err()
	})
	return out, err
}

// ListDockerReferrers returns the manifests of a repository whose subject
// is one of digests (OCI referrers: signatures, SBOMs, attestations),
// ordered by id.
func (s *Store) ListDockerReferrers(ctx context.Context, projectID int64, repo string, digests []string) ([]*Artifact, error) {
	var out []*Artifact
	err := inChunks(digests, func(chunk []string) error {
		if len(chunk) == 0 {
			return nil
		}
		args := []any{projectID, FormatDocker, repo}
		for _, d := range chunk {
			args = append(args, d)
		}
		rows, err := s.DB.QueryContext(ctx, `SELECT `+artifactCols+` FROM artifacts WHERE project_id=? AND format=? AND name=? AND `+
			s.dialect.pick(`json_extract(metadata, '$.subject')`, `metadata::jsonb ->> 'subject'`)+` IN (`+scanPlaceholders(len(chunk))+`) ORDER BY id`, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			a, err := scanArtifact(rows)
			if err != nil {
				return err
			}
			out = append(out, a)
		}
		return rows.Err()
	})
	return out, err
}

// DockerIndexTotals returns, for each image index among ids, the summed
// size and the number of its platform manifests stored in the repository
// (attestation entries — annotated attestation-manifest or platform
// unknown/unknown — are not counted). Ids that are not indexes are absent.
// One query for the whole page.
func (s *Store) DockerIndexTotals(ctx context.Context, ids []int64) (sizes map[int64]int64, counts map[int64]int, err error) {
	sizes, counts = map[int64]int64{}, map[int64]int{}
	if len(ids) == 0 {
		return sizes, counts, nil
	}
	args := make([]any, len(ids))
	for i, id := range ids {
		args[i] = id
	}
	q := s.dialect.pick(`SELECT p.id, COALESCE(SUM(c.size), 0), COUNT(c.id)
	  FROM artifacts p JOIN json_each(p.metadata, '$.manifests') pm
	  JOIN artifacts c ON c.project_id = p.project_id AND c.format = 'docker' AND c.name = p.name
	                  AND c.version = json_extract(pm.value, '$.digest')
	 WHERE p.id IN (`+scanPlaceholders(len(ids))+`) AND p.format = 'docker'
	   AND COALESCE(json_extract(pm.value, '$.annotations."`+DockerRefTypeAnnotation+`"'), '') <> '`+DockerAttestationRefType+`'
	   AND NOT (COALESCE(json_extract(pm.value, '$.platform.os'), '') = 'unknown' AND COALESCE(json_extract(pm.value, '$.platform.architecture'), '') = 'unknown')
	 GROUP BY p.id`,
		`SELECT p.id, CAST(COALESCE(SUM(c.size), 0) AS BIGINT), COUNT(c.id)
	  FROM artifacts p CROSS JOIN LATERAL anchorage_json_array(p.metadata, 'manifests') pm
	  JOIN artifacts c ON c.project_id = p.project_id AND c.format = 'docker' AND c.name = p.name
	                  AND c.version = pm ->> 'digest'
	 WHERE p.id IN (`+scanPlaceholders(len(ids))+`) AND p.format = 'docker'
	   AND COALESCE(pm -> 'annotations' ->> '`+DockerRefTypeAnnotation+`', '') <> '`+DockerAttestationRefType+`'
	   AND NOT (COALESCE(pm -> 'platform' ->> 'os', '') = 'unknown' AND COALESCE(pm -> 'platform' ->> 'architecture', '') = 'unknown')
	 GROUP BY p.id`)
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id, size int64
		var n int
		if err := rows.Scan(&id, &size, &n); err != nil {
			return nil, nil, err
		}
		sizes[id], counts[id] = size, n
	}
	return sizes, counts, rows.Err()
}

// Scan reports of auxiliary docker manifests (IsDockerAuxiliary, and the
// attestation entries of image indexes) are dropped, and the failed reports
// of other non-image manifests (IsDockerNonImage: OCI artifacts, non-tar
// layers): such manifests are no longer scanned, and their reports were
// "scan error" (Trivy cannot unpack an in-toto attestation: "invalid tar
// header"). Numbered in the scan range (after
// scan_reports exists); vulnerabilities go with their reports (cascade).
func init() {
	RegisterMigration(403, "scan_drop_auxiliary_docker_reports", `
DELETE FROM scan_reports WHERE artifact_id IN (
  SELECT a.id FROM artifacts a
   WHERE a.format = 'docker' AND (
         COALESCE(json_extract(a.metadata, '$.subject'), '') <> ''
      OR json_extract(a.metadata, '$.annotations."`+DockerRefTypeAnnotation+`"') IS NOT NULL
      OR (json_extract(a.metadata, '$.os') = 'unknown' AND json_extract(a.metadata, '$.architecture') = 'unknown')
      OR EXISTS (SELECT 1 FROM json_each(a.metadata, '$.layers') l WHERE json_extract(l.value, '$.mediaType') = '`+MediaTypeInToto+`')
      OR EXISTS (SELECT 1 FROM artifacts p, json_each(p.metadata, '$.manifests') pm
                  WHERE p.project_id = a.project_id AND p.format = 'docker' AND p.name = a.name
                    AND json_extract(pm.value, '$.digest') = a.digest
                    AND json_extract(pm.value, '$.annotations."`+DockerRefTypeAnnotation+`"') = '`+DockerAttestationRefType+`')));
DELETE FROM scan_reports WHERE status = 'error' AND artifact_id IN (
  SELECT a.id FROM artifacts a
   WHERE a.format = 'docker' AND json_extract(a.metadata, '$.config') IS NOT NULL AND (
         COALESCE(json_extract(a.metadata, '$.artifact_type'), '') <> ''
      OR COALESCE(json_extract(a.metadata, '$.config_media_type'), '') NOT IN ('', '`+MediaTypeDockerImageConfig+`', '`+MediaTypeOCIImageConfig+`')
      OR EXISTS (SELECT 1 FROM json_each(a.metadata, '$.layers') l
                  WHERE `+nonTarLayerSQL(`COALESCE(json_extract(l.value, '$.mediaType'), '')`)+`)));
`)
	PostgresMigration(403, `
DELETE FROM scan_reports WHERE artifact_id IN (
  SELECT a.id FROM artifacts a
   WHERE a.format = 'docker' AND (
         COALESCE(a.metadata::jsonb ->> 'subject', '') <> ''
      OR (a.metadata::jsonb -> 'annotations' ->> '`+DockerRefTypeAnnotation+`') IS NOT NULL
      OR (a.metadata::jsonb ->> 'os' = 'unknown' AND a.metadata::jsonb ->> 'architecture' = 'unknown')
      OR EXISTS (SELECT 1 FROM anchorage_json_array(a.metadata, 'layers') l WHERE l ->> 'mediaType' = '`+MediaTypeInToto+`')
      OR EXISTS (SELECT 1 FROM artifacts p, anchorage_json_array(p.metadata, 'manifests') pm
                  WHERE p.project_id = a.project_id AND p.format = 'docker' AND p.name = a.name
                    AND pm ->> 'digest' = a.digest
                    AND pm -> 'annotations' ->> '`+DockerRefTypeAnnotation+`' = '`+DockerAttestationRefType+`')));
DELETE FROM scan_reports WHERE status = 'error' AND artifact_id IN (
  SELECT a.id FROM artifacts a
   WHERE a.format = 'docker' AND a.metadata::jsonb ->> 'config' IS NOT NULL AND (
         COALESCE(a.metadata::jsonb ->> 'artifact_type', '') <> ''
      OR COALESCE(a.metadata::jsonb ->> 'config_media_type', '') NOT IN ('', '`+MediaTypeDockerImageConfig+`', '`+MediaTypeOCIImageConfig+`')
      OR EXISTS (SELECT 1 FROM anchorage_json_array(a.metadata, 'layers') l
                  WHERE `+nonTarLayerSQL(`COALESCE(l ->> 'mediaType', '')`)+`)));
`)
}

// nonTarLayerSQL is the SQL form of !IsTarLayer(expr).
func nonTarLayerSQL(expr string) string {
	return expr + ` <> '' AND ` + expr + ` NOT LIKE '%.tar%' AND ` + expr + ` NOT LIKE '%rootfs.diff%' AND ` + expr + ` NOT LIKE '%image.layer.%'`
}

func (s *Store) AppendUploadChunk(ctx context.Context, u *DockerUpload, prevSize int64) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `UPDATE docker_uploads SET size=?,chunks=?,hash_state=?,copy_proof=?,updated_unix=? WHERE uuid=? AND chunks=? AND size=? AND copy_owner=?`, u.Size, u.Chunks, u.HashState, u.CopyProof, time.Now().Unix(), u.UUID, u.Chunks-1, prevSize, u.LeaseOwner)
	if err = affected(res, err); errors.Is(err, ErrNotFound) {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	if u.LeaseOwner != "" && s.Dialect() == DriverPostgres {
		if _, err = tx.ExecContext(ctx, `INSERT INTO docker_chunk_attempts(upload_id,seq,attempt) VALUES(?,?,?)`, u.UUID, u.Chunks-1, u.LeaseOwner); err != nil {
			return err
		}
	}
	return tx.Commit()
}
func (s *Store) ClaimUpload(ctx context.Context, u *DockerUpload, token string) error {
	now := time.Now()
	res, err := s.DB.ExecContext(ctx, `UPDATE docker_uploads SET copy_owner=?, copy_until=? WHERE uuid=? AND chunks=? AND size=? AND (copy_owner='' OR copy_until<? OR (copy_owner LIKE 'ha:%' AND ? LIKE 'ha:%'))`, token, now.Add(20*time.Minute).Unix(), u.UUID, u.Chunks, u.Size, now.Unix(), token)
	if err = affected(res, err); errors.Is(err, ErrNotFound) {
		return ErrConflict
	}
	if err == nil {
		u.LeaseOwner = token
	}
	return err
}
func (s *Store) ReleaseUpload(ctx context.Context, u *DockerUpload) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE docker_uploads SET copy_owner='',copy_until=0 WHERE uuid=? AND copy_owner=?`, u.UUID, u.LeaseOwner)
	return err
}

func (s *Store) DropOwnedUpload(ctx context.Context, u *DockerUpload) error {
	return affected(s.DB.ExecContext(ctx, `DELETE FROM docker_uploads WHERE uuid=? AND copy_owner=? AND size=? AND chunks=?`, u.UUID, u.LeaseOwner, u.Size, u.Chunks))
}

func (s *Store) UploadAttempts(ctx context.Context, id string) (map[int]string, error) {
	if s.Dialect() != DriverPostgres {
		return nil, nil
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT seq,attempt FROM docker_chunk_attempts WHERE upload_id=?`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	attempts := make(map[int]string)
	for rows.Next() {
		var seq int
		var attempt string
		if err := rows.Scan(&seq, &attempt); err != nil {
			return nil, err
		}
		attempts[seq] = attempt
	}
	return attempts, rows.Err()
}

const linkBlobSQL = `INSERT INTO docker_blob_links(project_id,repository,digest,size,created_at) VALUES(?,?,?,?,?)
		ON CONFLICT(project_id,repository,digest) DO UPDATE SET size=excluded.size, created_at=excluded.created_at`

func (s *Store) FinishOwnedUpload(ctx context.Context, u *DockerUpload, digest string) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = affected(tx.ExecContext(ctx, `DELETE FROM docker_uploads WHERE uuid=? AND copy_owner=? AND size=? AND chunks=? AND project_id=? AND repository=?`, u.UUID, u.LeaseOwner, u.Size, u.Chunks, u.ProjectID, u.Repository)); errors.Is(err, ErrNotFound) {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, linkBlobSQL, u.ProjectID, u.Repository, digest, u.Size, now()); err != nil {
		return err
	}
	return tx.Commit()
}
