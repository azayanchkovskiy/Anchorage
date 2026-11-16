package store

import (
	"context"
	"database/sql"
	"time"
)

func init() {
	// Per-(project, Composer package name) state, maintained by triggers so
	// that every write path (upload, proxy cache, delete, GC, retention)
	// updates it:
	//   - reserved: set when a hosted (not proxied) version is stored and
	//     NOT cleared when hosted versions are deleted. A reserved name is
	//     canonical: the upstream is never consulted and versions cached from
	//     it are not served, also via /dist/ (R6-1). Released explicitly
	//     (ReleaseComposerName).
	//   - changed: Unix seconds of the last change of any version of the
	//     name; it never decreases (MAX), so p2 Last-Modified does not go
	//     back after a delete (R6-2).
	// The row with name '' holds project-level changes that alter every
	// p2 response (upstream URL change, UpdateProject; project names are
	// immutable). No foreign key: DeleteProject removes the rows. The
	// triggers deliberately do not reference the projects table, so that
	// rebuilding it (create, copy, drop, rename) keeps working.
	RegisterMigration(300, "composer_names", `
CREATE TABLE composer_names (
  project_id INTEGER NOT NULL,
  name TEXT NOT NULL,
  reserved INTEGER NOT NULL DEFAULT 0,
  changed INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (project_id, name)
);
INSERT INTO composer_names(project_id, name, reserved, changed)
  SELECT project_id, name,
         MAX(CASE WHEN json_valid(metadata) AND json_extract(metadata, '$.proxied') THEN 0 ELSE 1 END),
         CAST(strftime('%s', 'now') AS INTEGER)
    FROM artifacts WHERE format = 'composer' GROUP BY project_id, name;
CREATE TRIGGER composer_names_ins AFTER INSERT ON artifacts WHEN NEW.format = 'composer' BEGIN
  INSERT INTO composer_names(project_id, name, reserved, changed)
  VALUES (NEW.project_id, NEW.name,
          CASE WHEN json_valid(NEW.metadata) AND json_extract(NEW.metadata, '$.proxied') THEN 0 ELSE 1 END,
          CAST(strftime('%s', 'now') AS INTEGER))
  ON CONFLICT(project_id, name) DO UPDATE SET reserved = MAX(reserved, excluded.reserved), changed = MAX(changed, excluded.changed);
END;
CREATE TRIGGER composer_names_upd AFTER UPDATE ON artifacts WHEN NEW.format = 'composer' BEGIN
  INSERT INTO composer_names(project_id, name, reserved, changed)
  VALUES (NEW.project_id, NEW.name,
          CASE WHEN json_valid(NEW.metadata) AND json_extract(NEW.metadata, '$.proxied') THEN 0 ELSE 1 END,
          CAST(strftime('%s', 'now') AS INTEGER))
  ON CONFLICT(project_id, name) DO UPDATE SET reserved = MAX(reserved, excluded.reserved), changed = MAX(changed, excluded.changed);
END;
CREATE TRIGGER composer_names_del AFTER DELETE ON artifacts WHEN OLD.format = 'composer' BEGIN
  INSERT INTO composer_names(project_id, name, reserved, changed)
  VALUES (OLD.project_id, OLD.name, 0, CAST(strftime('%s', 'now') AS INTEGER))
  ON CONFLICT(project_id, name) DO UPDATE SET changed = MAX(changed, excluded.changed);
END;
`)
	// anchorage_composer_proxied is the PostgreSQL form of
	// "json_valid(metadata) AND json_extract(metadata, '$.proxied')".
	PostgresMigration(300, `
CREATE TABLE composer_names (
  project_id BIGINT NOT NULL,
  name TEXT COLLATE "C" NOT NULL,
  reserved BIGINT NOT NULL DEFAULT 0,
  changed BIGINT NOT NULL DEFAULT 0,
  PRIMARY KEY (project_id, name)
);
CREATE FUNCTION anchorage_composer_proxied(meta text) RETURNS boolean LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE v jsonb;
BEGIN
  v := meta::jsonb -> 'proxied';
  RETURN v IS NOT NULL AND (v = 'true'::jsonb OR (jsonb_typeof(v) = 'number' AND (v #>> '{}')::numeric <> 0));
EXCEPTION WHEN invalid_text_representation THEN
  RETURN false;
END $$;
INSERT INTO composer_names(project_id, name, reserved, changed)
  SELECT project_id, name,
         MAX(CASE WHEN anchorage_composer_proxied(metadata) THEN 0 ELSE 1 END),
         CAST(floor(EXTRACT(EPOCH FROM now())) AS BIGINT)
    FROM artifacts WHERE format = 'composer' GROUP BY project_id, name;
CREATE FUNCTION composer_names_put() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    INSERT INTO composer_names AS c (project_id, name, reserved, changed)
    VALUES (OLD.project_id, OLD.name, 0, CAST(floor(EXTRACT(EPOCH FROM now())) AS BIGINT))
    ON CONFLICT (project_id, name) DO UPDATE SET changed = GREATEST(c.changed, excluded.changed);
  ELSE
    INSERT INTO composer_names AS c (project_id, name, reserved, changed)
    VALUES (NEW.project_id, NEW.name,
            CASE WHEN anchorage_composer_proxied(NEW.metadata) THEN 0 ELSE 1 END,
            CAST(floor(EXTRACT(EPOCH FROM now())) AS BIGINT))
    ON CONFLICT (project_id, name) DO UPDATE SET reserved = GREATEST(c.reserved, excluded.reserved), changed = GREATEST(c.changed, excluded.changed);
  END IF;
  RETURN NULL;
END $$;
CREATE TRIGGER composer_names_ins AFTER INSERT ON artifacts
  FOR EACH ROW WHEN (NEW.format = 'composer') EXECUTE FUNCTION composer_names_put();
CREATE TRIGGER composer_names_upd AFTER UPDATE ON artifacts
  FOR EACH ROW WHEN (NEW.format = 'composer') EXECUTE FUNCTION composer_names_put();
CREATE TRIGGER composer_names_del AFTER DELETE ON artifacts
  FOR EACH ROW WHEN (OLD.format = 'composer') EXECUTE FUNCTION composer_names_put();
`)
}

// touchComposerProject records a project-level change of all p2 responses.
func (s *Store) touchComposerProject(ctx context.Context, tx *sql.Tx, projectID int64) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO composer_names AS c (project_id, name, reserved, changed)
		VALUES (?, '', 0, `+s.dialect.unixNow()+`)
		ON CONFLICT(project_id, name) DO UPDATE SET changed = `+s.dialect.greatest("c.changed", "excluded.changed"), projectID)
	return err
}

// ComposerNameState returns whether name is reserved for hosted versions in
// the project and the time of the last change of its metadata (the later of
// the name's and the project's change; zero if never recorded). The time
// never goes back.
func (s *Store) ComposerNameState(ctx context.Context, projectID int64, name string) (reserved bool, changed time.Time, err error) {
	var res, ch int64
	err = s.DB.QueryRowContext(ctx, `SELECT COALESCE(MAX(CASE WHEN name = ?2 THEN reserved END), 0), COALESCE(MAX(changed), 0)
		FROM composer_names WHERE project_id = ?1 AND name IN ('', ?2)`, projectID, name).Scan(&res, &ch)
	if err != nil {
		return false, time.Time{}, err
	}
	if ch > 0 {
		changed = time.Unix(ch, 0).UTC()
	}
	return res != 0, changed, nil
}

// ReleaseComposerName clears the hosted reservation of name (the caller
// checks that no hosted version is left). It reports ErrNotFound if the name
// was not reserved.
func (s *Store) ReleaseComposerName(ctx context.Context, projectID int64, name string) error {
	res, err := s.DB.ExecContext(ctx, `UPDATE composer_names SET reserved = 0, changed = `+s.dialect.greatest("changed", s.dialect.unixNow())+`
		WHERE project_id = ? AND name = ? AND reserved = 1`, projectID, name)
	return affected(res, err)
}
