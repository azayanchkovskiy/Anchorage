package server_test

// Round-10 regression tests, see docs/REVIEW.md, "Раунд 10".

import (
	"bytes"
	"context"
	"path/filepath"
	"testing"
	"time"

	"anchorage/internal/store"
)

// R9-2: migration 301 removes package versions left without files by the
// pre-transaction Publish; docker artifacts (no artifact_files by design)
// and complete versions stay. Hosted Composer / Go versions can then be
// uploaded again.
func TestR10FilelessLegacyVersionsCleaned(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "meta.db")
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	p := &store.Project{Name: "leg"}
	if err := st.CreateProject(ctx, p); err != nil {
		t.Fatal(err)
	}
	ins := func(format, name, version string) int64 {
		var id int64
		now := time.Now().UTC()
		if err := st.DB.QueryRowContext(ctx, `INSERT INTO artifacts(project_id,format,name,version,digest,size,metadata,created_at,updated_at)
			VALUES(?,?,?,?,'sha256:00',5,'{}',?,?) RETURNING id`, p.ID, format, name, version, now, now).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	ins(store.FormatComposer, "acme/legacy", "1.0.0")
	ins(store.FormatGo, "example.com/legacy", "v1.0.0")
	ins(store.FormatPyPI, "legacy", "1.0")
	dockerID := ins(store.FormatDocker, "img", "sha256:"+string(bytes.Repeat([]byte("a"), 64)))
	okID := ins(store.FormatPyPI, "ok", "1.0")
	if _, err := st.DB.ExecContext(ctx, `INSERT INTO artifact_files(artifact_id,filename,blob_key,sha256,size,created_at) VALUES(?,?,?,?,?,?)`,
		okID, "ok-1.0.tar.gz", "packages/pypi/leg/ok/1.0/ok-1.0.tar.gz", "00", 5, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	// Pretend the database predates migration 301.
	if _, err := st.DB.ExecContext(ctx, `DELETE FROM schema_migrations WHERE version=301`); err != nil {
		t.Fatal(err)
	}
	st.Close()

	st, err = store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	arts, err := st.ListArtifacts(ctx, store.ArtifactFilter{ProjectID: p.ID})
	if err != nil {
		t.Fatal(err)
	}
	left := map[int64]string{}
	for _, a := range arts {
		left[a.ID] = a.Format + ":" + a.Name
	}
	if len(left) != 2 || left[dockerID] == "" || left[okID] == "" {
		t.Fatalf("after migration 301: %v", left)
	}

	e := newR2Store(t, st, nil)
	cz := zipOf(t, map[string]string{"composer.json": `{"name":"acme/legacy"}`})
	e.expect(e.do("PUT", "/repository/composer/leg/upload?version=1.0.0", r2adm, bytes.NewReader(cz)), 201, "composer re-upload")
	r := e.expect(e.do("GET", "/repository/composer/leg/dist/acme/legacy/1.0.0.zip", r2adm, nil), 200, "composer dist")
	if !bytes.Equal(r.Body, cz) {
		t.Fatal("composer dist differs")
	}
	gz := zipOf(t, map[string]string{"example.com/legacy@v1.0.0/go.mod": "module example.com/legacy\n"})
	e.expect(e.do("PUT", "/repository/go/leg/example.com/legacy/@v/v1.0.0.zip", r2adm, bytes.NewReader(gz)), 201, "go re-upload")
	e.expect(e.do("GET", "/repository/go/leg/example.com/legacy/@v/v1.0.0.zip", r2adm, nil), 200, "go zip")
	e.expect(e.do("GET", "/repository/go/leg/example.com/legacy/@v/v1.0.0.mod", r2adm, nil), 200, "go mod")
}
