package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

// R3-2: migration 202 removes old blob links that no manifest of their
// repository references (left by an older version), keeping referenced and
// recent links.
func TestMigration202CleansUnreferencedLinks(t *testing.T) {
	ctx := context.Background()
	open := testDBOpener(t)
	s, err := open()
	if err != nil {
		t.Fatal(err)
	}
	p := &Project{Name: "p"}
	if err := s.CreateProject(ctx, p); err != nil {
		t.Fatal(err)
	}
	for _, dg := range []string{"sha256:orphan", "sha256:used", "sha256:fresh"} {
		if err := s.LinkDockerBlob(ctx, p.ID, "app", dg, 100); err != nil {
			t.Fatal(err)
		}
	}
	a := &Artifact{ProjectID: p.ID, Format: FormatDocker, Name: "app", Version: "sha256:m", Digest: "sha256:m",
		Metadata: []byte(`{"layers":[{"digest":"sha256:used","size":100}]}`)}
	if err := s.UpsertArtifact(ctx, a); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-72 * time.Hour).UTC().Truncate(time.Second)
	if _, err := s.DB.Exec(`UPDATE docker_blob_links SET created_at=? WHERE digest<>'sha256:fresh'`, old); err != nil {
		t.Fatal(err)
	}
	// Roll the database back to its pre-202 shape.
	for _, q := range []string{
		`DELETE FROM schema_migrations WHERE version=202`,
		map[dialect]string{dialectSQLite: `DROP TRIGGER docker_delete_index_children`,
			dialectPostgres: `DROP TRIGGER docker_delete_index_children ON artifacts; DROP FUNCTION docker_delete_index_children`}[testDialect],
		`DROP INDEX docker_uploads_project`,
		`ALTER TABLE docker_uploads DROP COLUMN created_by`,
	} {
		if _, err := s.DB.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	s.Close()

	s, err = open()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := s.DockerBlobLink(ctx, p.ID, "app", "sha256:orphan"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("orphan link after migration: %v", err)
	}
	for _, dg := range []string{"sha256:used", "sha256:fresh"} {
		if _, err := s.DockerBlobLink(ctx, p.ID, "app", dg); err != nil {
			t.Fatalf("link %s after migration: %v", dg, err)
		}
	}
}

// R3-3: projects no longer share quota locks (formerly striped by id mod 64).
func TestQuotaLockPerProject(t *testing.T) {
	s, err := openTestStore(t)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	l := s.Quota()
	unlock := l.Lock(1)
	got := make(chan func())
	go func() { got <- l.Lock(65) }()
	select {
	case u := <-got:
		u()
	case <-time.After(2 * time.Second):
		t.Fatal("project 65 waits for the lock of project 1")
	}
	// The same project still serializes.
	go func() { got <- l.Lock(1) }()
	select {
	case u := <-got:
		u()
		unlock()
		t.Fatal("project lock is not exclusive")
	case <-time.After(50 * time.Millisecond):
	}
	unlock()
	(<-got)()
}
