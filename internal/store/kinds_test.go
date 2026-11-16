package store

import (
	"context"
	"testing"
)

func TestProjectKindInternalPersisted(t *testing.T) {
	ctx := context.Background()
	s, err := openTestStore(t)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	svc := &Project{Name: "svc"}
	if err := s.CreateProject(ctx, svc); err != nil {
		t.Fatal(err)
	}
	if svc.Kind != KindService || svc.Internal {
		t.Fatalf("defaults: kind=%q internal=%v", svc.Kind, svc.Internal)
	}
	pk := &Project{Name: "shared", Kind: KindPackages, Internal: true}
	if err := s.CreateProject(ctx, pk); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetProjectByName(ctx, "shared")
	if err != nil {
		t.Fatal(err)
	}
	if got.Kind != KindPackages || !got.Internal {
		t.Fatalf("stored: %+v", got)
	}
	// Public wins over internal.
	pub := &Project{Name: "pub", Public: true, Internal: true}
	if err := s.CreateProject(ctx, pub); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.GetProject(ctx, pub.ID); got.Internal {
		t.Fatal("public project stored as internal")
	}

	// Update: empty kind keeps the stored one; explicit kind changes it.
	got.Kind = ""
	got.Internal = false
	if err := s.UpdateProject(ctx, got); err != nil {
		t.Fatal(err)
	}
	if g, _ := s.GetProject(ctx, got.ID); g.Kind != KindPackages || g.Internal {
		t.Fatalf("update keep kind: %+v", g)
	}
	got.Kind = KindService
	if err := s.UpdateProject(ctx, got); err != nil {
		t.Fatal(err)
	}
	if g, _ := s.GetProject(ctx, got.ID); g.Kind != KindService {
		t.Fatalf("update kind: %+v", g)
	}
	// CHECK constraint.
	got.Kind = "bogus"
	if err := s.UpdateProject(ctx, got); err == nil {
		t.Fatal("invalid kind accepted by the database")
	}
	if err := s.CreateProject(ctx, &Project{Name: "bad", Kind: "bogus"}); err == nil {
		t.Fatal("invalid kind accepted on create")
	}
	// ListProjects scans the new columns too.
	ps, err := s.ListProjects(ctx)
	if err != nil || len(ps) != 3 {
		t.Fatalf("list: %v %d", err, len(ps))
	}
}

// Existing databases get kind=service, internal=0 for all projects.
func TestMigration110Defaults(t *testing.T) {
	ctx := context.Background()
	open := testDBOpener(t)
	s, err := open()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CreateProject(ctx, &Project{Name: "old", Kind: KindPackages, Internal: true}); err != nil {
		t.Fatal(err)
	}
	// Simulate a pre-110 database: drop the columns and the migration record.
	for _, q := range []string{
		`ALTER TABLE projects DROP COLUMN kind`,
		`ALTER TABLE projects DROP COLUMN internal`,
		`DELETE FROM schema_migrations WHERE version=110`,
	} {
		if _, err := s.DB.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	s.Close()
	if s, err = open(); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	p, err := s.GetProjectByName(ctx, "old")
	if err != nil {
		t.Fatal(err)
	}
	if p.Kind != KindService || p.Internal {
		t.Fatalf("migrated defaults: %+v", p)
	}
}

func TestCountArtifactsAndCategories(t *testing.T) {
	ctx := context.Background()
	s, err := openTestStore(t)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	p := &Project{Name: "p"}
	if err := s.CreateProject(ctx, p); err != nil {
		t.Fatal(err)
	}
	c, err := s.CountArtifacts(ctx, p.ID)
	if err != nil || c.Images != 0 || c.Packages != 0 || len(c.ByFormat) != 5 {
		t.Fatalf("empty counts: %+v %v", c, err)
	}
	if has, _ := s.HasImages(ctx, p.ID); has {
		t.Fatal("HasImages on empty project")
	}
	for _, a := range []struct{ f, n, v string }{
		{FormatDocker, "app", "sha256:1"}, {FormatDocker, "app", "sha256:2"},
		{FormatPyPI, "req", "1.0"}, {FormatComposer, "a/b", "1.0"}, {FormatComposer, "a/b", "2.0"}, {FormatGo, "x.io/m", "v1.0.0"},
	} {
		if err := s.UpsertArtifact(ctx, &Artifact{ProjectID: p.ID, Format: a.f, Name: a.n, Version: a.v}); err != nil {
			t.Fatal(err)
		}
	}
	c, err = s.CountArtifacts(ctx, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if c.Images != 2 || c.Packages != 4 || c.ByFormat[FormatComposer] != 2 || c.ByFormat[FormatGo] != 1 || c.ByFormat[FormatPyPI] != 1 {
		t.Fatalf("counts: %+v", c)
	}
	if has, _ := s.HasImages(ctx, p.ID); !has {
		t.Fatal("HasImages false")
	}
	arts, err := s.ListArtifacts(ctx, ArtifactFilter{ProjectID: p.ID, Formats: CategoryFormats(CategoryPackages)})
	if err != nil || len(arts) != 4 {
		t.Fatalf("packages category: %d %v", len(arts), err)
	}
	arts, _ = s.ListArtifacts(ctx, ArtifactFilter{ProjectID: p.ID, Formats: CategoryFormats(CategoryImages)})
	if len(arts) != 2 {
		t.Fatalf("images category: %d", len(arts))
	}
	arts, _ = s.ListArtifacts(ctx, ArtifactFilter{ProjectID: p.ID, Format: FormatDocker, Formats: CategoryFormats(CategoryPackages)})
	if len(arts) != 0 {
		t.Fatalf("format AND category: %d", len(arts))
	}
	if CategoryFormats("x") != nil {
		t.Fatal("unknown category")
	}
	if !ImagesAllowed(&Project{Kind: KindService}) || ImagesAllowed(&Project{Kind: KindPackages}) || !ImagesAllowed(&Project{}) {
		t.Fatal("ImagesAllowed")
	}
}
