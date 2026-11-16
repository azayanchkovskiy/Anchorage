package store

import (
	"context"
	"errors"
	"testing"
)

func TestPublishArtifactAtomic(t *testing.T) {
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
	a := &Artifact{ProjectID: p.ID, Format: FormatPyPI, Name: "x", Version: "1.0"}
	files := []*ArtifactFile{{Filename: "x-1.0.tar.gz", BlobKey: "k1", SHA256: "a", Size: 1}}
	if err := s.PublishArtifact(ctx, a, files); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.ListArtifactFiles(ctx, a.ID); len(got) != 1 || files[0].ArtifactID != a.ID {
		t.Fatalf("files: %v", got)
	}
	// A duplicate filename in a NEW version must leave no artifact row behind.
	b := &Artifact{ProjectID: p.ID, Format: FormatPyPI, Name: "x", Version: "2.0"}
	dup := []*ArtifactFile{{Filename: "x-2.0.whl", BlobKey: "k2"}, {Filename: "x-2.0.whl", BlobKey: "k3"}}
	if err := s.PublishArtifact(ctx, b, dup); !errors.Is(err, ErrConflict) {
		t.Fatalf("want ErrConflict, got %v", err)
	}
	if _, err := s.FindArtifact(ctx, p.ID, FormatPyPI, "x", "2.0"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("half-published version left behind: %v", err)
	}
}

// R9-3: extending a deleted artifact fails without writing anything, a new
// version that already exists conflicts, and size comes from the file rows.
func TestPublishArtifactExtendDeleted(t *testing.T) {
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
	a := &Artifact{ProjectID: p.ID, Format: FormatPyPI, Name: "x", Version: "1.0", Size: 999}
	if err := s.PublishArtifact(ctx, a, []*ArtifactFile{{Filename: "x-1.0.tar.gz", BlobKey: "k1", SHA256: "a", Size: 7}}); err != nil {
		t.Fatal(err)
	}
	if a.Size != 7 {
		t.Fatalf("size %d, want 7 (from file rows)", a.Size)
	}
	ext := &Artifact{ID: a.ID, ProjectID: p.ID, Format: FormatPyPI, Name: "x", Version: "1.0", Digest: "sha256:a", Size: 1}
	if err := s.PublishArtifact(ctx, ext, []*ArtifactFile{{Filename: "x-1.0.whl", BlobKey: "k2", SHA256: "b", Size: 3}}); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.FindArtifact(ctx, p.ID, FormatPyPI, "x", "1.0"); got.Size != 10 || ext.Size != 10 {
		t.Fatalf("extended size %d / %d, want 10", got.Size, ext.Size)
	}
	dup := &Artifact{ProjectID: p.ID, Format: FormatPyPI, Name: "x", Version: "1.0"}
	if err := s.PublishArtifact(ctx, dup, []*ArtifactFile{{Filename: "x-1.0-2.whl", BlobKey: "k3"}}); !errors.Is(err, ErrConflict) {
		t.Fatalf("new version over an existing one: %v", err)
	}
	if err := s.DeleteArtifact(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	gone := &Artifact{ID: a.ID, ProjectID: p.ID, Format: FormatPyPI, Name: "x", Version: "1.0", Digest: "sha256:a", Size: 10}
	if err := s.PublishArtifact(ctx, gone, []*ArtifactFile{{Filename: "x-1.0-3.whl", BlobKey: "k4", SHA256: "c", Size: 1}}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("extend deleted: want ErrNotFound, got %v", err)
	}
	if _, err := s.FindArtifact(ctx, p.ID, FormatPyPI, "x", "1.0"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted version resurrected: %v", err)
	}
}
