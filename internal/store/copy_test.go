package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
)

// CopyDatabase moves a populated SQLite database into the store under test
// (SQLite or PostgreSQL): rows, IDs, triggers and sequences keep working.
func TestCopyDatabase(t *testing.T) {
	ctx := context.Background()
	src, err := Open(filepath.Join(t.TempDir(), "src.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	g := &Group{Name: "Team"}
	if err := src.CreateGroup(ctx, g); err != nil {
		t.Fatal(err)
	}
	gid := g.ID
	p := &Project{Name: "svc", GroupID: &gid, QuotaBytes: 1 << 20}
	if err := src.CreateProject(ctx, p); err != nil {
		t.Fatal(err)
	}
	u := &User{Username: "Alice", PasswordHash: "x"}
	if err := src.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	if err := src.SetMember(ctx, p.ID, u.ID, RoleDeveloper); err != nil {
		t.Fatal(err)
	}
	comp := &Artifact{ProjectID: p.ID, Format: FormatComposer, Name: "acme/lib", Version: "1.0.0"}
	if err := src.PublishArtifact(ctx, comp, []*ArtifactFile{{Filename: "lib.zip", BlobKey: "k", SHA256: "s", Size: 10}}); err != nil {
		t.Fatal(err)
	}
	img := &Artifact{ProjectID: p.ID, Format: FormatDocker, Name: "app", Version: "sha256:m", Digest: "sha256:m",
		Metadata: []byte(`{"config":"sha256:c","layers":[{"digest":"sha256:l","size":100}]}`)}
	if err := src.UpsertArtifact(ctx, img); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"sha256:c", "sha256:l"} {
		if err := src.LinkDockerBlob(ctx, p.ID, "app", d, 100); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := src.SetDockerTag(ctx, p.ID, "app", "latest", img.ID); err != nil {
		t.Fatal(err)
	}
	if err := src.SetSetting(ctx, "k", map[string]int{"a": 1}); err != nil {
		t.Fatal(err)
	}
	if err := src.RecordUsage(ctx, []UsageEvent{{ArtifactID: comp.ID, PrincipalKind: PrincipalUser, Principal: "alice"}}); err != nil {
		t.Fatal(err)
	}

	dst, err := openTestStore(t)
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	var copied int64
	if err := CopyDatabase(ctx, src, dst, func(_ string, n int64) { copied += n }); err != nil {
		t.Fatal(err)
	}
	if copied == 0 {
		t.Fatal("nothing copied")
	}
	if err := CopyDatabase(ctx, src, dst, nil); err == nil {
		t.Fatal("copy into a non-empty database accepted")
	}

	got, err := dst.GetProjectByName(ctx, "svc")
	if err != nil || got.ID != p.ID || got.GroupID == nil || *got.GroupID != gid || got.QuotaBytes != 1<<20 {
		t.Fatalf("project: %+v %v", got, err)
	}
	if usr, err := dst.GetUserByName(ctx, "alice"); err != nil || usr.ID != u.ID {
		t.Fatalf("user: %+v %v", usr, err)
	}
	if reserved, _, err := dst.ComposerNameState(ctx, p.ID, "acme/lib"); err != nil || !reserved {
		t.Fatalf("composer name state: %v %v", reserved, err)
	}
	if n, err := dst.QuotaUsage(ctx, p.ID); err != nil || n != 210 {
		t.Fatalf("quota usage: %d %v", n, err)
	}
	// Sequences continue after the copied IDs; triggers are enabled again.
	p2 := &Project{Name: "svc2"}
	if err := dst.CreateProject(ctx, p2); err != nil || p2.ID <= p.ID {
		t.Fatalf("new project id %d after %d: %v", p2.ID, p.ID, err)
	}
	if err := dst.CreateUser(ctx, &User{Username: "ALICE", PasswordHash: "x"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("case-insensitive username after copy: %v", err)
	}
	if err := dst.DeleteArtifact(ctx, img.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := dst.DockerBlobLink(ctx, p.ID, "app", "sha256:l"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unlink trigger after copy: %v", err)
	}
}
