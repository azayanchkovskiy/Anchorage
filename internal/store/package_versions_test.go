package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestListFormatVersions(t *testing.T) {
	s := opsStore(t)
	ctx := t.Context()
	p := &Project{Name: "visible"}
	if err := s.CreateProject(ctx, p); err != nil {
		t.Fatal(err)
	}
	other := &Project{Name: "other"}
	if err := s.CreateProject(ctx, other); err != nil {
		t.Fatal(err)
	}
	a := Artifact{ProjectID: p.ID, Format: FormatPyPI, Name: "test", Version: "1.2.3", Digest: "sha256:test", PushedBy: "admin"}
	if err := s.UpsertArtifact(ctx, &a); err != nil {
		t.Fatal(err)
	}
	stamp := time.Date(2026, 1, 1, 0, 0, 0, 123456000, time.UTC)
	if _, err := s.DB.ExecContext(ctx, "UPDATE artifacts SET created_at=? WHERE id=?", stamp, a.ID); err != nil {
		t.Fatal(err)
	}
	for _, x := range []Artifact{{ProjectID: other.ID, Format: FormatPyPI, Name: "test", Version: "1.2.3"}, {ProjectID: p.ID, Format: FormatNpm, Name: "test", Version: "2.0.0"}} {
		x.Digest = "sha256:other"
		x.PushedBy = "admin"
		if err := s.UpsertArtifact(ctx, &x); err != nil {
			t.Fatal(err)
		}
	}
	versions, err := s.ListFormatVersions(ctx, FormatPyPI, []int64{p.ID})
	if err != nil || len(versions) != 1 || len(versions[0]) != 1 {
		t.Fatalf("%v: %v", versions, err)
	}
	v := versions[0][0]
	if v.ID != a.ID || v.Name != a.Name || v.Version != a.Version || !v.CreatedAt.Equal(stamp) {
		t.Fatal(v)
	}
	if rows, err := s.ListFormatVersions(ctx, FormatPyPI, nil); len(rows) != 0 || err != nil {
		t.Fatal(rows, err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := s.ListFormatVersions(cancelled, FormatPyPI, []int64{p.ID}); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}
