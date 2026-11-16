package store

import (
	"context"
	"encoding/json"
	"testing"
	"time"
)

// R6-1 / R6-2: composer_names is maintained by triggers: a hosted version
// reserves the name for good, every change moves `changed` forward, and the
// rows go away with the project.
func TestComposerNameState(t *testing.T) {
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
	add := func(name, version, meta string) *Artifact {
		a := &Artifact{ProjectID: p.ID, Format: FormatComposer, Name: name, Version: version, Metadata: json.RawMessage(meta)}
		if err := s.UpsertArtifact(ctx, a); err != nil {
			t.Fatal(err)
		}
		return a
	}
	state := func(name string) (bool, time.Time) {
		t.Helper()
		res, ch, err := s.ComposerNameState(ctx, p.ID, name)
		if err != nil {
			t.Fatal(err)
		}
		return res, ch
	}
	if res, ch := state("a/b"); res || !ch.IsZero() {
		t.Fatalf("unknown name: %v %v", res, ch)
	}
	px := add("a/b", "1.0.0", `{"proxied":true}`)
	if res, ch := state("a/b"); res || ch.IsZero() {
		t.Fatalf("proxied only: %v %v", res, ch)
	}
	h := add("a/b", "2.0.0", `{"composer":{}}`)
	res, ch1 := state("a/b")
	if !res {
		t.Fatal("hosted version does not reserve the name")
	}
	// Moving the stored time back must not move `changed` back.
	if _, err := s.DB.ExecContext(ctx, `UPDATE composer_names SET changed = changed + 100 WHERE name='a/b'`); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteArtifact(ctx, h.ID); err != nil {
		t.Fatal(err)
	}
	res, ch2 := state("a/b")
	if !res || !ch2.Equal(ch1.Add(100*time.Second)) {
		t.Fatalf("after deleting the hosted version: reserved=%v changed %v -> %v", res, ch1, ch2)
	}
	if err := s.ReleaseComposerName(ctx, p.ID, "a/b"); err != nil {
		t.Fatal(err)
	}
	if res, _ := state("a/b"); res {
		t.Fatal("release did not clear the reservation")
	}
	if err := s.ReleaseComposerName(ctx, p.ID, "a/b"); err != ErrNotFound {
		t.Fatalf("second release: %v", err)
	}
	// Project-level changes count for every name.
	if _, err := s.DB.ExecContext(ctx, `UPDATE composer_names SET changed = 1`); err != nil {
		t.Fatal(err)
	}
	p.ComposerProxyURL = "https://repo.packagist.org"
	if err := s.UpdateProject(ctx, p); err != nil {
		t.Fatal(err)
	}
	if _, ch := state("a/b"); ch.Unix() <= 1 {
		t.Fatalf("upstream change not recorded: %v", ch)
	}
	_ = px
	if err := s.DeleteProject(ctx, p.ID); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM composer_names`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("rows left after project delete: %d %v", n, err)
	}
}
