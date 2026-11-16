package store

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
)

func TestNpmState(t *testing.T) {
	ctx := context.Background()
	s, err := openTestStore(t)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	p := &Project{Name: "p", NpmProxyURL: "https://registry.npmjs.org"}
	if err := s.CreateProject(ctx, p); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetProjectByName(ctx, "p")
	if err != nil || got.NpmProxyURL != "https://registry.npmjs.org" {
		t.Fatalf("npm_proxy_url: %+v %v", got, err)
	}
	got.NpmProxyURL = ""
	if err := s.UpdateProject(ctx, got); err != nil {
		t.Fatal(err)
	}
	if got, _ = s.GetProject(ctx, p.ID); got.NpmProxyURL != "" {
		t.Fatal("npm_proxy_url not cleared")
	}

	// Reservations and scopes.
	if err := s.NpmReserve(ctx, p.ID, "@corp/a"); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{"@corp/a": true, "@corp/b": false, "a": false} {
		if ok, err := s.NpmHosted(ctx, p.ID, name); err != nil || ok != want {
			t.Errorf("NpmHosted(%s) = %v %v", name, ok, err)
		}
	}
	for scope, want := range map[string]bool{"@corp": true, "@cor": false, "@other": false, "": false, "@c_rp": false} {
		if ok, err := s.NpmScopeHosted(ctx, p.ID, scope); err != nil || ok != want {
			t.Errorf("NpmScopeHosted(%s) = %v %v", scope, ok, err)
		}
	}
	// Dist-tags.
	for tag, v := range map[string]string{"latest": "1.0.0", "beta": "2.0.0-beta.1", "next": "2.0.0-beta.1"} {
		if err := s.SetNpmDistTag(ctx, p.ID, "@corp/a", tag, v); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.SetNpmDistTag(ctx, p.ID, "@corp/a", "latest", "1.1.0"); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteNpmDistTagsOf(ctx, p.ID, "@corp/a", "2.0.0-beta.1"); err != nil {
		t.Fatal(err)
	}
	tags, err := s.NpmDistTags(ctx, p.ID, "@corp/a")
	if err != nil || len(tags) != 1 || tags["latest"] != "1.1.0" {
		t.Fatalf("tags: %v %v", tags, err)
	}
	if err := s.DeleteNpmDistTag(ctx, p.ID, "@corp/a", "beta"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete missing tag: %v", err)
	}
	by, err := s.NpmDistTagsByProject(ctx, []int64{p.ID, 999}, "@corp/a")
	if err != nil || by[p.ID]["latest"] != "1.1.0" || len(by) != 1 {
		t.Fatalf("by project: %v %v", by, err)
	}
	names, err := s.NpmHostedNames(ctx, p.ID, "CORP", 10)
	if err != nil || len(names) != 1 {
		t.Fatalf("hosted names: %v %v", names, err)
	}
	if err := s.NpmRelease(ctx, p.ID, "@corp/a"); err != nil {
		t.Fatal(err)
	}
	if ok, _ := s.NpmHosted(ctx, p.ID, "@corp/a"); ok {
		t.Fatal("still reserved")
	}
	if tags, _ := s.NpmDistTags(ctx, p.ID, "@corp/a"); len(tags) != 0 {
		t.Fatalf("tags after release: %v", tags)
	}

	// Frameworks follow the artifact.
	a := &Artifact{ProjectID: p.ID, Format: FormatNpm, Name: "vue", Version: "3.4.0"}
	if err := s.UpsertArtifact(ctx, a); err != nil {
		t.Fatal(err)
	}
	if err := s.SetPackageFrameworks(ctx, a.ID, []string{"vue", "vue", ""}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetPackageFrameworks(ctx, 424242, []string{"vue"}); err != nil {
		t.Fatalf("missing artifact: %v", err)
	}
	fw, err := s.PackageFrameworks(ctx, []int64{a.ID, 424242})
	if err != nil || len(fw) != 1 || len(fw[a.ID]) != 1 {
		t.Fatalf("frameworks: %v %v", fw, err)
	}
	if err := s.SetArtifactMetadata(ctx, a.ID, json.RawMessage(`{"deprecated":"x"}`)); err != nil {
		t.Fatal(err)
	}
	if b, _ := s.GetArtifact(ctx, a.ID); string(b.Metadata) != `{"deprecated":"x"}` {
		t.Fatalf("metadata: %s", b.Metadata)
	}
	if err := s.DeleteArtifact(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	if fw, _ := s.PackageFrameworks(ctx, []int64{a.ID}); len(fw) != 0 {
		t.Fatal("frameworks not deleted with the artifact")
	}
	// Project deletion cascades.
	_ = s.NpmReserve(ctx, p.ID, "x")
	_ = s.SetNpmDistTag(ctx, p.ID, "x", "latest", "1.0.0")
	if err := s.DeleteProject(ctx, p.ID); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := s.DB.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM npm_packages) + (SELECT COUNT(*) FROM npm_dist_tags)`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("rows left: %d %v", n, err)
	}
}
