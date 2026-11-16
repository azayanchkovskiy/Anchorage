package store

import (
	"context"
	"testing"
	"time"
)

// Image repositories: one row per repository over its top-level images
// (platforms and attestations of indexes not counted, auxiliary-only
// repositories absent), totals, tags, the latest tagged image, the newest
// push, max score; filters, sorting, paging; tag filters of ListArtifacts.
func TestImageRepositories(t *testing.T) {
	ctx := context.Background()
	s, err := testDBOpener(t)()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	p := &Project{Name: "global"}
	if err := s.CreateProject(ctx, p); err != nil {
		t.Fatal(err)
	}
	other := &Project{Name: "other"}
	if err := s.CreateProject(ctx, other); err != nil {
		t.Fatal(err)
	}
	add := func(proj *Project, name, dg, meta, by string, size int64, tags ...string) *Artifact {
		t.Helper()
		a := &Artifact{ProjectID: proj.ID, Format: FormatDocker, Name: name, Version: dg, Digest: dg, Size: size, Metadata: []byte(meta), PushedBy: by}
		if err := s.UpsertArtifact(ctx, a); err != nil {
			t.Fatal(err)
		}
		for _, tg := range tags {
			if _, err := s.SetDockerTag(ctx, proj.ID, name, tg, a.ID); err != nil {
				t.Fatal(err)
			}
		}
		return a
	}
	img := `{"config":"sha256:c","config_media_type":"` + MediaTypeOCIImageConfig + `","layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","digest":"sha256:l"}],"os":"linux","architecture":"amd64"}`
	index := func(kids ...string) string {
		m := `{"manifests":[`
		for i, k := range kids {
			if i > 0 {
				m += ","
			}
			m += `{"digest":"` + k + `","platform":{"os":"linux","architecture":"arch` + k + `"}}`
		}
		return m + `,{"digest":"sha256:att","platform":{"os":"unknown","architecture":"unknown"},"annotations":{"vnd.docker.reference.type":"attestation-manifest"}}]}`
	}
	att := `{"config":"sha256:c2","config_media_type":"` + MediaTypeOCIImageConfig + `","layers":[{"mediaType":"application/vnd.in-toto+json","digest":"sha256:t"}]}`
	// composer: two multi-arch indexes (3 tags) and an untagged image pushed last.
	add(p, "composer", "sha256:a1", img, "ci", 100)
	add(p, "composer", "sha256:a2", img, "ci", 50)
	add(p, "composer", "sha256:att", att, "ci", 7)
	idx1 := add(p, "composer", "sha256:i1", index("sha256:a1", "sha256:a2"), "ci", 1, "2", "2.10.3")
	add(p, "composer", "sha256:b1", img, "ci", 200)
	idx2 := add(p, "composer", "sha256:i2", index("sha256:b1", "sha256:missing"), "ci", 2, "2.9")
	untagged := add(p, "composer", "sha256:u", img, "bob", 10)
	// php: two single-platform images; a signature-only repository; another
	// project's repository.
	php1 := add(p, "php", "sha256:p1", img, "ann", 30, "7.4-apache")
	add(p, "php", "sha256:p2", img, "ann", 40, "8.2-apache-bookworm")
	add(p, "sigs", "sha256:s", `{"subject":"sha256:p1","artifact_type":"application/vnd.dev.cosign.artifact.sig.v1+json","config":"sha256:e","config_media_type":"application/vnd.oci.empty.v1+json"}`, "ci", 2)
	add(other, "composer", "sha256:x", img, "ci", 5, "1")

	score := func(a *Artifact, v float64) {
		r := &ScanReport{ArtifactID: a.ID, Status: ScanSuccess, Scanner: "trivy"}
		if err := s.CreateScanReport(ctx, r); err != nil {
			t.Fatal(err)
		}
		r.MaxScore = &v
		r.Summary = map[string]int{"HIGH": 1}
		if err := s.UpdateScanReport(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	score(idx1, 9.8)
	score(idx1, 5.0) // the latest report of idx1 counts
	score(idx2, 7.5)
	score(php1, 4.0)

	list, err := s.ListImageRepositories(ctx, RepositoryFilter{ProjectID: p.ID})
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 || list[0].Name != "composer" || list[1].Name != "php" {
		t.Fatalf("repositories = %+v", list)
	}
	c := list[0]
	// 1+100+50 (idx1) + 2+200 (idx2; missing platform, attestation excluded) + 10
	if c.ArtifactCount != 3 || c.TagCount != 3 || c.Size != 363 {
		t.Fatalf("composer = %+v", c)
	}
	if c.PushedBy != "bob" || c.LatestID != idx2.ID || c.LatestDigest != "sha256:i2" {
		t.Fatalf("composer latest = %+v (want pushed by bob, latest tagged %d)", c, idx2.ID)
	}
	if c.MaxScore == nil || *c.MaxScore != 7.5 {
		t.Fatalf("composer max score = %v", c.MaxScore)
	}
	ph := list[1]
	if ph.ArtifactCount != 2 || ph.TagCount != 2 || ph.Size != 70 || ph.MaxScore == nil || *ph.MaxScore != 4 || ph.UpdatedAt.IsZero() {
		t.Fatalf("php = %+v", ph)
	}
	if n, err := s.CountImageRepositories(ctx, RepositoryFilter{ProjectID: p.ID}); err != nil || n != 2 {
		t.Fatalf("count = %d %v", n, err)
	}
	if cnt, err := s.CountArtifacts(ctx, p.ID); err != nil || cnt.Repositories != 2 || cnt.Images != 5 {
		t.Fatalf("counts = %+v %v", cnt, err)
	}

	// Filters, sorting, paging.
	if l, _ := s.ListImageRepositories(ctx, RepositoryFilter{ProjectID: p.ID, Query: "PH"}); len(l) != 1 || l[0].Name != "php" {
		t.Fatalf("q=PH -> %+v", l)
	}
	if n, _ := s.CountImageRepositories(ctx, RepositoryFilter{ProjectID: p.ID, Query: "o_"}); n != 0 {
		t.Fatalf("LIKE wildcard not escaped: %d", n)
	}
	if l, _ := s.ListImageRepositories(ctx, RepositoryFilter{ProjectID: p.ID, Name: "composer"}); len(l) != 1 || l[0].ArtifactCount != 3 {
		t.Fatalf("name=composer -> %+v", l)
	}
	if l, _ := s.ListImageRepositories(ctx, RepositoryFilter{ProjectID: p.ID, Name: "sigs"}); len(l) != 0 {
		t.Fatalf("auxiliary-only repository listed: %+v", l)
	}
	if l, _ := s.ListImageRepositories(ctx, RepositoryFilter{ProjectID: p.ID, Sort: "size"}); len(l) != 2 || l[0].Name != "composer" {
		t.Fatalf("sort=size -> %+v", l)
	}
	if _, err := s.DB.ExecContext(ctx, `UPDATE artifacts SET updated_at=? WHERE id=?`, time.Now().UTC().Add(time.Hour).Truncate(time.Second), php1.ID); err != nil {
		t.Fatal(err)
	}
	if l, _ := s.ListImageRepositories(ctx, RepositoryFilter{ProjectID: p.ID, Sort: "updated"}); len(l) != 2 || l[0].Name != "php" || l[0].PushedBy != "ann" || l[0].LatestID != php1.ID {
		t.Fatalf("sort=updated -> %+v", l)
	}
	if l, _ := s.ListImageRepositories(ctx, RepositoryFilter{ProjectID: p.ID, Limit: 1, Offset: 1}); len(l) != 1 || l[0].Name != "php" {
		t.Fatalf("page 2 -> %+v", l)
	}

	// Images of a repository by tag.
	names := func(f ArtifactFilter) map[int64]bool {
		t.Helper()
		as, err := s.ListArtifacts(ctx, f)
		if err != nil {
			t.Fatal(err)
		}
		out := map[int64]bool{}
		for _, a := range as {
			out[a.ID] = true
		}
		return out
	}
	base := ArtifactFilter{ProjectID: p.ID, Format: FormatDocker, Name: "composer", TopLevel: true}
	if got := names(base); len(got) != 3 || !got[untagged.ID] {
		t.Fatalf("repository images = %v", got)
	}
	f := base
	f.Tag = "2.1"
	if got := names(f); len(got) != 1 || !got[idx1.ID] {
		t.Fatalf("tag=2.1 -> %v", got)
	}
	f = base
	f.Tagged = true
	if got := names(f); len(got) != 2 || got[untagged.ID] {
		t.Fatalf("tagged -> %v", got)
	}
	if n, _ := s.CountArtifactsFiltered(ctx, f); n != 2 {
		t.Fatalf("count tagged = %d", n)
	}
}
