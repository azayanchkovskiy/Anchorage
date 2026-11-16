package store

import (
	"context"
	"errors"
	"testing"
)

// Image structure: top-level filter / counts (one row per multi-arch image,
// attestations and referrers hidden), index totals, and migration 403
// dropping the scan reports of non-image manifests.
func TestDockerTopLevelAndMigration403(t *testing.T) {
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
	add := func(name, dg, meta string, size int64) *Artifact {
		a := &Artifact{ProjectID: p.ID, Format: FormatDocker, Name: name, Version: dg, Digest: dg, Size: size, Metadata: []byte(meta)}
		if err := s.UpsertArtifact(ctx, a); err != nil {
			t.Fatal(err)
		}
		return a
	}
	img := `{"config":"sha256:c","config_media_type":"` + MediaTypeOCIImageConfig + `","layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","digest":"sha256:l"}],"os":"linux","architecture":"amd64"}`
	amd := add("app", "sha256:amd", img, 100)
	arm := add("app", "sha256:arm", img, 50)
	att := add("app", "sha256:att", `{"config":"sha256:c2","config_media_type":"`+MediaTypeOCIImageConfig+`","layers":[{"mediaType":"application/vnd.in-toto+json","digest":"sha256:t"}]}`, 3)
	idx := add("app", "sha256:idx", `{"manifests":[{"digest":"sha256:amd","platform":{"os":"linux","architecture":"amd64"}},{"digest":"sha256:arm","platform":{"os":"linux","architecture":"arm64"}},`+
		`{"digest":"sha256:att","platform":{"os":"unknown","architecture":"unknown"},"annotations":{"vnd.docker.reference.type":"attestation-manifest"}}]}`, 1)
	sig := add("app", "sha256:sig", `{"subject":"sha256:idx","artifact_type":"application/vnd.dev.cosign.artifact.sig.v1+json","config":"sha256:e","config_media_type":"application/vnd.oci.empty.v1+json"}`, 2)
	helm := add("chart", "sha256:helm", `{"config":"sha256:h","config_media_type":"application/vnd.cncf.helm.config.v1+json","layers":[{"mediaType":"application/vnd.cncf.helm.chart.content.v1.tar+gzip"}]}`, 9)
	other := add("other", "sha256:amd", img, 100) // same digest in another repository: not a child there

	list, err := s.ListArtifacts(ctx, ArtifactFilter{ProjectID: p.ID, TopLevel: true})
	if err != nil {
		t.Fatal(err)
	}
	got := map[int64]bool{}
	for _, a := range list {
		got[a.ID] = true
	}
	if len(list) != 3 || !got[idx.ID] || !got[helm.ID] || !got[other.ID] {
		t.Fatalf("top-level = %v", got)
	}
	if n, _ := s.CountArtifactsFiltered(ctx, ArtifactFilter{ProjectID: p.ID, TopLevel: true}); n != 3 {
		t.Fatalf("count = %d", n)
	}
	if n, _ := s.CountArtifactsFiltered(ctx, ArtifactFilter{ProjectID: p.ID}); n != 7 {
		t.Fatalf("count all = %d", n)
	}
	if c, _ := s.CountArtifacts(ctx, p.ID); c.Images != 3 {
		t.Fatalf("counts = %+v", c)
	}
	sizes, counts, err := s.DockerIndexTotals(ctx, []int64{idx.ID, amd.ID})
	if err != nil || sizes[idx.ID] != 150 || counts[idx.ID] != 2 || len(sizes) != 1 {
		t.Fatalf("totals = %v %v %v", sizes, counts, err)
	}
	for a, want := range map[*Artifact]bool{amd: false, arm: false, idx: false, att: true, sig: true, helm: true} {
		if IsDockerNonImage(a) != want {
			t.Fatalf("IsDockerNonImage(%s) = %v", a.Digest, !want)
		}
	}

	// Migration 403: reports of auxiliary manifests go; failed reports of
	// other non-images go; image reports stay.
	report := func(a *Artifact, status string) *ScanReport {
		r := &ScanReport{ArtifactID: a.ID, Status: status, Scanner: "trivy"}
		if err := s.CreateScanReport(ctx, r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	rAtt, rSig, rHelm, rHelmOK, rAmd := report(att, ScanError), report(sig, ScanSuccess), report(helm, ScanError), report(helm, ScanSuccess), report(amd, ScanError)
	if _, err := s.DB.Exec(`DELETE FROM schema_migrations WHERE version=403`); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if s, err = open(); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for r, gone := range map[*ScanReport]bool{rAtt: true, rSig: true, rHelm: true, rHelmOK: false, rAmd: false} {
		_, err := s.GetScanReport(ctx, r.ID)
		if gone != errors.Is(err, ErrNotFound) {
			t.Fatalf("report %d of artifact %d: gone=%v err=%v", r.ID, r.ArtifactID, gone, err)
		}
	}
}
