package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"

	"anchorage/internal/app"
	"anchorage/internal/auth"
	"anchorage/internal/config"
	"anchorage/internal/registry/docker"
	"anchorage/internal/scan"
	"anchorage/internal/storage"
	"anchorage/internal/store"
	"anchorage/internal/store/storetest"
)

// imgEnv serves the REST API, the docker registry and the scan API on one
// mux; the scan service is not started, so scheduled scans stay pending.
type imgEnv struct {
	*env
	proj *store.Project
}

func newImgEnv(t *testing.T) *imgEnv {
	t.Helper()
	st, err := storetest.Open(t)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	blobs, err := storage.NewFS(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.ExternalURL = "http://registry.test"
	cfg.Scanner.TrivyPath = "/nonexistent/anchorage-test/trivy"
	d := &app.Deps{Config: cfg, Store: st, Blobs: blobs, Auth: auth.New(st), Policy: app.AllowAll{},
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	svc := scan.NewService(d)
	d.Scans = svc
	mux := http.NewServeMux()
	New(d).Register(mux)
	docker.New(d).Register(mux)
	svc.Register(mux)
	srv := httptest.NewServer(CSRFGuard(cfg.ExternalURL, d.Auth.Middleware(mux)))
	t.Cleanup(srv.Close)
	h, _ := auth.HashPassword(admin.pass)
	ctx := context.Background()
	if err := st.CreateUser(ctx, &store.User{Username: admin.user, PasswordHash: h, IsAdmin: true}); err != nil {
		t.Fatal(err)
	}
	proj := &store.Project{Name: "proj", AutoScan: true}
	if err := st.CreateProject(ctx, proj); err != nil {
		t.Fatal(err)
	}
	return &imgEnv{env: &env{t: t, d: d, srv: srv}, proj: proj}
}

func digestOf(b []byte) string {
	s := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(s[:])
}

// reg performs a registry request as admin and checks the status.
func (e *imgEnv) reg(method, path string, body []byte, ct string, want int) {
	e.t.Helper()
	req, _ := http.NewRequest(method, e.srv.URL+path, bytes.NewReader(body))
	req.SetBasicAuth(admin.user, admin.pass)
	if ct != "" {
		req.Header.Set("Content-Type", ct)
	}
	res, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		e.t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != want {
		e.t.Fatalf("%s %s: %d, want %d: %s", method, path, res.StatusCode, want, b)
	}
}

func (e *imgEnv) blob(repo string, data []byte) string {
	e.t.Helper()
	dg := digestOf(data)
	e.reg("POST", "/v2/"+repo+"/blobs/uploads/?digest="+dg, data, "", http.StatusCreated)
	return dg
}

func (e *imgEnv) manifest(repo, ref string, body []byte, mt string) string {
	e.t.Helper()
	e.reg("PUT", "/v2/"+repo+"/manifests/"+ref, body, mt, http.StatusCreated)
	return digestOf(body)
}

const (
	ociManifest = "application/vnd.oci.image.manifest.v1+json"
	ociIndex    = "application/vnd.oci.image.index.v1+json"
	ociConfig   = "application/vnd.oci.image.config.v1+json"
	ociLayer    = "application/vnd.oci.image.layer.v1.tar+gzip"
)

// platformImage pushes a config + one layer and an untagged OCI manifest.
func (e *imgEnv) platformImage(repo, arch, variant, layer string) (dg string, mf []byte, layerDg string) {
	e.t.Helper()
	cfg := []byte(fmt.Sprintf(`{"architecture":%q,"variant":%q,"os":"linux","created":"2026-10-01T12:00:00Z","rootfs":{"type":"layers"}}`, arch, variant))
	cdg := e.blob(repo, cfg)
	ldg := e.blob(repo, []byte(layer))
	mf = []byte(fmt.Sprintf(`{"schemaVersion":2,"mediaType":%q,"config":{"mediaType":%q,"digest":%q,"size":%d},"layers":[{"mediaType":%q,"digest":%q,"size":%d}]}`,
		ociManifest, ociConfig, cdg, len(cfg), ociLayer, ldg, len(layer)))
	return e.manifest(repo, digestOf(mf), mf, ociManifest), mf, ldg
}

type imgItem struct {
	ID            int64     `json:"id"`
	Name          string    `json:"name"`
	Digest        string    `json:"digest"`
	Size          int64     `json:"size"`
	TotalSize     *int64    `json:"total_size"`
	PlatformCount *int      `json:"platform_count"`
	Tags          []string  `json:"tags"`
	Scan          *scanView `json:"scan"`
}

type imgDetail struct {
	imgItem
	ImageKind string `json:"image_kind"`
	Config    string `json:"config"`
	OS        string `json:"os"`
	Arch      string `json:"architecture"`
	Created   string `json:"created"`
	Layers    []struct {
		Digest    string `json:"digest"`
		Size      int64  `json:"size"`
		MediaType string `json:"media_type"`
	} `json:"layers"`
	Platforms []struct {
		ArtifactID int64     `json:"artifact_id"`
		Digest     string    `json:"digest"`
		OS         string    `json:"os"`
		Arch       string    `json:"architecture"`
		Variant    string    `json:"variant"`
		Size       int64     `json:"size"`
		Created    string    `json:"created"`
		Scan       *scanView `json:"scan"`
		Layers     []struct {
			Digest string `json:"digest"`
		} `json:"layers"`
	} `json:"platforms"`
	Attestations []struct {
		ArtifactID int64    `json:"artifact_id"`
		Digest     string   `json:"digest"`
		Type       string   `json:"type"`
		Types      []string `json:"types"`
		ForDigest  string   `json:"for_digest"`
	} `json:"attestations"`
}

// A multi-arch image pushed like BuildKit does (two platforms, an in-toto
// attestation manifest, plus a signature referrer) is one row of the image
// list; its detail shows platforms, layers and attestations; attestations
// are never scanned; ?all=1 lists every manifest.
func TestMultiArchImageListAndDetail(t *testing.T) {
	t.Parallel()
	e := newImgEnv(t)
	ctx := context.Background()
	const repo = "proj/multi"
	amd, amdMf, amdLayer := e.platformImage(repo, "amd64", "", "amd64 layer bytes")
	arm, armMf, _ := e.platformImage(repo, "arm64", "v8", "arm64 layer")

	// BuildKit attestation manifest: config unknown/unknown, in-toto layers.
	attCfg := []byte(`{"architecture":"unknown","os":"unknown","config":{},"rootfs":{"type":"layers","diff_ids":[]}}`)
	acd := e.blob(repo, attCfg)
	prov := []byte(`{"predicateType":"https://slsa.dev/provenance/v0.2"}`)
	sbom := []byte(`{"predicateType":"https://spdx.dev/Document"}`)
	pdg, sdg := e.blob(repo, prov), e.blob(repo, sbom)
	attMf := []byte(fmt.Sprintf(`{"schemaVersion":2,"mediaType":%q,"config":{"mediaType":%q,"digest":%q,"size":%d},"layers":[`+
		`{"mediaType":"application/vnd.in-toto+json","digest":%q,"size":%d,"annotations":{"in-toto.io/predicate-type":"https://slsa.dev/provenance/v0.2"}},`+
		`{"mediaType":"application/vnd.in-toto+json","digest":%q,"size":%d,"annotations":{"in-toto.io/predicate-type":"https://spdx.dev/Document"}}]}`,
		ociManifest, ociConfig, acd, len(attCfg), pdg, len(prov), sdg, len(sbom)))
	att := e.manifest(repo, digestOf(attMf), attMf, ociManifest)

	idxBody := []byte(fmt.Sprintf(`{"schemaVersion":2,"mediaType":%q,"manifests":[`+
		`{"mediaType":%q,"digest":%q,"size":%d,"platform":{"architecture":"amd64","os":"linux"}},`+
		`{"mediaType":%q,"digest":%q,"size":%d,"platform":{"architecture":"arm64","os":"linux","variant":"v8"}},`+
		`{"mediaType":%q,"digest":%q,"size":%d,"platform":{"architecture":"unknown","os":"unknown"},"annotations":{"vnd.docker.reference.type":"attestation-manifest","vnd.docker.reference.digest":%q}}]}`,
		ociIndex, ociManifest, amd, len(amdMf), ociManifest, arm, len(armMf), ociManifest, att, len(attMf), amd))
	idx := e.manifest(repo, "latest", idxBody, ociIndex)

	// A signature referrer of the index (OCI subject).
	empty := e.blob(repo, []byte("{}"))
	sigLayer := e.blob(repo, []byte("signature"))
	sigMf := []byte(fmt.Sprintf(`{"schemaVersion":2,"mediaType":%q,"artifactType":"application/vnd.dev.cosign.artifact.sig.v1+json",`+
		`"config":{"mediaType":"application/vnd.oci.empty.v1+json","digest":%q,"size":2},"layers":[{"mediaType":"application/octet-stream","digest":%q,"size":9}],`+
		`"subject":{"mediaType":%q,"digest":%q,"size":%d}}`, ociManifest, empty, sigLayer, ociIndex, idx, len(idxBody)))
	sig := e.manifest(repo, digestOf(sigMf), sigMf, ociManifest)

	// A plain single-platform image in another repository.
	single, _, singleLayer := e.platformImage("proj/single", "amd64", "", "single layer")
	art := func(repo, dg string) *store.Artifact {
		a, err := e.d.Store.FindArtifact(ctx, e.proj.ID, store.FormatDocker, strings.TrimPrefix(repo, "proj/"), dg)
		if err != nil {
			t.Fatalf("%s@%s: %v", repo, dg, err)
		}
		return a
	}
	aIdx, aAmd, aArm, aAtt, aSig, aSingle := art(repo, idx), art(repo, amd), art(repo, arm), art(repo, att), art(repo, sig), art("proj/single", single)

	// List: one row per image (the index, the single image).
	var page struct {
		Items []imgItem `json:"items"`
		Total int64     `json:"total"`
	}
	if code := e.do(admin, "GET", "/api/v1/projects/proj/artifacts?category=images&format=docker", nil, &page); code != 200 {
		t.Fatalf("list: %d", code)
	}
	ids := map[int64]imgItem{}
	for _, it := range page.Items {
		ids[it.ID] = it
	}
	if page.Total != 2 || len(page.Items) != 2 || ids[aIdx.ID].ID == 0 || ids[aSingle.ID].ID == 0 {
		t.Fatalf("list = %+v (total %d)", page.Items, page.Total)
	}
	ix := ids[aIdx.ID]
	if ix.TotalSize == nil || *ix.TotalSize != aIdx.Size+aAmd.Size+aArm.Size || ix.PlatformCount == nil || *ix.PlatformCount != 2 ||
		len(ix.Tags) != 1 || ix.Tags[0] != "latest" {
		t.Fatalf("index item = %+v (sizes %d %d %d)", ix, aIdx.Size, aAmd.Size, aArm.Size)
	}
	if s := ids[aSingle.ID]; s.TotalSize == nil || *s.TotalSize != aSingle.Size || s.PlatformCount != nil {
		t.Fatalf("single item = %+v", s)
	}
	// Search and filters agree.
	e.do(admin, "GET", "/api/v1/projects/proj/artifacts?category=images&q=multi", nil, &page)
	if page.Total != 1 || len(page.Items) != 1 || page.Items[0].ID != aIdx.ID {
		t.Fatalf("q=multi: %+v", page)
	}
	var search struct{ Items []imgItem }
	e.do(admin, "GET", "/api/v1/search?q=multi", nil, &search)
	if len(search.Items) != 1 || search.Items[0].ID != aIdx.ID {
		t.Fatalf("search: %+v", search.Items)
	}
	// ?all=1: every manifest.
	e.do(admin, "GET", "/api/v1/projects/proj/artifacts?category=images&all=1", nil, &page)
	if page.Total != 6 || len(page.Items) != 6 {
		t.Fatalf("all=1: total %d, %d items", page.Total, len(page.Items))
	}
	// Project counts: top-level images.
	var pv struct {
		ArtifactCount int64                 `json:"artifact_count"`
		Counts        *store.ArtifactCounts `json:"counts"`
	}
	e.do(admin, "GET", "/api/v1/projects/proj", nil, &pv)
	if pv.Counts == nil || pv.Counts.Images != 2 || pv.Counts.ByFormat[store.FormatDocker] != 2 || pv.ArtifactCount != 2 {
		t.Fatalf("counts = %+v (%d)", pv.Counts, pv.ArtifactCount)
	}

	// Detail of the index.
	var d imgDetail
	if code := e.do(admin, "GET", fmt.Sprintf("/api/v1/artifacts/%d", aIdx.ID), nil, &d); code != 200 {
		t.Fatalf("detail: %d", code)
	}
	if d.ImageKind != "index" || len(d.Platforms) != 2 || len(d.Layers) != 0 {
		t.Fatalf("index detail = %+v", d)
	}
	p0, p1 := d.Platforms[0], d.Platforms[1]
	if p0.ArtifactID != aAmd.ID || p0.Digest != amd || p0.OS != "linux" || p0.Arch != "amd64" || p0.Size != aAmd.Size ||
		len(p0.Layers) != 1 || p0.Layers[0].Digest != amdLayer || p0.Created != "2026-10-01T12:00:00Z" {
		t.Fatalf("platform amd64 = %+v", p0)
	}
	if p1.ArtifactID != aArm.ID || p1.Arch != "arm64" || p1.Variant != "v8" {
		t.Fatalf("platform arm64 = %+v", p1)
	}
	// Auto-scan queued the images (index and platforms), not the attestation
	// or the signature.
	if p0.Scan == nil || p0.Scan.Status != store.ScanPending || d.Scan == nil || d.Scan.Status != store.ScanPending {
		t.Fatalf("platform / index scan: %+v / %+v", p0.Scan, d.Scan)
	}
	for _, a := range []*store.Artifact{aAtt, aSig} {
		if _, err := e.d.Store.LatestScanReport(ctx, a.ID); err == nil {
			t.Fatalf("auxiliary manifest %s was scheduled for scanning", a.Digest)
		}
	}
	if len(d.Attestations) != 2 {
		t.Fatalf("attestations = %+v", d.Attestations)
	}
	at, sg := d.Attestations[0], d.Attestations[1]
	sort.Strings(at.Types)
	if at.ArtifactID != aAtt.ID || at.Digest != att || at.ForDigest != amd || at.Type != "attestation" ||
		strings.Join(at.Types, ",") != "provenance,sbom" {
		t.Fatalf("attestation = %+v", at)
	}
	if sg.ArtifactID != aSig.ID || sg.Type != "signature" || sg.ForDigest != idx {
		t.Fatalf("signature = %+v", sg)
	}

	// Detail of a single-platform image: layers, config, platform, created.
	d = imgDetail{}
	e.do(admin, "GET", fmt.Sprintf("/api/v1/artifacts/%d", aSingle.ID), nil, &d)
	if d.ImageKind != "image" || len(d.Platforms) != 0 || len(d.Layers) != 1 || d.Layers[0].Digest != singleLayer ||
		d.Layers[0].MediaType != ociLayer || d.Config == "" || d.OS != "linux" || d.Arch != "amd64" || d.Created == "" {
		t.Fatalf("single detail = %+v", d)
	}

	// Scanning: an attestation is refused; a platform can be scanned; the
	// project-wide scan skips auxiliary manifests.
	if code, body := e.raw(admin, "POST", fmt.Sprintf("/api/v1/artifacts/%d/scan", aAtt.ID), nil); code != http.StatusConflict {
		t.Fatalf("scan attestation: %d %s", code, body)
	}
	e.expect(admin, "POST", fmt.Sprintf("/api/v1/artifacts/%d/scan", aArm.ID), nil, http.StatusAccepted)
	var q struct{ Queued int }
	e.do(admin, "POST", "/api/v1/projects/proj/scan", nil, &q)
	if q.Queued != 4 {
		t.Fatalf("project scan queued %d, want 4 (index, 2 platforms, single)", q.Queued)
	}

	// Deleting the image deletes its untagged platforms and attestation.
	e.expect(admin, "DELETE", fmt.Sprintf("/api/v1/artifacts/%d", aIdx.ID), nil, http.StatusNoContent)
	for _, a := range []*store.Artifact{aAmd, aArm, aAtt} {
		if _, err := e.d.Store.GetArtifact(ctx, a.ID); err == nil {
			t.Fatalf("child %s survived the index", a.Digest)
		}
	}
}
