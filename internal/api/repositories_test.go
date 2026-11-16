package api

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"anchorage/internal/auth"
	"anchorage/internal/store"
)

type repoItem struct {
	Name          string   `json:"name"`
	ArtifactCount int64    `json:"artifact_count"`
	TagCount      int64    `json:"tag_count"`
	Size          int64    `json:"size"`
	PushedBy      string   `json:"pushed_by"`
	UpdatedAt     string   `json:"updated_at"`
	MaxScore      *float64 `json:"max_score"`
	Latest        *struct {
		ArtifactID int64     `json:"artifact_id"`
		Digest     string    `json:"digest"`
		Tags       []string  `json:"tags"`
		Scan       *scanView `json:"scan"`
	} `json:"latest"`
}

type repoPage struct {
	Items   []repoItem `json:"items"`
	Total   int64      `json:"total"`
	Page    int        `json:"page"`
	PerPage int        `json:"per_page"`
}

// multiArch pushes a two-platform index (with a BuildKit-style attestation
// entry) under the given tags and returns its digest.
func (e *imgEnv) multiArch(repo, seed string, tags ...string) string {
	e.t.Helper()
	amd, amdMf, _ := e.platformImage(repo, "amd64", "", seed+" amd64")
	arm, armMf, _ := e.platformImage(repo, "arm", "v7", seed+" arm")
	attCfg := []byte(`{"architecture":"unknown","os":"unknown","rootfs":{"type":"layers"},"seed":"` + seed + `"}`)
	acd := e.blob(repo, attCfg)
	prov := []byte(`{"predicateType":"https://slsa.dev/provenance/v0.2","seed":"` + seed + `"}`)
	pdg := e.blob(repo, prov)
	attMf := []byte(fmt.Sprintf(`{"schemaVersion":2,"mediaType":%q,"config":{"mediaType":%q,"digest":%q,"size":%d},"layers":[`+
		`{"mediaType":"application/vnd.in-toto+json","digest":%q,"size":%d}]}`, ociManifest, ociConfig, acd, len(attCfg), pdg, len(prov)))
	att := e.manifest(repo, digestOf(attMf), attMf, ociManifest)
	idx := []byte(fmt.Sprintf(`{"schemaVersion":2,"mediaType":%q,"manifests":[`+
		`{"mediaType":%q,"digest":%q,"size":%d,"platform":{"architecture":"amd64","os":"linux"}},`+
		`{"mediaType":%q,"digest":%q,"size":%d,"platform":{"architecture":"arm","os":"linux","variant":"v7"}},`+
		`{"mediaType":%q,"digest":%q,"size":%d,"platform":{"architecture":"unknown","os":"unknown"},"annotations":{"vnd.docker.reference.type":"attestation-manifest","vnd.docker.reference.digest":%q}}]}`,
		ociIndex, ociManifest, amd, len(amdMf), ociManifest, arm, len(armMf), ociManifest, att, len(attMf), amd))
	dg := digestOf(idx)
	e.manifest(repo, dg, idx, ociIndex)
	for _, tg := range tags {
		e.manifest(repo, tg, idx, ociIndex)
	}
	return dg
}

// Repositories (the «Образы» tab): one row per repository with counts,
// totals, the latest tagged image and its scan; filters and sorting; the
// images of one repository by ?repository= / ?tag= / ?tagged=; deleting a
// repository (delete right, every manifest, audit); project counts.
func TestImageRepositoriesAPI(t *testing.T) {
	t.Parallel()
	e := newImgEnv(t)
	ctx := context.Background()
	idx1 := e.multiArch("proj/tools/composer", "one", "2", "2.10.3")
	idx2 := e.multiArch("proj/tools/composer", "two", "2.9")
	untagged, _, _ := e.platformImage("proj/tools/composer", "amd64", "", "untagged")
	php, phpMf, _ := e.platformImage("proj/php", "amd64", "", "php layer")
	e.manifest("proj/php", "7.4-apache", phpMf, ociManifest)

	var page repoPage
	if code := e.do(admin, "GET", "/api/v1/projects/proj/repositories?sort=name", nil, &page); code != 200 {
		t.Fatalf("list: %d", code)
	}
	if page.Total != 2 || len(page.Items) != 2 || page.Items[0].Name != "php" || page.Items[1].Name != "tools/composer" || page.PerPage != 50 {
		t.Fatalf("repositories = %+v", page)
	}
	c := page.Items[1]
	if c.ArtifactCount != 3 || c.TagCount != 3 || c.PushedBy != admin.user || c.Latest == nil || c.Latest.Digest != idx2 ||
		strings.Join(c.Latest.Tags, ",") != "2.9" {
		t.Fatalf("composer = %+v latest %+v", c, c.Latest)
	}
	// Auto-scan queued the latest image: its (pending) report is shown.
	if c.Latest.Scan == nil || c.Latest.Scan.Status != store.ScanPending || len(c.Latest.Scan.Summary) != 5 {
		t.Fatalf("latest scan = %+v", c.Latest.Scan)
	}
	// Size: the sum of the image totals (index + platforms, attestations excluded).
	var imgs struct {
		Items []imgItem `json:"items"`
		Total int64     `json:"total"`
	}
	e.do(admin, "GET", "/api/v1/projects/proj/artifacts?category=images&repository=tools/composer", nil, &imgs)
	var sum int64
	seen := map[string]bool{}
	for _, it := range imgs.Items {
		sum += *it.TotalSize
		seen[it.Digest] = true
	}
	if imgs.Total != 3 || !seen[idx1] || !seen[idx2] || !seen[untagged] || c.Size != sum {
		t.Fatalf("repository images = %+v (size %d, want %d)", imgs, c.Size, sum)
	}
	// Exact repository: "tools" is not a prefix match.
	e.do(admin, "GET", "/api/v1/projects/proj/artifacts?category=images&repository=tools", nil, &imgs)
	if imgs.Total != 0 {
		t.Fatalf("repository=tools: %+v", imgs)
	}
	e.do(admin, "GET", "/api/v1/projects/proj/artifacts?category=images&repository=tools/composer&tag=2.1", nil, &imgs)
	if imgs.Total != 1 || imgs.Items[0].Digest != idx1 || strings.Join(imgs.Items[0].Tags, ",") != "2,2.10.3" {
		t.Fatalf("tag=2.1: %+v", imgs)
	}
	e.do(admin, "GET", "/api/v1/projects/proj/artifacts?category=images&repository=tools/composer&tagged=1", nil, &imgs)
	if imgs.Total != 2 {
		t.Fatalf("tagged=1: %+v", imgs)
	}

	// Filters, sorting, paging, a single repository.
	e.do(admin, "GET", "/api/v1/projects/proj/repositories?q=COMP", nil, &page)
	if page.Total != 1 || page.Items[0].Name != "tools/composer" {
		t.Fatalf("q=COMP: %+v", page)
	}
	e.do(admin, "GET", "/api/v1/projects/proj/repositories?sort=size&per_page=1", nil, &page)
	if page.Total != 2 || len(page.Items) != 1 || page.Items[0].Name != "tools/composer" {
		t.Fatalf("sort=size: %+v", page)
	}
	e.do(admin, "GET", "/api/v1/projects/proj/repositories?sort=updated&per_page=1&page=2", nil, &page)
	if len(page.Items) != 1 || page.Page != 2 {
		t.Fatalf("sort=updated page 2: %+v", page)
	}
	e.expect(admin, "GET", "/api/v1/projects/proj/repositories?sort=bogus", nil, http.StatusBadRequest)
	var one repoItem
	if code := e.do(admin, "GET", "/api/v1/projects/proj/repositories/tools/composer", nil, &one); code != 200 || one.ArtifactCount != 3 {
		t.Fatalf("one repository: %d %+v", code, one)
	}
	e.expect(admin, "GET", "/api/v1/projects/proj/repositories/tools", nil, http.StatusNotFound)

	// Project counts: repositories for the tab badge.
	var pv struct {
		Counts *store.ArtifactCounts `json:"counts"`
	}
	e.do(admin, "GET", "/api/v1/projects/proj", nil, &pv)
	if pv.Counts == nil || pv.Counts.Repositories != 2 || pv.Counts.Images != 4 {
		t.Fatalf("counts = %+v", pv.Counts)
	}

	// Delete: a guest may read but not delete; anonymous callers are denied.
	h, _ := auth.HashPassword("Guest12345")
	g := &store.User{Username: "guest", PasswordHash: h}
	if err := e.d.Store.CreateUser(ctx, g); err != nil {
		t.Fatal(err)
	}
	if err := e.d.Store.SetMember(ctx, e.proj.ID, g.ID, store.RoleGuest); err != nil {
		t.Fatal(err)
	}
	guest := cred{"guest", "Guest12345"}
	e.expect(guest, "GET", "/api/v1/projects/proj/repositories", nil, http.StatusOK)
	e.expect(guest, "DELETE", "/api/v1/projects/proj/repositories/tools/composer", nil, http.StatusForbidden)
	e.expect(anon, "DELETE", "/api/v1/projects/proj/repositories/tools/composer", nil, http.StatusUnauthorized)
	e.expect(admin, "DELETE", "/api/v1/projects/proj/repositories/nope", nil, http.StatusNotFound)

	var del struct {
		Images    int `json:"images"`
		Manifests int `json:"manifests"`
	}
	if code := e.do(admin, "DELETE", "/api/v1/projects/proj/repositories/tools/composer", nil, &del); code != 200 || del.Images != 3 || del.Manifests != 9 {
		t.Fatalf("delete: %d %+v", code, del)
	}
	left, err := e.d.Store.ListArtifacts(ctx, store.ArtifactFilter{ProjectID: e.proj.ID, Format: store.FormatDocker, Name: "tools/composer"})
	if err != nil || len(left) != 0 {
		t.Fatalf("left after delete: %d %v", len(left), err)
	}
	if tags, _ := e.d.Store.ListDockerRepoTags(ctx, e.proj.ID, "tools/composer"); len(tags) != 0 {
		t.Fatalf("tags left: %v", tags)
	}
	audit, _ := e.d.Store.ListAudit(ctx, &e.proj.ID, 50)
	var audited []string
	for _, a := range audit {
		if a.Action == "delete" && strings.HasPrefix(a.Resource, "docker:proj/tools/composer@") {
			audited = append(audited, a.Resource+" "+a.Detail)
		}
	}
	if len(audited) != 3 || !strings.Contains(strings.Join(audited, "\n"), "docker:proj/tools/composer@"+idx1+" теги: 2, 2.10.3") {
		t.Fatalf("audit = %v", audited)
	}
	e.do(admin, "GET", "/api/v1/projects/proj/repositories", nil, &page)
	if page.Total != 1 || page.Items[0].Name != "php" || page.Items[0].Latest.Digest != php {
		t.Fatalf("after delete: %+v", page)
	}
	// The registry no longer serves the repository.
	e.reg("GET", "/v2/proj/tools/composer/manifests/2", nil, "", http.StatusNotFound)
}
