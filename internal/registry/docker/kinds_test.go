package docker

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"anchorage/internal/store"
)

// A packages-kind project refuses image pushes (manifest PUT and blob upload
// start) with 403 DENIED; pulls of what is already there keep working.
func TestPackagesProjectRefusesImages(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	dg, _ := e.pushImage("proj/app", "v1", "dev", "amd64", []byte("layer-1"))

	e.proj.Kind = store.KindPackages
	if err := e.d.Store.UpdateProject(ctx, e.proj); err != nil {
		t.Fatal(err)
	}
	const msg = "project is a package repository; push images to a service project"

	r := e.do("POST", "/v2/proj/app/blobs/uploads/", "dev", nil, nil)
	expect(t, r, http.StatusForbidden)
	if r.errCode() != codeDenied || !strings.Contains(string(r.body), msg) {
		t.Fatalf("upload start: %s", r.body)
	}
	r = e.do("POST", "/v2/proj/app/blobs/uploads/?mount="+dg+"&from=proj/app", "dev", nil, nil)
	expect(t, r, http.StatusForbidden)

	mf := []byte(`{"schemaVersion":2,"mediaType":"` + MediaTypeDockerManifest + `","config":{"mediaType":"x","digest":"sha256:00","size":1},"layers":[]}`)
	r = e.do("PUT", "/v2/proj/app/manifests/v2", "dev", mf, map[string]string{"Content-Type": MediaTypeDockerManifest})
	expect(t, r, http.StatusForbidden)
	if r.errCode() != codeDenied || !strings.Contains(string(r.body), msg) {
		t.Fatalf("manifest put: %s", r.body)
	}
	// Unauthorized callers still get the usual 401, not the kind hint.
	r = e.do("PUT", "/v2/proj/app/manifests/v2", "", mf, map[string]string{"Content-Type": MediaTypeDockerManifest})
	expect(t, r, http.StatusUnauthorized)

	// Pull is unaffected.
	r = e.do("GET", "/v2/proj/app/manifests/v1", "dev", nil, map[string]string{"Accept": MediaTypeDockerManifest})
	expect(t, r, http.StatusOK)

	// Back to service: pushes work again.
	e.proj.Kind = store.KindService
	if err := e.d.Store.UpdateProject(ctx, e.proj); err != nil {
		t.Fatal(err)
	}
	e.pushImage("proj/app", "v2", "dev", "amd64", []byte("layer-2"))
}

// Internal projects: any signed-in user pulls; anonymous does not.
func TestInternalProjectPull(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.pushImage("proj/app", "v1", "dev", "amd64", []byte("layer-1"))
	hdr := map[string]string{"Accept": MediaTypeDockerManifest}
	expect(t, e.do("GET", "/v2/proj/app/manifests/v1", "outsider", nil, hdr), http.StatusForbidden)

	e.proj.Internal = true
	if err := e.d.Store.UpdateProject(ctx, e.proj); err != nil {
		t.Fatal(err)
	}
	expect(t, e.do("GET", "/v2/proj/app/manifests/v1", "outsider", nil, hdr), http.StatusOK)
	expect(t, e.do("GET", "/v2/proj/app/manifests/v1", "", nil, hdr), http.StatusUnauthorized)
	expect(t, e.do("POST", "/v2/proj/app/blobs/uploads/", "outsider", nil, nil), http.StatusForbidden)
}
