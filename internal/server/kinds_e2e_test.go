package server_test

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"anchorage/internal/config"
	"anchorage/internal/server"
	"anchorage/internal/storage"
	"anchorage/internal/store/storetest"
)

// The recommended layout: one shared internal "packages" repository for all
// services plus per-service projects for images. Any signed-in user pulls
// packages from the shared repo; robots need a permission for it; images are
// refused there.
func TestE2ESharedPackageRepository(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	blobs, err := storage.NewFS(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	st, err := storetest.Open(t)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	var handler http.Handler
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { handler.ServeHTTP(w, r) }))
	defer ts.Close()
	cfg := config.Default()
	cfg.ExternalURL = ts.URL
	cfg.Admin.Username, cfg.Admin.Password = "admin", "Adminpass123"
	srv, err := server.New(ctx, cfg, st, blobs, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	handler = srv.Handler
	e := &e2e{t: t, base: ts.URL}
	const admin = "admin:Adminpass123"

	e.expect(e.json("POST", "/api/v1/projects", admin, map[string]any{"name": "shared", "kind": "packages", "internal": true}), http.StatusCreated, "create shared")
	e.expect(e.json("POST", "/api/v1/projects", admin, map[string]any{"name": "billing"}), http.StatusCreated, "create service")
	e.expect(e.json("POST", "/api/v1/users", admin, map[string]any{"username": "carol", "password": "Carolpass1", "system_role": "developer"}), http.StatusCreated, "create carol")
	const carol = "carol:Carolpass1"

	// Publish a Composer package into the shared repo (admin).
	czip := zipOf(t, map[string]string{"lib-1.0.0/composer.json": `{"name":"acme/lib","type":"library"}`, "lib-1.0.0/src/Lib.php": "<?php\n"})
	e.expect(e.do("PUT", "/repository/composer/shared/upload?version=1.0.0", admin, bytes.NewReader(czip), "Content-Type", "application/zip"), http.StatusCreated, "composer upload")

	// carol (no membership) reads and downloads; cannot publish.
	e.expect(e.do("GET", "/repository/composer/shared/packages.json", carol, nil), http.StatusOK, "carol packages.json")
	r := e.expect(e.do("GET", "/repository/composer/shared/p2/acme/lib.json", carol, nil), http.StatusOK, "carol p2")
	var p2 struct {
		Packages map[string][]struct {
			Dist struct{ URL string } `json:"dist"`
		} `json:"packages"`
	}
	r.JSON(t, &p2)
	dist := strings.TrimPrefix(p2.Packages["acme/lib"][0].Dist.URL, ts.URL)
	if r := e.expect(e.do("GET", dist, carol, nil), http.StatusOK, "carol dist"); !bytes.Equal(r.Body, czip) {
		t.Fatal("dist differs")
	}
	e.expect(e.do("PUT", "/repository/composer/shared/upload?version=2.0.0", carol, bytes.NewReader(czip), "Content-Type", "application/zip"), http.StatusForbidden, "carol push")
	// Anonymous gets nothing.
	e.expect(e.do("GET", "/repository/composer/shared/packages.json", "", nil), http.StatusUnauthorized, "anon packages.json")

	// The service's project robot reads and pulls from the internal shared
	// repo (not push); a system robot needs a read+pull permission for it.
	var prb struct{ Name, Secret string }
	e.expect(e.json("POST", "/api/v1/projects/billing/robots", admin, map[string]any{"name": "ci",
		"permissions": []any{map[string]any{"actions": []string{"pull", "push"}}}}), http.StatusCreated, "project robot").JSON(t, &prb)
	e.expect(e.do("GET", "/repository/composer/shared/packages.json", prb.Name+":"+prb.Secret, nil), http.StatusOK, "service project robot on shared")
	e.expect(e.do("GET", dist, prb.Name+":"+prb.Secret, nil), http.StatusOK, "service project robot dist")
	e.expect(e.do("PUT", "/repository/composer/shared/upload?version=3.0.0", prb.Name+":"+prb.Secret, bytes.NewReader(czip), "Content-Type", "application/zip"), http.StatusForbidden, "service project robot push")
	var srb struct{ Name, Secret string }
	e.expect(e.json("POST", "/api/v1/robots", admin, map[string]any{"name": "ci-read",
		"permissions": []any{map[string]any{"project": "shared", "actions": []string{"read", "pull"}}}}), http.StatusCreated, "system robot").JSON(t, &srb)
	e.expect(e.do("GET", "/repository/composer/shared/packages.json", srb.Name+":"+srb.Secret, nil), http.StatusOK, "system robot on shared")

	// Images: refused in the package repo, accepted in the service project.
	cfgBlob := []byte(`{"architecture":"amd64","os":"linux"}`)
	r = e.do("POST", "/v2/shared/app/blobs/uploads/?digest="+digestOf(cfgBlob), admin, bytes.NewReader(cfgBlob))
	e.expect(r, http.StatusForbidden, "docker push into packages repo")
	if !strings.Contains(string(r.Body), "package repository") {
		t.Fatalf("hint missing: %s", r.Body)
	}
	e.expect(e.do("POST", "/v2/billing/app/blobs/uploads/?digest="+digestOf(cfgBlob), prb.Name+":"+prb.Secret, bytes.NewReader(cfgBlob)), http.StatusCreated, "docker push into service")

	// Listing: carol sees the shared repo only; filter by kind.
	var ps []struct{ Name, Kind string }
	e.expect(e.do("GET", "/api/v1/projects", carol, nil), http.StatusOK, "carol projects").JSON(t, &ps)
	if len(ps) != 1 || ps[0].Name != "shared" || ps[0].Kind != "packages" {
		t.Fatalf("carol projects: %+v", ps)
	}
	e.expect(e.do("GET", "/api/v1/projects?kind=service", admin, nil), http.StatusOK, "admin services").JSON(t, &ps)
	if len(ps) != 1 || ps[0].Name != "billing" {
		t.Fatalf("services: %+v", ps)
	}
}
