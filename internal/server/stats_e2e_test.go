package server_test

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"anchorage/internal/config"
	"anchorage/internal/registry/docker"
	"anchorage/internal/server"
	"anchorage/internal/storage"
	"anchorage/internal/store/storetest"
)

// Downloads, pushes, unfinished uploads (cancelled, wrong digest,
// abandoned and removed by GC) and requests reach the overview statistics.
func TestE2EStatsOverview(t *testing.T) {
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
	defer srv.Stats.Close(context.Background())
	handler = srv.Handler
	e := &e2e{t: t, base: ts.URL}
	const admin = "admin:Adminpass123"

	e.expect(e.json("POST", "/api/v1/projects", admin, map[string]any{"name": "svc"}), http.StatusCreated, "create svc")
	e.expect(e.json("POST", "/api/v1/projects", admin, map[string]any{"name": "libs", "kind": "packages"}), http.StatusCreated, "create libs")

	// Push an image: two blobs and a tagged manifest.
	cfgBlob, layer := []byte(`{"architecture":"amd64","os":"linux"}`), randBytes(3000)
	e.pushBlobChunked("svc/app", admin, cfgBlob)
	e.pushBlobChunked("svc/app", admin, layer)
	mf := imageManifest(cfgBlob, layer)
	e.expect(e.do("PUT", "/v2/svc/app/manifests/v1", admin, bytes.NewReader(mf), "Content-Type", "application/vnd.oci.image.manifest.v1+json"), http.StatusCreated, "push manifest")

	// Pull it twice (manifest + layer), plus a HEAD that is not a download.
	for i := 0; i < 2; i++ {
		e.expect(e.do("GET", "/v2/svc/app/manifests/v1", admin, nil, "Accept", "application/vnd.oci.image.manifest.v1+json"), http.StatusOK, "pull manifest")
		e.expect(e.do("GET", "/v2/svc/app/blobs/"+digestOf(layer), admin, nil), http.StatusOK, "pull layer")
	}
	e.expect(e.do("HEAD", "/v2/svc/app/manifests/v1", admin, nil), http.StatusOK, "head manifest")

	// Unfinished uploads: cancelled, wrong digest, abandoned.
	loc := e.expect(e.do("POST", "/v2/svc/app/blobs/uploads/", admin, nil), http.StatusAccepted, "start 1").Header.Get("Location")
	e.expect(e.do("DELETE", loc, admin, nil), http.StatusNoContent, "cancel upload")
	loc = e.expect(e.do("POST", "/v2/svc/app/blobs/uploads/", admin, nil), http.StatusAccepted, "start 2").Header.Get("Location")
	e.expect(e.do("PATCH", loc, admin, bytes.NewReader([]byte("abc"))), http.StatusAccepted, "patch 2")
	e.expect(e.do("PUT", loc+"?digest="+digestOf([]byte("xyz")), admin, nil), http.StatusBadRequest, "wrong digest")
	e.expect(e.do("POST", "/v2/svc/app/blobs/uploads/", admin, nil), http.StatusAccepted, "start 3 (abandoned)")
	e.expect(e.do("POST", "/v2/svc/app/blobs/uploads/", admin, nil), http.StatusAccepted, "start 4 (still open)")
	if _, err := st.DB.ExecContext(ctx, `UPDATE docker_uploads SET updated_unix = updated_unix - 172800, created_unix = created_unix - 172800
		WHERE uuid = (SELECT MIN(uuid) FROM docker_uploads)`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := docker.GC(ctx, srv.Deps); err != nil {
		t.Fatal(err)
	}

	// A package publication and download.
	body, ct := pypiUpload("demo", "1.0.0", "demo-1.0.0.tar.gz", []byte("sdist-bytes"))
	e.expect(e.do("POST", "/repository/pypi/libs/", admin, body, "Content-Type", ct), http.StatusOK, "pypi upload")
	e.expect(e.do("GET", "/repository/pypi/libs/packages/demo/1.0.0/demo-1.0.0.tar.gz", admin, nil), http.StatusOK, "pypi download")

	// Rejections and challenges.
	e.expect(e.do("GET", "/v2/svc/nope/manifests/v1", admin, nil), http.StatusNotFound, "unknown manifest")
	e.expect(e.do("GET", "/v2/", "", nil), http.StatusUnauthorized, "challenge")

	if err := srv.Stats.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	var ov struct {
		Scope   string
		Windows map[string]struct {
			Totals   map[string]int64
			ByFamily map[string]map[string]int64 `json:"by_family"`
		}
		Open int64 `json:"incomplete_uploads_open"`
	}
	e.expect(e.do("GET", "/api/v1/stats/overview", admin, nil), http.StatusOK, "overview").JSON(t, &ov)
	d := ov.Windows["day"].Totals
	want := map[string]int64{
		"downloads":          2 + 1, // two manifest pulls, one package file
		"blob_downloads":     2,
		"download_bytes":     2*int64(len(mf)) + 2*int64(len(layer)) + int64(len("sdist-bytes")),
		"images_pushed":      1,
		"packages_published": 1,
		"uploads":            2,
		"blob_uploads":       2,
		"upload_bytes":       int64(len(cfgBlob)+len(layer)+len(mf)) + int64(len("sdist-bytes")),
		"uploads_failed":     2,
		"uploads_abandoned":  1,
		"incomplete_uploads": 3,
		"errors":             0,
	}
	for k, v := range want {
		if d[k] != v {
			t.Errorf("day %s = %d, want %d (all: %v)", k, d[k], v, d)
		}
	}
	fam := ov.Windows["day"].ByFamily
	// unknown manifest (404) is rejected; the 401 challenge is not; the
	// wrong digest (400) is.
	if fam["docker"]["rejected"] != 2 || fam["docker"]["requests"] < 15 || fam["pypi"]["requests"] != 2 || fam["api"]["requests"] < 2 {
		t.Errorf("by family = %v", fam)
	}
	if ov.Open != 1 {
		t.Errorf("open uploads = %d", ov.Open)
	}
}
