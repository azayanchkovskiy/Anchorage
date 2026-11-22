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
	"anchorage/internal/server"
	"anchorage/internal/storage"
	"anchorage/internal/store/storetest"
)

const accessAdmin = "admin:Adminpass123"

var imageConfigBlob = []byte(`{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]},"config":{}}`)

// startAccessServer assembles a server with the default config, after mutate.
func startAccessServer(t *testing.T, mutate func(*config.Config)) *e2e {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	blobs, err := storage.NewFS(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	st, err := storetest.Open(t)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })

	var handler http.Handler
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { handler.ServeHTTP(w, r) }))
	t.Cleanup(ts.Close)

	cfg := config.Default()
	cfg.ExternalURL = ts.URL
	cfg.Admin.Username, cfg.Admin.Password = "admin", "Adminpass123"
	cfg.Scanner.Enabled = false
	if mutate != nil {
		mutate(cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	srv, err := server.New(ctx, cfg, st, blobs, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	handler = srv.Handler
	return &e2e{t: t, base: ts.URL}
}

// pushImage pushes a one-layer image to repo under tag v1.
func pushImage(e *e2e, repo, creds string) {
	e.pushBlobChunked(repo, creds, imageConfigBlob)
	layer := randBytes(1024)
	e.expect(e.pushBlobMonolithic(repo, creds, layer), http.StatusCreated, "layer upload")
	man := imageManifest(imageConfigBlob, layer)
	e.expect(e.do("PUT", "/v2/"+repo+"/manifests/v1", creds, bytes.NewReader(man),
		"Content-Type", "application/vnd.oci.image.manifest.v1+json"), http.StatusCreated, "manifest push")
}

// Without access.trusted_pull_networks an anonymous pull of a private image is
// refused; with the loopback network trusted it succeeds, while push stays
// denied.
func TestTrustedPullNetworkE2E(t *testing.T) {
	// 1) No trusted network: anonymous pull of a private image is denied.
	e := startAccessServer(t, nil)
	e.expect(e.json("POST", "/api/v1/projects", accessAdmin, map[string]any{"name": "secret", "public": false}), http.StatusCreated, "create private project")
	pushImage(e, "secret/app", accessAdmin)
	if r := e.do("GET", "/v2/secret/app/manifests/v1", "", nil, "Accept", "application/vnd.oci.image.manifest.v1+json"); r.Status != http.StatusUnauthorized && r.Status != http.StatusForbidden {
		t.Fatalf("anonymous pull of a private image: status %d, want 401/403", r.Status)
	}

	// 2) Loopback trusted: the same anonymous pull succeeds.
	e2 := startAccessServer(t, func(c *config.Config) {
		c.Access.TrustedPullNetworks = []string{"127.0.0.0/8", "::1/128"}
	})
	e2.expect(e2.json("POST", "/api/v1/projects", accessAdmin, map[string]any{"name": "secret", "public": false}), http.StatusCreated, "create private project")
	pushImage(e2, "secret/app", accessAdmin)
	e2.expect(e2.do("GET", "/v2/secret/app/manifests/v1", "", nil, "Accept", "application/vnd.oci.image.manifest.v1+json"), http.StatusOK, "trusted anonymous pull")

	// Push from a trusted network is still refused (read/pull only).
	man := imageManifest(imageConfigBlob, randBytes(16))
	if r := e2.do("PUT", "/v2/secret/app/manifests/v2", "", bytes.NewReader(man), "Content-Type", "application/vnd.oci.image.manifest.v1+json"); r.Status == http.StatusCreated {
		t.Fatalf("trusted-pull network must not allow anonymous push (got %d)", r.Status)
	}
}

// With limits.ban enabled, an IP that floods the server is refused with 429.
func TestBanWiringE2E(t *testing.T) {
	e := startAccessServer(t, func(c *config.Config) {
		on := true
		c.Limits.Ban.Enabled = &on
		c.Limits.Ban.Duration = "5m"
		c.Limits.Ban.Rules = []config.BanRule{{Window: "1m", Max: 5}}
	})
	banned := false
	for i := 0; i < 30; i++ {
		if e.do("GET", "/v2/", "", nil).Status == http.StatusTooManyRequests {
			banned = true
			break
		}
	}
	if !banned {
		t.Fatal("expected a 429 ban after flooding /v2/")
	}
	// Health checks are never counted or banned.
	if r := e.do("GET", "/healthz", "", nil); r.Status != http.StatusOK {
		t.Fatalf("/healthz during ban: status %d, want 200", r.Status)
	}
}
