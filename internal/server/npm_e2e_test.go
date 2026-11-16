package server_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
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

func npmTarball(t *testing.T, pj string) []byte {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, body := range map[string]string{"package/package.json": pj, "package/index.js": "module.exports = 1\n"} {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		tw.Write([]byte(body))
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

// The npm registry through the fully assembled server: publish, install,
// the Node.js ecosystem with the Vue marker, deletion through the REST API.
func TestE2ENpm(t *testing.T) {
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
	e.expect(e.json("POST", "/api/v1/projects", admin, map[string]any{"name": "js", "kind": "packages", "internal": true}), http.StatusCreated, "create")

	tb := npmTarball(t, `{"name":"@acme/ui","version":"1.0.0","peerDependencies":{"vue":"^3.4.0"},"license":"MIT"}`)
	sum := sha512.Sum512(tb)
	doc := map[string]any{"_id": "@acme/ui", "name": "@acme/ui", "dist-tags": map[string]string{"latest": "1.0.0"},
		"versions":     map[string]any{"1.0.0": map[string]any{"name": "@acme/ui", "version": "1.0.0", "dist": map[string]any{"integrity": "sha512-" + base64.StdEncoding.EncodeToString(sum[:])}}},
		"_attachments": map[string]any{"@acme/ui-1.0.0.tgz": map[string]any{"data": base64.StdEncoding.EncodeToString(tb), "length": len(tb)}}}
	b, _ := json.Marshal(doc)
	e.expect(e.do("PUT", "/repository/npm/js/@acme%2fui", admin, bytes.NewReader(b), "Content-Type", "application/json"), http.StatusCreated, "publish")

	r := e.expect(e.do("GET", "/repository/npm/js/@acme%2fui", admin, nil, "Accept", "application/vnd.npm.install-v1+json"), http.StatusOK, "packument")
	var pk struct {
		Versions map[string]struct {
			Dist struct{ Tarball string } `json:"dist"`
		} `json:"versions"`
	}
	r.JSON(t, &pk)
	tarball := strings.TrimPrefix(pk.Versions["1.0.0"].Dist.Tarball, ts.URL)
	if r := e.expect(e.do("GET", tarball, admin, nil), http.StatusOK, "tarball"); !bytes.Equal(r.Body, tb) {
		t.Fatal("tarball differs")
	}

	var items struct {
		Items []struct {
			Name       string   `json:"name"`
			Frameworks []string `json:"frameworks"`
			Latest     struct {
				ArtifactID int64 `json:"artifact_id"`
			} `json:"latest"`
		} `json:"items"`
	}
	e.expect(e.json("GET", "/api/v1/ecosystems/node/packages?framework=vue", admin, nil), http.StatusOK, "ecosystem").JSON(t, &items)
	if len(items.Items) != 1 || items.Items[0].Name != "@acme/ui" || len(items.Items[0].Frameworks) != 1 {
		t.Fatalf("node ecosystem: %+v", items)
	}
	e.expect(e.do("DELETE", "/api/v1/artifacts/"+itoa(items.Items[0].Latest.ArtifactID), admin, nil, "X-Requested-With", "x"), http.StatusNoContent, "delete via API")
	e.expect(e.do("GET", tarball, admin, nil), http.StatusNotFound, "deleted tarball")
}

func itoa(n int64) string { b, _ := json.Marshal(n); return string(b) }
