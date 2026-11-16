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
	"time"

	"anchorage/internal/config"
	"anchorage/internal/server"
	"anchorage/internal/storage"
	"anchorage/internal/store/storetest"
)

// Package downloads of every format are recorded (asynchronously): a
// service project robot's downloads are attributed to its project and show
// up in the ecosystems API "used_by"; users appear in recent downloads only.
func TestE2EPackageUsage(t *testing.T) {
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
	e.expect(e.json("POST", "/api/v1/projects", admin, map[string]any{"name": "billing"}), http.StatusCreated, "create billing")
	e.expect(e.json("POST", "/api/v1/projects", admin, map[string]any{"name": "secretsvc"}), http.StatusCreated, "create secretsvc")
	e.expect(e.json("POST", "/api/v1/users", admin, map[string]any{"username": "carol", "password": "Carolpass1", "system_role": "developer"}), http.StatusCreated, "create carol")
	const carol = "carol:Carolpass1"
	robot := func(project string) string {
		var rb struct{ Name, Secret string }
		e.expect(e.json("POST", "/api/v1/projects/"+project+"/robots", admin, map[string]any{"name": "ci",
			"permissions": []any{map[string]any{"actions": []string{"pull", "read"}}}}), http.StatusCreated, "robot").JSON(t, &rb)
		return rb.Name + ":" + rb.Secret
	}
	billing, secret := robot("billing"), robot("secretsvc")

	// Publish one package per format into the shared repository.
	czip := zipOf(t, map[string]string{"lib-1.0.0/composer.json": `{"name":"acme/lib","type":"library"}`})
	e.expect(e.do("PUT", "/repository/composer/shared/upload?version=1.0.0", admin, bytes.NewReader(czip), "Content-Type", "application/zip"), http.StatusCreated, "composer upload")
	body, ct := pypiUpload("Demo_Pkg", "1.0.0", "demo_pkg-1.0.0.tar.gz", []byte("sdist"))
	e.expect(e.do("POST", "/repository/pypi/shared/", admin, body, "Content-Type", ct), http.StatusOK, "pypi upload")
	gz := zipOf(t, map[string]string{"example.com/hello@v1.0.0/go.mod": "module example.com/hello\n"})
	e.expect(e.do("PUT", "/repository/go/shared/example.com/hello/@v/v1.0.0.zip", admin, bytes.NewReader(gz)), http.StatusCreated, "go upload")

	var p2 struct {
		Packages map[string][]struct {
			Dist struct{ URL string } `json:"dist"`
		} `json:"packages"`
	}
	e.expect(e.do("GET", "/repository/composer/shared/p2/acme/lib.json", billing, nil), http.StatusOK, "p2").JSON(t, &p2)
	dist := strings.TrimPrefix(p2.Packages["acme/lib"][0].Dist.URL, ts.URL)

	// Metadata requests are not downloads; HEAD is not counted.
	e.expect(e.do("GET", "/repository/pypi/shared/simple/demo-pkg/", billing, nil), http.StatusOK, "simple")
	e.expect(e.do("HEAD", dist, billing, nil), http.StatusOK, "head dist")
	for i := 0; i < 2; i++ {
		e.expect(e.do("GET", dist, billing, nil), http.StatusOK, "billing dist")
	}
	e.expect(e.do("GET", "/repository/pypi/shared/packages/demo-pkg/1.0.0/demo_pkg-1.0.0.tar.gz", billing, nil), http.StatusOK, "billing pypi")
	e.expect(e.do("GET", "/repository/go/shared/example.com/hello/@v/v1.0.0.zip", billing, nil), http.StatusOK, "billing go zip")
	e.expect(e.do("GET", "/repository/go/shared/example.com/hello/@v/v1.0.0.mod", billing, nil), http.StatusOK, "billing go mod")
	e.expect(e.do("GET", "/repository/go/shared/example.com/hello/@v/v1.0.0.info", billing, nil), http.StatusOK, "billing go info")
	e.expect(e.do("GET", dist, carol, nil), http.StatusOK, "carol dist")
	e.expect(e.do("GET", dist, secret, nil), http.StatusOK, "secretsvc dist")

	fctx, fcancel := context.WithTimeout(ctx, 10*time.Second)
	defer fcancel()
	if err := srv.Usage.Flush(fctx); err != nil {
		t.Fatal(err)
	}
	var n, dl int
	if err := st.DB.QueryRow(`SELECT COUNT(*), SUM(downloads) FROM package_usage`).Scan(&n, &dl); err != nil {
		t.Fatal(err)
	}
	// billing: composer(2) + pypi + go(zip+mod, one artifact); carol; secretsvc.
	if n != 5 || dl != 7 {
		t.Fatalf("package_usage rows=%d downloads=%d", n, dl)
	}

	type used struct {
		Projects []struct {
			Name     string
			Kind     string
			Versions []struct{ Version string }
		}
	}
	var pg struct {
		Items []struct {
			Name   string
			UsedBy used `json:"used_by"`
		}
	}
	// admin sees both consumer projects; carol (member of neither) none.
	e.expect(e.do("GET", "/api/v1/ecosystems/php/packages", admin, nil), http.StatusOK, "admin php").JSON(t, &pg)
	if len(pg.Items) != 1 || len(pg.Items[0].UsedBy.Projects) != 2 || pg.Items[0].UsedBy.Projects[0].Name != "billing" ||
		pg.Items[0].UsedBy.Projects[0].Kind != "service" || pg.Items[0].UsedBy.Projects[0].Versions[0].Version != "1.0.0" {
		t.Fatalf("admin php used_by: %+v", pg.Items)
	}
	pg.Items = nil
	e.expect(e.do("GET", "/api/v1/ecosystems/go/packages", admin, nil), http.StatusOK, "admin go").JSON(t, &pg)
	if len(pg.Items) != 1 || len(pg.Items[0].UsedBy.Projects) != 1 {
		t.Fatalf("admin go used_by: %+v", pg.Items)
	}
	r := e.expect(e.do("GET", "/api/v1/ecosystems/php/packages/acme/lib", carol, nil), http.StatusOK, "carol detail")
	if strings.Contains(string(r.Body), "billing") || strings.Contains(string(r.Body), "secretsvc") || !strings.Contains(string(r.Body), `"principal":"carol"`) {
		t.Fatalf("carol detail leaks or misses: %s", r.Body)
	}
	// The billing robot reads the shared repo and its own project, so it sees its own use.
	r = e.expect(e.do("GET", "/api/v1/ecosystems/python/packages/demo-pkg", billing, nil), http.StatusOK, "robot detail")
	if !strings.Contains(string(r.Body), `"project":"billing"`) {
		t.Fatalf("robot detail: %s", r.Body)
	}

	// Close flushes and later events are dropped, not panicking.
	if err := srv.Usage.Close(fctx); err != nil {
		t.Fatal(err)
	}
	e.expect(e.do("GET", dist, carol, nil), http.StatusOK, "after close")
	if srv.Usage.Dropped() != 1 {
		t.Fatalf("dropped = %d", srv.Usage.Dropped())
	}
}
