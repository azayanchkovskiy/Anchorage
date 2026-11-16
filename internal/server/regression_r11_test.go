package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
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
	"anchorage/internal/store"
	"anchorage/internal/store/storetest"
)

// Round 11: service project robots read internal package repositories
// (auth.ServiceRobotReadsPackages), package usage and image inventories in
// the ecosystems API. Checks that the new grant is exactly read+pull on
// internal kind=packages projects and that used_by / recent_downloads /
// image lists never name projects or images the caller cannot read.
func TestR11ServiceRobotAccessAndUsageVisibility(t *testing.T) {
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
	cfg.UI.AnonymousBrowse = true // these tests check what anonymous visitors may see
	cfg.ExternalURL = ts.URL
	cfg.Admin.Username, cfg.Admin.Password = "admin", "Adminpass123"
	srv, err := server.New(ctx, cfg, st, blobs, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	handler = srv.Handler
	e := &e2e{t: t, base: ts.URL}
	const admin = "admin:Adminpass123"

	mk := func(body map[string]any) {
		e.expect(e.json("POST", "/api/v1/projects", admin, body), http.StatusCreated, "create "+body["name"].(string))
	}
	mk(map[string]any{"name": "libs", "kind": "packages", "internal": true})  // shared internal repo
	mk(map[string]any{"name": "privlibs", "kind": "packages"})                // private packages repo
	mk(map[string]any{"name": "publibs", "kind": "packages", "public": true}) // public packages repo
	mk(map[string]any{"name": "svc"})                                         // private service
	mk(map[string]any{"name": "svc2", "internal": true})                      // internal service
	mk(map[string]any{"name": "pkgrepo2", "kind": "packages", "internal": true})
	e.expect(e.json("POST", "/api/v1/users", admin, map[string]any{"username": "paula", "password": "Paulapass1", "system_role": "developer"}), http.StatusCreated, "create paula")
	const paula = "paula:Paulapass1"

	robot := func(project string, actions ...string) string {
		var rb struct{ Name, Secret string }
		e.expect(e.json("POST", "/api/v1/projects/"+project+"/robots", admin, map[string]any{"name": "ci" + fmt.Sprint(len(actions)),
			"permissions": []any{map[string]any{"actions": actions}}}), http.StatusCreated, "robot "+project).JSON(t, &rb)
		return rb.Name + ":" + rb.Secret
	}
	svcAll := robot("svc", "read", "pull", "push", "delete", "scan")
	svcPushOnly := robot("svc", "push")
	pkgAll := robot("pkgrepo2", "read", "pull", "push", "delete", "scan")
	var sysrb struct{ Name, Secret string }
	e.expect(e.json("POST", "/api/v1/robots", admin, map[string]any{"name": "deployer",
		"permissions": []any{map[string]any{"project": "publibs", "actions": []string{"pull", "read"}}}}), http.StatusCreated, "system robot").JSON(t, &sysrb)
	sysRobot := sysrb.Name + ":" + sysrb.Secret

	upload := func(project, name string) int64 {
		body, ct := pypiUpload(name, "1.0.0", strings.ToLower(name)+"-1.0.0.tar.gz", []byte("sdist-"+project))
		e.expect(e.do("POST", "/repository/pypi/"+project+"/", admin, body, "Content-Type", ct), http.StatusOK, "upload "+project)
		var arts struct{ Items []struct{ ID int64 } }
		e.expect(e.do("GET", "/api/v1/projects/"+project+"/artifacts", admin, nil), http.StatusOK, "list").JSON(t, &arts)
		return arts.Items[0].ID
	}
	libID := upload("libs", "corelib")
	upload("privlibs", "secretlib")
	upload("publibs", "openlib")
	file := func(project, name string) string {
		return "/repository/pypi/" + project + "/packages/" + name + "/1.0.0/" + name + "-1.0.0.tar.gz"
	}

	// ---- (a) the grant is read+pull on internal kind=packages only ----
	e.expect(e.do("GET", "/repository/pypi/libs/simple/corelib/", svcAll, nil), http.StatusOK, "svc robot simple libs")
	e.expect(e.do("GET", file("libs", "corelib"), svcAll, nil), http.StatusOK, "svc robot downloads libs")
	// R11-6 (fixed): the grant needs read or pull in the robot's own
	// permissions; a push-only publisher robot gets nothing.
	for _, path := range []string{file("libs", "corelib"), "/repository/pypi/libs/simple/corelib/", "/api/v1/projects/libs"} {
		if r := e.do("GET", path, svcPushOnly, nil); r.Status < 400 {
			t.Fatalf("push-only svc robot reaches %s: %d", path, r.Status)
		}
	}
	body, ct := pypiUpload("evil", "1.0.0", "evil-1.0.0.tar.gz", []byte("x"))
	if r := e.do("POST", "/repository/pypi/libs/", svcAll, body, "Content-Type", ct); r.Status < 400 {
		t.Fatalf("svc robot pushes into libs: %d %s", r.Status, r.Body)
	}
	if r := e.do("DELETE", "/repository/pypi/libs/packages/corelib/1.0.0", svcAll, nil); r.Status < 400 {
		t.Fatalf("svc robot deletes via /repository: %d", r.Status)
	}
	if r := e.do("DELETE", fmt.Sprintf("/api/v1/artifacts/%d", libID), svcAll, nil); r.Status < 400 {
		t.Fatalf("svc robot deletes via /api: %d", r.Status)
	}
	if r := e.do("POST", fmt.Sprintf("/api/v1/artifacts/%d/scan", libID), svcAll, nil); r.Status != http.StatusForbidden {
		t.Fatalf("svc robot scans libs: %d %s", r.Status, r.Body)
	}
	if r := e.json("PUT", "/api/v1/projects/libs", svcAll, map[string]any{"public": true}); r.Status < 400 {
		t.Fatalf("svc robot manages libs: %d", r.Status)
	}
	for _, path := range []string{file("privlibs", "secretlib"), "/repository/pypi/privlibs/simple/secretlib/", "/api/v1/projects/privlibs",
		"/api/v1/projects/svc2", "/api/v1/projects/svc2/artifacts", "/v2/svc2/app/tags/list"} {
		if r := e.do("GET", path, svcAll, nil); r.Status < 400 {
			t.Fatalf("svc robot reaches %s: %d", path, r.Status)
		}
	}
	// A kind=packages project's robot gets nothing outside its project.
	for _, path := range []string{file("libs", "corelib"), "/api/v1/projects/libs"} {
		if r := e.do("GET", path, pkgAll, nil); r.Status < 400 {
			t.Fatalf("packages robot reaches %s: %d", path, r.Status)
		}
	}
	// Making libs private revokes the grant at once (no stale cache).
	e.expect(e.json("PUT", "/api/v1/projects/libs", admin, map[string]any{"internal": false}), http.StatusOK, "libs private")
	if r := e.do("GET", file("libs", "corelib"), svcAll, nil); r.Status < 400 {
		t.Fatalf("svc robot reads libs after it went private: %d", r.Status)
	}
	e.expect(e.json("PUT", "/api/v1/projects/libs", admin, map[string]any{"internal": true}), http.StatusOK, "libs internal")

	// ---- (b) usage visibility ----
	e.expect(e.do("GET", file("libs", "corelib"), admin, nil), http.StatusOK, "admin downloads libs")
	e.expect(e.do("GET", file("publibs", "openlib"), paula, nil), http.StatusOK, "paula downloads publibs")
	e.expect(e.do("GET", file("publibs", "openlib"), sysRobot, nil), http.StatusOK, "system robot downloads publibs")
	e.expect(e.do("GET", file("publibs", "openlib"), svcAll, nil), http.StatusOK, "svc robot downloads publibs")
	e.expect(e.do("GET", file("publibs", "openlib"), "", nil), http.StatusOK, "anonymous downloads publibs")
	fctx, fcancel := context.WithTimeout(ctx, 10*time.Second)
	defer fcancel()
	if err := srv.Usage.Flush(fctx); err != nil {
		t.Fatal(err)
	}

	get := func(path, creds string) string {
		return string(e.expect(e.do("GET", path, creds, nil), http.StatusOK, path+" as "+creds).Body)
	}
	// paula reads libs but not svc (private): svc and its robot never appear.
	for _, path := range []string{"/api/v1/ecosystems/python/packages", "/api/v1/ecosystems/python/packages?sort=usage",
		"/api/v1/ecosystems/python/packages/corelib", "/api/v1/ecosystems/python/packages/openlib"} {
		if b := get(path, paula); strings.Contains(b, "svc") {
			t.Fatalf("paula %s leaks svc: %s", path, b)
		}
	}
	// Admin sees the svc consumer.
	if b := get("/api/v1/ecosystems/python/packages/corelib", admin); !strings.Contains(b, `"name":"svc"`) {
		t.Fatalf("admin misses svc consumer: %s", b)
	}
	// Anonymous on the public repository: no private consumer project or its robot.
	if b := get("/api/v1/ecosystems/python/packages/openlib", ""); strings.Contains(b, "svc") {
		t.Fatalf("anonymous sees svc: %s", b)
	}
	// Ecosystem counts honour visibility.
	counts := func(creds string) (n int64) {
		var list []struct {
			ID       string
			Packages int64
		}
		e.expect(e.do("GET", "/api/v1/ecosystems", creds, nil), http.StatusOK, "ecosystems").JSON(t, &list)
		for _, x := range list {
			if x.ID == "python" {
				n = x.Packages
			}
		}
		return n
	}
	if a, p, an := counts(admin), counts(paula), counts(""); a != 3 || p != 2 || an != 1 {
		t.Fatalf("python package counts admin=%d paula=%d anonymous=%d, want 3/2/1", a, p, an)
	}
	// Anonymous cannot reach the private package by name.
	if r := e.do("GET", "/api/v1/ecosystems/python/packages/secretlib", "", nil); r.Status == http.StatusOK {
		t.Fatalf("anonymous reads secretlib: %s", r.Body)
	}

	// R11-1 (fixed): recent_downloads shows a principal's name only to
	// administrators, to the principal itself and (project robots) to
	// readers of the robot's project; anonymous callers get none.
	t.Run("R11-1 principal names hidden from anonymous", func(t *testing.T) {
		type dls struct {
			RecentDownloads []struct {
				Principal string `json:"principal"`
				Downloads int64  `json:"downloads"`
			} `json:"recent_downloads"`
		}
		b := get("/api/v1/ecosystems/python/packages/openlib", "")
		var d dls
		if err := json.Unmarshal([]byte(b), &d); err != nil {
			t.Fatal(err)
		}
		if len(d.RecentDownloads) != 0 || strings.Contains(b, "paula") || strings.Contains(b, sysrb.Name) {
			t.Fatalf("anonymous sees recent_downloads: %s", b)
		}
		// paula sees her own name, not the system robot's (aggregated).
		b = get("/api/v1/ecosystems/python/packages/openlib", paula)
		if !strings.Contains(b, `"principal":"paula"`) || strings.Contains(b, sysrb.Name) || !strings.Contains(b, `"principal":"—"`) {
			t.Fatalf("paula recent_downloads: %s", b)
		}
		// The administrator sees every name.
		b = get("/api/v1/ecosystems/python/packages/openlib", admin)
		if !strings.Contains(b, `"principal":"paula"`) || !strings.Contains(b, sysrb.Name) {
			t.Fatalf("admin recent_downloads: %s", b)
		}
	})

	// R11-10: only a full 200 GET is a download (not HEAD, Range or 304).
	t.Run("R11-10 partial and conditional requests are not downloads", func(t *testing.T) {
		paulaDownloads := func() int64 {
			if err := srv.Usage.Flush(fctx); err != nil {
				t.Fatal(err)
			}
			var n int64
			if err := st.DB.QueryRow(`SELECT IFNULL(SUM(downloads), 0) FROM package_usage WHERE principal='paula'`).Scan(&n); err != nil {
				t.Fatal(err)
			}
			return n
		}
		before := paulaDownloads()
		r := e.do("GET", file("publibs", "openlib"), paula, nil, "Range", "bytes=0-3")
		if r.Status != http.StatusPartialContent {
			t.Fatalf("range: %d", r.Status)
		}
		etag := e.do("HEAD", file("publibs", "openlib"), paula, nil).Header.Get("ETag")
		if r := e.do("GET", file("publibs", "openlib"), paula, nil, "If-None-Match", etag); r.Status != http.StatusNotModified {
			t.Fatalf("conditional GET: %d (etag %q)", r.Status, etag)
		}
		if n := paulaDownloads(); n != before {
			t.Fatalf("downloads %d -> %d after HEAD/Range/304", before, n)
		}
		e.expect(e.do("GET", file("publibs", "openlib"), paula, nil), http.StatusOK, "full download")
		if n := paulaDownloads(); n != before+1 {
			t.Fatalf("full GET not counted: %d -> %d", before, n)
		}
	})

	// ---- (c) image inventory: images of unreadable projects stay hidden;
	// hostile SBOM names/versions are returned as plain JSON strings ----
	cfgBlob := []byte(`{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]},"config":{}}`)
	layer := randBytes(512)
	e.pushBlobChunked("svc/app", admin, cfgBlob)
	e.expect(e.pushBlobMonolithic("svc/app", admin, layer), http.StatusCreated, "layer")
	e.expect(e.do("PUT", "/v2/svc/app/manifests/v1", admin, bytes.NewReader(imageManifest(cfgBlob, layer)),
		"Content-Type", "application/vnd.oci.image.manifest.v1+json"), http.StatusCreated, "manifest")
	var imgID int64
	if err := st.DB.QueryRow(`SELECT id FROM artifacts WHERE format='docker'`).Scan(&imgID); err != nil {
		t.Fatal(err)
	}
	hostile := `<img src=x onerror=alert(1)>` + "\x1b[31m "
	if err := st.ReplaceImagePackages(ctx, imgID, []store.ImagePackage{
		{Ecosystem: "python", Name: "corelib", Version: hostile},
		{Ecosystem: "python", Name: "openlib", Version: "1.0.0"},
		{Ecosystem: "python", Name: hostile, Version: "1"},
	}); err != nil {
		t.Fatal(err)
	}
	if b := get("/api/v1/ecosystems/python/packages/openlib", ""); strings.Contains(b, `"repository":"app"`) || strings.Contains(b, "svc") {
		t.Fatalf("anonymous sees private image: %s", b)
	}
	if b := get("/api/v1/ecosystems/python/packages/corelib", paula); strings.Contains(b, `"repository"`) && strings.Contains(b, "svc") {
		t.Fatalf("paula sees private image: %s", b)
	}
	b := get("/api/v1/ecosystems/python/packages/corelib", admin)
	if !strings.Contains(b, `"repository":"app"`) || strings.Contains(b, "<img") || !strings.Contains(b, "\\u003cimg") {
		t.Fatalf("admin image use / JSON escaping: %s", b)
	}
	// A junk SBOM name is not turned into a package of the ecosystem.
	if b := get("/api/v1/ecosystems/python/packages?sort=usage", admin); strings.Contains(b, "onerror") && strings.Contains(b, `"name":"\u003cimg`) {
		t.Fatalf("SBOM-only name listed as a package: %s", b)
	}
}
