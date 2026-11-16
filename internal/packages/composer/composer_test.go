package composer

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"testing"

	"anchorage/internal/app"
	"anchorage/internal/packages/pkgutil/pkgtest"
	"anchorage/internal/store"
)

func newEnv(t *testing.T) *pkgtest.Env {
	return pkgtest.New(t, func(d *app.Deps, mux *http.ServeMux) { New(d).Register(mux) })
}

// makeZip builds a package zip; dir != "" puts files under a top-level directory.
func makeZip(t *testing.T, dir string, composerJSON string, extra map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	files := map[string]string{"composer.json": composerJSON, "src/Foo.php": "<?php class Foo {}"}
	for k, v := range extra {
		files[k] = v
	}
	for name, content := range files {
		if dir != "" {
			name = dir + "/" + name
		}
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		w.Write([]byte(content))
	}
	zw.Close()
	return buf.Bytes()
}

func sha1hex(b []byte) string {
	s := sha1.Sum(b)
	return hex.EncodeToString(s[:])
}

type p2doc struct {
	Packages map[string][]map[string]any `json:"packages"`
}

func TestUploadMetadataDownload(t *testing.T) {
	e := newEnv(t)
	cj := `{"name":"Acme/Widgets","description":"Widgets","type":"library","require":{"php":">=8.1"},"autoload":{"psr-4":{"Acme\\":"src/"}}}`
	z1 := makeZip(t, "", cj, nil)
	r := e.Do("PUT", "/repository/composer/proj/upload?version=1.2.0", pkgtest.Developer, bytes.NewReader(z1))
	e.Expect(r, 201, "upload ?version")
	z2 := makeZip(t, "acme-widgets-abc123", `{"name":"acme/widgets","version":"v2.0.0-beta1"}`, nil)
	e.Expect(e.Do("PUT", "/repository/composer/proj/upload", pkgtest.Robot, bytes.NewReader(z2)), 201, "upload composer.json version, nested dir")
	z3 := makeZip(t, "", cj, nil)
	e.Expect(e.Do("PUT", "/repository/composer/proj/packages/acme/widgets/dev-main", pkgtest.Developer, bytes.NewReader(z3)), 201, "upload dev via URL")

	// Duplicate version -> 409.
	e.Expect(e.Do("PUT", "/repository/composer/proj/packages/acme/widgets/1.2.0", pkgtest.Developer, bytes.NewReader(z1)), 409, "duplicate")

	a, err := e.Store.FindArtifact(context.Background(), e.Private.ID, store.FormatComposer, "acme/widgets", "1.2.0")
	if err != nil || a.Size != int64(len(z1)) {
		t.Fatalf("artifact: %v %+v", err, a)
	}

	r = e.Do("GET", "/repository/composer/proj/packages.json", pkgtest.Guest, nil)
	e.Expect(r, 200, "packages.json")
	var pj struct {
		Packages          []any    `json:"packages"`
		MetadataURL       string   `json:"metadata-url"`
		AvailablePackages []string `json:"available-packages"`
	}
	if err := json.Unmarshal(r.Body, &pj); err != nil {
		t.Fatal(err)
	}
	if pj.MetadataURL != "/repository/composer/proj/p2/%package%.json" || len(pj.AvailablePackages) != 1 || pj.AvailablePackages[0] != "acme/widgets" || pj.Packages == nil {
		t.Fatalf("packages.json: %s", r)
	}

	r = e.Do("GET", "/repository/composer/proj/p2/acme/widgets.json", pkgtest.Guest, nil)
	e.Expect(r, 200, "p2")
	var doc p2doc
	if err := json.Unmarshal(r.Body, &doc); err != nil {
		t.Fatal(err)
	}
	vs := doc.Packages["acme/widgets"]
	if len(vs) != 2 {
		t.Fatalf("stable versions: %s", r)
	}
	byVer := map[string]map[string]any{}
	for _, v := range vs {
		byVer[v["version"].(string)] = v
	}
	v12 := byVer["1.2.0"]
	if v12 == nil || v12["version_normalized"] != "1.2.0.0" || v12["name"] != "acme/widgets" || v12["description"] != "Widgets" {
		t.Fatalf("v1.2.0: %v", v12)
	}
	if req := v12["require"].(map[string]any); req["php"] != ">=8.1" {
		t.Fatalf("require: %v", req)
	}
	if byVer["v2.0.0-beta1"]["version_normalized"] != "2.0.0.0-beta1" {
		t.Fatalf("beta: %v", byVer["v2.0.0-beta1"])
	}
	dist := v12["dist"].(map[string]any)
	wantURL := e.Server.URL + "/repository/composer/proj/dist/acme/widgets/1.2.0.zip"
	if dist["type"] != "zip" || dist["url"] != wantURL || dist["shasum"] != sha1hex(z1) {
		t.Fatalf("dist: %v", dist)
	}

	r = e.Do("GET", "/repository/composer/proj/p2/acme/widgets~dev.json", pkgtest.Guest, nil)
	e.Expect(r, 200, "p2 dev")
	doc = p2doc{}
	json.Unmarshal(r.Body, &doc)
	if dv := doc.Packages["acme/widgets"]; len(dv) != 1 || dv[0]["version"] != "dev-main" {
		t.Fatalf("dev versions: %s", r)
	}
	e.Expect(e.Do("GET", "/repository/composer/proj/p2/acme/nope.json", pkgtest.Guest, nil), 404, "unknown package")

	// Download through dist URL and verify the sha1 shasum.
	r = e.Do("GET", dist["url"].(string), pkgtest.Guest, nil)
	e.Expect(r, 200, "dist download")
	if sha1hex(r.Body) != dist["shasum"] || r.Header.Get("Content-Type") != "application/zip" {
		t.Fatal("dist content mismatch")
	}

	// Delete.
	e.Expect(e.Do("DELETE", "/repository/composer/proj/packages/acme/widgets/1.2.0", pkgtest.Developer, nil), 403, "dev delete")
	e.Expect(e.Do("DELETE", "/repository/composer/proj/packages/acme/widgets/1.2.0", pkgtest.Maintainer, nil), 204, "delete")
	e.Expect(e.Do("GET", "/repository/composer/proj/dist/acme/widgets/1.2.0.zip", pkgtest.Guest, nil), 404, "deleted")
	e.Expect(e.Do("PUT", "/repository/composer/proj/upload?version=1.2.0", pkgtest.Developer, bytes.NewReader(z1)), 201, "re-upload after delete")
}

func TestUploadValidation(t *testing.T) {
	e := newEnv(t)
	cases := []struct {
		path string
		body []byte
	}{
		{"/repository/composer/proj/upload?version=1.0.0", []byte("not a zip")},
		{"/repository/composer/proj/upload", makeZip(t, "", `{"name":"acme/x"}`, nil)},                     // no version
		{"/repository/composer/proj/upload?version=1.0", makeZip(t, "", `{"description":"no name"}`, nil)}, // no name
		{"/repository/composer/proj/upload?version=1.0", makeZip(t, "", `{"name":"noslash"}`, nil)},        // bad name
		{"/repository/composer/proj/upload?version=what%20ever", makeZip(t, "", `{"name":"acme/x"}`, nil)}, // bad version
		{"/repository/composer/proj/packages/acme/y/1.0.0", makeZip(t, "", `{"name":"acme/x"}`, nil)},      // name mismatch
		{"/repository/composer/proj/upload?version=1.0", func() []byte { // two top-level dirs
			var buf bytes.Buffer
			zw := zip.NewWriter(&buf)
			for _, n := range []string{"a/composer.json", "b/composer.json"} {
				w, _ := zw.Create(n)
				w.Write([]byte(`{"name":"acme/x"}`))
			}
			zw.Close()
			return buf.Bytes()
		}()},
	}
	for _, c := range cases {
		e.Expect(e.Do("PUT", c.path, pkgtest.Developer, bytes.NewReader(c.body)), 400, c.path)
	}
}

func TestPermissionsPolicyQuota(t *testing.T) {
	e := newEnv(t)
	z := makeZip(t, "", `{"name":"acme/x"}`, nil)
	e.Expect(e.Do("PUT", "/repository/composer/proj/upload?version=1.0.0", pkgtest.Guest, bytes.NewReader(z)), 403, "guest upload")
	r := e.Do("PUT", "/repository/composer/proj/upload?version=1.0.0", pkgtest.Anonymous, bytes.NewReader(z))
	e.Expect(r, 401, "anon upload")
	if r.Header.Get("WWW-Authenticate") == "" {
		t.Fatal("no challenge")
	}
	e.Expect(e.Do("PUT", "/repository/composer/proj/upload?version=1.0.0", pkgtest.Developer, bytes.NewReader(z)), 201, "dev upload")
	e.Expect(e.Do("GET", "/repository/composer/proj/packages.json", pkgtest.Anonymous, nil), 401, "anon private")
	e.Expect(e.Do("GET", "/repository/composer/proj/p2/acme/x.json", pkgtest.Outsider, nil), 404, "outsider (project hidden)")

	e.Expect(e.Do("PUT", "/repository/composer/pub/upload?version=1.0.0", pkgtest.Developer, bytes.NewReader(z)), 201, "public upload")
	e.Expect(e.Do("GET", "/repository/composer/pub/packages.json", pkgtest.Anonymous, nil), 200, "anon public index")
	e.Expect(e.Do("GET", "/repository/composer/pub/dist/acme/x/1.0.0.zip", pkgtest.Anonymous, nil), 200, "anon public dist")

	a, _ := e.Store.FindArtifact(context.Background(), e.Private.ID, store.FormatComposer, "acme/x", "1.0.0")
	e.Policy.Block(a.ID)
	e.Expect(e.Do("GET", "/repository/composer/proj/dist/acme/x/1.0.0.zip", pkgtest.Guest, nil), 412, "policy")

	e.SetQuota(e.Private, int64(len(z))+10)
	e.Expect(e.Do("PUT", "/repository/composer/proj/upload?version=1.0.1", pkgtest.Developer, bytes.NewReader(z)), 413, "quota")
}

func TestNormalizeVersion(t *testing.T) {
	for in, want := range map[string]string{
		"1.2": "1.2.0.0", "v1.2.3": "1.2.3.0", "1.0.0-beta1": "1.0.0.0-beta1", "1.0.0-RC2": "1.0.0.0-RC2",
		"2.0.0a": "2.0.0.0-alpha", "1.0.0-dev": "1.0.0.0-dev", "dev-main": "dev-main", "1.x-dev": "1.9999999.9999999.9999999-dev",
		"2.1.x-dev": "2.1.9999999.9999999-dev", "1.0.0-p1": "1.0.0.0-patch1",
	} {
		got, err := NormalizeVersion(in)
		if err != nil || got != want {
			t.Errorf("NormalizeVersion(%q)=%q,%v want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "abc", "1.0 beta", "../1"} {
		if _, err := NormalizeVersion(bad); err == nil {
			t.Errorf("NormalizeVersion(%q) should fail", bad)
		}
	}
	if !IsDev("dev-main") || !IsDev("1.0.0.0-dev") || IsDev("1.0.0.0-beta1") {
		t.Error("IsDev")
	}
}
