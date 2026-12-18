package npm

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha1"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"anchorage/internal/app"
	"anchorage/internal/packages/pkgutil/pkgtest"
	"anchorage/internal/store"
)

type env struct {
	*pkgtest.Env
	m *Module
}

func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{}
	e.Env = pkgtest.New(t, func(d *app.Deps, mux *http.ServeMux) {
		e.m = New(d)
		e.m.Register(mux)
	})
	return e
}

// pkgJSON renders a package.json.
func pkgJSON(fields map[string]any) string {
	b, _ := json.Marshal(fields)
	return string(b)
}

func tgz(pj string, extra ...string) []byte {
	files := map[string]string{"package/package.json": pj, "package/index.js": "module.exports = 1\n"}
	for i := 0; i+1 < len(extra); i += 2 {
		files[extra[i]] = extra[i+1]
	}
	return buildTarball(files)
}

func sri(b []byte) string {
	s := sha512.Sum512(b)
	return "sha512-" + base64.StdEncoding.EncodeToString(s[:])
}

func sha1hex(b []byte) string {
	s := sha1.Sum(b)
	return hex.EncodeToString(s[:])
}

// publishBody builds the document `npm publish` sends.
func publishBody(name, version, tag string, tarball []byte) []byte {
	if tag == "" {
		tag = "latest"
	}
	att := map[string]any{"content_type": "application/octet-stream", "data": base64.StdEncoding.EncodeToString(tarball), "length": len(tarball)}
	doc := map[string]any{
		"_id": name, "name": name, "description": "test", "dist-tags": map[string]string{tag: version}, "access": "public",
		"versions": map[string]any{version: map[string]any{"name": name, "version": version, "_id": name + "@" + version,
			"dist": map[string]any{"integrity": sri(tarball), "shasum": sha1hex(tarball), "tarball": "http://x/" + name + "/-/x.tgz"}}},
		"_attachments": map[string]any{name + "-" + version + ".tgz": att},
	}
	b, _ := json.Marshal(doc)
	return b
}

func (e *env) publish(project, user, name, version, tag string, pj map[string]any, extra ...string) (*pkgtest.Response, []byte) {
	if pj == nil {
		pj = map[string]any{}
	}
	pj["name"], pj["version"] = name, version
	tb := tgz(pkgJSON(pj), extra...)
	r := e.Do("PUT", "/repository/npm/"+project+"/"+escapedName(name), user, bytes.NewReader(publishBody(name, version, tag, tb)),
		"Content-Type", "application/json")
	return r, tb
}

func decode(t *testing.T, r *pkgtest.Response) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(r.Body, &m); err != nil {
		t.Fatalf("decode %s: %v", r.Body, err)
	}
	return m
}

func TestPublishInstall(t *testing.T) {
	e := newEnv(t)
	r, tb := e.publish("proj", pkgtest.Developer, "left-pad", "1.0.0", "", map[string]any{
		"description": "pads", "license": "MIT", "keywords": []string{"pad"}, "dependencies": map[string]string{"lodash": "4.17.20", "x": "^1.0.0"},
	})
	e.Expect(r, http.StatusCreated, "publish")

	// Abbreviated packument (npm install).
	r = e.Do("GET", "/repository/npm/proj/left-pad", pkgtest.Guest, nil, "Accept", "application/vnd.npm.install-v1+json; q=1.0, application/json; q=0.8, */*")
	e.Expect(r, 200, "corgi")
	if ct := r.Header.Get("Content-Type"); ct != abbreviatedType {
		t.Fatalf("content type %q", ct)
	}
	doc := decode(t, r)
	if doc["dist-tags"].(map[string]any)["latest"] != "1.0.0" {
		t.Fatalf("dist-tags: %v", doc["dist-tags"])
	}
	v := doc["versions"].(map[string]any)["1.0.0"].(map[string]any)
	if v["description"] != nil {
		t.Fatalf("abbreviated has description: %v", v)
	}
	dist := v["dist"].(map[string]any)
	if dist["integrity"] != sri(tb) || dist["shasum"] != sha1hex(tb) {
		t.Fatalf("dist: %v", dist)
	}
	want := e.Server.URL + "/repository/npm/proj/left-pad/-/left-pad-1.0.0.tgz"
	if dist["tarball"] != want {
		t.Fatalf("tarball url %v, want %s", dist["tarball"], want)
	}
	// Tarball by integrity.
	r = e.Do("GET", want, pkgtest.Guest, nil)
	e.Expect(r, 200, "tarball")
	if sri(r.Body) != dist["integrity"] {
		t.Fatal("tarball integrity mismatch")
	}
	// Full packument (npm view) with _rev and time.
	r = e.Do("GET", "/repository/npm/proj/left-pad?write=true", pkgtest.Developer, nil)
	e.Expect(r, 200, "full")
	full := decode(t, r)
	if full["_rev"] == nil || full["time"].(map[string]any)["1.0.0"] == nil || full["description"] != "pads" || full["license"] != "MIT" {
		t.Fatalf("full packument: %s", r.Body)
	}
	// Version and tag manifests.
	for _, spec := range []string{"1.0.0", "latest", "v1.0.0"} {
		r = e.Do("GET", "/repository/npm/proj/left-pad/"+spec, pkgtest.Guest, nil)
		e.Expect(r, 200, "manifest "+spec)
		if decode(t, r)["version"] != "1.0.0" {
			t.Fatalf("manifest %s: %s", spec, r.Body)
		}
	}
	e.Expect(e.Do("GET", "/repository/npm/proj/left-pad/2.0.0", pkgtest.Guest, nil), 404, "missing version")
	e.Expect(e.Do("GET", "/repository/npm/proj/nope", pkgtest.Guest, nil), 404, "missing package")

	// Metadata recorded for the UI and the scanner.
	a, err := e.Store.FindArtifact(context.Background(), e.Private.ID, store.FormatNpm, "left-pad", "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	md := artifactMeta(a)
	if md.License != "MIT" || md.Description != "pads" || md.Dependencies["lodash"] != "4.17.20" || md.Proxied || md.Filename != "left-pad-1.0.0.tgz" {
		t.Fatalf("meta: %+v", md)
	}
	// Duplicate version: immutable.
	r, _ = e.publish("proj", pkgtest.Developer, "left-pad", "1.0.0", "", nil)
	e.Expect(r, http.StatusConflict, "duplicate")
}

func TestPublishValidation(t *testing.T) {
	e := newEnv(t)
	put := func(name string, body []byte) *pkgtest.Response {
		return e.Do("PUT", "/repository/npm/proj/"+escapedName(name), pkgtest.Developer, bytes.NewReader(body), "Content-Type", "application/json")
	}
	tb := tgz(pkgJSON(map[string]any{"name": "ok-pkg", "version": "1.0.0"}))
	e.Expect(put("Bad-Name", publishBody("Bad-Name", "1.0.0", "", tgz(pkgJSON(map[string]any{"name": "Bad-Name", "version": "1.0.0"})))), 400, "uppercase name")
	e.Expect(put("ok-pkg", publishBody("ok-pkg", "1.0", "", tb)), 400, "not semver")
	e.Expect(put("ok-pkg", publishBody("other", "1.0.0", "", tb)), 400, "name mismatch with URL")
	e.Expect(put("ok-pkg", publishBody("ok-pkg", "1.0.1", "", tb)), 400, "package.json version mismatch")
	e.Expect(put("ok-pkg", publishBody("ok-pkg", "1.0.0", "1.2.3", tb)), 400, "semver as tag")
	bad := publishBody("ok-pkg", "1.0.0", "", tb)
	bad = bytes.Replace(bad, []byte(sri(tb)), []byte(sri([]byte("other"))), 1)
	e.Expect(put("ok-pkg", bad), 400, "integrity mismatch")
	e.Expect(put("ok-pkg", []byte("{")), 400, "invalid json")
	e.Expect(put("ok-pkg", publishBody("ok-pkg", "1.0.0", "", []byte("not a tarball"))), 400, "not gzip")
	e.Expect(put("ok-pkg", publishBody("ok-pkg", "1.0.0", "", buildTarball(map[string]string{"package/index.js": "x"}))), 400, "no package.json")
	e.Expect(put("ok-pkg", publishBody("ok-pkg", "1.0.0", "", tb)), 201, "valid")
}

func TestScopedPackage(t *testing.T) {
	e := newEnv(t)
	r, tb := e.publish("proj", pkgtest.Developer, "@acme/ui-kit", "0.1.0", "", map[string]any{"peerDependencies": map[string]string{"vue": "^3.4.0"}})
	e.Expect(r, 201, "publish scoped")
	for _, path := range []string{"/repository/npm/proj/@acme%2fui-kit", "/repository/npm/proj/@acme%2Fui-kit", "/repository/npm/proj/@acme/ui-kit"} {
		r = e.Do("GET", path, pkgtest.Guest, nil, "Accept", abbreviatedType)
		e.Expect(r, 200, path)
		dist := decode(t, r)["versions"].(map[string]any)["0.1.0"].(map[string]any)["dist"].(map[string]any)
		if dist["tarball"] != e.Server.URL+"/repository/npm/proj/@acme/ui-kit/-/ui-kit-0.1.0.tgz" {
			t.Fatalf("tarball url: %v", dist["tarball"])
		}
		r = e.Do("GET", dist["tarball"].(string), pkgtest.Guest, nil)
		e.Expect(r, 200, "scoped tarball")
		if !bytes.Equal(r.Body, tb) {
			t.Fatal("tarball differs")
		}
	}
	// Vue marker from peerDependencies.
	a, _ := e.Store.FindArtifact(context.Background(), e.Private.ID, store.FormatNpm, "@acme/ui-kit", "0.1.0")
	fws, err := e.Store.PackageFrameworks(context.Background(), []int64{a.ID})
	if err != nil || len(fws[a.ID]) != 1 || fws[a.ID][0] != "vue" {
		t.Fatalf("frameworks: %v %v", fws, err)
	}
}

func TestVueDetection(t *testing.T) {
	cases := []struct {
		name string
		pj   map[string]any
		vue  bool
	}{
		{"vue", nil, true},
		{"@vue/shared", nil, true},
		{"nuxt", nil, true},
		{"@nuxt/kit", nil, true},
		{"nuxt-icon", nil, true},
		{"vue-router", map[string]any{"peerDependencies": map[string]any{"vue": "^3.2.0"}}, true},
		{"pinia-plugin", map[string]any{"dependencies": map[string]any{"vue": "^3"}}, true},
		{"my-widgets", map[string]any{"keywords": []any{"UI", "Vue"}}, true},
		{"react-dom", map[string]any{"peerDependencies": map[string]any{"react": "^18"}}, false},
		{"vuex-like-but-not", map[string]any{"devDependencies": map[string]any{"vue": "^3"}}, false},
	}
	for _, c := range cases {
		got := DetectFrameworks(c.name, c.pj)
		if (len(got) == 1 && got[0] == "vue") != c.vue {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

func TestDistTags(t *testing.T) {
	e := newEnv(t)
	r, _ := e.publish("proj", pkgtest.Developer, "lib", "1.0.0", "", nil)
	e.Expect(r, 201, "1.0.0")
	r, _ = e.publish("proj", pkgtest.Developer, "lib", "2.0.0-beta.1", "beta", nil)
	e.Expect(r, 201, "beta")
	r = e.Do("GET", "/repository/npm/proj/-/package/lib/dist-tags", pkgtest.Guest, nil)
	e.Expect(r, 200, "tags")
	tags := decode(t, r)
	if tags["latest"] != "1.0.0" || tags["beta"] != "2.0.0-beta.1" {
		t.Fatalf("tags: %v", tags)
	}
	e.Expect(e.Do("PUT", "/repository/npm/proj/-/package/lib/dist-tags/next", pkgtest.Guest, strings.NewReader(`"1.0.0"`)), 403, "guest tag")
	e.Expect(e.Do("PUT", "/repository/npm/proj/-/package/lib/dist-tags/next", pkgtest.Developer, strings.NewReader(`"9.9.9"`)), 404, "unknown version")
	e.Expect(e.Do("PUT", "/repository/npm/proj/-/package/lib/dist-tags/next", pkgtest.Developer, strings.NewReader(`"2.0.0-beta.1"`)), 201, "set tag")
	r = e.Do("GET", "/repository/npm/proj/lib/next", pkgtest.Guest, nil)
	e.Expect(r, 200, "by tag")
	if decode(t, r)["version"] != "2.0.0-beta.1" {
		t.Fatalf("next: %s", r.Body)
	}
	e.Expect(e.Do("PUT", "/repository/npm/proj/-/package/lib/dist-tags/latest", pkgtest.Developer, strings.NewReader(`"2.0.0-beta.1"`)), 201, "move latest")
	r = e.Do("GET", "/repository/npm/proj/lib", pkgtest.Guest, nil, "Accept", abbreviatedType)
	if decode(t, r)["dist-tags"].(map[string]any)["latest"] != "2.0.0-beta.1" {
		t.Fatalf("latest not moved: %s", r.Body)
	}
	e.Expect(e.Do("DELETE", "/repository/npm/proj/-/package/lib/dist-tags/latest", pkgtest.Developer, nil), 400, "delete latest")
	e.Expect(e.Do("DELETE", "/repository/npm/proj/-/package/lib/dist-tags/next", pkgtest.Developer, nil), 200, "delete next")
	e.Expect(e.Do("DELETE", "/repository/npm/proj/-/package/lib/dist-tags/next", pkgtest.Developer, nil), 404, "deleted")
	e.Expect(e.Do("PUT", "/repository/npm/proj/-/package/lib/dist-tags/bad%20tag", pkgtest.Developer, strings.NewReader(`"1.0.0"`)), 400, "bad tag")
}

// TestUnpublish follows the libnpmpublish flows: one version (PUT -rev with
// the version removed, then DELETE of the tarball) and the whole package.
func TestUnpublish(t *testing.T) {
	e := newEnv(t)
	for _, v := range []string{"1.0.0", "1.1.0", "2.0.0"} {
		r, _ := e.publish("proj", pkgtest.Developer, "gone", v, "", nil)
		e.Expect(r, 201, v)
	}
	r := e.Do("GET", "/repository/npm/proj/gone?write=true", pkgtest.Maintainer, nil)
	e.Expect(r, 200, "write=true")
	doc := decode(t, r)
	if doc["dist-tags"].(map[string]any)["latest"] != "2.0.0" {
		t.Fatalf("latest: %v", doc["dist-tags"])
	}
	versions := doc["versions"].(map[string]any)
	tarball := versions["2.0.0"].(map[string]any)["dist"].(map[string]any)["tarball"].(string)
	delete(versions, "2.0.0")
	doc["dist-tags"] = map[string]any{"latest": "1.1.0"}
	body, _ := json.Marshal(doc)
	rev := doc["_rev"].(string)
	// A developer may not delete versions.
	e.Expect(e.Do("PUT", "/repository/npm/proj/gone/-rev/"+rev, pkgtest.Developer, bytes.NewReader(body)), 403, "developer unpublish")
	e.Expect(e.Do("PUT", "/repository/npm/proj/gone/-rev/"+rev, pkgtest.Maintainer, bytes.NewReader(body)), 200, "update")
	e.Expect(e.Do("DELETE", tarball+"/-rev/"+rev, pkgtest.Maintainer, nil), 200, "delete tarball")
	e.Expect(e.Do("GET", tarball, pkgtest.Guest, nil), 404, "tarball gone")
	r = e.Do("GET", "/repository/npm/proj/gone", pkgtest.Guest, nil, "Accept", abbreviatedType)
	d2 := decode(t, r)
	if _, ok := d2["versions"].(map[string]any)["2.0.0"]; ok || d2["dist-tags"].(map[string]any)["latest"] != "1.1.0" {
		t.Fatalf("after unpublish: %s", r.Body)
	}
	// Deprecate 1.0.0 (npm deprecate).
	r = e.Do("GET", "/repository/npm/proj/gone?write=true", pkgtest.Developer, nil)
	doc = decode(t, r)
	doc["versions"].(map[string]any)["1.0.0"].(map[string]any)["deprecated"] = "use 1.1"
	body, _ = json.Marshal(doc)
	e.Expect(e.Do("PUT", "/repository/npm/proj/gone/-rev/"+doc["_rev"].(string), pkgtest.Developer, bytes.NewReader(body)), 200, "deprecate")
	r = e.Do("GET", "/repository/npm/proj/gone/1.0.0", pkgtest.Guest, nil)
	if decode(t, r)["deprecated"] != "use 1.1" {
		t.Fatalf("deprecated: %s", r.Body)
	}
	// Whole package.
	e.Expect(e.Do("DELETE", "/repository/npm/proj/gone/-rev/1-x", pkgtest.Developer, nil), 403, "developer delete all")
	e.Expect(e.Do("DELETE", "/repository/npm/proj/gone/-rev/1-x", pkgtest.Maintainer, nil), 200, "unpublish all")
	e.Expect(e.Do("GET", "/repository/npm/proj/gone", pkgtest.Guest, nil), 404, "package gone")
	if ok, _ := e.Store.NpmHosted(context.Background(), e.Private.ID, "gone"); ok {
		t.Fatal("reservation kept after unpublishing the package")
	}
}

func TestPermissions(t *testing.T) {
	e := newEnv(t)
	r, _ := e.publish("proj", pkgtest.Guest, "p1", "1.0.0", "", nil)
	e.Expect(r, 403, "guest publish")
	r, _ = e.publish("proj", pkgtest.RobotPull, "p1", "1.0.0", "", nil)
	e.Expect(r, 403, "pull robot publish")
	r, _ = e.publish("proj", pkgtest.Anonymous, "p1", "1.0.0", "", nil)
	e.Expect(r, 401, "anonymous publish")
	r, _ = e.publish("proj", pkgtest.Robot, "p1", "1.0.0", "", nil)
	e.Expect(r, 201, "push robot publish")
	e.ExpectHiddenProject("GET", func(p string) string { return "/repository/npm/" + p + "/p1" }, nil)
	e.ExpectHiddenProject("GET", func(p string) string { return "/repository/npm/" + p + "/p1/-/p1-1.0.0.tgz" }, nil)
	e.Expect(e.Do("GET", "/repository/npm/proj/p1/-/p1-1.0.0.tgz", pkgtest.RobotPull, nil), 200, "pull robot")
	// Public project: anonymous install.
	r, _ = e.publish("pub", pkgtest.Developer, "pubpkg", "1.0.0", "", nil)
	e.Expect(r, 201, "publish public")
	e.Expect(e.Do("GET", "/repository/npm/pub/pubpkg/-/pubpkg-1.0.0.tgz", pkgtest.Anonymous, nil), 200, "anonymous public")
	// Pull policy.
	a, _ := e.Store.FindArtifact(context.Background(), e.Private.ID, store.FormatNpm, "p1", "1.0.0")
	e.Policy.Block(a.ID)
	e.Expect(e.Do("GET", "/repository/npm/proj/p1/-/p1-1.0.0.tgz", pkgtest.Developer, nil), 412, "blocked")
	// whoami / ping.
	r = e.Do("GET", "/repository/npm/proj/-/whoami", pkgtest.Developer, nil)
	e.Expect(r, 200, "whoami")
	if decode(t, r)["username"] != pkgtest.Developer {
		t.Fatalf("whoami: %s", r.Body)
	}
	e.Expect(e.Do("GET", "/repository/npm/proj/-/whoami", pkgtest.Anonymous, nil), 401, "anonymous whoami")
	e.Expect(e.Do("GET", "/repository/npm/proj/-/ping", pkgtest.Developer, nil), 200, "ping")
}

func TestQuota(t *testing.T) {
	e := newEnv(t)
	e.SetQuota(e.Private, 100)
	r, _ := e.publish("proj", pkgtest.Developer, "big", "1.0.0", "", map[string]any{"description": strings.Repeat("x", 4000)})
	e.Expect(r, http.StatusRequestEntityTooLarge, "quota")
}

func TestLoginToken(t *testing.T) {
	e := newEnv(t)
	body := `{"_id":"org.couchdb.user:dev","name":"dev","password":"dev-pw","type":"user","roles":[]}`
	r := e.Do("PUT", "/repository/npm/proj/-/user/org.couchdb.user:dev", pkgtest.Anonymous, strings.NewReader(body))
	e.Expect(r, 201, "login")
	tok, _ := decode(t, r)["token"].(string)
	if tok == "" {
		t.Fatal("no token")
	}
	r = e.Do("GET", "/repository/npm/proj/-/whoami", pkgtest.Anonymous, nil, "Authorization", "Bearer "+tok)
	e.Expect(r, 200, "whoami with token")
	bad := `{"name":"dev","password":"wrong"}`
	e.Expect(e.Do("PUT", "/repository/npm/proj/-/user/org.couchdb.user:dev", pkgtest.Anonymous, strings.NewReader(bad)), 401, "bad password")
	e.Expect(e.Do("POST", "/repository/npm/proj/-/v1/login", pkgtest.Anonymous, strings.NewReader("{}")), 404, "web login not supported")
	// Robot secret as _authToken (Bearer name:secret).
	rt := base64.StdEncoding.EncodeToString([]byte(pkgtest.Robot + ":" + e.Secret(pkgtest.Robot)))
	e.Expect(e.Do("GET", "/repository/npm/proj/-/whoami", pkgtest.Anonymous, nil, "Authorization", "Bearer "+rt), 200, "robot bearer")
}

func TestLockfileDependencies(t *testing.T) {
	e := newEnv(t)
	shrink := `{"lockfileVersion":3,"packages":{"":{"name":"app"},
	  "node_modules/lodash":{"version":"4.17.20"},
	  "node_modules/a/node_modules/minimist":{"version":"1.2.0"},
	  "node_modules/jest":{"version":"29.0.0","dev":true},
	  "node_modules/local":{"link":true},
	  "node_modules/alias":{"name":"real-pkg","version":"2.0.0"},
	  "node_modules/gitdep":{"version":"git+https://x/y.git"}}}`
	r, _ := e.publish("proj", pkgtest.Developer, "app", "1.0.0", "", nil, "package/npm-shrinkwrap.json", shrink)
	e.Expect(r, 201, "publish")
	a, _ := e.Store.FindArtifact(context.Background(), e.Private.ID, store.FormatNpm, "app", "1.0.0")
	md := artifactMeta(a)
	got := fmt.Sprint(md.LockedDependencies)
	if got != "[{lodash 4.17.20} {minimist 1.2.0} {real-pkg 2.0.0}]" || md.LockFile != lockShrinkwrap || md.Manifest["_hasShrinkwrap"] != true {
		t.Fatalf("locked: %s %s %v", got, md.LockFile, md.Manifest["_hasShrinkwrap"])
	}
	v1 := parseLock([]byte(`{"lockfileVersion":1,"dependencies":{"a":{"version":"1.0.0","dependencies":{"b":{"version":"2.0.0"}}},"d":{"version":"1.0.0","dev":true}}}`))
	if fmt.Sprint(v1) != "[{a 1.0.0} {b 2.0.0}]" {
		t.Fatalf("v1: %v", v1)
	}
}

func TestSemver(t *testing.T) {
	ordered := []string{"0.0.1", "1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta", "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0", "1.2.0", "1.10.0", "2.0.0"}
	for i := 1; i < len(ordered); i++ {
		if CompareVersions(ordered[i-1], ordered[i]) >= 0 {
			t.Errorf("%s !< %s", ordered[i-1], ordered[i])
		}
	}
	for _, v := range []string{"1.0", "01.0.0", "1.0.0-", "v1.0.0", "1.0.0-01", "1.0.0/x", ""} {
		if ValidVersion(v) {
			t.Errorf("%q accepted", v)
		}
	}
	if CleanVersion(" v1.2.3 ") != "1.2.3" || LatestVersion([]string{"1.0.0", "2.0.0-rc.1", "1.5.0"}) != "1.5.0" ||
		LatestVersion([]string{"2.0.0-rc.1", "2.0.0-rc.2"}) != "2.0.0-rc.2" {
		t.Error("clean / latest")
	}
	for name, ok := range map[string]bool{"a": true, "@s/a": true, "a.b-c_d~e": true, "A": false, ".a": false, "_a": false, "@s": false,
		"@s/": false, "a/b": false, "node_modules": false, strings.Repeat("a", 215): false, "a b": false, "@s/../x": false} {
		if ValidName(name) != ok {
			t.Errorf("ValidName(%q) != %v", name, ok)
		}
	}
	if !ValidLegacyName("JSONStream") {
		t.Error("legacy name")
	}
}

type fakeLookup struct {
	app.NoopScans
	got map[string][]string
}

func (f *fakeLookup) NpmAdvisories(_ context.Context, pkgs map[string][]string) (map[string][]Advisory, error) {
	f.got = pkgs
	return map[string][]Advisory{"lodash": {{ID: "GHSA-x", Severity: "high", VulnerableVersions: "<4.17.21"}}}, nil
}

func TestAuditBulk(t *testing.T) {
	e := newEnv(t)
	e.Deps.Config.Scanner.Enabled = false
	e.Expect(e.Do("POST", "/repository/npm/proj/-/npm/v1/security/advisories/bulk", pkgtest.Guest, strings.NewReader(`{}`)), 503, "scanner disabled")
	e.Deps.Config.Scanner.Enabled = true
	fl := &fakeLookup{}
	e.Deps.Scans = fl
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	gz.Write([]byte(`{"lodash":["4.17.20"],"bad name":["1.0.0"]}`))
	gz.Close()
	r := e.Do("POST", "/repository/npm/proj/-/npm/v1/security/advisories/bulk", pkgtest.Guest, &buf, "Content-Encoding", "gzip", "Content-Type", "application/json")
	e.Expect(r, 200, "bulk")
	var res map[string][]Advisory
	_ = json.Unmarshal(r.Body, &res)
	if len(fl.got) != 1 || len(res["lodash"]) != 1 || res["lodash"][0].VulnerableVersions != "<4.17.21" {
		t.Fatalf("bulk: %v %s", fl.got, r.Body)
	}
	e.ExpectHiddenProject("POST", func(p string) string { return "/repository/npm/" + p + "/-/npm/v1/security/advisories/bulk" }, func() io.Reader { return strings.NewReader(`{}`) })
}

func TestPublishBodyLengthHint(t *testing.T) {
	for _, n := range []int64{-1, 0, 1, 7, 1 << 40} {
		data, err := readPublishBody(strings.NewReader("payload"), n)
		if err != nil || string(data) != "payload" {
			t.Fatalf("%d %s %v", n, data, err)
		}
	}
	body := http.MaxBytesReader(nil, io.NopCloser(strings.NewReader("payload")), 4)
	if _, err := readPublishBody(body, 3); err == nil {
		t.Fatal("limit ignored")
	}
}
