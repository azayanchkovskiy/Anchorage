package pypi

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"anchorage/internal/app"
	"anchorage/internal/packages/pkgutil/pkgtest"
	"anchorage/internal/store"
)

func newEnv(t *testing.T) *pkgtest.Env {
	return pkgtest.New(t, func(d *app.Deps, mux *http.ServeMux) { New(d).Register(mux) })
}

type upload struct {
	name, version, filename string
	content                 []byte
	sha256                  string // "" = correct digest, "-" = omit
	requiresPython          string
}

// twineBody builds a multipart form like `twine upload` sends.
func twineBody(t *testing.T, u upload) (*bytes.Buffer, string) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	sum := sha256.Sum256(u.content)
	m5 := md5.Sum(u.content)
	fields := [][2]string{
		{":action", "file_upload"}, {"protocol_version", "1"}, {"metadata_version", "2.1"},
		{"name", u.name}, {"version", u.version}, {"filetype", "bdist_wheel"}, {"pyversion", "py3"},
		{"summary", "A <test> package"}, {"requires_dist", "requests>=2"}, {"requires_dist", "click"},
		{"md5_digest", hex.EncodeToString(m5[:])},
	}
	if u.requiresPython != "" {
		fields = append(fields, [2]string{"requires_python", u.requiresPython})
	}
	switch u.sha256 {
	case "":
		fields = append(fields, [2]string{"sha256_digest", hex.EncodeToString(sum[:])})
	case "-":
	default:
		fields = append(fields, [2]string{"sha256_digest", u.sha256})
	}
	for _, f := range fields {
		if err := mw.WriteField(f[0], f[1]); err != nil {
			t.Fatal(err)
		}
	}
	fw, err := mw.CreateFormFile("content", u.filename)
	if err != nil {
		t.Fatal(err)
	}
	fw.Write(u.content)
	mw.Close()
	return &buf, mw.FormDataContentType()
}

func doUpload(e *pkgtest.Env, path, user string, u upload) *pkgtest.Response {
	body, ct := twineBody(e.T.(*testing.T), u)
	return e.Do("POST", path, user, body, "Content-Type", ct)
}

func TestUploadIndexDownload(t *testing.T) {
	e := newEnv(t)
	whl := []byte("wheel-bytes-1")
	sdist := []byte("sdist-bytes-1")
	r := doUpload(e, "/repository/pypi/proj/", pkgtest.Developer, upload{name: "My_Package", version: "1.0.0",
		filename: "my_package-1.0.0-py3-none-any.whl", content: whl, requiresPython: ">=3.8"})
	e.Expect(r, 200, "upload wheel")
	r = doUpload(e, "/repository/pypi/proj/legacy/", pkgtest.Robot, upload{name: "my-package", version: "1.0.0",
		filename: "my-package-1.0.0.tar.gz", content: sdist})
	e.Expect(r, 200, "upload sdist via legacy + robot")
	r = doUpload(e, "/repository/pypi/proj/", pkgtest.Developer, upload{name: "my.package", version: "2.0.0b1",
		filename: "my_package-2.0.0b1-py3-none-any.whl", content: []byte("beta")})
	e.Expect(r, 200, "upload beta")

	// Artifact bookkeeping.
	a, err := e.Store.FindArtifact(context.Background(), e.Private.ID, store.FormatPyPI, "my-package", "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	ws := sha256.Sum256(whl)
	if a.Size != int64(len(whl)+len(sdist)) || a.Digest != "sha256:"+hex.EncodeToString(ws[:]) {
		t.Fatalf("artifact size/digest: %d %s", a.Size, a.Digest)
	}
	keys, _ := e.Blobs.List(context.Background(), "packages/pypi/proj/my-package/1.0.0/")
	if len(keys) != 2 {
		t.Fatalf("blob keys: %v", keys)
	}

	// Duplicate file -> 409.
	r = doUpload(e, "/repository/pypi/proj/", pkgtest.Developer, upload{name: "my-package", version: "1.0.0",
		filename: "my_package-1.0.0-py3-none-any.whl", content: []byte("other")})
	e.Expect(r, 409, "duplicate upload")

	// Root index.
	r = e.Do("GET", "/repository/pypi/proj/simple/", pkgtest.Guest, nil)
	e.Expect(r, 200, "simple root")
	if !strings.Contains(r.String(), `<a href="my-package/">my-package</a>`) {
		t.Fatalf("root index: %s", r)
	}
	r = e.Do("GET", "/repository/pypi/proj/simple/", pkgtest.Guest, nil, "Accept", "application/vnd.pypi.simple.v1+json")
	if ct := r.Header.Get("Content-Type"); ct != jsonType {
		t.Fatalf("content type %q", ct)
	}
	var root struct {
		Projects []struct{ Name string } `json:"projects"`
	}
	if err := json.Unmarshal(r.Body, &root); err != nil || len(root.Projects) != 1 || root.Projects[0].Name != "my-package" {
		t.Fatalf("json root: %s", r)
	}

	// Project page HTML.
	r = e.Do("GET", "/repository/pypi/proj/simple/my-package/", pkgtest.Guest, nil, "Accept", "text/html")
	e.Expect(r, 200, "simple project html")
	body := r.String()
	wantHref := `href="../../packages/my-package/1.0.0/my_package-1.0.0-py3-none-any.whl#sha256=` + hex.EncodeToString(ws[:]) + `"`
	if !strings.Contains(body, wantHref) || !strings.Contains(body, `data-requires-python="&gt;=3.8"`) {
		t.Fatalf("project page:\n%s", body)
	}

	// Project page JSON (pip's Accept header).
	r = e.Do("GET", "/repository/pypi/proj/simple/my-package/", pkgtest.Guest, nil,
		"Accept", "application/vnd.pypi.simple.v1+json, application/vnd.pypi.simple.v1+html; q=0.1, text/html; q=0.01")
	var pj struct {
		Name     string
		Versions []string
		Files    []struct {
			Filename       string
			URL            string
			Hashes         map[string]string
			RequiresPython string `json:"requires-python"`
			Size           int64
		}
	}
	if err := json.Unmarshal(r.Body, &pj); err != nil {
		t.Fatalf("%v: %s", err, r)
	}
	if pj.Name != "my-package" || len(pj.Files) != 3 || strings.Join(pj.Versions, ",") != "1.0.0,2.0.0b1" {
		t.Fatalf("project json: %+v", pj)
	}

	// Download every file via the index URL and verify checksums.
	base, _ := url.Parse(e.Server.URL + "/repository/pypi/proj/simple/my-package/")
	for _, f := range pj.Files {
		u, _ := base.Parse(f.URL)
		r := e.Do("GET", u.String(), pkgtest.Guest, nil)
		e.Expect(r, 200, "download "+f.Filename)
		sum := sha256.Sum256(r.Body)
		if hex.EncodeToString(sum[:]) != f.Hashes["sha256"] || int64(len(r.Body)) != f.Size {
			t.Fatalf("checksum mismatch for %s", f.Filename)
		}
	}
	r = e.Do("GET", "/repository/pypi/proj/packages/my-package/1.0.0/my_package-1.0.0-py3-none-any.whl", pkgtest.Guest, nil)
	if !bytes.Equal(r.Body, whl) {
		t.Fatal("wheel content mismatch")
	}

	// JSON API: latest stable is 1.0.0 (2.0.0b1 is a pre-release).
	r = e.Do("GET", "/repository/pypi/proj/pypi/My_Package/json", pkgtest.Guest, nil)
	e.Expect(r, 200, "json api")
	var api struct {
		Info struct {
			Name, Version, Summary string
			RequiresDist           []string `json:"requires_dist"`
		}
		Releases map[string][]struct{ Filename, URL string }
		URLs     []struct{ Filename string } `json:"urls"`
	}
	if err := json.Unmarshal(r.Body, &api); err != nil {
		t.Fatal(err)
	}
	if api.Info.Version != "1.0.0" || api.Info.Name != "My_Package" || len(api.Releases) != 2 || len(api.URLs) != 2 ||
		len(api.Info.RequiresDist) != 2 || api.Info.Summary != "A <test> package" {
		t.Fatalf("json api: %s", r)
	}
	if !strings.HasPrefix(api.Releases["1.0.0"][0].URL, e.Server.URL+"/repository/pypi/proj/packages/my-package/1.0.0/") {
		t.Fatalf("absolute url: %s", api.Releases["1.0.0"][0].URL)
	}

	// Delete: guest/developer can't, maintainer can.
	e.Expect(e.Do("DELETE", "/repository/pypi/proj/packages/my-package/2.0.0b1", pkgtest.Developer, nil), 403, "dev delete")
	e.Expect(e.Do("DELETE", "/repository/pypi/proj/packages/my-package/2.0.0b1", pkgtest.Maintainer, nil), 204, "maint delete")
	e.Expect(e.Do("GET", "/repository/pypi/proj/packages/my-package/2.0.0b1/my_package-2.0.0b1-py3-none-any.whl", pkgtest.Guest, nil), 404, "deleted file")
	if keys, _ := e.Blobs.List(context.Background(), "packages/pypi/proj/my-package/2.0.0b1/"); len(keys) != 0 {
		t.Fatalf("blobs not deleted: %v", keys)
	}
}

func TestNormalizationRedirect(t *testing.T) {
	e := newEnv(t)
	e.Expect(doUpload(e, "/repository/pypi/proj/", pkgtest.Developer, upload{name: "Foo.Bar_baz", version: "0.1",
		filename: "Foo.Bar_baz-0.1.tar.gz", content: []byte("x")}), 200, "upload")
	r := e.Do("GET", "/repository/pypi/proj/simple/Foo.Bar_baz/", pkgtest.Guest, nil)
	e.Expect(r, 301, "redirect")
	if loc := r.Header.Get("Location"); loc != "/repository/pypi/proj/simple/foo-bar-baz/" {
		t.Fatalf("location %q", loc)
	}
	e.Expect(e.Do("GET", "/repository/pypi/proj/simple/foo-bar-baz", pkgtest.Guest, nil), 301, "add slash")
	e.Expect(e.Do("GET", "/repository/pypi/proj/simple/foo-bar-baz/", pkgtest.Guest, nil), 200, "normalized")
	e.Expect(e.Do("GET", "/repository/pypi/proj/simple/nope/", pkgtest.Guest, nil), 404, "unknown package")

	for in, want := range map[string]string{"Foo.Bar_baz": "foo-bar-baz", "a--b__c..d": "a-b-c-d", "ABC": "abc"} {
		if got := Normalize(in); got != want {
			t.Errorf("Normalize(%q)=%q want %q", in, got, want)
		}
	}
}

func TestUploadValidation(t *testing.T) {
	e := newEnv(t)
	bad := []struct {
		u    upload
		code int
	}{
		{upload{name: "pkg", version: "1.0", filename: "pkg-1.0.tar.gz", content: []byte("x"), sha256: strings.Repeat("0", 64)}, 400},
		{upload{name: "pkg", version: "not a version", filename: "pkg-1.0.tar.gz", content: []byte("x")}, 400},
		{upload{name: "pkg", version: "1.0", filename: "other-1.0.tar.gz", content: []byte("x")}, 400},
		{upload{name: "pkg", version: "1.0", filename: "pkg-1.0.exe", content: []byte("x")}, 400},
		{upload{name: "-bad", version: "1.0", filename: "bad-1.0.tar.gz", content: []byte("x")}, 400},
	}
	for i, b := range bad {
		e.Expect(doUpload(e, "/repository/pypi/proj/", pkgtest.Developer, b.u), b.code, "bad upload "+string(rune('0'+i)))
	}
	e.Expect(doUpload(e, "/repository/pypi/proj/", pkgtest.Developer, upload{name: "pkg", version: "1.0",
		filename: "pkg-1.0.tar.gz", content: []byte("x"), sha256: "-"}), 200, "upload without sha256")
	e.Expect(doUpload(e, "/repository/pypi/nosuch/", pkgtest.Admin, upload{name: "pkg", version: "1.0",
		filename: "pkg-1.0.tar.gz", content: []byte("x")}), 404, "unknown project")
}

func TestPermissions(t *testing.T) {
	e := newEnv(t)
	u := upload{name: "pkg", version: "1.0", filename: "pkg-1.0.tar.gz", content: []byte("x")}
	e.Expect(doUpload(e, "/repository/pypi/proj/", pkgtest.Guest, u), 403, "guest upload")
	e.Expect(doUpload(e, "/repository/pypi/proj/", pkgtest.RobotPull, u), 403, "pull robot upload")
	r := doUpload(e, "/repository/pypi/proj/", pkgtest.Anonymous, u)
	e.Expect(r, 401, "anonymous upload")
	if r.Header.Get("WWW-Authenticate") == "" {
		t.Fatal("missing Basic challenge")
	}
	e.Expect(doUpload(e, "/repository/pypi/proj/", pkgtest.Developer, u), 200, "dev upload")

	r = e.Do("GET", "/repository/pypi/proj/simple/pkg/", pkgtest.Anonymous, nil)
	e.Expect(r, 401, "anonymous pull private")
	if !strings.HasPrefix(r.Header.Get("WWW-Authenticate"), "Basic") {
		t.Fatal("missing Basic challenge")
	}
	e.Expect(e.Do("GET", "/repository/pypi/proj/simple/pkg/", pkgtest.Outsider, nil), 404, "outsider pull (project hidden)")
	e.Expect(e.Do("GET", "/repository/pypi/proj/packages/pkg/1.0/pkg-1.0.tar.gz", pkgtest.RobotPull, nil), 200, "robot pull")

	// Public project: anonymous pull ok, anonymous push not.
	e.Expect(doUpload(e, "/repository/pypi/pub/", pkgtest.Developer, u), 200, "dev upload public")
	e.Expect(e.Do("GET", "/repository/pypi/pub/simple/pkg/", pkgtest.Anonymous, nil), 200, "anon index public")
	r = e.Do("GET", "/repository/pypi/pub/packages/pkg/1.0/pkg-1.0.tar.gz", pkgtest.Anonymous, nil)
	e.Expect(r, 200, "anon download public")
	if r.String() != "x" {
		t.Fatal("content")
	}
	e.Expect(doUpload(e, "/repository/pypi/pub/", pkgtest.Anonymous, u), 401, "anon upload public")
	e.Expect(e.Do("DELETE", "/repository/pypi/pub/packages/pkg/1.0", pkgtest.Anonymous, nil), 401, "anon delete public")
}

func TestPolicyAndQuota(t *testing.T) {
	e := newEnv(t)
	e.Expect(doUpload(e, "/repository/pypi/proj/", pkgtest.Developer, upload{name: "pkg", version: "1.0",
		filename: "pkg-1.0.tar.gz", content: []byte("12345")}), 200, "upload")
	a, _ := e.Store.FindArtifact(context.Background(), e.Private.ID, store.FormatPyPI, "pkg", "1.0")
	e.Policy.Block(a.ID)
	e.Expect(e.Do("GET", "/repository/pypi/proj/packages/pkg/1.0/pkg-1.0.tar.gz", pkgtest.Guest, nil), 412, "blocked by policy")
	e.Expect(e.Do("GET", "/repository/pypi/proj/simple/pkg/", pkgtest.Guest, nil), 200, "index still visible")

	e.SetQuota(e.Private, 10)
	e.Expect(doUpload(e, "/repository/pypi/proj/", pkgtest.Developer, upload{name: "pkg", version: "1.1",
		filename: "pkg-1.1.tar.gz", content: []byte("123456")}), 413, "quota exceeded")
	e.Expect(doUpload(e, "/repository/pypi/proj/", pkgtest.Developer, upload{name: "pkg", version: "1.1",
		filename: "pkg-1.1.tar.gz", content: []byte("12345")}), 200, "within quota")
}

func TestVersionOrdering(t *testing.T) {
	ordered := []string{"1.0.dev1", "1.0a1", "1.0a2.dev1", "1.0b1", "1.0rc1", "1.0", "1.0.post1", "1.0.1", "1.10", "2!0.1"}
	for i := 0; i+1 < len(ordered); i++ {
		if CompareVersions(ordered[i], ordered[i+1]) >= 0 {
			t.Errorf("%s should be < %s", ordered[i], ordered[i+1])
		}
	}
	if CompareVersions("1.0", "1.0.0") != 0 {
		t.Error("1.0 == 1.0.0")
	}
	if !IsPrerelease("2.0b1") || IsPrerelease("2.0.post1") {
		t.Error("IsPrerelease")
	}
}
