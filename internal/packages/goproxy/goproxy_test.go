package goproxy

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"anchorage/internal/app"
	"anchorage/internal/packages/pkgutil/pkgtest"
	"anchorage/internal/store"
)

func newEnv(t *testing.T) *pkgtest.Env {
	return pkgtest.New(t, func(d *app.Deps, mux *http.ServeMux) { New(d).Register(mux) })
}

func modZip(t *testing.T, mod, ver string, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range files {
		w, err := zw.Create(mod + "@" + ver + "/" + name)
		if err != nil {
			t.Fatal(err)
		}
		w.Write([]byte(content))
	}
	zw.Close()
	return buf.Bytes()
}

const azure = "github.com/Azure/go-thing"

func base(proj string) string { return "/repository/go/" + proj + "/" }

func TestUploadAndProxyProtocol(t *testing.T) {
	e := newEnv(t)
	esc := EscapePath(azure)
	if esc != "github.com/!azure/go-thing" {
		t.Fatalf("escape: %s", esc)
	}
	gomod := "module " + azure + "\n\ngo 1.22\n"
	files := map[string]string{"go.mod": gomod, "thing.go": "package thing\n\nconst V = 1\n"}
	z1 := modZip(t, azure, "v1.0.0", files)
	e.Expect(e.Do("PUT", base("proj")+esc+"/@v/v1.0.0.zip", pkgtest.Developer, bytes.NewReader(z1)), 201, "upload v1.0.0")
	z2 := modZip(t, azure, "v1.1.0-rc.1", files)
	e.Expect(e.Do("PUT", base("proj")+esc+"/@v/v1.1.0-rc.1.zip", pkgtest.Robot, bytes.NewReader(z2)), 201, "upload rc")
	// Without go.mod: synthesized.
	z3 := modZip(t, azure, "v0.9.0", map[string]string{"thing.go": "package thing\n"})
	e.Expect(e.Do("PUT", base("proj")+esc+"/@v/v0.9.0.zip", pkgtest.Developer, bytes.NewReader(z3)), 201, "upload without go.mod")

	e.Expect(e.Do("PUT", base("proj")+esc+"/@v/v1.0.0.zip", pkgtest.Developer, bytes.NewReader(z1)), 409, "duplicate")

	// Blob keys are case-escaped.
	keys, _ := e.Blobs.List(context.Background(), "packages/go/proj/github.com/!azure/go-thing/v1.0.0/")
	if len(keys) != 2 {
		t.Fatalf("keys: %v", keys)
	}

	r := e.Do("GET", base("proj")+esc+"/@v/list", pkgtest.Guest, nil)
	e.Expect(r, 200, "list")
	if r.String() != "v0.9.0\nv1.0.0\nv1.1.0-rc.1\n" {
		t.Fatalf("list: %q", r)
	}
	r = e.Do("GET", base("proj")+esc+"/@latest", pkgtest.Guest, nil)
	var info struct{ Version, Time string }
	if err := json.Unmarshal(r.Body, &info); err != nil || info.Version != "v1.0.0" || info.Time == "" {
		t.Fatalf("latest: %s", r)
	}
	r = e.Do("GET", base("proj")+esc+"/@v/v1.1.0-rc.1.info", pkgtest.Guest, nil)
	e.Expect(r, 200, "info")
	json.Unmarshal(r.Body, &info)
	if info.Version != "v1.1.0-rc.1" {
		t.Fatalf("info: %s", r)
	}
	r = e.Do("GET", base("proj")+esc+"/@v/v1.0.0.mod", pkgtest.Guest, nil)
	if r.String() != gomod {
		t.Fatalf("mod: %q", r)
	}
	r = e.Do("GET", base("proj")+esc+"/@v/v0.9.0.mod", pkgtest.Guest, nil)
	if r.String() != "module "+azure+"\n" {
		t.Fatalf("synth mod: %q", r)
	}
	r = e.Do("GET", base("proj")+esc+"/@v/v1.0.0.zip", pkgtest.Guest, nil)
	e.Expect(r, 200, "zip")
	if !bytes.Equal(r.Body, z1) {
		t.Fatal("zip mismatch")
	}
	a, _ := e.Store.FindArtifact(context.Background(), e.Private.ID, store.FormatGo, azure, "v1.0.0")
	s := sha256.Sum256(z1)
	if a.Digest != "sha256:"+hex.EncodeToString(s[:]) || a.Size != int64(len(z1)+len(gomod)) {
		t.Fatalf("artifact %+v", a)
	}

	// Unescaped uppercase path is invalid / not found; lowercase is a different module.
	e.Expect(e.Do("GET", base("proj")+azure+"/@v/list", pkgtest.Guest, nil), 404, "unescaped")
	e.Expect(e.Do("GET", base("proj")+"github.com/azure/go-thing/@v/list", pkgtest.Guest, nil), 404, "lowercase module")
	e.Expect(e.Do("GET", base("proj")+esc+"/@v/v9.9.9.info", pkgtest.Guest, nil), 404, "unknown version")

	// Delete.
	e.Expect(e.Do("DELETE", base("proj")+esc+"/@v/v1.1.0-rc.1", pkgtest.Developer, nil), 403, "dev delete")
	e.Expect(e.Do("DELETE", base("proj")+esc+"/@v/v1.1.0-rc.1", pkgtest.Maintainer, nil), 204, "delete")
	r = e.Do("GET", base("proj")+esc+"/@v/list", pkgtest.Guest, nil)
	if r.String() != "v0.9.0\nv1.0.0\n" {
		t.Fatalf("list after delete: %q", r)
	}
}

func TestUploadValidation(t *testing.T) {
	e := newEnv(t)
	mod := "example.com/lib"
	good := map[string]string{"go.mod": "module example.com/lib\n", "lib.go": "package lib\n"}
	cases := []struct {
		name, path string
		body       []byte
		code       int
	}{
		{"wrong prefix", mod + "/@v/v1.0.0.zip", modZip(t, "example.com/other", "v1.0.0", good), 400},
		{"wrong version prefix", mod + "/@v/v1.0.0.zip", modZip(t, mod, "v1.0.1", good), 400},
		{"bad semver", mod + "/@v/v1.0.zip", modZip(t, mod, "v1.0", good), 400},
		{"go.mod mismatch", mod + "/@v/v1.0.0.zip", modZip(t, mod, "v1.0.0", map[string]string{"go.mod": "module example.com/x\n"}), 400},
		{"major without /v2", mod + "/@v/v2.0.0.zip", modZip(t, mod, "v2.0.0", good), 400},
		{"incompatible v1", mod + "/@v/v1.0.0+incompatible.zip", modZip(t, mod, "v1.0.0+incompatible", good), 400},
		{"not zip", mod + "/@v/v1.0.0.zip", []byte("nope"), 400},
		{"traversal", mod + "/@v/v1.0.0.zip", modZip(t, mod, "v1.0.0", map[string]string{"../evil.go": "x"}), 400},
		{"mod upload", mod + "/@v/v1.0.0.mod", []byte("module example.com/lib\n"), 405},
		{"uppercase unescaped", "example.com/Lib/@v/v1.0.0.zip", modZip(t, "example.com/Lib", "v1.0.0", nil), 400},
		{"v2 ok", mod + "/v2/@v/v2.1.0.zip", modZip(t, mod+"/v2", "v2.1.0", map[string]string{"go.mod": "module example.com/lib/v2 // comment\n"}), 201},
		{"incompatible ok", mod + "/@v/v3.0.0+incompatible.zip", modZip(t, mod, "v3.0.0+incompatible", map[string]string{"a.go": "package a"}), 201},
	}
	for _, c := range cases {
		e.Expect(e.Do("PUT", base("proj")+c.path, pkgtest.Developer, bytes.NewReader(c.body)), c.code, c.name)
	}
}

func TestPermissionsPolicyQuota(t *testing.T) {
	e := newEnv(t)
	mod := "example.com/lib"
	z := modZip(t, mod, "v1.0.0", map[string]string{"lib.go": "package lib\n"})
	path := base("proj") + mod + "/@v/v1.0.0.zip"
	e.Expect(e.Do("PUT", path, pkgtest.Guest, bytes.NewReader(z)), 403, "guest upload")
	r := e.Do("PUT", path, pkgtest.Anonymous, bytes.NewReader(z))
	e.Expect(r, 401, "anon upload")
	if !strings.HasPrefix(r.Header.Get("WWW-Authenticate"), "Basic") {
		t.Fatal("challenge")
	}
	e.Expect(e.Do("PUT", path, pkgtest.Developer, bytes.NewReader(z)), 201, "dev upload")
	e.Expect(e.Do("GET", base("proj")+mod+"/@v/list", pkgtest.Anonymous, nil), 401, "anon private")
	e.Expect(e.Do("GET", base("proj")+mod+"/@v/list", pkgtest.RobotPull, nil), 200, "robot pull")

	e.Expect(e.Do("PUT", base("pub")+mod+"/@v/v1.0.0.zip", pkgtest.Developer, bytes.NewReader(z)), 201, "public upload")
	e.Expect(e.Do("GET", base("pub")+mod+"/@v/v1.0.0.zip", pkgtest.Anonymous, nil), 200, "anon public zip")

	a, _ := e.Store.FindArtifact(context.Background(), e.Private.ID, store.FormatGo, mod, "v1.0.0")
	e.Policy.Block(a.ID)
	e.Expect(e.Do("GET", path, pkgtest.Guest, nil), 412, "policy zip")
	e.Expect(e.Do("GET", base("proj")+mod+"/@v/v1.0.0.info", pkgtest.Guest, nil), 200, "info not blocked")

	e.SetQuota(e.Private, int64(len(z))+5)
	z2 := modZip(t, mod, "v1.0.1", map[string]string{"lib.go": "package lib\n"})
	e.Expect(e.Do("PUT", base("proj")+mod+"/@v/v1.0.1.zip", pkgtest.Developer, bytes.NewReader(z2)), 413, "quota")
}

func TestEscapingAndSemver(t *testing.T) {
	for _, s := range []string{"github.com/Azure/azure-sdk-for-go", "example.com/ABC", "plain/path"} {
		u, err := UnescapePath(EscapePath(s))
		if err != nil || u != s {
			t.Errorf("roundtrip %q: %q %v", s, u, err)
		}
	}
	for _, bad := range []string{"github.com/Azure/x", "a/!", "a/!1"} {
		if _, err := UnescapePath(bad); err == nil {
			t.Errorf("UnescapePath(%q) should fail", bad)
		}
	}
	ordered := []string{"v0.0.0-20200101000000-abcdefabcdef", "v1.0.0-alpha", "v1.0.0-alpha.1", "v1.0.0-beta", "v1.0.0-beta.2", "v1.0.0-beta.11", "v1.0.0-rc.1", "v1.0.0", "v1.2.0", "v1.10.0"}
	for i := 0; i+1 < len(ordered); i++ {
		if CompareVersions(ordered[i], ordered[i+1]) >= 0 {
			t.Errorf("%s should be < %s", ordered[i], ordered[i+1])
		}
	}
	if !IsPseudo("v0.0.0-20200101000000-abcdefabcdef") || IsPseudo("v1.0.0-rc.1") {
		t.Error("IsPseudo")
	}
	if latest([]string{"v1.1.0-rc.1"}) != "v1.1.0-rc.1" || latest([]string{"v1.0.0", "v1.1.0-rc.1"}) != "v1.0.0" {
		t.Error("latest")
	}
}

// TestGoCommand runs the real `go` tool against the proxy and checks that it
// downloads the module and computes the same go.sum hashes. A public project
// is used: the go command refuses to send credentials to plain-http proxies.
func TestGoCommand(t *testing.T) {
	if testing.Short() {
		t.Skip("short")
	}
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go not in PATH")
	}
	e := newEnv(t)
	files := map[string]string{"go.mod": "module " + azure + "\n\ngo 1.21\n", "thing.go": "package thing\n\nconst V = 1\n"}
	z := modZip(t, azure, "v1.0.0", files)
	r := e.Do("PUT", base("pub")+EscapePath(azure)+"/@v/v1.0.0.zip", pkgtest.Developer, bytes.NewReader(z))
	e.Expect(r, 201, "upload")
	var upm map[string]string
	json.Unmarshal(r.Body, &upm)

	u, _ := url.Parse(e.Server.URL + "/repository/go/pub")
	tmp := t.TempDir()
	cmd := exec.Command(goBin, "mod", "download", "-json", azure+"@v1.0.0")
	cmd.Dir = tmp
	cmd.Env = append(os.Environ(), "GOPROXY="+u.String(), "GONOSUMDB=*", "GONOSUMCHECK=1", "GOSUMDB=off",
		"GOFLAGS=-modcacherw", "GOMODCACHE="+filepath.Join(tmp, "modcache"), "GOPATH="+filepath.Join(tmp, "gopath"),
		"GOTOOLCHAIN=local", "GO111MODULE=on")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go mod download: %v\n%s", err, out)
	}
	var res struct{ Version, Sum, GoModSum, Error string }
	if err := json.Unmarshal(out, &res); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if res.Version != "v1.0.0" || res.Sum != upm["h1"] || res.GoModSum != upm["gomod_h1"] {
		t.Fatalf("go reports %+v, server computed %v", res, upm)
	}
}
