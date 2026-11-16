package npm

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"anchorage/internal/packages/pkgutil/pkgtest"
)

// TestNpmCLI drives the real npm client against the registry: publish
// (scoped package with a shrinkwrap), install by integrity, view,
// dist-tag, deprecate and unpublish. Skipped when npm is not installed or
// with -short.
func TestNpmCLI(t *testing.T) {
	npmBin, err := exec.LookPath("npm")
	if err != nil || testing.Short() {
		t.Skip("npm CLI not available (or -short)")
	}
	e := newEnv(t)
	dir := t.TempDir()
	registry := e.Server.URL + "/repository/npm/proj/"
	nerf := strings.TrimPrefix(registry, "http:")
	token := base64.StdEncoding.EncodeToString([]byte(pkgtest.Maintainer + ":" + e.Secret(pkgtest.Maintainer)))
	npmrc := filepath.Join(dir, ".npmrc")
	write := func(path, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(npmrc, "registry="+registry+"\n"+nerf+":_authToken="+token+"\naudit=false\nfund=false\nupdate-notifier=false\n")
	run := func(cwd string, args ...string) string {
		t.Helper()
		cmd := exec.Command(npmBin, append(args, "--userconfig", npmrc)...)
		cmd.Dir = cwd
		cmd.Env = append(os.Environ(), "npm_config_cache="+filepath.Join(dir, "cache"), "HOME="+dir, "NO_UPDATE_NOTIFIER=1")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("npm %s: %v\n%s", strings.Join(args, " "), err, out)
		}
		return string(out)
	}
	lib := filepath.Join(dir, "lib")
	write(filepath.Join(lib, "package.json"), `{"name":"@acme/hello","version":"1.0.0","main":"index.js","license":"MIT","peerDependencies":{"vue":"^3.0.0"}}`)
	write(filepath.Join(lib, "index.js"), "module.exports = 'hello';\n")
	write(filepath.Join(lib, "npm-shrinkwrap.json"), `{"name":"@acme/hello","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"@acme/hello","version":"1.0.0"}}}`)
	run(lib, "publish")
	if out := strings.TrimSpace(run(dir, "view", "@acme/hello", "version")); out != "1.0.0" {
		t.Fatalf("npm view: %q", out)
	}
	if out := strings.TrimSpace(run(dir, "whoami")); out != pkgtest.Maintainer {
		t.Fatalf("npm whoami: %q", out)
	}

	app := filepath.Join(dir, "app")
	write(filepath.Join(app, "package.json"), `{"name":"app","version":"1.0.0","private":true,"dependencies":{"@acme/hello":"1.0.0"}}`)
	run(app, "install", "--legacy-peer-deps")
	b, err := os.ReadFile(filepath.Join(app, "node_modules", "@acme", "hello", "index.js"))
	if err != nil || !strings.Contains(string(b), "hello") {
		t.Fatalf("installed package: %v %s", err, b)
	}
	var lock struct {
		Packages map[string]struct {
			Resolved  string `json:"resolved"`
			Integrity string `json:"integrity"`
		} `json:"packages"`
	}
	lb, _ := os.ReadFile(filepath.Join(app, "package-lock.json"))
	_ = json.Unmarshal(lb, &lock)
	got := lock.Packages["node_modules/@acme/hello"]
	if !strings.HasPrefix(got.Resolved, registry+"@acme/hello/-/hello-1.0.0.tgz") || !strings.HasPrefix(got.Integrity, "sha512-") {
		t.Fatalf("lock entry: %+v", got)
	}

	// Second version, dist-tags, deprecate, unpublish of one version.
	write(filepath.Join(lib, "package.json"), `{"name":"@acme/hello","version":"1.1.0","main":"index.js","license":"MIT"}`)
	os.Remove(filepath.Join(lib, "npm-shrinkwrap.json"))
	run(lib, "publish", "--tag", "next")
	run(dir, "dist-tag", "add", "@acme/hello@1.0.0", "stable")
	if out := run(dir, "dist-tag", "ls", "@acme/hello"); !strings.Contains(out, "next: 1.1.0") || !strings.Contains(out, "stable: 1.0.0") || !strings.Contains(out, "latest: 1.0.0") {
		t.Fatalf("dist-tag ls: %s", out)
	}
	run(dir, "deprecate", "@acme/hello@1.0.0", "use 1.1.0")
	if out := strings.TrimSpace(run(dir, "view", "@acme/hello@1.0.0", "deprecated")); out != "use 1.1.0" {
		t.Fatalf("deprecated: %q", out)
	}
	run(dir, "unpublish", "@acme/hello@1.1.0")
	if out := strings.TrimSpace(run(dir, "view", "@acme/hello", "versions", "--json")); !strings.Contains(out, "1.0.0") || strings.Contains(out, "1.1.0") {
		t.Fatalf("versions after unpublish: %s", out)
	}
	run(dir, "unpublish", "@acme/hello", "--force")
	e.Expect(e.Do("GET", "/repository/npm/proj/@acme%2fhello", pkgtest.Maintainer, nil), 404, "unpublished package")
}
