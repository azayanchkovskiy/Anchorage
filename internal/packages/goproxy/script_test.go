package goproxy

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"anchorage/internal/packages/pkgutil/pkgtest"
)

// TestPublishScript exercises scripts/go-publish.sh end to end.
func TestPublishScript(t *testing.T) {
	if testing.Short() {
		t.Skip("short")
	}
	for _, bin := range []string{"bash", "zip", "curl"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Skip(bin + " not available")
		}
	}
	script, _ := filepath.Abs("../../../scripts/go-publish.sh")
	e := newEnv(t)
	dir := t.TempDir()
	write := func(rel, content string) {
		p := filepath.Join(dir, rel)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("go.mod", "module github.com/Acme/Tool\n\ngo 1.22\n")
	write("tool.go", "package tool\n")
	write("internal/x/x.go", "package x\n")
	write("sub/go.mod", "module github.com/Acme/Tool/sub\n") // nested module: excluded
	write("sub/sub.go", "package sub\n")
	write(".git/HEAD", "ref: x\n")

	cmd := exec.Command("bash", script, e.Server.URL+"/repository/go/proj", "v1.4.0", dir)
	cmd.Env = append(os.Environ(), "ANCHORAGE_USER="+pkgtest.Robot, "ANCHORAGE_TOKEN="+e.Secret(pkgtest.Robot))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("script: %v\n%s", err, out)
	}
	r := e.Do("GET", "/repository/go/proj/github.com/!acme/!tool/@v/list", pkgtest.Guest, nil)
	e.Expect(r, 200, "list")
	if r.String() != "v1.4.0\n" {
		t.Fatalf("list %q", r)
	}
	r = e.Do("GET", "/repository/go/proj/github.com/!acme/!tool/@v/v1.4.0.mod", pkgtest.Guest, nil)
	if !strings.HasPrefix(r.String(), "module github.com/Acme/Tool\n") {
		t.Fatalf("mod %q", r)
	}
	r = e.Do("GET", "/repository/go/proj/github.com/!acme/!tool/@v/v1.4.0.zip", pkgtest.Guest, nil)
	body := r.String()
	if !strings.Contains(body, "github.com/Acme/Tool@v1.4.0/internal/x/x.go") || strings.Contains(body, "sub/sub.go") || strings.Contains(body, ".git/") {
		t.Fatal("unexpected zip contents")
	}
}
