package pypi

import (
	"archive/zip"
	"bytes"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"anchorage/internal/packages/pkgutil/pkgtest"
)

// minimalWheel builds a tiny but valid pure-python wheel.
func minimalWheel(t *testing.T, name, version string) []byte {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	di := name + "-" + version + ".dist-info/"
	for fn, content := range map[string]string{
		name + "/__init__.py": "VALUE = 1\n",
		di + "METADATA":       "Metadata-Version: 2.1\nName: " + name + "\nVersion: " + version + "\n",
		di + "WHEEL":          "Wheel-Version: 1.0\nGenerator: anchorage-test\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
		di + "RECORD":         "",
	} {
		w, err := zw.Create(fn)
		if err != nil {
			t.Fatal(err)
		}
		w.Write([]byte(content))
	}
	zw.Close()
	return buf.Bytes()
}

// TestPipClient runs the real pip against the index (private project,
// robot credentials embedded in the index URL).
func TestPipClient(t *testing.T) {
	if testing.Short() {
		t.Skip("short")
	}
	py, err := exec.LookPath("python3")
	if err != nil || exec.Command(py, "-m", "pip", "--version").Run() != nil {
		t.Skip("python3 -m pip not available")
	}
	e := newEnv(t)
	whl := minimalWheel(t, "anchor_demo", "0.3.0")
	e.Expect(doUpload(e, "/repository/pypi/proj/", pkgtest.Developer, upload{name: "Anchor-Demo", version: "0.3.0",
		filename: "anchor_demo-0.3.0-py3-none-any.whl", content: whl, requiresPython: ">=3"}), 200, "upload")

	u, _ := url.Parse(e.Server.URL + "/repository/pypi/proj/simple/")
	u.User = url.UserPassword(pkgtest.Robot, e.Secret(pkgtest.Robot))
	dir := t.TempDir()
	cmd := exec.Command(py, "-I", "-m", "pip", "download", "--no-deps", "--no-cache-dir", "--disable-pip-version-check",
		"--index-url", u.String(), "--trusted-host", u.Hostname(), "-d", dir, "anchor.demo==0.3.0")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "PIP_CONFIG_FILE="+os.DevNull)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("pip download: %v\n%s", err, out)
	}
	got, err := os.ReadFile(filepath.Join(dir, "anchor_demo-0.3.0-py3-none-any.whl"))
	if err != nil || !bytes.Equal(got, whl) {
		t.Fatalf("downloaded wheel mismatch: %v\n%s", err, out)
	}
}
