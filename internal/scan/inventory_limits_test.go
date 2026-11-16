package scan

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"anchorage/internal/store"
)

// R11-3: junk SBOM entries are dropped.
func TestNormalizeImagePackageRejectsJunk(t *testing.T) {
	bad := []struct{ eco, name, version string }{
		{"python", strings.Repeat("a", 215), "1.0"},
		{"python", "requests", strings.Repeat("1", 129)},
		{"python", "req‮uests", "1.0"},               // bidi override
		{"python", "requests", "1.0​"},               // zero-width space
		{"python", "requests", "1.0\x1b[31m"},        // control
		{"python", "re quests", "1.0"},               // not PEP 508
		{"python", "<img src=x>", "1"},               // not PEP 508
		{"php", "monolog", "1.0"},                    // no vendor
		{"php", "acme/<b>", "1.0"},                   // not vendor/package
		{"go", "example.com/a b", "v1.0.0"},          // module path chars
		{"go", "example.com/../x", "v1.0.0"},         // dot-dot element
		{"go", "stdlib", "1.22"},                     // not a module
		{"python", "requests", string([]byte{0xff})}, // invalid UTF-8
	}
	for _, c := range bad {
		if p, ok := NormalizeImagePackage(c.eco, c.name, c.version); ok {
			t.Errorf("accepted %q %q %q -> %+v", c.eco, c.name, c.version, p)
		}
	}
	good := []struct{ eco, name, version string }{
		{"python", strings.Repeat("a", 200), strings.Repeat("1", 128)}, // PEP 508 names: <= 200 (pypi.ValidName)
		{"go", "example.com/" + strings.Repeat("a", 202), "v1.0.0"},    // 214 bytes
		{"python", "Django_Rest.Framework", "3.14.0"},
		{"php", "Symfony/Console", "v6.4.1"},
		{"go", "github.com/Acme/Lib", "1.2.3"},
	}
	for _, c := range good {
		if _, ok := NormalizeImagePackage(c.eco, c.name, c.version); !ok {
			t.Errorf("rejected %q %q %q", c.eco, c.name, c.version)
		}
	}
}

// R11-3: at most MaxInventoryPackages packages per image.
func TestParseTrivyReportCapsPackages(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"Results":[{"Type":"pip","Packages":[`)
	for i := 0; i < MaxInventoryPackages+5; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"Name":"pkg%d","Version":"1.0"}`, i)
	}
	b.WriteString(`]}]}`)
	_, inv, err := parseTrivyReport([]byte(b.String()))
	if err != nil {
		t.Fatal(err)
	}
	if len(inv.Packages) != MaxInventoryPackages || !inv.Truncated {
		t.Fatalf("packages %d truncated %v", len(inv.Packages), inv.Truncated)
	}
}

// R11-3: trivy output over MaxOutput is not buffered; the scan is rerun
// without --list-all-pkgs, vulnerabilities are kept and the stored
// inventory is marked truncated.
func TestTrivyOutputLimit(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script")
	}
	e := newEnv(t)
	idx, _ := dockerImage(t, e)
	a := &store.Artifact{ProjectID: e.proj.ID, Format: store.FormatDocker, Name: "proj/app", Version: idx, Digest: idx}
	if err := e.d.Store.UpsertArtifact(e.ctx, a); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	big := `{"Results":[{"Type":"pip","Packages":[` + strings.Repeat(`{"Name":"x","Version":"1"},`, 2000) +
		`{"Name":"requests","Version":"2.0"}],"Vulnerabilities":[{"VulnerabilityID":"CVE-1","PkgName":"x","Severity":"HIGH"}]}]}`
	small := `{"Results":[{"Type":"pip","Vulnerabilities":[{"VulnerabilityID":"CVE-1","PkgName":"x","Severity":"HIGH"}]}]}`
	if err := os.WriteFile(filepath.Join(dir, "big.json"), []byte(big), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "small.json"), []byte(small), 0o644); err != nil {
		t.Fatal(err)
	}
	script := `#!/bin/sh
prev=
for a in "$@"; do
  if [ "$prev" = "--output" ]; then out="$a"; fi
  prev="$a"
done
for a in "$@"; do
  if [ "$a" = "--list-all-pkgs" ]; then cat "` + dir + `/big.json" > "$out"; exit 0; fi
done
cat "` + dir + `/small.json" > "$out"
`
	bin := filepath.Join(dir, "trivy")
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	tr := NewTrivyScanner(bin, e.d.Store, e.d.Blobs)
	tr.MaxOutput = 4096
	vulns, inv, err := tr.ScanInventory(context.Background(), a)
	if err != nil {
		t.Fatal(err)
	}
	if len(vulns) != 1 || !inv.Truncated || len(inv.Packages) != 0 {
		t.Fatalf("vulns %+v inventory %+v", vulns, inv)
	}
	if err := e.d.Store.ReplaceImageInventory(e.ctx, a.ID, inv); err != nil {
		t.Fatal(err)
	}
	var truncated bool
	if err := e.d.Store.DB.QueryRow(`SELECT truncated FROM image_inventories WHERE image_artifact_id=?`, a.ID).Scan(&truncated); err != nil || !truncated {
		t.Fatalf("truncated flag: %v %v", truncated, err)
	}
	// Both runs over the limit: the scan fails instead of parsing a cut document.
	if err := os.WriteFile(filepath.Join(dir, "small.json"), []byte(big), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := tr.ScanInventory(context.Background(), a); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("want size error, got %v", err)
	}
}
