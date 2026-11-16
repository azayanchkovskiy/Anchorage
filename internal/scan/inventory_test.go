package scan

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"

	"anchorage/internal/store"
)

// writeFakeTrivy installs a fake trivy that requires --list-all-pkgs and
// prints outFile (rewrite it to change the next scan result).
func writeFakeTrivy(t *testing.T, out string) (bin, outFile string) {
	t.Helper()
	dir := t.TempDir()
	outFile = filepath.Join(dir, "out.json")
	if err := os.WriteFile(outFile, []byte(out), 0o644); err != nil {
		t.Fatal(err)
	}
	script := `#!/bin/sh
set -e
listall=0
prev=
for a in "$@"; do
  if [ "$a" = "--list-all-pkgs" ]; then listall=1; fi
  if [ "$prev" = "--output" ]; then out="$a"; fi
  prev="$a"
done
test $listall -eq 1 || { echo "missing --list-all-pkgs" >&2; exit 3; }
cat "` + outFile + `" > "$out"
`
	bin = filepath.Join(dir, "trivy")
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin, outFile
}

// storedInventory reads the stored inventory of an image, sorted.
func storedInventory(st *store.Store, imageID int64) ([]store.ImagePackage, error) {
	rows, err := st.DB.Query(`SELECT ecosystem, name, version FROM image_packages WHERE image_artifact_id=? ORDER BY ecosystem, name, version`, imageID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.ImagePackage
	for rows.Next() {
		var p store.ImagePackage
		if err := rows.Scan(&p.Ecosystem, &p.Name, &p.Version); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

const inventoryReport = `{"Results":[
 {"Target":"img (debian 12)","Class":"os-pkgs","Type":"debian","Packages":[{"Name":"libc6","Version":"2.36"}],
  "Vulnerabilities":[{"VulnerabilityID":"CVE-2024-1","PkgName":"libc6","InstalledVersion":"2.36","Severity":"HIGH"}]},
 {"Target":"app/composer.lock","Class":"lang-pkgs","Type":"composer","Packages":[
   {"Name":"Monolog/Monolog","Version":"3.5.0"},{"Name":"symfony/console","Version":"v6.4.1"}]},
 {"Target":"app/vendor/composer/installed.json","Class":"lang-pkgs","Type":"composer-vendor","Packages":[
   {"Name":"monolog/monolog","Version":"3.5.0"}]},
 {"Target":"usr/local/bin/app","Class":"lang-pkgs","Type":"gobinary","Packages":[
   {"Name":"stdlib","Version":"1.22.1"},{"Name":"github.com/Acme/Lib","Version":"1.2.3"},{"Name":"example.com/app","Version":"(devel)"}]},
 {"Target":"go.mod","Class":"lang-pkgs","Type":"gomod","Packages":[{"Name":"golang.org/x/text","Version":"v0.14.0"}]},
 {"Target":"Python","Class":"lang-pkgs","Type":"python-pkg","Packages":[{"Name":"Django_Rest.Framework","Version":"3.14.0"}]},
 {"Target":"poetry.lock","Class":"lang-pkgs","Type":"poetry","Packages":[{"Name":"requests","Version":"2.31.0"}]},
 {"Target":"package-lock.json","Class":"lang-pkgs","Type":"npm","Packages":[{"Name":"left-pad","Version":"1.0.0"}]}
]}`

func TestTrivyInventory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script")
	}
	e := newEnv(t)
	idx, _ := dockerImage(t, e)
	a := &store.Artifact{ProjectID: e.proj.ID, Format: store.FormatDocker, Name: "proj/app", Version: idx, Digest: idx}
	if err := e.d.Store.UpsertArtifact(e.ctx, a); err != nil {
		t.Fatal(err)
	}
	bin, outFile := writeFakeTrivy(t, inventoryReport)
	tr := NewTrivyScanner(bin, e.d.Store, e.d.Blobs)
	vulns, inv, err := tr.ScanInventory(context.Background(), a)
	if err != nil {
		t.Fatal(err)
	}
	if len(vulns) != 1 {
		t.Fatalf("vulns: %+v", vulns)
	}
	want := []store.ImagePackage{
		{Ecosystem: "php", Name: "monolog/monolog", Version: "3.5.0"},
		{Ecosystem: "php", Name: "symfony/console", Version: "v6.4.1"},
		{Ecosystem: "go", Name: "github.com/Acme/Lib", Version: "v1.2.3"},
		{Ecosystem: "go", Name: "example.com/app", Version: ""},
		{Ecosystem: "go", Name: "golang.org/x/text", Version: "v0.14.0"},
		{Ecosystem: "python", Name: "django-rest-framework", Version: "3.14.0"},
		{Ecosystem: "python", Name: "requests", Version: "2.31.0"},
		{Ecosystem: "node", Name: "left-pad", Version: "1.0.0"},
	}
	if !reflect.DeepEqual(inv.Packages, want) || inv.Truncated {
		t.Fatalf("inventory:\n got %+v\nwant %+v", inv, want)
	}

	// Through the service: stored on success...
	e.svc.Scanners[1] = tr
	e.start()
	e.svc.Enqueue(a.ID)
	if r := e.waitReport(a.ID); r.Status != store.ScanSuccess {
		t.Fatalf("report: %+v", r)
	}
	stored, err := storedInventory(e.d.Store, a.ID)
	if err != nil || len(stored) != len(want) {
		t.Fatalf("stored inventory: %v %+v", err, stored)
	}

	// ...replaced by the next successful scan...
	if err := os.WriteFile(outFile, []byte(`{"Results":[{"Target":"poetry.lock","Type":"poetry","Packages":[{"Name":"Flask","Version":"3.0.0"}]}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.ScanNow(e.ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	stored, _ = storedInventory(e.d.Store, a.ID)
	if !reflect.DeepEqual(stored, []store.ImagePackage{{Ecosystem: "python", Name: "flask", Version: "3.0.0"}}) {
		t.Fatalf("replaced inventory: %+v", stored)
	}

	// ...kept when a scan fails...
	if err := os.WriteFile(outFile, []byte(`not json`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.ScanNow(e.ctx, a.ID); err == nil {
		t.Fatal("expected scan failure")
	}
	if stored, _ = storedInventory(e.d.Store, a.ID); len(stored) != 1 {
		t.Fatalf("inventory lost on failed scan: %+v", stored)
	}

	// ...and deleted with the image.
	if err := e.d.Store.DeleteArtifact(e.ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := e.d.Store.DB.QueryRow(`SELECT COUNT(*) FROM image_packages`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("image_packages after delete: %d %v", n, err)
	}
}
