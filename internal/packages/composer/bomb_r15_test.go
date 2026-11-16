package composer

import (
	"archive/zip"
	"bytes"
	"fmt"
	"testing"

	"anchorage/internal/packages/pkgutil"
	"anchorage/internal/packages/pkgutil/pkgtest"
)

// R15: an upload whose central directory holds a huge number of entries is
// refused (413) before archive/zip builds them in memory.
func TestR15ComposerZipTooManyEntries(t *testing.T) {
	old := pkgutil.MaxZipDirectoryBytes
	pkgutil.MaxZipDirectoryBytes = 64 << 10
	t.Cleanup(func() { pkgutil.MaxZipDirectoryBytes = old })
	e := newEnv(t)
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, _ := zw.Create("composer.json")
	w.Write([]byte(`{"name":"acme/bomb","version":"1.0.0"}`))
	for i := 0; i < 3000; i++ {
		zw.CreateHeader(&zip.FileHeader{Name: fmt.Sprintf("d%d/", i), Method: zip.Store})
	}
	zw.Close()
	e.Expect(e.Do("PUT", "/repository/composer/proj/packages/acme/bomb/1.0.0", pkgtest.Developer, bytes.NewReader(buf.Bytes())), 413, "many entries")
	// a normal archive still works
	e.Expect(e.Do("PUT", "/repository/composer/proj/packages/acme/ok/1.0.0", pkgtest.Developer,
		bytes.NewReader(makeZip(t, "", `{"name":"acme/ok","version":"1.0.0"}`, nil))), 201, "normal")
}
