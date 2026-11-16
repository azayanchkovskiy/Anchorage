package goproxy

import (
	"archive/zip"
	"bytes"
	"testing"

	"anchorage/internal/packages/pkgutil"
	"anchorage/internal/packages/pkgutil/pkgtest"
)

// R15: a deflate bomb named go.mod is refused from its declared size,
// before it is decompressed into memory.
func TestR15GoModBombRejected(t *testing.T) {
	e := newEnv(t)
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create("example.com/m@v1.0.0/go.mod")
	if err != nil {
		t.Fatal(err)
	}
	w.Write([]byte("module example.com/m\n"))
	chunk := bytes.Repeat([]byte(" "), 1<<20)
	for i := 0; i < int(maxGoMod>>20)+2; i++ { // just over the go.mod limit
		w.Write(chunk)
	}
	zw.Close()
	if buf.Len() > 1<<20 {
		t.Fatalf("bomb is %d bytes", buf.Len())
	}
	r := e.Do("PUT", base("proj")+"example.com/m/@v/v1.0.0.zip", pkgtest.Developer, bytes.NewReader(buf.Bytes()))
	e.Expect(r, 400, "go.mod bomb")
	if !bytes.Contains(r.Body, []byte("go.mod too large")) {
		t.Fatalf("body: %s", r.Body)
	}
}

// R15: a zip with a huge central directory (many empty entries) is refused
// before archive/zip allocates its entries.
func TestR15GoZipTooManyEntries(t *testing.T) {
	old := pkgutil.MaxZipDirectoryBytes
	pkgutil.MaxZipDirectoryBytes = 64 << 10
	t.Cleanup(func() { pkgutil.MaxZipDirectoryBytes = old })
	e := newEnv(t)
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for i := 0; i < 2000; i++ {
		zw.CreateHeader(&zip.FileHeader{Name: "example.com/m@v1.0.0/d" + itoa(i) + "/", Method: zip.Store})
	}
	zw.Close()
	e.Expect(e.Do("PUT", base("proj")+"example.com/m/@v/v1.0.0.zip", pkgtest.Developer, bytes.NewReader(buf.Bytes())), 413, "many entries")
}

func itoa(i int) string {
	b := []byte{}
	for {
		b = append([]byte{byte('0' + i%10)}, b...)
		if i /= 10; i == 0 {
			return string(b)
		}
	}
}

// The declared size alone decides (the entry is not opened): an entry
// claiming 1 GiB is refused as too large, not read.
func TestR15GoModDeclaredSizeChecked(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	body := []byte("module example.com/m\n")
	w, err := zw.CreateRaw(&zip.FileHeader{Name: "example.com/m@v1.0.0/go.mod", Method: zip.Store,
		CRC32: 0, CompressedSize64: uint64(len(body)), UncompressedSize64: 1 << 30})
	if err != nil {
		t.Fatal(err)
	}
	w.Write(body)
	zw.Close()
	zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := inspectZip(zr, "example.com/m", "v1.0.0"); err == nil || err.Error() != "go.mod too large" {
		t.Fatalf("inspectZip: %v", err)
	}
}
