package pkgutil

import (
	"archive/zip"
	"bytes"
	"errors"
	"fmt"
	"testing"
)

func zipWith(n int, comment string) []byte {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for i := 0; i < n; i++ {
		zw.CreateHeader(&zip.FileHeader{Name: fmt.Sprintf("f%d", i), Method: zip.Store})
	}
	zw.SetComment(comment)
	zw.Close()
	return buf.Bytes()
}

func TestOpenZipLimits(t *testing.T) {
	b := zipWith(10, "a comment with PK\x05\x06 inside? no")
	zr, err := OpenZip(bytes.NewReader(b), int64(len(b)))
	if err != nil || len(zr.File) != 10 {
		t.Fatalf("small zip: %v", err)
	}
	if _, err := OpenZip(bytes.NewReader([]byte("not a zip at all, definitely")), 28); err == nil {
		t.Fatal("garbage accepted")
	}
	oldDir, oldN := MaxZipDirectoryBytes, MaxZipEntries
	t.Cleanup(func() { MaxZipDirectoryBytes, MaxZipEntries = oldDir, oldN })

	MaxZipDirectoryBytes = 4 << 10
	b = zipWith(200, "")
	if _, err := OpenZip(bytes.NewReader(b), int64(len(b))); !errors.Is(err, ErrZipTooManyEntries) {
		t.Fatalf("directory limit: %v", err)
	}
	MaxZipDirectoryBytes, MaxZipEntries = 1<<20, 100
	if _, err := OpenZip(bytes.NewReader(b), int64(len(b))); !errors.Is(err, ErrZipTooManyEntries) {
		t.Fatalf("entry limit: %v", err)
	}

	// zip64 end records (more than 65535 entries) are followed as well;
	// archive/zip only checks the 16-bit count, so 65536+1 entries would
	// pass a naive count check.
	MaxZipDirectoryBytes, MaxZipEntries = 1<<20, 1<<20
	b = zipWith(70000, "")
	if _, err := OpenZip(bytes.NewReader(b), int64(len(b))); !errors.Is(err, ErrZipTooManyEntries) {
		t.Fatalf("zip64 directory limit: %v", err)
	}
	MaxZipDirectoryBytes = 64 << 20
	if zr, err := OpenZip(bytes.NewReader(b), int64(len(b))); err != nil || len(zr.File) != 70000 {
		t.Fatalf("zip64 within limits: %v", err)
	}
}
