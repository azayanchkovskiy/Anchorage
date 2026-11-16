//go:build unix

package store

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// R13: the database directory (when created by Open) is 0700 and the
// database files are 0600 regardless of the umask.
func TestOpenFilePermissions(t *testing.T) {
	old := syscall.Umask(0)
	defer syscall.Umask(old)
	dir := filepath.Join(t.TempDir(), "newdir")
	path := filepath.Join(dir, "anchorage.db")
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.DB.Exec(`CREATE TABLE perm_probe(x INTEGER)`); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("db dir mode: %v %v", fi.Mode(), err)
	}
	for _, p := range []string{path, path + "-wal", path + "-shm"} {
		fi, err := os.Stat(p)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("%s mode %v (%v)", filepath.Base(p), fi.Mode(), err)
		}
	}
	// An existing world-readable database is tightened on open.
	st.Close()
	os.Chmod(path, 0o644)
	st2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	st2.Close()
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Fatalf("existing db not tightened: %v", fi.Mode())
	}
}
