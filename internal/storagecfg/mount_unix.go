//go:build unix

package storagecfg

import (
	"os"
	"path/filepath"
	"syscall"
)

// isMountPoint reports whether path is a mount point: its device differs
// from its parent's (or it is the root).
func isMountPoint(path string) (bool, error) {
	var st, pst syscall.Stat_t
	if err := syscall.Stat(path, &st); err != nil {
		return false, err
	}
	parent := filepath.Dir(path)
	if parent == path {
		return true, nil
	}
	if err := syscall.Stat(parent, &pst); err != nil {
		return false, &os.PathError{Op: "stat", Path: parent, Err: err}
	}
	return uint64(st.Dev) != uint64(pst.Dev) || st.Ino == pst.Ino, nil //nolint:unconvert // Dev differs in type per OS
}
