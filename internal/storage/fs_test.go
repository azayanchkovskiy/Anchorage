package storage

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFSConformance(t *testing.T) {
	d, err := NewFS(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	testDriver(t, d)
}

func TestFSPathTraversal(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "root")
	d, err := NewFS(root)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for _, k := range []string{"../escape", "a/../../escape", "..", "./../escape"} {
		if err := d.Put(ctx, k, strings.NewReader("x"), 1); err == nil {
			t.Errorf("Put %q: expected error", k)
		}
	}
	if _, err := os.Stat(filepath.Join(base, "escape")); !os.IsNotExist(err) {
		t.Fatalf("file escaped root: %v", err)
	}
	// Absolute-looking keys stay inside the root.
	if err := d.Put(ctx, "/abs/key", strings.NewReader("x"), 1); err != nil {
		t.Fatalf("Put /abs/key: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "abs", "key")); err != nil {
		t.Fatalf("expected file inside root: %v", err)
	}
}

func TestFSListSkipsTempFiles(t *testing.T) {
	root := t.TempDir()
	d, err := NewFS(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "x", ".upload-123"), []byte("partial"), 0o644); err != nil {
		t.Fatal(err)
	}
	keys, err := d.List(context.Background(), "")
	if err != nil || len(keys) != 0 {
		t.Fatalf("List: %v %v", keys, err)
	}
}
