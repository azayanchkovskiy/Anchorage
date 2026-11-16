package storage

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
)

// testDriver is a conformance suite every Driver implementation must pass.
// The driver must start empty (or be scoped to an empty prefix).
func testDriver(t *testing.T, d Driver) {
	t.Helper()
	ctx := context.Background()

	t.Run("NotFound", func(t *testing.T) {
		if _, err := d.Get(ctx, "missing/key"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("Get missing: want ErrNotFound, got %v", err)
		}
		if _, err := d.Stat(ctx, "missing/key"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("Stat missing: want ErrNotFound, got %v", err)
		}
		if err := d.Delete(ctx, "missing/key"); err != nil {
			t.Fatalf("Delete missing: %v", err)
		}
	})

	t.Run("PutGetStat", func(t *testing.T) {
		data := []byte("hello anchorage")
		key := "docker/blobs/sha256/ab/abcdef"
		if err := d.Put(ctx, key, bytes.NewReader(data), int64(len(data))); err != nil {
			t.Fatalf("Put: %v", err)
		}
		mustRead(t, d, key, data)
		info, err := d.Stat(ctx, key)
		if err != nil {
			t.Fatalf("Stat: %v", err)
		}
		if info.Key != key || info.Size != int64(len(data)) || info.ModTime.IsZero() {
			t.Fatalf("Stat: unexpected info %+v", info)
		}
		// Overwrite replaces content.
		data2 := []byte("v2")
		if err := d.Put(ctx, key, bytes.NewReader(data2), int64(len(data2))); err != nil {
			t.Fatalf("Put overwrite: %v", err)
		}
		mustRead(t, d, key, data2)
	})

	t.Run("PutUnknownSize", func(t *testing.T) {
		data := make([]byte, 3<<20+123)
		if _, err := rand.Read(data); err != nil {
			t.Fatal(err)
		}
		key := "docker/uploads/u1/data"
		// Hide the concrete type so the driver can't discover the length.
		if err := d.Put(ctx, key, io.MultiReader(bytes.NewReader(data)), -1); err != nil {
			t.Fatalf("Put size -1: %v", err)
		}
		mustRead(t, d, key, data)
		info, err := d.Stat(ctx, key)
		if err != nil || info.Size != int64(len(data)) {
			t.Fatalf("Stat: %+v %v", info, err)
		}
	})

	t.Run("List", func(t *testing.T) {
		for _, k := range []string{
			"packages/pypi/p1/foo/1.0/foo-1.0.tar.gz",
			"packages/pypi/p1/foo/1.1/foo-1.1.tar.gz",
			"packages/pypi/p2/bar/2.0/bar-2.0.whl",
		} {
			if err := d.Put(ctx, k, strings.NewReader(k), int64(len(k))); err != nil {
				t.Fatalf("Put %s: %v", k, err)
			}
		}
		got, err := d.List(ctx, "packages/pypi/p1/")
		if err != nil {
			t.Fatalf("List: %v", err)
		}
		slices.Sort(got)
		want := []string{"packages/pypi/p1/foo/1.0/foo-1.0.tar.gz", "packages/pypi/p1/foo/1.1/foo-1.1.tar.gz"}
		if !slices.Equal(got, want) {
			t.Fatalf("List: got %v, want %v", got, want)
		}
		all, err := d.List(ctx, "packages/")
		if err != nil || len(all) != 3 {
			t.Fatalf("List packages/: %v %v", all, err)
		}
		none, err := d.List(ctx, "nothing/here/")
		if err != nil || len(none) != 0 {
			t.Fatalf("List empty: %v %v", none, err)
		}
	})

	t.Run("Delete", func(t *testing.T) {
		key := "packages/go/p/mod/v1.0.0/mod.zip"
		if err := d.Put(ctx, key, strings.NewReader("zip"), 3); err != nil {
			t.Fatal(err)
		}
		if err := d.Delete(ctx, key); err != nil {
			t.Fatalf("Delete: %v", err)
		}
		if _, err := d.Stat(ctx, key); !errors.Is(err, ErrNotFound) {
			t.Fatalf("Stat after delete: %v", err)
		}
		if err := d.Delete(ctx, key); err != nil {
			t.Fatalf("Delete twice: %v", err)
		}
	})

	t.Run("InvalidKeys", func(t *testing.T) {
		for _, k := range []string{"", "/", "../etc/passwd", "a/../../b", "docker/../../x"} {
			if err := d.Put(ctx, k, strings.NewReader("x"), 1); err == nil {
				t.Errorf("Put %q: expected error", k)
			}
			if _, err := d.Get(ctx, k); err == nil || errors.Is(err, ErrNotFound) {
				t.Errorf("Get %q: expected invalid key error, got %v", k, err)
			}
		}
	})
}

func mustRead(t *testing.T, d Driver, key string, want []byte) {
	t.Helper()
	rc, err := d.Get(context.Background(), key)
	if err != nil {
		t.Fatalf("Get %s: %v", key, err)
	}
	defer rc.Close()
	got, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("read %s: %v", key, err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("Get %s: content mismatch (got %d bytes, want %d)", key, len(got), len(want))
	}
}
