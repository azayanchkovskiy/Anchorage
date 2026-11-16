package pkgutil_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"anchorage/internal/app"
	"anchorage/internal/packages/pkgutil"
	"anchorage/internal/packages/pkgutil/pkgtest"
	"anchorage/internal/storage"
	"anchorage/internal/store"
)

// gatedBlobs blocks Put of keys containing match until release is closed.
type gatedBlobs struct {
	storage.Driver
	match   string
	once    sync.Once
	entered chan struct{}
	release chan struct{}
}

func (g *gatedBlobs) Put(ctx context.Context, key string, r io.Reader, size int64) error {
	if strings.Contains(key, g.match) {
		g.once.Do(func() { close(g.entered) })
		<-g.release
	}
	return g.Driver.Put(ctx, key, r, size)
}

func spool(t *testing.T, b []byte) *pkgutil.Spool {
	t.Helper()
	sp, err := pkgutil.SpoolBytes(b)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sp.Close)
	return sp
}

// R9-3: a version deleted while a second file is being added must not come
// back with the deleted files' size or the old digest.
func TestR9DeleteVersionRacesAddFile(t *testing.T) {
	ctx := context.Background()
	e := pkgtest.New(t, func(*app.Deps, *http.ServeMux) {})
	g := &gatedBlobs{Driver: e.Deps.Blobs, match: ".whl", entered: make(chan struct{}), release: make(chan struct{})}
	e.Deps.Blobs = g

	sdist, wheel := bytes.Repeat([]byte("s"), 1000), bytes.Repeat([]byte("w"), 10)
	pub := func(file string, b []byte) (*store.Artifact, error) {
		return pkgutil.Publish(ctx, e.Deps, pkgutil.Publication{Project: e.Private, Format: store.FormatPyPI,
			Name: "x", Version: "1.0", Files: []pkgutil.File{{Name: file, Spool: spool(t, b)}}})
	}
	a, err := pub("x-1.0.tar.gz", sdist)
	if err != nil {
		t.Fatal(err)
	}

	addErr := make(chan error, 1)
	go func() { _, err := pub("x-1.0-py3-none-any.whl", wheel); addErr <- err }()
	<-g.entered // the wheel upload is writing its blob
	delErr := make(chan error, 1)
	go func() { delErr <- pkgutil.DeleteVersion(ctx, e.Deps, e.Private, a) }()
	select {
	case err := <-delErr:
		// Without the version lock the delete finishes first; keep going,
		// the store-level check must still keep the result consistent.
		if err != nil {
			t.Fatal(err)
		}
		delErr <- nil
	case <-time.After(200 * time.Millisecond):
	}
	close(g.release)
	if err := <-addErr; err != nil {
		t.Fatalf("add file: %v", err)
	}
	if err := <-delErr; err != nil {
		t.Fatalf("delete: %v", err)
	}

	var fileSum int64
	cur, err := e.Store.FindArtifact(ctx, e.Private.ID, store.FormatPyPI, "x", "1.0")
	switch {
	case errors.Is(err, store.ErrNotFound):
	case err != nil:
		t.Fatal(err)
	default:
		files, err := e.Store.ListArtifactFiles(ctx, cur.ID)
		if err != nil {
			t.Fatal(err)
		}
		digestOK := false
		for _, f := range files {
			fileSum += f.Size
			if cur.Digest == "sha256:"+f.SHA256 {
				digestOK = true
			}
		}
		if cur.Size != fileSum || !digestOK || len(files) == 0 {
			t.Fatalf("resurrected version: size %d, files %d bytes (%d), digest %s", cur.Size, fileSum, len(files), cur.Digest)
		}
		sum := sha256.Sum256(sdist)
		if cur.Digest == "sha256:"+hex.EncodeToString(sum[:]) {
			t.Fatalf("digest of the deleted sdist kept")
		}
	}
	u, err := e.Store.QuotaUsage(ctx, e.Private.ID)
	if err != nil || u != fileSum {
		t.Fatalf("usage %d (err %v), files hold %d", u, err, fileSum)
	}
}
