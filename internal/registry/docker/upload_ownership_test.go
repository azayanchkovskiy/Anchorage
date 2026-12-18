package docker

import (
	"anchorage/internal/secrets"
	"anchorage/internal/storage"
	"anchorage/internal/store"
	"context"
	"crypto/sha256"
	"encoding"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestCopyProof(t *testing.T) {
	e := newEnv(t)
	e.d.Secrets, _ = secrets.New("test-only-key")
	m := New(e.d)
	ctx := t.Context()
	u := &store.DockerUpload{UUID: newUUID(), ProjectID: e.proj.ID, Repository: "repo", CreatedBy: "dev"}
	if err := e.d.Store.CreateDockerUpload(ctx, u); err != nil {
		t.Fatal(err)
	}
	var first = *u
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for _, x := range []string{"abc", "xyz"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			v := first
			v.Chunks = 1
			v.Size = 3
			h := sha256.New()
			h.Write([]byte(x))
			v.HashState, _ = h.(encoding.BinaryMarshaler).MarshalBinary()
			var err error
			v.CopyProof, err = m.sealReceipts(&v, []storage.ChunkReceipt{{Backend: "backend", Version: x, ETag: "tag", Size: 3}})
			if err == nil {
				err = e.d.Store.AppendUploadChunk(ctx, &v, 0)
			}
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	wins, conflicts := 0, 0
	for err := range errs {
		if err == nil {
			wins++
		} else if errors.Is(err, store.ErrConflict) {
			conflicts++
		} else {
			t.Fatal(err)
		}
	}
	if wins != 1 || conflicts != 1 {
		t.Fatal(wins, conflicts)
	}
	got, err := e.d.Store.GetDockerUpload(ctx, u.UUID)
	if err != nil {
		t.Fatal(err)
	}
	deps := *e.d
	deps.Secrets, _ = secrets.New("test-only-key")
	next := New(&deps)
	parts, err := next.uploadReceipts(got)
	if err != nil || len(parts) != 1 {
		t.Fatal(err)
	}
	h, err := restoreHash(got.HashState)
	if err != nil || fmt.Sprintf("%x", h.Sum(nil)) != fmt.Sprintf("%x", sha256.Sum256([]byte(parts[0].Version))) {
		t.Fatal("state")
	}
	for _, edit := range []func(*store.DockerUpload){
		func(v *store.DockerUpload) { v.Size++ }, func(v *store.DockerUpload) { v.UUID = newUUID() }, func(v *store.DockerUpload) { v.Repository += "x" }, func(v *store.DockerUpload) { v.HashState = []byte("bad") }, func(v *store.DockerUpload) { v.Chunks++ }, func(v *store.DockerUpload) { v.CopyProof += "broken" },
	} {
		v := *got
		edit(&v)
		if _, err = next.uploadReceipts(&v); err == nil {
			t.Fatal("tamper")
		}
	}
	if err = next.appendChunk(ctx, e.proj, got, strings.NewReader("q"), 1, 0); err != nil {
		t.Fatal(err)
	}
	if got.CopyProof != "" {
		t.Fatal("no version")
	}
}
func TestLegacy815(t *testing.T) {
	e := newEnv(t)
	m := New(e.d)
	ctx := context.Background()
	u := &store.DockerUpload{UUID: newUUID(), ProjectID: e.proj.ID, Repository: "repo", CreatedBy: "dev"}
	if err := e.d.Store.CreateDockerUpload(ctx, u); err != nil {
		t.Fatal(err)
	}
	for _, x := range []string{"one", "two"} {
		if err := m.appendChunk(ctx, e.proj, u, strings.NewReader(x), 3, 0); err != nil {
			t.Fatal(err)
		}
	}
	dg := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte("onetwo")))
	if err := m.commitBlob(ctx, u, dg); err != nil {
		t.Fatal(err)
	}
}

func TestLease815(t *testing.T) {
	e := newEnv(t)
	s := e.d.Store
	ctx := t.Context()
	u := &store.DockerUpload{UUID: newUUID(), ProjectID: e.proj.ID, Repository: "repo", CreatedBy: "dev"}
	if err := s.CreateDockerUpload(ctx, u); err != nil {
		t.Fatal(err)
	}
	stale := *u
	if err := s.ClaimUpload(ctx, u, newUUID()); err != nil {
		t.Fatal(err)
	}
	if err := s.ClaimUpload(ctx, &stale, newUUID()); !errors.Is(err, store.ErrConflict) {
		t.Fatal(err)
	}
	if err := New(e.d).appendChunk(ctx, e.proj, u, strings.NewReader("abc"), 3, 0); err != nil {
		t.Fatal(err)
	}
	if err := s.ReleaseUpload(ctx, u); err != nil {
		t.Fatal(err)
	}
	if err := s.ClaimUpload(ctx, &stale, newUUID()); !errors.Is(err, store.ErrConflict) {
		t.Fatal(err)
	}
	fresh, err := s.GetDockerUpload(ctx, u.UUID)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.ClaimUpload(ctx, fresh, newUUID()); err != nil {
		t.Fatal(err)
	}
}

type hold815 struct {
	storage.Driver
	entered, release chan struct{}
}

func (h *hold815) Put(ctx context.Context, key string, src io.Reader, n int64) error {
	select {
	case h.entered <- struct{}{}:
	default:
	}
	select {
	case <-h.release:
	case <-ctx.Done():
		return ctx.Err()
	}
	return h.Driver.Put(ctx, key, src, n)
}
func TestTwoModules815(t *testing.T) {
	e := newEnv(t)
	h := &hold815{e.d.Blobs, make(chan struct{}, 1), make(chan struct{})}
	deps := *e.d
	deps.Blobs = h
	mux := http.NewServeMux()
	New(&deps).Register(mux)
	peer := httptest.NewServer(deps.Auth.Middleware(mux))
	defer peer.Close()
	var once sync.Once
	unblock := func() { once.Do(func() { close(h.release) }) }
	defer unblock()
	start := e.do("POST", "/v2/proj/demo/blobs/uploads/", "dev", nil, nil)
	expect(t, start, 202)
	loc := start.Header.Get("Location")
	hdr := map[string]string{"Content-Range": "0-2"}
	done := make(chan *resp, 1)
	go func() { done <- e.do("PATCH", peer.URL+loc, "dev", []byte("abc"), hdr) }()
	select {
	case <-h.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("no patch")
	}
	expect(t, e.do("PATCH", loc, "dev", []byte("xyz"), hdr), 409)
	expect(t, e.do("PUT", loc+"?digest="+sha256Digest([]byte("abc")), "dev", nil, nil), 409)
	expect(t, e.do("DELETE", loc, "dev", nil, nil), 409)
	unblock()
	expect(t, <-done, 202)
	expect(t, e.do("PATCH", loc, "dev", []byte("abc"), hdr), 416)
	expect(t, e.do("PUT", loc+"?digest="+sha256Digest([]byte("abc")), "dev", nil, nil), 201)
}

func TestStaleUploadCannotPublish(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	s := e.d.Store
	u := &store.DockerUpload{UUID: newUUID(), ProjectID: e.proj.ID, Repository: "repo", CreatedBy: "dev"}
	if err := s.CreateDockerUpload(ctx, u); err != nil {
		t.Fatal(err)
	}
	if err := s.ClaimUpload(ctx, u, newUUID()); err != nil {
		t.Fatal(err)
	}
	stale := *u
	if err := s.ReleaseUpload(ctx, u); err != nil {
		t.Fatal(err)
	}
	if err := s.ClaimUpload(ctx, u, newUUID()); err != nil {
		t.Fatal(err)
	}
	dg := sha256Digest(nil)
	if err := s.FinishOwnedUpload(ctx, &stale, dg); !errors.Is(err, store.ErrConflict) {
		t.Fatal(err)
	}
	if _, err := s.DockerBlobLink(ctx, u.ProjectID, u.Repository, dg); !errors.Is(err, store.ErrNotFound) {
		t.Fatal(err)
	}
	if err := s.FinishOwnedUpload(ctx, u, dg); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetDockerUpload(ctx, u.UUID); !errors.Is(err, store.ErrNotFound) {
		t.Fatal(err)
	}
	if _, err := s.DockerBlobLink(ctx, u.ProjectID, u.Repository, dg); err != nil {
		t.Fatal(err)
	}
}
