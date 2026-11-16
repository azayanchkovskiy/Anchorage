package pkgutil_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"testing"

	"anchorage/internal/app"
	"anchorage/internal/packages/pkgutil"
	"anchorage/internal/packages/pkgutil/pkgtest"
	"anchorage/internal/store"
)

// R2-1: parallel package uploads reserve their size, so together they
// cannot exceed the project quota.
func TestPublishParallelQuota(t *testing.T) {
	e := pkgtest.New(t, func(*app.Deps, *http.ServeMux) {})
	const quota = 1 << 20
	e.SetQuota(e.Private, quota)
	const n = 20
	var wg sync.WaitGroup
	errs := make([]error, n)
	for i := 0; i < n; i++ {
		sp, err := pkgutil.NewSpool(bytes.NewReader(bytes.Repeat([]byte{byte(i)}, 900<<10)), pkgutil.MaxUpload)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(sp.Close)
		wg.Add(1)
		go func(i int, sp *pkgutil.Spool) {
			defer wg.Done()
			_, errs[i] = pkgutil.Publish(context.Background(), e.Deps, pkgutil.Publication{
				Project: e.Private, Format: store.FormatPyPI, Name: fmt.Sprintf("pkg%d", i), Version: "1.0",
				Files: []pkgutil.File{{Name: fmt.Sprintf("pkg%d-1.0.tar.gz", i), Spool: sp}},
			})
		}(i, sp)
	}
	wg.Wait()
	ok := 0
	for i, err := range errs {
		switch {
		case err == nil:
			ok++
		case errors.Is(err, pkgutil.ErrQuota):
		default:
			t.Fatalf("publish %d: %v", i, err)
		}
	}
	if ok != 1 {
		t.Fatalf("%d of %d uploads of 900 KiB accepted with a 1 MiB quota, want 1", ok, n)
	}
	u, err := e.Store.QuotaUsage(context.Background(), e.Private.ID)
	if err != nil || u > quota {
		t.Fatalf("usage %d (err %v) exceeds quota %d", u, err, quota)
	}
	if r := e.Store.Quota().Reserved(e.Private.ID); r != 0 {
		t.Fatalf("reservations left: %d", r)
	}
}

// A project without an explicit quota gets the default one
// (projects.default_quota_bytes); -1 makes it unlimited.
func TestPublishDefaultQuota(t *testing.T) {
	e := pkgtest.New(t, func(*app.Deps, *http.ServeMux) {})
	store.SetDefaultProjectQuota(1 << 20)
	defer store.SetDefaultProjectQuota(store.DefaultProjectQuotaBytes)
	publish := func(name string) error {
		sp, err := pkgutil.NewSpool(bytes.NewReader(bytes.Repeat([]byte{1}, 2<<20)), pkgutil.MaxUpload)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(sp.Close)
		_, err = pkgutil.Publish(context.Background(), e.Deps, pkgutil.Publication{
			Project: e.Private, Format: store.FormatPyPI, Name: name, Version: "1.0",
			Files: []pkgutil.File{{Name: name + "-1.0.tar.gz", Spool: sp}},
		})
		return err
	}
	e.SetQuota(e.Private, 0)
	if err := publish("big"); !errors.Is(err, pkgutil.ErrQuota) {
		t.Fatalf("2 MiB with a 1 MiB default quota: %v, want ErrQuota", err)
	}
	e.SetQuota(e.Private, -1)
	if err := publish("big"); err != nil {
		t.Fatalf("unlimited project: %v", err)
	}
}
