package composer

import (
	"bytes"
	"io"
	"net/url"
	"testing"
	"time"

	"anchorage/internal/packages/pkgutil/pkgtest"
)

// Finding 7: private and missing projects are indistinguishable.
func TestHiddenProject(t *testing.T) {
	e := newEnv(t)
	z := makeZip(t, "", `{"name":"acme/x"}`, nil)
	e.Expect(e.Do("PUT", "/repository/composer/proj/upload?version=1.0.0", pkgtest.Developer, bytes.NewReader(z)), 201, "dev upload")
	for _, p := range []string{"/packages.json", "/p2/acme/x.json", "/dist/acme/x/1.0.0.zip"} {
		e.ExpectHiddenProject("GET", func(proj string) string { return "/repository/composer/" + proj + p }, nil)
	}
	e.ExpectHiddenProject("DELETE", func(proj string) string { return "/repository/composer/" + proj + "/packages/acme/x/1.0.0" }, nil)
	e.ExpectHiddenProject("PUT", func(proj string) string { return "/repository/composer/" + proj + "/upload?version=2.0.0" },
		func() io.Reader { return bytes.NewReader(z) })
	e.Expect(e.Do("PUT", "/repository/composer/proj/upload?version=2.0.0", pkgtest.Guest, bytes.NewReader(z)), 403, "guest upload")
}

// Finding 8: versions that would form an invalid blob key are 400, not 500.
func TestDotDotVersion(t *testing.T) {
	e := newEnv(t)
	z := makeZip(t, "", `{"name":"acme/x"}`, nil)
	for _, v := range []string{"dev-a..b", "dev-a.", "dev-..", "dev-a/../b"} {
		r := e.Do("PUT", "/repository/composer/proj/upload?version="+url.QueryEscape(v), pkgtest.Developer, bytes.NewReader(z))
		e.Expect(r, 400, "version "+v)
	}
	e.Expect(e.Do("PUT", "/repository/composer/proj/upload?version=dev-a.b", pkgtest.Developer, bytes.NewReader(z)), 201, "dev-a.b ok")
	for _, v := range []string{"dev-a..b", "dev-x.", "1.0..0"} {
		if _, err := NormalizeVersion(v); err == nil {
			t.Errorf("NormalizeVersion(%q): want error", v)
		}
	}
}

// R6-2: a Last-Modified of the current second is not sent.
func TestRenderedLastModified(t *testing.T) {
	now := time.Date(2026, 10, 22, 11, 5, 19, 500e6, time.UTC)
	for _, c := range []struct {
		mod  time.Time
		want time.Time
	}{
		{time.Time{}, time.Time{}},
		{now, time.Time{}},
		{now.Add(-400 * time.Millisecond), time.Time{}},
		{now.Add(time.Hour), time.Time{}},
		{now.Add(-time.Second), now.Add(-time.Second).Truncate(time.Second)},
	} {
		if got := (&rendered{modified: c.mod}).lastModified(now); !got.Equal(c.want) {
			t.Errorf("lastModified(%v) = %v, want %v", c.mod, got, c.want)
		}
	}
}
