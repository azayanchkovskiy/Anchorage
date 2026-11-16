package goproxy

import (
	"bytes"
	"io"
	"testing"

	"anchorage/internal/packages/pkgutil/pkgtest"
)

// Finding 7: private and missing projects are indistinguishable.
func TestHiddenProject(t *testing.T) {
	e := newEnv(t)
	mod := "example.com/lib"
	z := modZip(t, mod, "v1.0.0", map[string]string{"lib.go": "package lib\n"})
	e.Expect(e.Do("PUT", base("proj")+mod+"/@v/v1.0.0.zip", pkgtest.Developer, bytes.NewReader(z)), 201, "dev upload")
	for _, p := range []string{"/@v/list", "/@v/v1.0.0.info", "/@v/v1.0.0.mod", "/@v/v1.0.0.zip", "/@latest"} {
		e.ExpectHiddenProject("GET", func(proj string) string { return base(proj) + mod + p }, nil)
	}
	e.ExpectHiddenProject("DELETE", func(proj string) string { return base(proj) + mod + "/@v/v1.0.0" }, nil)
	z2 := modZip(t, mod, "v1.0.1", map[string]string{"lib.go": "package lib\n"})
	e.ExpectHiddenProject("PUT", func(proj string) string { return base(proj) + mod + "/@v/v1.0.1.zip" },
		func() io.Reader { return bytes.NewReader(z2) })
	e.Expect(e.Do("PUT", base("proj")+mod+"/@v/v1.0.1.zip", pkgtest.Guest, bytes.NewReader(z2)), 403, "guest upload")
}

// Finding 8: module paths with ".." elements are 400, not 500.
func TestDotDotModulePath(t *testing.T) {
	e := newEnv(t)
	for _, mod := range []string{"example.com/a..b", "example..com/x", "example.com/a...b/c"} {
		z := modZip(t, mod, "v1.0.0", map[string]string{"a.go": "package a\n"})
		e.Expect(e.Do("PUT", base("proj")+mod+"/@v/v1.0.0.zip", pkgtest.Developer, bytes.NewReader(z)), 400, "PUT "+mod)
		// Reads of invalid paths keep the GOPROXY "not found" semantics.
		e.Expect(e.Do("GET", base("proj")+mod+"/@v/list", pkgtest.Developer, nil), 404, "GET "+mod)
		if CheckModulePath(mod) == nil {
			t.Errorf("CheckModulePath(%q): want error", mod)
		}
	}
}
