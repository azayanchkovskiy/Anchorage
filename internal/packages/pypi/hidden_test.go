package pypi

import (
	"bytes"
	"io"
	"testing"

	"anchorage/internal/packages/pkgutil/pkgtest"
)

// Finding 7: private and missing projects are indistinguishable.
func TestHiddenProject(t *testing.T) {
	e := newEnv(t)
	u := upload{name: "pkg", version: "1.0", filename: "pkg-1.0.tar.gz", content: []byte("x")}
	e.Expect(doUpload(e, "/repository/pypi/proj/", pkgtest.Developer, u), 200, "dev upload")
	for _, p := range []string{"/simple/", "/simple/pkg/", "/pypi/pkg/json", "/packages/pkg/1.0/pkg-1.0.tar.gz"} {
		e.ExpectHiddenProject("GET", func(proj string) string { return "/repository/pypi/" + proj + p }, nil)
	}
	e.ExpectHiddenProject("DELETE", func(proj string) string { return "/repository/pypi/" + proj + "/packages/pkg/1.0" }, nil)
	body, ct := twineBody(t, u)
	raw := body.Bytes()
	e.ExpectHiddenProject("POST", func(proj string) string { return "/repository/pypi/" + proj + "/" },
		func() io.Reader { return bytes.NewReader(raw) }, "Content-Type", ct)
	// Members still get 403 for an action they lack.
	e.Expect(doUpload(e, "/repository/pypi/proj/", pkgtest.Guest, u), 403, "guest upload")
	e.Expect(e.Do("DELETE", "/repository/pypi/proj/packages/pkg/1.0", pkgtest.RobotPull, nil), 403, "pull robot delete")
}

// Finding 8: names/versions that would form an invalid blob key are 400, not 500.
func TestDotDotVersion(t *testing.T) {
	e := newEnv(t)
	for _, v := range []string{"1.0post..dev", "1.0.post..dev", "1.0a1..dev"} {
		u := upload{name: "pkg", version: v, filename: "pkg-1.0.tar.gz", content: []byte("x")}
		e.Expect(doUpload(e, "/repository/pypi/proj/", pkgtest.Developer, u), 400, "version "+v)
	}
	for _, v := range []string{"1.0post..dev", "1.0\t", "\n1.0"} {
		if ValidVersion(v) {
			t.Errorf("ValidVersion(%q): want false", v)
		}
	}
	u := upload{name: "pkg", version: "1.0", filename: "pkg-1.0..tar.gz", content: []byte("x")}
	e.Expect(doUpload(e, "/repository/pypi/proj/", pkgtest.Developer, u), 400, "filename with ..")
}
