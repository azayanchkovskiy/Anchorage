package server_test

// Round-9 review regression tests (final check), see docs/REVIEW.md,
// "Раунд 9": transactional pkgutil.Publish (store.PublishArtifact), UI cache
// busting, shell-safe "Как скачать" snippets for every format, legacy unsafe
// Composer proxy versions.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"

	"anchorage/internal/store"
)

func r9Usage(t *testing.T, e *r2env, project string) int64 {
	t.Helper()
	var p struct {
		UsageBytes int64 `json:"usage_bytes"`
	}
	e.expect(e.do("GET", "/api/v1/projects/"+project, r2adm, nil), 200, "project").JSON(t, &p)
	return p.UsageBytes
}

// countBlobs counts stored blobs below the FS root whose key contains sub.
func r9Files(t *testing.T, e *r2env, project string) []*store.ArtifactFile {
	t.Helper()
	p, err := e.st.GetProjectByName(context.Background(), project)
	if err != nil {
		t.Fatal(err)
	}
	arts, err := e.st.ListArtifacts(context.Background(), store.ArtifactFilter{ProjectID: p.ID})
	if err != nil {
		t.Fatal(err)
	}
	var out []*store.ArtifactFile
	for _, a := range arts {
		fs, err := e.st.ListArtifactFiles(context.Background(), a.ID)
		if err != nil {
			t.Fatal(err)
		}
		if len(fs) == 0 {
			t.Fatalf("artifact %s@%s has no files (half-published)", a.Name, a.Version)
		}
		out = append(out, fs...)
	}
	return out
}

// Integrator change: Publish writes the artifact row and its file rows in
// one transaction. A second file of an existing PyPI version extends it
// (size = sum, digest of the first file kept); a duplicate filename is 409
// and keeps the original content; a quota failure writes nothing and
// releases its reservation.
func TestR9PublishExtendsVersionAndFailsCleanly(t *testing.T) {
	e := newR2(t, nil)
	e.expect(e.json("POST", "/api/v1/projects", r2adm, map[string]any{"name": "pk", "kind": "packages", "quota_bytes": 3000}), 201, "pk")
	up := func(file string, content []byte, want int) {
		t.Helper()
		body, ct := pypiUpload("acmepkg", "1.0.0", file, content)
		e.expect(e.do("POST", "/repository/pypi/pk/", r2adm, body, "Content-Type", ct), want, "upload "+file)
	}
	sdist, wheel := randBytes(1000), randBytes(1000)
	up("acmepkg-1.0.0.tar.gz", sdist, 200)
	p, _ := e.st.GetProjectByName(context.Background(), "pk")
	a1, err := e.st.FindArtifact(context.Background(), p.ID, store.FormatPyPI, "acmepkg", "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	up("acmepkg-1.0.0-py3-none-any.whl", wheel, 200)
	up("acmepkg-1.0.0-py3-none-any.whl", randBytes(1000), 409) // duplicate
	up("acmepkg-1.0.0-py2-none-any.whl", randBytes(1500), 413) // over quota

	a2, err := e.st.FindArtifact(context.Background(), p.ID, store.FormatPyPI, "acmepkg", "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if a2.ID != a1.ID || a2.Size != 2000 || a2.Digest != a1.Digest || !a2.CreatedAt.Equal(a1.CreatedAt) {
		t.Fatalf("extended version: id %d->%d size %d digest %s->%s", a1.ID, a2.ID, a2.Size, a1.Digest, a2.Digest)
	}
	if fs := r9Files(t, e, "pk"); len(fs) != 2 {
		t.Fatalf("want 2 files, got %d", len(fs))
	}
	got := e.expect(e.do("GET", "/repository/pypi/pk/packages/acmepkg/1.0.0/acmepkg-1.0.0-py3-none-any.whl", r2adm, nil), 200, "wheel").Body
	if !bytes.Equal(got, wheel) {
		t.Fatal("duplicate upload changed the stored wheel")
	}
	if u := r9Usage(t, e, "pk"); u != 2000 {
		t.Fatalf("usage %d, want 2000", u)
	}
	if r := e.st.Quota().Reserved(p.ID); r != 0 {
		t.Fatalf("reservation leaked: %d", r)
	}
	// The failed 1500-byte upload released its reservation: 1000 more fit.
	up("acmepkg-1.0.0-py2-none-any.whl", randBytes(1000), 200)
	if u := r9Usage(t, e, "pk"); u != 3000 {
		t.Fatalf("usage %d, want 3000", u)
	}
}

// Parallel publications against a quota never overshoot it and leave no
// half-published versions or leaked reservations.
func TestR9ParallelPublishQuota(t *testing.T) {
	e := newR2(t, nil)
	e.expect(e.json("POST", "/api/v1/projects", r2adm, map[string]any{"name": "pq", "kind": "packages", "quota_bytes": 3000}), 201, "pq")
	var wg sync.WaitGroup
	codes := make([]int, 12)
	for i := range codes {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			body, ct := pypiUpload("par", fmt.Sprintf("1.0.%d", i), fmt.Sprintf("par-1.0.%d.tar.gz", i), randBytes(600))
			codes[i] = e.do("POST", "/repository/pypi/pq/", r2adm, body, "Content-Type", ct).Status
		}(i)
	}
	wg.Wait()
	ok := 0
	for _, c := range codes {
		switch c {
		case 200:
			ok++
		case 413:
		default:
			t.Fatalf("unexpected status %d (%v)", c, codes)
		}
	}
	if ok != 5 {
		t.Fatalf("%d uploads accepted, want 5 (%v)", ok, codes)
	}
	if u := r9Usage(t, e, "pq"); u != 3000 {
		t.Fatalf("usage %d, want 3000", u)
	}
	if fs := r9Files(t, e, "pq"); len(fs) != 5 {
		t.Fatalf("files %d, want 5", len(fs))
	}
	p, _ := e.st.GetProjectByName(context.Background(), "pq")
	if r := e.st.Quota().Reserved(p.ID); r != 0 {
		t.Fatalf("reservation leaked: %d", r)
	}
}

// UI cache busting: index no-cache with ?v= refs, versioned assets
// immutable, unversioned / stale v no-cache, ETag revalidation 304.
func TestR9UICacheHeaders(t *testing.T) {
	e := newR2(t, nil)
	idx := e.expect(e.do("GET", "/", "", nil), 200, "index")
	if cc := idx.Header.Get("Cache-Control"); cc != "no-cache" {
		t.Fatalf("index Cache-Control %q", cc)
	}
	refs := regexp.MustCompile(`/ui/static/[A-Za-z0-9._/-]+(\?v=[0-9a-f]+)?`).FindAllStringSubmatch(string(idx.Body), -1)
	if len(refs) < 4 {
		t.Fatalf("static refs: %v", refs)
	}
	var v string
	for _, r := range refs {
		if r[1] == "" {
			t.Fatalf("unversioned static ref %s", r[0])
		}
		v = strings.TrimPrefix(r[1], "?v=")
	}
	css := e.expect(e.do("GET", "/ui/static/app.css?v="+v, "", nil), 200, "css")
	if strings.Count(string(css.Body), "woff2?v="+v) != 4 { // Spectral SC: latin + cyrillic, 500 + 600
		t.Fatal("app.css font urls not versioned")
	}
	for path, want := range map[string]string{
		"/ui/static/app.js?v=" + v:                                "public, max-age=31536000, immutable",
		"/ui/static/fonts/spectral-sc-latin-600.woff2?v=" + v:     "public, max-age=31536000, immutable",
		"/ui/static/app.js":                                       "no-cache",
		"/ui/static/app.js?v=0000000000000000":                    "no-cache",
		"/ui/static/fonts/spectral-sc-latin-600.woff2?v=ffff0000": "no-cache",
	} {
		r := e.expect(e.do("GET", path, "", nil), 200, path)
		if cc := r.Header.Get("Cache-Control"); cc != want {
			t.Fatalf("%s: Cache-Control %q, want %q", path, cc, want)
		}
		if r.Header.Get("ETag") == "" {
			t.Fatalf("%s: no ETag", path)
		}
	}
	et := e.do("GET", "/ui/static/app.js?v="+v, "", nil).Header.Get("ETag")
	e.expect(e.do("GET", "/ui/static/app.js?v="+v, "", nil, "If-None-Match", et), http.StatusNotModified, "asset 304")
	e.expect(e.do("GET", "/", "", nil, "If-None-Match", idx.Header.Get("ETag")), http.StatusNotModified, "index 304")
	e.expect(e.do("GET", "/ui/static/app.js?v="+v, "", nil, "If-None-Match", `"other"`), 200, "stale etag")
	e.expect(e.do("GET", "/ui/static/index.html?v="+v, "", nil), 404, "index.html as asset")
}

// R8-1 (UI side), all formats: every snippet either renders values the
// shell passes through verbatim, or is refused. Snippets are rendered by
// node from app.js and executed by sh with stub binaries that record argv.
func TestR9SnippetsAllFormatsShellSafe(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh not installed")
	}
	dir := t.TempDir()
	marker := filepath.Join(dir, "pwned")
	stubs := filepath.Join(dir, "bin")
	argv := filepath.Join(dir, "argv")
	if err := os.Mkdir(stubs, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, b := range []string{"composer", "pip", "docker", "go"} {
		s := "#!/bin/sh\nprintf '%s' " + b + " >> " + argv + "\nfor a in \"$@\"; do printf '|%s' \"$a\" >> " + argv + "; done\necho >> " + argv + "\n"
		if err := os.WriteFile(filepath.Join(stubs, b), []byte(s), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	inj := "$(touch${IFS}" + marker + ")"
	dg := "sha256:" + strings.Repeat("ab", 32)
	type tc struct {
		A       map[string]any `json:"a"`
		Public  bool           `json:"public"`
		Refused bool           `json:"-"`
	}
	cases := []tc{
		{A: map[string]any{"format": "composer", "project": "shared", "name": "evil/pkg", "version": "dev-x'" + inj + "'"}, Refused: true},
		{A: map[string]any{"format": "composer", "project": "shared", "name": "evil/pkg", "version": "1.0`touch " + marker + "`"}, Refused: true},
		{A: map[string]any{"format": "composer", "project": "shared", "name": "evil/pkg", "version": "1.0\ntouch " + marker}, Refused: true},
		{A: map[string]any{"format": "pypi", "project": "shared", "name": "a;touch " + marker, "version": "1"}, Refused: true},
		{A: map[string]any{"format": "go", "project": "shared", "name": "example.com/x", "version": "v1" + inj}, Refused: true},
		{A: map[string]any{"format": "docker", "project": "svc", "name": "app", "digest": "sha256:" + inj}, Refused: true},
		{A: map[string]any{"format": "pypi", "project": "a b", "name": "x", "version": "1"}, Refused: true},
		{A: map[string]any{"format": "composer", "project": "shared", "name": "acme/lib", "version": "dev-feature/x"}},
		{A: map[string]any{"format": "pypi", "project": "shared", "name": "acmepkg", "version": "1.0.0+local.1"}},
		{A: map[string]any{"format": "go", "project": "shared", "name": "example.com/~user/x", "version": "v1.0.0"}},
		{A: map[string]any{"format": "docker", "project": "svc", "name": "app", "digest": dg, "tags": []string{inj, "v1"}}, Public: true},
	}
	cj, _ := json.Marshal(cases)
	js := `const fs=require('fs');const src=fs.readFileSync(process.argv[2],'utf8');
const grab=(n)=>{const i=src.indexOf('function '+n+'(');let d=0;for(let k=src.indexOf('{',i);k<src.length;k++){if(src[k]=='{')d++;else if(src[k]=='}'&&!--d)return src.slice(i,k+1);}};
const state={me:{name:'bob'},sys:{external_url:'https://registry.example.com'}};const location={origin:'https://registry.example.com',host:'registry.example.com'};
const i18n=fs.readFileSync(require('path').join(require('path').dirname(process.argv[2]),'i18n.js'),'utf8').replace("'use strict';",'');
eval(i18n+grab('externalURL')+grab('registryHost')+grab('installSnippets')+';globalThis.f=installSnippets');
const out=JSON.parse(fs.readFileSync(process.argv[3],'utf8')).map(c=>f(c.a,{public:c.public}));
process.stdout.write(JSON.stringify(out));`
	script, casesFile := filepath.Join(dir, "snip.js"), filepath.Join(dir, "cases.json")
	if err := os.WriteFile(script, []byte(js), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(casesFile, cj, 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(node, script, filepath.Join("..", "ui", "static", "app.js"), casesFile).Output()
	if err != nil {
		t.Fatal(err)
	}
	var res [][]struct {
		Text  *string `json:"text"`
		Error string  `json:"error"`
	}
	if err := json.Unmarshal(out, &res); err != nil {
		t.Fatal(err)
	}
	for i, c := range cases {
		var texts []string
		for _, s := range res[i] {
			if s.Text != nil {
				texts = append(texts, *s.Text)
			}
		}
		if c.Refused != (len(texts) == 0) {
			t.Fatalf("case %d (%v): refused=%v, snippets %q", i, c.A, c.Refused, texts)
		}
		for _, txt := range texts {
			if strings.Contains(txt, "$(") || strings.Contains(txt, "`") {
				t.Fatalf("case %d: snippet carries a substitution: %q", i, txt)
			}
			cmd := exec.Command(sh, "-c", txt)
			cmd.Dir = dir
			cmd.Env = append(os.Environ(), "PATH="+stubs+":/usr/bin:/bin")
			_ = cmd.Run()
		}
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("a snippet executed an embedded command")
	}
	rec, _ := os.ReadFile(argv)
	for _, want := range []string{
		"composer|require|acme/lib:dev-feature/x",
		"pip|install|--index-url|https://bob:ПАРОЛЬ@registry.example.com/repository/pypi/shared/simple/|acmepkg==1.0.0+local.1",
		"go|get|example.com/~user/x@v1.0.0",
		"docker|pull|registry.example.com/svc/app:v1",
		"docker|pull|registry.example.com/svc/app@" + dg,
	} {
		if !strings.Contains(string(rec), want+"\n") {
			t.Fatalf("argv %q not recorded:\n%s", want, rec)
		}
	}
}

// R8-1 (server side), data cached before the fix: a proxied Composer
// version with shell metacharacters stays in the database but is neither
// listed in p2 nor downloadable.
func TestR9LegacyUnsafeProxiedVersionHidden(t *testing.T) {
	e := newR2(t, nil)
	e.expect(e.json("POST", "/api/v1/projects", r2adm, map[string]any{"name": "px", "kind": "packages", "public": true}), 201, "px")
	e.expect(e.do("PUT", "/repository/composer/px/upload?version=1.0.0", r2adm, r6Pkg(t, "acme/other")), 201, "hosted")
	p, _ := e.st.GetProjectByName(context.Background(), "px")
	const evil = "dev-x'$(id)'"
	meta, _ := json.Marshal(map[string]any{"composer": map[string]any{"name": "evil/pkg"}, "version_normalized": evil,
		"dev": true, "proxied": true, "sha1": "00", "upstream": "https://repo.packagist.org/x", "reference": "r"})
	for _, v := range []string{evil, "dev-main"} {
		a := &store.Artifact{ProjectID: p.ID, Format: store.FormatComposer, Name: "evil/pkg", Version: v, Digest: "sha256:00", Size: 1,
			MediaType: "application/zip", Metadata: bytes.ReplaceAll(meta, []byte(`"version_normalized":"dev-x'$(id)'"`), []byte(`"version_normalized":"`+v+`"`)), PushedBy: "proxy:x"}
		key := "packages/composer/px/evil/pkg/" + v + "/pkg.zip"
		if err := e.st.PublishArtifact(context.Background(), a, []*store.ArtifactFile{{Filename: "pkg.zip", BlobKey: key, SHA256: "00", Size: 1}}); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{"/repository/composer/px/p2/evil/pkg~dev.json", "/repository/composer/px/p2/evil/pkg.json"} {
		r := e.do("GET", path, "", nil)
		if strings.Contains(string(r.Body), "$(") {
			t.Fatalf("%s lists the unsafe version: %s", path, r.Body)
		}
	}
	if r := e.do("GET", "/repository/composer/px/p2/evil/pkg~dev.json", "", nil); r.Status == 200 && !strings.Contains(string(r.Body), "dev-main") {
		t.Fatalf("safe cached version missing: %s", r.Body)
	}
	e.expect(e.do("GET", "/repository/composer/px/proxy-dist/evil/pkg/dev-x%27%24%28id%29%27.zip", "", nil), 404, "unsafe proxy-dist")
}
