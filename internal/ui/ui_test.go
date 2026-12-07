package ui

import (
	"encoding/json"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"

	"anchorage/docs"
	"anchorage/internal/app"
	"anchorage/internal/auth"
	"anchorage/internal/store/storetest"
)

func newServer(t *testing.T) *httptest.Server {
	t.Helper()
	st, err := storetest.Open(t)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	d := &app.Deps{Store: st, Auth: auth.New(st)}
	mux := http.NewServeMux()
	New(d).Register(mux)
	// Routes of other modules must not conflict with the UI patterns.
	noop := func(http.ResponseWriter, *http.Request) {}
	mux.Handle("/v2/", http.HandlerFunc(noop))
	mux.Handle("/repository/", http.HandlerFunc(noop))
	mux.HandleFunc("GET /healthz", noop)
	mux.HandleFunc("GET /api/v1/projects", noop)
	srv := httptest.NewServer(d.Auth.Middleware(mux))
	t.Cleanup(srv.Close)
	return srv
}

func TestServesSPA(t *testing.T) {
	srv := newServer(t)
	cases := []struct{ path, ctype, contains string }{
		{"/", "text/html", "<title>Anchorage"},
		{"/", "text/html", `id="sidebar"`},
		{"/ui/", "text/html", "/ui/static/app.js"},
		{"/ui/projects/x", "text/html", "<title>Anchorage"},
		{"/ui/static/app.js", "javascript", "textContent"},
		{"/ui/static/app.css", "text/css", "--accent"},
		{"/ui/static/app.css", "text/css", "@font-face"},
		{"/ui/static/admin-settings.js", "javascript", "registerAdminPage({ key: 'settings'"},
		{"/ui/static/fonts/spectral-sc-latin-500.woff2", "font/woff2", "wOF2"},
		{"/ui/static/fonts/spectral-sc-latin-600.woff2", "font/woff2", "wOF2"},
		{"/ui/static/fonts/spectral-sc-cyrillic-500.woff2", "font/woff2", "wOF2"},
		{"/ui/static/fonts/spectral-sc-cyrillic-600.woff2", "font/woff2", "wOF2"},
		{"/ui/static/fonts/OFL-SpectralSC.txt", "text/plain", "SIL Open Font License"},
		{"/ui/static/favicon.svg", "image/svg+xml", "<svg"},
		{"/ui/static/favicon-32.png", "image/png", "PNG"},
		{"/ui/static/apple-touch-icon.png", "image/png", "PNG"},
	}
	for _, c := range cases {
		resp, err := http.Get(srv.URL + c.path)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("%s: status %d", c.path, resp.StatusCode)
		}
		if !strings.Contains(resp.Header.Get("Content-Type"), c.ctype) {
			t.Errorf("%s: content-type %q", c.path, resp.Header.Get("Content-Type"))
		}
		if !strings.Contains(string(b), c.contains) {
			t.Errorf("%s: body lacks %q", c.path, c.contains)
		}
	}
	for _, p := range []string{"/ui/static/missing.js", "/ui/static/fonts/", "/ui/static/fonts/missing.woff2"} {
		if resp, _ := http.Get(srv.URL + p); resp.StatusCode != 404 {
			t.Errorf("%s: %d, want 404", p, resp.StatusCode)
		}
	}
	if resp, _ := http.Get(srv.URL + "/ui/static/fonts/spectral-sc-latin-600.woff2"); resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Error("font served without nosniff")
	}
	// The SVG favicon is an image, never a document that could run script.
	if resp, _ := http.Get(srv.URL + "/ui/static/favicon.svg"); !strings.Contains(resp.Header.Get("Content-Security-Policy"), "default-src 'none'") ||
		!strings.Contains(resp.Header.Get("Content-Security-Policy"), "sandbox") {
		t.Errorf("favicon.svg CSP %q", resp.Header.Get("Content-Security-Policy"))
	}
	if resp, _ := http.Post(srv.URL+"/", "text/plain", nil); resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("POST /: %d", resp.StatusCode)
	}
	resp, err := http.Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	csp := resp.Header.Get("Content-Security-Policy")
	if !strings.Contains(csp, "script-src 'self'") || strings.Contains(csp, "unsafe-eval") {
		t.Errorf("index CSP %q", csp)
	}
	for _, d := range []string{"base-uri 'none'", "form-action 'self'", "object-src 'none'", "frame-ancestors 'none'", "font-src 'self'"} {
		if !strings.Contains(csp, d) {
			t.Errorf("index CSP lacks %s: %q", d, csp)
		}
	}
}

func TestDocsEndpoints(t *testing.T) {
	srv := newServer(t)
	if len(docs.Pages) == 0 {
		t.Fatal("docs.Pages is empty")
	}

	// Page list: public (no credentials), JSON, same order as docs.Pages.
	resp, err := http.Get(srv.URL + "/ui/docs")
	if err != nil {
		t.Fatal(err)
	}
	var list []struct{ Slug, Title, File string }
	if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(resp.Header.Get("Content-Type"), "application/json") {
		t.Fatalf("/ui/docs: %d %q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	if len(list) != len(docs.Pages) {
		t.Fatalf("/ui/docs: %d pages, want %d", len(list), len(docs.Pages))
	}
	for i, p := range docs.Pages {
		if list[i].Slug != p.Slug || list[i].Title != p.Title || list[i].Title == "" {
			t.Errorf("page %d: got %+v, want %+v", i, list[i], p)
		}
	}

	// Each page: raw markdown, served as data (nosniff + sandbox CSP).
	for _, p := range docs.Pages {
		resp, err := http.Get(srv.URL + "/ui/docs/" + p.Slug)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Errorf("%s: status %d", p.Slug, resp.StatusCode)
			continue
		}
		if ct := resp.Header.Get("Content-Type"); ct != "text/markdown; charset=utf-8" {
			t.Errorf("%s: content-type %q", p.Slug, ct)
		}
		if resp.Header.Get("X-Content-Type-Options") != "nosniff" || !strings.Contains(resp.Header.Get("Content-Security-Policy"), "sandbox") {
			t.Errorf("%s: missing nosniff/sandbox headers", p.Slug)
		}
		_, want, _ := docs.Lookup(p.Slug)
		if string(b) != string(want) || !strings.Contains(string(b), "#") {
			t.Errorf("%s: body mismatch (%d bytes)", p.Slug, len(b))
		}
	}

	for _, bad := range []string{"/ui/docs/nope", "/ui/docs/REVIEW", "/ui/docs/..%2Fgo.mod", "/ui/docs/API.md"} {
		resp, err := http.Get(srv.URL + bad)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s: status %d, want 404", bad, resp.StatusCode)
		}
	}
	if resp, _ := http.Post(srv.URL+"/ui/docs", "application/json", strings.NewReader("{}")); resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("POST /ui/docs: %d", resp.StatusCode)
	}
}

func TestNoInnerHTML(t *testing.T) {
	scripts, err := fs.Glob(files, "static/*.js")
	if err != nil || len(scripts) < 2 {
		t.Fatalf("embedded scripts: %v %v", scripts, err)
	}
	for _, f := range scripts {
		b, err := files.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, bad := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", "createContextualFragment", "DOMParser", "setHTML", "parseHTMLUnsafe", "srcdoc"} {
			if strings.Contains(string(b), bad) {
				t.Errorf("%s uses %s", f, bad)
			}
		}
	}
	b, err := files.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	// API calls must carry the CSRF marker header.
	if !strings.Contains(string(b), "'X-Requested-With': 'XMLHttpRequest'") {
		t.Error("app.js does not send X-Requested-With")
	}
}

func TestNoExternalResources(t *testing.T) {
	scripts, err := fs.Glob(files, "static/*.js")
	if err != nil || len(scripts) < 2 {
		t.Fatalf("embedded scripts: %v %v", scripts, err)
	}
	for _, f := range append([]string{"static/index.html", "static/app.css"}, scripts...) {
		b, err := files.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, bad := range []string{"<script src=\"http", "@import", "url(http", "url(\"http", "url('http", "url(//", "url(\"//", "src=\"//", "href=\"//", "href=\"http", "fonts.googleapis", "fonts.gstatic"} {
			if strings.Contains(string(b), bad) {
				t.Errorf("%s references an external resource (%s)", f, bad)
			}
		}
	}
}

// R5-11: the markdown link sanitizer only lets same-origin absolute paths
// through. The function is extracted from app.js and run in node (skipped
// when node is not installed).
func TestMarkdownSameOriginPath(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	b, err := files.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	fn := regexp.MustCompile(`(?s)\nfunction sameOriginPath\(url\) \{.*?\n\}\n`).Find(b)
	if fn == nil {
		t.Fatal("sameOriginPath not found in app.js")
	}
	cases := map[string]bool{
		"/ui/docs":                 true,
		"/api/v1/systeminfo?x=1#y": true,
		"/ui/a:b?c":                false, // colon before the query looks like a scheme
		"/a?b=c:d":                 true,
		"//evil.example":           false,
		"/\\evil.example":          false,
		"\\evil.example":           false,
		"\\\\evil.example":         false,
		"/\t/evil.example":         false,
		"/\n/evil.example":         false,
		"/\r/evil.example":         false,
		"/ /evil.example":          false,
		"/\u0000/evil.example":     false,
		"/\u007f/evil.example":     false,
		"/ok/\\x":                  false,
		"https://evil.example":     false,
		"javascript:alert(1)":      false,
		"/javascript:alert(1)":     false,
		"relative/path":            false,
		"":                         false,
	}
	in, _ := json.Marshal(cases)
	script := "const location = { origin: 'https://registry.example' };\n" + string(fn) +
		"const cases = " + string(in) + ";\nconst bad = [];\n" +
		"for (const [u, want] of Object.entries(cases)) { if (sameOriginPath(u) !== want) bad.push(JSON.stringify(u) + ' -> ' + !want); }\n" +
		"if (bad.length) { console.log(bad.join('\\n')); process.exit(1); }\n"
	out, err := exec.Command(node, "-e", script).CombinedOutput()
	if err != nil {
		t.Fatalf("sameOriginPath: %v\n%s", err, out)
	}
}

// The display fonts are bundled (no CDN): every url() in an @font-face
// points into static/fonts, the file is a real WOFF2, and each font family
// ships with its SIL OFL license text.
func TestBundledFonts(t *testing.T) {
	css, err := files.ReadFile("static/app.css")
	if err != nil {
		t.Fatal(err)
	}
	faces := regexp.MustCompile(`(?s)@font-face\s*\{.*?\}`).FindAll(css, -1)
	if len(faces) == 0 {
		t.Fatal("app.css has no @font-face")
	}
	urlRe := regexp.MustCompile(`url\("?(/ui/static/[^")]+)"?\)`)
	for _, f := range faces {
		m := urlRe.FindSubmatch(f)
		if m == nil {
			t.Errorf("@font-face without a local url(): %s", f)
			continue
		}
		name := "static/" + strings.TrimPrefix(string(m[1]), "/ui/static/")
		b, err := files.ReadFile(name)
		if err != nil {
			t.Errorf("%s: not embedded: %v", name, err)
			continue
		}
		if len(b) < 4 || string(b[:4]) != "wOF2" {
			t.Errorf("%s: not a WOFF2 file", name)
		}
		if !strings.Contains(string(f), "font-display") {
			t.Errorf("%s: @font-face lacks font-display", name)
		}
	}
	for _, lic := range []string{"static/fonts/OFL-SpectralSC.txt"} {
		b, err := files.ReadFile(lic)
		if err != nil {
			t.Errorf("%s missing: %v", lic, err)
			continue
		}
		if !strings.Contains(string(b), "SIL Open Font License, Version 1.1") {
			t.Errorf("%s is not the OFL 1.1 text", lic)
		}
	}
}

// The visual direction borrows a mood, not a franchise: no third-party
// trademarks in the shipped UI.
func TestNoTrademarks(t *testing.T) {
	for _, f := range []string{"static/index.html", "static/app.js", "static/app.css"} {
		b, err := files.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		low := strings.ToLower(string(b))
		for _, bad := range []string{"warhammer", "games workshop", "imperium", "adeptus", "aquila", "40k", "40,000"} {
			if strings.Contains(low, bad) {
				t.Errorf("%s mentions %q", f, bad)
			}
		}
	}
}

// Pure helpers of the project page, extracted from app.js and run in node
// (skipped when node is not installed): tab set per project kind / rights,
// and client-side sorting of artifact tables.
func TestProjectTabsAndSorting(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	b, err := files.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	var fns []string
	for _, name := range []string{"projectTabs", "sortArtifacts"} {
		fn := regexp.MustCompile(`(?s)\nfunction ` + name + `\(.*?\n\}\n`).Find(b)
		if fn == nil {
			t.Fatalf("%s not found in app.js", name)
		}
		fns = append(fns, string(fn))
	}
	script := strings.Join(fns, "") + `
const eq = (a, b, msg) => { if (JSON.stringify(a) !== JSON.stringify(b)) { console.log(msg, JSON.stringify(a), '!=', JSON.stringify(b)); process.exit(1); } };
eq(projectTabs('service', true, true), ['images','members','robots','settings','howto'], 'service/admin (no packages tab)');
eq(projectTabs('packages', true, true), ['packages','members','robots','settings','howto'], 'packages/admin');
eq(projectTabs('service', false, true), ['images','members','howto'], 'service/member');
eq(projectTabs('service', false, false), ['images','howto'], 'service/anonymous');
// R11-9: a service shows the packages tab only when it holds packages.
for (const n of [undefined, null, 0, -1, '0', 'x', NaN]) for (const args of [['service', true, true, n], ['service', false, false, n]]) if (projectTabs(...args).includes('packages')) { console.log('service has packages tab with packages=' + n); process.exit(1); }
eq(projectTabs('service', true, true, 3), ['images','packages','members','robots','settings','howto'], 'service with packages/admin');
eq(projectTabs('service', false, false, '2'), ['images','packages','howto'], 'service with packages/anonymous');
eq(projectTabs('packages', false, false), ['packages','howto'], 'packages/anonymous');
eq(projectTabs('packages', true, true, 5), ['packages','members','robots','settings','howto'], 'packages repo: one packages tab');
const items = [
  { id: 1, name: 'b', version: '1.10.0', size: 5, updated_at: '2026-01-02T00:00:00Z' },
  { id: 2, name: 'a', version: '1.9.0', size: 50, updated_at: '2026-01-03T00:00:00Z' },
  { id: 3, name: 'C', version: '1.9.0', size: 7, updated_at: '2026-01-01T00:00:00Z' },
];
const ids = (xs) => xs.map((x) => x.id);
eq(ids(sortArtifacts(items, 'name', 'asc')), [2, 1, 3], 'name asc (case-insensitive)');
eq(ids(sortArtifacts(items, 'version', 'asc')), [2, 3, 1], 'version asc (numeric, ties by id)');
eq(ids(sortArtifacts(items, 'size', 'desc')), [2, 3, 1], 'size desc');
eq(ids(sortArtifacts(items, 'pushed', 'desc')), [2, 1, 3], 'pushed desc');
eq(ids(sortArtifacts(items, null, 'asc')), [1, 2, 3], 'no sort keeps order');
if (sortArtifacts(items, 'name', 'asc') === items) { console.log('must copy'); process.exit(1); }
`
	out, err := exec.Command(node, "-e", script).CombinedOutput()
	if err != nil {
		t.Fatalf("project helpers: %v\n%s", err, out)
	}
}

// jsDecls extracts top-level declarations ("function name(" … "\n}\n" or
// "const NAME = " … ";\n") from app.js for node-based tests.
func jsDecls(t *testing.T, names ...string) string {
	t.Helper()
	return jsDeclsFrom(t, "static/app.js", names...)
}

// jsDeclsFrom is jsDecls for another embedded script.
func jsDeclsFrom(t *testing.T, file string, names ...string) string {
	t.Helper()
	b, err := files.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, n := range names {
		re := regexp.MustCompile(`(?s)\n(?:async )?function ` + regexp.QuoteMeta(n) + `\(.*?\n\}\n`)
		if strings.HasPrefix(n, "const ") {
			re = regexp.MustCompile(`(?s)\n` + regexp.QuoteMeta(n) + ` = (?:\{.*?\n\}|\[.*?\]|[^\n]*?);\n`)
		}
		m := re.Find(b)
		if m == nil {
			t.Fatalf("%s not found in %s", n, file)
		}
		out = append(out, string(m))
	}
	return strings.Join(out, "")
}

// i18nSource is static/i18n.js (t, N_, plural, the dictionary) without its
// 'use strict' line, prepended to every node script: the extracted helpers
// call t() / plural(). The language stays Russian unless a script calls
// setLang.
func i18nSource(t *testing.T) string {
	t.Helper()
	b, err := files.ReadFile("static/i18n.js")
	if err != nil {
		t.Fatal(err)
	}
	return strings.Replace(string(b), "'use strict';\n", "", 1)
}

func runNode(t *testing.T, script string, args ...string) string {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	dir := t.TempDir()
	f := filepath.Join(dir, "t.js")
	if err := os.WriteFile(f, []byte(i18nSource(t)+"\n"+script), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(node, append([]string{f}, args...)...).CombinedOutput()
	if err != nil {
		t.Fatalf("node: %v\n%s", err, out)
	}
	return string(out)
}

// R8-1: shq round-trips any string through a POSIX shell.
func TestShellQuote(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh not installed")
	}
	dir := t.TempDir()
	marker := filepath.Join(dir, "pwned")
	vals := []string{"plain", "", "a'b", "'", "''", `x'$(touch ` + marker + `)'`, "$(touch " + marker + ")", "`touch " + marker + "`",
		"a\ntouch " + marker, "a; touch " + marker, `"; touch ` + marker + `; "`, `\'`, "*", "$HOME", "a b\tc", "кириллица"}
	in, _ := json.Marshal(vals)
	out := runNode(t, jsDecls(t, "shq")+`const vals = `+string(in)+`;
process.stdout.write(JSON.stringify(vals.map(shq)));`)
	var quoted []string
	if err := json.Unmarshal([]byte(out), &quoted); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	for i, q := range quoted {
		cmd := exec.Command(sh, "-c", "printf '%s' "+q)
		cmd.Dir = dir
		got, err := cmd.Output()
		if err != nil {
			t.Fatalf("%q: %v", vals[i], err)
		}
		if string(got) != vals[i] {
			t.Errorf("shq(%q) = %s; shell sees %q", vals[i], q, got)
		}
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("a quoted value ran a command")
	}
}

// R8-1: "Как скачать" snippets. Hostile artifact values (from an upstream
// proxy) are refused for every format; values the server controls (user
// name) are quoted, and pasting the snippets into sh with stub clients
// passes them through verbatim without running anything.
func TestInstallSnippetsQuoting(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh not installed")
	}
	dir := t.TempDir()
	marker := filepath.Join(dir, "pwned")
	payloads := []string{"x'$(touch " + marker + ")'", "$(touch " + marker + ")", "`touch " + marker + "`",
		"x\ntouch " + marker, "x; touch " + marker, "x\rtouch " + marker, "x y", "x y", `x"y`, "x|y", "x&y", "x>y"}
	in, _ := json.Marshal(payloads)
	digest := "sha256:" + strings.Repeat("ab", 32)
	script := jsDecls(t, "externalURL", "registryHost", "installSnippets") + `
const location = { origin: 'https://registry.example.com', host: 'registry.example.com' };
const state = { me: { name: 'bob' }, sys: { external_url: 'https://registry.example.com' } };
const payloads = ` + string(in) + `;
const digest = '` + digest + `';
const good = {
  docker: { format: 'docker', project: 'svc', name: 'team/app', version: digest, digest, tags: ['v1'] },
  pypi: { format: 'pypi', project: 'shared', name: 'requests', version: '2.31.0+local.1' },
  composer: { format: 'composer', project: 'shared', name: 'acme/lib', version: 'dev-main' },
  go: { format: 'go', project: 'shared', name: 'example.com/Mod/v2', version: 'v2.0.0-20240101000000-abcdef123456' },
  npm: { format: 'npm', project: 'shared', name: '@acme/ui', version: '1.0.0-beta.1+build.5' },
};
const fail = (m) => { console.log(m); process.exit(1); };
const leaks = (snips, p) => snips.some((s) => s.text && s.text.includes(p));
// 1. hostile values in every field of every format.
for (const [fmt, a] of Object.entries(good)) {
  const fields = fmt === 'docker' ? ['name', 'digest', 'project'] : ['name', 'version', 'project'];
  for (const f of fields) for (const p of payloads) {
    for (const v of [p, a[f] + p]) {
      const snips = installSnippets(Object.assign({}, a, { [f]: v }), { public: false });
      if (!snips.length || leaks(snips, p) || !snips.every((s) => s.text === null && /недопустимые символы/.test(s.error))) {
        fail(fmt + '.' + f + '=' + JSON.stringify(v) + ' -> ' + JSON.stringify(snips));
      }
    }
  }
  if (fmt === 'docker') for (const p of payloads) {
    // A hostile tag is skipped; the digest snippet remains.
    const snips = installSnippets(Object.assign({}, a, { tags: ['v1' + p] }), { public: true });
    if (leaks(snips, p) || snips.length !== 1 || !snips[0].text.includes('@' + digest)) fail('docker tag ' + JSON.stringify(snips));
  }
}
// 2. valid values render; output for the shell test below.
const out = [];
for (const user of ['bob', "x'$(touch ` + marker + `)'", '` + "`touch " + marker + "`" + `; touch ` + marker + `']) {
  state.me.name = user;
  for (const a of Object.values(good)) for (const pub of [false, true]) {
    const snips = installSnippets(a, { public: pub });
    if (!snips.length || snips.some((s) => !s.text)) fail('refused valid ' + JSON.stringify(a) + ' ' + JSON.stringify(snips));
    snips.forEach((s) => out.push(s.text));
  }
}
// 3. control characters in values the server controls refuse the snippet.
state.me.name = 'bob\ntouch ` + marker + `';
for (const a of Object.values(good)) {
  const snips = installSnippets(a, { public: false });
  if (snips.some((s) => s.text)) fail('newline in user rendered: ' + JSON.stringify(snips));
}
process.stdout.write(JSON.stringify(out));
`
	raw := runNode(t, script)
	var snippets []string
	if err := json.Unmarshal([]byte(raw), &snippets); err != nil {
		t.Fatalf("%v: %s", err, raw)
	}
	args := filepath.Join(dir, "args")
	stubs := `rec() { printf '%s\n' "$@" >> ` + args + `; }
docker() { rec docker "$@"; }
pip() { rec pip "$@"; }
composer() { rec composer "$@"; }
go() { rec go "$@"; rec env "$GOPROXY" "$GONOSUMDB"; }
npm() { rec npm "$@"; }
pnpm() { rec pnpm "$@"; }
`
	for _, s := range snippets {
		cmd := exec.Command(sh, "-c", stubs+s)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("snippet failed: %v\n%s\n%s", err, s, out)
		}
		if _, err := os.Stat(marker); err == nil {
			t.Fatalf("pasting the snippet runs a command:\n%s", s)
		}
	}
	got, _ := os.ReadFile(args)
	for _, want := range []string{
		"docker\npull\nregistry.example.com/svc/team/app:v1\n",
		"docker\npull\nregistry.example.com/svc/team/app@" + digest + "\n",
		"docker\nlogin\nregistry.example.com\n-u\nx'$(touch " + marker + ")'\n",
		"pip\ninstall\n--index-url\nhttps://bob:ПАРОЛЬ@registry.example.com/repository/pypi/shared/simple/\nrequests==2.31.0+local.1\n",
		"composer\nrequire\nacme/lib:dev-main\n",
		"npm\ninstall\n@acme/ui@1.0.0-beta.1+build.5\n--registry=https://registry.example.com/repository/npm/shared/\n",
		"pnpm\nadd\n@acme/ui@1.0.0-beta.1+build.5\n--registry=https://registry.example.com/repository/npm/shared/\n",
		"npm\nconfig\nset\n//registry.example.com/repository/npm/shared/:_auth\nYm9iOtCf0JDQoNCe0JvQrA==\n",
		"composer\nconfig\nhttp-basic.registry.example.com\n`touch " + marker + "`; touch " + marker + "\nПАРОЛЬ\n",
		"go\nget\nexample.com/Mod/v2@v2.0.0-20240101000000-abcdef123456\nenv\nhttps://bob:ПАРОЛЬ@registry.example.com/repository/go/shared,https://proxy.golang.org,direct\nexample.com/Mod/v2\n",
	} {
		if !strings.Contains(string(got), want) {
			t.Errorf("clients did not receive %q; got:\n%s", want, got)
		}
	}
}

// R8-4: the UI mirrors the server's permission model for action buttons.
func TestCanAct(t *testing.T) {
	runNode(t, jsDecls(t, "const ROLE_ACTIONS", "canAct")+`
const fail = (m) => { console.log(m); process.exit(1); };
const user = { kind: 'user', is_admin: false, projects: [{ project: 'own', role: 'maintainer' }, { project: 'dev', role: 'developer' }] };
const admin = { kind: 'user', is_admin: true };
const robot = { kind: 'robot', robot: { permissions: [{ project: 'svc', actions: ['read', 'scan'] }, { project: '*', actions: ['pull'] }] } };
const cases = [
  [null, 'own', 'scan', undefined, false],
  [admin, 'any', 'delete', undefined, true],
  [user, 'own', 'scan', undefined, true],
  [user, 'own', 'delete', undefined, true],
  [user, 'dev', 'scan', undefined, false],
  [user, 'dev', 'delete', undefined, false],
  [user, 'shared', 'scan', undefined, false],   // internal non-member: read-only
  [user, 'shared', 'scan', 'project_admin', true], // role from the project view wins
  [user, 'own', 'scan', 'guest', false],
  [robot, 'svc', 'scan', undefined, true],
  [robot, 'svc', 'delete', undefined, false],
  [robot, 'other', 'pull', undefined, true],
  [robot, 'other', 'scan', undefined, false],
  // R9-5: "*" counts only for system robots (auth.RobotPermissionMatches).
  [{ kind: 'robot', robot: { level: 'system', permissions: [{ project: '*', actions: ['scan'] }] } }, 'x', 'scan', undefined, true],
  [{ kind: 'robot', robot: { level: 'project', project_id: 7, permissions: [{ project: '*', actions: ['scan'] }] } }, 'x', 'scan', undefined, false],
  [{ kind: 'robot', robot: { project_id: 7, permissions: [{ project: '*', actions: ['scan'] }] } }, 'x', 'scan', undefined, false],
  [{ kind: 'robot', robot: { level: 'project', project_id: 7, permissions: [{ project: 'x', actions: ['scan'] }] } }, 'x', 'scan', undefined, true],
];
for (const [me, p, act, role, want] of cases) if (canAct(me, p, act, role) !== want) fail(JSON.stringify([me && me.kind, p, act, role, want]));
`)
	// The row and toolbar actions go through the check.
	b, _ := files.ReadFile("static/app.js")
	for _, want := range []string{"guardAction(btn, canAct(state.me, p.name, 'scan',", "guardAction(delBtn, mayDelete)", "guardAction(scanBtn, mayScan)", "guardAction(scanBtn, canAct(", "guardAction(delBtn, canAct(", "'aria-controls': detail.id"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("app.js lacks %q", want)
		}
	}
}

// R8-5: project names do not survive in localStorage; UI preferences do.
func TestStoragePurge(t *testing.T) {
	runNode(t, jsDecls(t, "const LS_PREFS", "purgeLocalStorage")+`
const m = new Map([['anchorage.tab.secret-project', 'images'], ['anchorage.tabs', '{}'], ['anchorage.sidebar.collapsed', '["g1"]'],
  ['anchorage.sidebar.sections', '{}'], ['anchorage.sidebar.hidden', '1'], ['anchorage.lang', 'en'], ['anchorage.pkgView', 'grid'], ['other.app', 'x']]);
const st = { get length() { return m.size; }, key: (i) => [...m.keys()][i] ?? null, removeItem: (k) => m.delete(k) };
purgeLocalStorage(st);
const keys = [...m.keys()].sort().join(',');
if (keys !== 'anchorage.lang,anchorage.pkgView,anchorage.sidebar.collapsed,anchorage.sidebar.hidden,anchorage.sidebar.sections,other.app') { console.log(keys); process.exit(1); }
`)
	b, _ := files.ReadFile("static/app.js")
	if strings.Contains(string(b), "'anchorage.tab.'") {
		t.Error("app.js still writes per-project localStorage keys")
	}
	// The body of logout() runs up to the first line that is just "}" (the
	// function's own closing brace), so inner blocks/arrow bodies are fine.
	body := regexp.MustCompile(`(?s)\nfunction logout\(\) \{\n(.*?)\n\}\n`).FindSubmatch(b)
	if body == nil || !strings.Contains(string(body[1]), "forgetProjectData()") {
		t.Error("logout does not clear project data")
	}
}

// Package list view («Строки» / «Плитки»): ?view= wins, then the viewer's
// stored choice, else the rows; the URL carries the view unless both are rows.
func TestPkgView(t *testing.T) {
	runNode(t, jsDecls(t, "const PKG_VIEWS", "pkgViewFrom", "pkgViewParam")+`
const fail = (m) => { console.log(m); process.exit(1); };
const eq = (a, b, msg) => { if (a !== b) fail(msg + ': ' + JSON.stringify(a) + ' != ' + JSON.stringify(b)); };
eq(pkgViewFrom(null, ''), 'list', 'default');
eq(pkgViewFrom(null, null), 'list', 'no storage');
eq(pkgViewFrom(null, 'grid'), 'grid', 'stored');
eq(pkgViewFrom('list', 'grid'), 'list', 'query wins over storage');
eq(pkgViewFrom('grid', 'list'), 'grid', 'query grid');
eq(pkgViewFrom('tiles', 'grid'), 'grid', 'unknown query falls back to storage');
eq(pkgViewFrom('__proto__', 'junk'), 'list', 'hostile values');
eq(pkgViewParam('list', ''), '', 'rows stay out of the URL');
eq(pkgViewParam('list', 'list'), '', 'rows stored');
eq(pkgViewParam('grid', ''), 'grid', 'tiles in the URL');
eq(pkgViewParam('list', 'grid'), 'list', 'rows explicit when the viewer prefers tiles');
eq(pkgViewParam('grid', 'grid'), 'grid', 'tiles stored');
setLang('en');
eq(t('Строки'), 'List', 'en list');
eq(t('Плитки'), 'Grid', 'en grid');
eq(t('Вид'), 'View', 'en view');
`)
	b, _ := files.ReadFile("static/app.js")
	src := string(b)
	for _, want := range []string{
		"const PKG_VIEW_KEY = 'anchorage.pkgView';",
		"'aria-pressed': v === current ? 'true' : 'false'", // segmented control state
		"lsSet(PKG_VIEW_KEY, b.dataset.view)",              // remembered per viewer
		"sort, viewToggle)",                                // ecosystem canvas toolbar
		"q, chipsBox, viewToggle,",                         // project «Пакеты» tab toolbar
		"pkgRowsTable(known, shown)",
		"artifactCards(items, { project: p })",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("app.js lacks %q", want)
		}
	}
}

// Cache busting: index.html and app.css reference static files with the
// content hash; a matching v is cached for a year, anything else revalidates
// (ETag / 304).
func TestStaticCaching(t *testing.T) {
	srv := newServer(t)
	get := func(p string, hdr ...string) (*http.Response, string) {
		t.Helper()
		req, _ := http.NewRequest("GET", srv.URL+p, nil)
		for i := 0; i+1 < len(hdr); i += 2 {
			req.Header.Set(hdr[i], hdr[i+1])
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp, string(b)
	}
	resp, index := get("/")
	if cc := resp.Header.Get("Cache-Control"); cc != "no-cache" {
		t.Errorf("index Cache-Control %q", cc)
	}
	m := regexp.MustCompile(`/ui/static/app\.js\?v=([0-9a-f]{16})"`).FindStringSubmatch(index)
	if m == nil {
		t.Fatalf("index does not reference a versioned app.js:\n%s", index)
	}
	v := m[1]
	if n := strings.Count(index, "?v="+v+`"`); n != 13 { // 3 icons, 2 font preloads, css, i18n.js, app.js, admin-auth.js, admin-access.js, admin-storage.js, admin-settings.js, upstream.js
		t.Errorf("index has %d versioned refs, want 13", n)
	}
	if i, a := strings.Index(index, "/ui/static/i18n.js?v="), strings.Index(index, "/ui/static/app.js?v="); i < 0 || i > a {
		t.Error("i18n.js must be loaded before app.js")
	}
	if regexp.MustCompile(`/ui/static/[^"?]*"`).MatchString(index) {
		t.Errorf("index has an unversioned static ref:\n%s", index)
	}
	if strings.Contains(index, "<script>") || strings.Contains(index, "{{") {
		t.Error("index has inline script or template leftovers")
	}
	if et := resp.Header.Get("ETag"); et == "" {
		t.Error("index without ETag")
	} else if r, _ := get("/ui/", "If-None-Match", et); r.StatusCode != http.StatusNotModified {
		t.Errorf("index revalidation: %d", r.StatusCode)
	}

	_, css := get("/ui/static/app.css?v=" + v)
	for _, f := range []string{"spectral-sc-latin-600.woff2", "spectral-sc-cyrillic-600.woff2"} {
		if !strings.Contains(css, "/ui/static/fonts/"+f+"?v="+v+`"`) || !strings.Contains(index, "/ui/static/fonts/"+f+"?v="+v+`"`) {
			t.Errorf("%s: css and preload URLs differ (preload would be wasted)", f)
		}
	}
	for _, c := range []struct {
		path, cc string
	}{
		{"/ui/static/app.js?v=" + v, "public, max-age=31536000, immutable"},
		{"/ui/static/app.css?v=" + v, "public, max-age=31536000, immutable"},
		{"/ui/static/fonts/spectral-sc-latin-600.woff2?v=" + v, "public, max-age=31536000, immutable"},
		{"/ui/static/favicon.svg?v=" + v, "public, max-age=31536000, immutable"},
		{"/ui/static/app.js", "no-cache"},
		{"/ui/static/app.js?v=0000000000000000", "no-cache"},
		{"/ui/static/app.css?v=", "no-cache"},
	} {
		r, body := get(c.path)
		if r.StatusCode != 200 || r.Header.Get("Cache-Control") != c.cc {
			t.Errorf("%s: %d Cache-Control %q, want %q", c.path, r.StatusCode, r.Header.Get("Cache-Control"), c.cc)
		}
		et := r.Header.Get("ETag")
		if !regexp.MustCompile(`^"[0-9a-f]{32}"$`).MatchString(et) {
			t.Errorf("%s: ETag %q", c.path, et)
			continue
		}
		if r.Header.Get("X-Content-Type-Options") != "nosniff" || body == "" {
			t.Errorf("%s: headers/body", c.path)
		}
		if r2, b2 := get(c.path, "If-None-Match", et); r2.StatusCode != http.StatusNotModified || b2 != "" {
			t.Errorf("%s: If-None-Match -> %d", c.path, r2.StatusCode)
		}
		if r2, _ := get(c.path, "If-None-Match", `"other"`); r2.StatusCode != 200 {
			t.Errorf("%s: stale ETag -> %d", c.path, r2.StatusCode)
		}
	}
	if r, _ := get("/ui/static/index.html"); r.StatusCode != 404 {
		t.Errorf("raw index.html under /ui/static: %d", r.StatusCode)
	}

	// The version is a content hash: deterministic, and any change to any
	// static file changes it.
	base := fstest.MapFS{
		"index.html":    {Data: []byte(`<link href="/ui/static/app.css"><script src="/ui/static/app.js" defer></script>`)},
		"app.js":        {Data: []byte("1")},
		"app.css":       {Data: []byte(`@font-face{src:url("/ui/static/fonts/f.woff2")}`)},
		"fonts/f.woff2": {Data: []byte("wOF2")},
	}
	b1, err := newBundle(base)
	if err != nil {
		t.Fatal(err)
	}
	if b2, _ := newBundle(base); b2.version != b1.version {
		t.Error("version is not deterministic")
	}
	for _, f := range []string{"app.js", "app.css", "fonts/f.woff2", "index.html"} {
		changed := fstest.MapFS{}
		for k, v := range base {
			changed[k] = v
		}
		changed[f] = &fstest.MapFile{Data: append(append([]byte{}, base[f].Data...), ' ')}
		if b2, _ := newBundle(changed); b2.version == b1.version {
			t.Errorf("changing %s keeps the version", f)
		}
	}
	if !strings.Contains(string(b1.assets["app.css"].body), `f.woff2?v=`+b1.version+`"`) || !strings.Contains(string(b1.index), `app.js?v=`+b1.version+`"`) {
		t.Errorf("refs not versioned: %s / %s", b1.assets["app.css"].body, b1.index)
	}
}

// CVE circles: the pure model behind cveCircles (states, the four fixed
// severity slots, Unknown only when > 0, seal sizes by digits, text labels).
func TestCveModel(t *testing.T) {
	runNode(t, jsDecls(t, "const CVE_SEVERITIES", "cveCount", "sealSize", "cveModel")+`
const fail = (m) => { console.log(m); process.exit(1); };
const eq = (a, b, msg) => { if (JSON.stringify(a) !== JSON.stringify(b)) fail(msg + ': ' + JSON.stringify(a) + ' != ' + JSON.stringify(b)); };
eq(cveModel(null).state, 'none', 'null');
// An unknown status is "unknown" even with a non-zero summary (not "found").
const unk = cveModel({ status: 'queued', summary: { CRITICAL: 5 } });
eq([unk.state, unk.circles.length, unk.title], ['unknown', 0, 'Статус: queued'], 'unknown status');
eq(cveModel({ status: 'SUCCESS', summary: { HIGH: 1 } }).state, 'unknown', 'status is case-sensitive');
eq(cveModel({ status: '__proto__', summary: { HIGH: 1 } }).state, 'unknown', 'hostile status');
eq(cveModel(undefined).state, 'none', 'undefined');
eq(cveModel({}).state, 'none', 'no status');
eq(cveModel({ status: 'pending' }).state, 'pending', 'pending');
eq(cveModel({ status: 'running' }).text, 'сканируется…', 'running');
const er = cveModel({ status: 'error', error: 'trivy failed' });
eq([er.state, er.title], ['error', 'trivy failed'], 'error');
eq(cveModel({ status: 'success', summary: {} }).state, 'clean', 'empty summary');
eq(cveModel({ status: 'success', summary: { CRITICAL: 0, HIGH: 0 } }).text, '0 уязвимостей', 'zeros');
eq(cveModel({ status: 'success' }).state, 'clean', 'no summary');
const f = cveModel({ status: 'success', summary: { CRITICAL: 2, HIGH: 0, MEDIUM: 123, LOW: 1, UNKNOWN: 0 } });
eq(f.state, 'found', 'found');
eq(f.total, 126, 'total');
eq(f.circles.map((c) => c.sev), ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'], 'four slots, no unknown');
eq(f.circles.map((c) => c.count), [2, 0, 123, 1], 'counts');
eq(f.circles.map((c) => c.muted), [false, true, false, false], 'zero muted');
eq(f.circles.map((c) => c.size), [2, 2, 3, 2], 'seal size by digits');
eq(f.circles.map((c) => c.shown), ['2', '0', '123', '1'], 'shown counts');
const big = cveModel({ status: 'success', summary: { CRITICAL: 9999, HIGH: 12000, MEDIUM: 1204, LOW: 54321 } });
eq(big.circles.map((c) => c.shown), ['9999', '12k', '1204', '54k'], 'big counts shown');
eq(big.circles.map((c) => c.size), [4, 3, 4, 3], 'big seal sizes');
eq(big.circles.map((c) => c.title), ['Critical: 9999', 'High: 12000', 'Medium: 1204', 'Low: 54321'], 'titles keep the full number');
eq(big.text, 'Уязвимости: Critical 9999, High 12000, Medium 1204, Low 54321', 'accessible text keeps the full number');
eq(f.circles[0].title, 'Critical: 2', 'title');
eq(f.circles.map((c) => c.letter), ['C', 'H', 'M', 'L'], 'severity letters');
eq(f.text, 'Уязвимости: Critical 2, High 0, Medium 123, Low 1', 'text alternative');
const u = cveModel({ status: 'success', summary: { UNKNOWN: 3 } });
eq(u.circles.map((c) => c.sev), ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'], 'unknown when > 0');
eq(cveModel({ status: 'success', summary: { HIGH: -4, LOW: '2', MEDIUM: 'x' } }).circles.map((c) => c.count), [0, 0, 0, 2], 'sanitized counts');
`)
	b, _ := files.ReadFile("static/app.js")
	for _, want := range []string{"{ label: t('Уязвимости'), legend: true }", "h('td', { class: 'cve-cell' }, cves)", "cveCircles(latest.scan", "cveCircles(v.scan",
		"}, c.shown));", "t('Уязвимости'), ' ', cveLegend({ hidden: true })", "stats, cveLegend())", "case 'unknown':"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("app.js lacks %q", want)
		}
	}
	// Circles show the number only (user request): no severity letter inside.
	if strings.Contains(string(b), "c.letter)") {
		t.Error("CVE circles must not render the severity letter")
	}
}

// Package canvases: version grouping, outdated-image marking, usage counts,
// URL encoding of package names and the ecosystem list.
func TestPackageHelpers(t *testing.T) {
	runNode(t, jsDecls(t, "const ECOSYSTEMS", "ecosystemList", "pkgPath", "scanInfo", "useVersion", "pkgUses", "pkgVersionUsers", "pkgPrerelease", "pkgOlder", "groupImageUses")+`
const fail = (m) => { console.log(m); process.exit(1); };
const eq = (a, b, msg) => { if (JSON.stringify(a) !== JSON.stringify(b)) fail(msg + ': ' + JSON.stringify(a) + ' != ' + JSON.stringify(b)); };
// Older server: no outdated flags at all — nothing is marked (unknown), even
// where the strings differ (R11-5: never guessed from strings).
const used = {
  projects: [{ name: 'billing', kind: 'service', versions: ['1.2.0'] }, { name: 'crm', kind: 'service', versions: ['1.0.0', '1.1.0'] }, { name: 'x', versions: [] }],
  images: [
    { project: 'billing', repository: 'api', tags: ['v3'], digest: 'sha256:aa', version: '1.2.0' },
    { project: 'crm', repository: 'web', tags: [], digest: 'sha256:bb', version: '1.0.0' },
    { project: 'crm', repository: 'worker', tags: ['latest'], digest: 'sha256:cc', version: '' },
    { project: '', repository: 'broken' },
  ],
};
const u0 = pkgUses(used, '1.2.0');
eq(u0.images.map((i) => [i.repository, i.outdated]), [['api', null], ['web', null], ['worker', null]], 'no flags: images unknown');
eq(u0.projects.map((p) => [p.name, p.outdated]), [['billing', null], ['crm', null], ['x', null]], 'no flags: projects unknown');
eq(u0.outdated, 0, 'no flags: nothing outdated');
// New server: per-image outdated + version_normalized, per-project versions
// with flags (or a project-level flag).
const flagged = {
  projects: [
    { name: 'billing', versions: [{ version: 'v1.2.0', version_normalized: '1.2.0.0', outdated: false }] },
    { name: 'crm', versions: [{ version: '1.0.0', outdated: true }, { version: '1.1.0', outdated: true }] },
    { name: 'mixed', versions: [{ version: '1.0', outdated: true }, { version: '1.2', outdated: false }] },
    { name: 'own', outdated: true, versions: ['1.0.0'] },
    { name: 'half', versions: [{ version: '1.0.0', outdated: true }, '1.1.0'] },
    { name: 'junk', outdated: 'yes', versions: [{ version: '1.0.0', outdated: 1 }] },
  ],
  images: [
    { project: 'billing', repository: 'api', version: 'v1.2.0', version_normalized: '1.2.0.0', outdated: false },
    { project: 'crm', repository: 'web', version: '1.0', version_normalized: '1.0.0.0', outdated: true },
    { project: 'crm', repository: 'worker', version: '', outdated: true },
    { project: 'crm', repository: 'cron', version: '0.9', outdated: 'true' },
  ],
};
const u = pkgUses(flagged);
eq(u.images.map((i) => [i.repository, i.outdated]), [['api', false], ['web', true], ['worker', null], ['cron', null]], 'image flags (no version or non-boolean flag = unknown)');
eq(u.projects.map((p) => [p.name, p.outdated]), [['billing', false], ['crm', true], ['mixed', false], ['own', true], ['half', null], ['junk', null]], 'project flags');
eq(u.projects[0].versions, ['v1.2.0'], 'project versions shown as sent');
eq(u.outdated, 3, 'outdated count');
eq(pkgUses(null).images, [], 'null used_by');
eq(pkgUses({ projects: 'x', images: {} }).projects, [], 'non-array used_by');
const gi = groupImageUses([
  { project: 'lz', repository: 'crm-dev', digest: 'sha256:a', version: '1.5.4' },
  { project: 'lz', repository: 'site', digest: 'sha256:b', version: '1.5.4' },
  { project: 'lz', repository: 'crm-dev', digest: 'sha256:c', version: '1.5.3', outdated: true },
  { project: 'lz', repository: 'crm-dev', digest: 'sha256:d', version: '1.5.4' }, null, 'x']);
eq(gi.map((g) => [g.project + '/' + g.repository, g.images.length, g.versions, g.outdated]),
  [['lz/crm-dev', 3, ['1.5.4', '1.5.3'], true], ['lz/site', 1, ['1.5.4'], false]], 'image uses grouped by repository');
eq(groupImageUses(null), [], 'no images');
eq(pkgVersionUsers(used, '1.0.0'), 2, 'users of 1.0.0');
eq(pkgVersionUsers(used, '9.9.9'), 0, 'unused version');
eq(pkgVersionUsers(flagged, '1.2.0'), 0, 'no string guessing: v1.2.0 is not 1.2.0 without a normalized form');
eq(pkgVersionUsers(flagged, '1.2.0', '1.2.0.0'), 2, 'normalized match (image + project)');
eq(pkgVersionUsers(flagged, '1.0.0', '1.0.0.0'), 5, 'normalized + exact matches');
eq(pkgPrerelease({ latest: { version: '1.2.0' }, latest_any: { version: '2.0.0rc1' } }), '2.0.0rc1', 'latest_any object');
eq(pkgPrerelease({ latest: { version: '1.2.0' }, latest_any: '2.0.0-beta' }), '2.0.0-beta', 'latest_any string');
eq(pkgPrerelease({ latest: { version: '1.2.0' }, latest_any: { version: '1.2.0' } }), '', 'same as latest');
eq(pkgPrerelease({ latest: { version: '1.2.0' } }), '', 'no latest_any');
eq(pkgPrerelease({ latest: { version: '1' }, latest_any: { version: {} } }), '', 'junk latest_any');
const item = { latest: { version: '1.2.0' }, versions_count: 5, used_by: used,
  older: [{ version: '1.1.0', size: 10 }, { version: '1.2.0' }, { version: '1.0.0', size: 5 }, null] };
const o = pkgOlder(item);
eq(o.list.map((v) => [v.version, v.used]), [['1.1.0', 1], ['1.0.0', 2]], 'older list without latest, with usage');
eq([o.total, o.hidden], [4, 2], 'total and hidden older versions');
eq(pkgOlder({ latest: { version: '1' }, versions_count: 1, older: [] }).total, 0, 'single version');
eq(pkgOlder({ latest: { version: '1.2.0' }, versions_count: 2, used_by: flagged, older: [{ version: '1.0.0', version_normalized: '1.0.0.0' }] }).list[0].used, 5, 'older uses the normalized form');
eq(pkgPath('vendor/pkg'), 'vendor/pkg', 'composer name');
eq(pkgPath('example.com/a b/v2'), 'example.com/a%20b/v2', 'segment encoding');
eq(pkgPath('a/../b?c#d'), 'a/../b%3Fc%23d', 'query and fragment encoded');
const el = ecosystemList([{ id: 'go', packages: 3, versions: '7', vulnerable: 2 }, { id: 'evil', packages: 1 }, { id: 'php', packages: null, vulnerable: 0 }]);
eq(el.map((e) => [e.id, e.format, e.packages, e.versions, e.vulnerable]), [['php', 'composer', null, null, 0], ['go', 'go', 3, 7, 2], ['python', 'pypi', null, null, null], ['node', 'npm', null, null, null], ['terraform', 'terraform', null, null, null]], 'ecosystem list: fixed ids and order, vulnerable counts (R11-10)');
eq(ecosystemList(null).length, 5, 'fallback list');
eq(pkgPath('@vue/shared'), '%40vue/shared', 'scoped npm name');
eq(scanInfo(null, true).cls, 'vuln', 'vulnerable flag wins');
eq(scanInfo({ status: 'success', summary: { HIGH: 1 } }, false).label, 'уязвим: HIGH 1', 'summary makes vulnerable');
eq(scanInfo({ status: 'success', summary: {} }, false).cls, 'ok', 'clean');
`)
}

// Routes: the ecosystem canvases and package pages resolve to their views
// (package names keep their '/'), service projects lose the packages tab.
func TestEcosystemRoutes(t *testing.T) {
	b, err := files.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	block := regexp.MustCompile(`(?s)\nconst routes = \[.*?\n\];\n`).Find(b)
	if block == nil {
		t.Fatal("routes not found in app.js")
	}
	var stubs []string
	for _, m := range regexp.MustCompile(`fn: (view\w+)`).FindAllSubmatch(block, -1) {
		stubs = append(stubs, "function "+string(m[1])+"() {}")
	}
	runNode(t, strings.Join(stubs, "\n")+string(block)+`
const fail = (m) => { console.log(m); process.exit(1); };
const resolve = (path) => {
  const r = routes.find((x) => x.re.test(path));
  if (!r) return null;
  return [r.fn.name, ...path.match(r.re).slice(1).map((x) => (x === undefined ? undefined : decodeURIComponent(x)))];
};
const cases = [
  ['/packages', ['viewPackagesHub']],
  ['/packages/repos', ['viewPackageRepos']],
  ['/packages/php', ['viewEcosystem', 'php']],
  ['/packages/go', ['viewEcosystem', 'go']],
  ['/packages/python', ['viewEcosystem', 'python']],
  ['/packages/php/vendor/pkg', ['viewPackage', 'php', 'vendor/pkg']],
  ['/packages/go/example.com/a%20b/v2', ['viewPackage', 'go', 'example.com/a b/v2']],
  ['/packages/python/requests', ['viewPackage', 'python', 'requests']],
  ['/packages/node', ['viewEcosystem', 'node']],
  ['/packages/node/%40vue/shared', ['viewPackage', 'node', '@vue/shared']],
  ['/projects/svc/packages', ['viewProject', 'svc', 'packages']],
];
for (const [p, want] of cases) {
  const got = resolve(p);
  if (JSON.stringify(got) !== JSON.stringify(want)) fail(p + ' -> ' + JSON.stringify(got) + ', want ' + JSON.stringify(want));
}
for (const r of routes) if (/packages/.test(String(r.re)) && !r.pub) fail('package routes must be public (server filters visibility): ' + r.re);
`)
	// Old links to a service project's packages tab fall back to images.
	if !strings.Contains(string(b), "return kindOf(p) === 'packages' ? 'packages' : 'images';") {
		t.Error("defaultTab does not send service projects to images")
	}
}

// Audit log helpers: digests shortened in the middle, action labels (unknown
// actions raw, no prototype keys), date filters as local-day bounds.
func TestAuditHelpers(t *testing.T) {
	runNode(t, jsDecls(t, "const AUDIT_ACTIONS", "const AUDIT_LOGIN_ACTIONS", "auditAction", "midDigest", "shortenDigests", "findDigest", "auditRange", "fmtStamp")+`
const fail = (m) => { console.log(m); process.exit(1); };
const eq = (a, b, msg) => { if (JSON.stringify(a) !== JSON.stringify(b)) fail(msg + ': ' + JSON.stringify(a) + ' != ' + JSON.stringify(b)); };
const hex = '6be2' + 'a'.repeat(55) + '67c0a';
const dg = 'sha256:' + hex;
eq(midDigest(dg), 'sha256:6be2…67c0a', 'digest shortened in the middle');
eq(midDigest('latest'), 'latest', 'non-digest unchanged');
eq(midDigest(null), '', 'null');
eq(midDigest('sha256:abc'), 'sha256:abc', 'too short to be a digest');
eq(shortenDigests('docker:test/nginx@' + dg), 'docker:test/nginx@sha256:6be2…67c0a', 'digest inside a resource');
eq(shortenDigests('a ' + dg + ' b ' + dg), 'a sha256:6be2…67c0a b sha256:6be2…67c0a', 'every digest');
eq(shortenDigests('project:svc'), 'project:svc', 'plain resource');
eq(shortenDigests('docker:test/nginx@sha256:' + hex + 'zz'), 'docker:test/nginx@sha256:' + hex + 'zz', 'not a digest when followed by letters');
eq(findDigest('docker:test/nginx@' + dg), dg, 'findDigest');
eq(findDigest('user:bob'), '', 'no digest');
eq(auditAction('push'), { label: 'Загрузка', tone: 'write', raw: 'push', known: true }, 'push');
for (const [a, l] of [['delete', 'Удаление'], ['scan', 'Сканирование'], ['login', 'Вход'], ['login_failed', 'Неудачный вход'], ['sso_login', 'Вход через SSO'],
  ['create_project', 'Проект создан'], ['create_robot', 'Создание робота'], ['lifecycle_delete', 'Очистка образа']]) eq(auditAction(a).label, l, a);
eq(auditAction('frobnicate'), { label: 'frobnicate', tone: 'neutral', raw: 'frobnicate', known: false }, 'unknown raw');
eq(auditAction('__proto__').known, false, 'prototype key');
eq(auditAction('toString').label, 'toString', 'prototype method');
eq(auditAction(undefined).label, '—', 'empty');
for (const a of AUDIT_LOGIN_ACTIONS) if (!AUDIT_ACTIONS[a]) fail('login action without label: ' + a);
const r = auditRange('2026-10-01', '2026-10-21');
const f = new Date(r.from); const to = new Date(r.to);
eq([f.getFullYear(), f.getMonth(), f.getDate(), f.getHours(), f.getMinutes()], [2026, 9, 1, 0, 0], 'from = start of the local day');
eq([to.getDate(), to.getHours(), to.getMinutes(), to.getSeconds()], [21, 23, 59, 59], 'to = end of the local day');
eq(auditRange('', 'x'), { from: '', to: '' }, 'empty / invalid dates');
eq(fmtStamp('2026-01-02T03:04:05'), '02.01.2026 03:04:05', 'fixed-width stamp');
`)
	b, _ := files.ReadFile("static/app.js")
	for _, want := range []string{"h('colgroup'", "class: 'apill t-'", "clipCell(res, { shown: shortenDigests(res), mono: true })", "role: 'tablist'", "vulnExportBlock()"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("app.js lacks %q", want)
		}
	}
	css, _ := files.ReadFile("static/app.css")
	for _, want := range []string{"table-layout: fixed", "col.c-time { width: 150px; }", "col.c-user { width: 160px; }", "col.c-act { width: 160px; }",
		".xclip.is-clipped:focus-within .xc-pop", "text-overflow: ellipsis"} {
		if !strings.Contains(string(css), want) {
			t.Errorf("app.css lacks %q", want)
		}
	}
}

// CVSS scores: severity bands, "≈" for scores estimated from the level,
// sorting by score.
func TestVulnScores(t *testing.T) {
	runNode(t, jsDecls(t, "scoreSeverity", "vulnScore", "const SEV_RANK", "sortVulns")+`
const fail = (m) => { console.log(m); process.exit(1); };
const eq = (a, b, msg) => { if (JSON.stringify(a) !== JSON.stringify(b)) fail(msg + ': ' + JSON.stringify(a) + ' != ' + JSON.stringify(b)); };
eq([9, 8.9, 7, 6.9, 4, 3.9, 0.1, 0, 'x'].map(scoreSeverity), ['CRITICAL', 'HIGH', 'HIGH', 'MEDIUM', 'MEDIUM', 'LOW', 'LOW', 'NONE', 'UNKNOWN'], 'bands');
const c = vulnScore({ score: 9.81, score_source: 'cvss' });
eq([c.text, c.sev, c.approx], ['9.8', 'CRITICAL', false], 'cvss');
const s = vulnScore({ score: 7, score_source: 'severity' });
eq([s.text, s.approx, s.title], ['≈ 7.0', true, 'оценка по уровню, CVSS нет'], 'estimated from severity');
eq(vulnScore({ score: null }).text, '—', 'null score');
eq(vulnScore({ score: 'abc' }).value, null, 'junk score');
eq(vulnScore({}).value, null, 'no score');
eq(vulnScore({ score: 0 }).text, '0.0', 'zero is a score');
const list = [{ id: 'a', score: 5, severity: 'MEDIUM' }, { id: 'b', score: null, severity: 'CRITICAL' }, { id: 'c', score: 9.8 }, { id: 'd', score: 5, severity: 'HIGH' }, { id: 'e' }];
eq(sortVulns(list).map((v) => v.id), ['c', 'd', 'a', 'b', 'e'], 'score desc, then severity, then id');
if (sortVulns(list) === list) fail('must copy');
eq(sortVulns(null), [], 'null list');
`)
}

// Settings forms: lifecycle explanation, validation of the settings, the
// lifecycle policy and notification channels (secrets kept when empty).
func TestSettingsForms(t *testing.T) {
	src := jsDeclsFrom(t, "static/admin-settings.js", "const LIMITS", "parseIntField", "parseScore", "normTags", "lifecycleSentence",
		"validateLifecycle", "validateSettings", "scoreHint", "const CHANNEL_TYPES", "const CHANNEL_EVENTS", "secretIsSet", "const RESERVED_HEADERS", "parseHeaders", "validateChannel", "reportName")
	runNode(t, src+`
const fail = (m) => { console.log(m); process.exit(1); };
const eq = (a, b, msg) => { if (JSON.stringify(a) !== JSON.stringify(b)) fail(msg + ': ' + JSON.stringify(a) + ' != ' + JSON.stringify(b)); };
eq(lifecycleSentence({ enabled: true, keep_days: 90, keep_min: 10, exclude_tags: ['latest'] }),
  'Удаляем образы старше 90 дней, но в каждом репозитории оставляем минимум 10 последних; теги latest не трогаем', 'example sentence');
eq(lifecycleSentence({ enabled: true, keep_days: 1, keep_min: 1, exclude_tags: [] }),
  'Удаляем образы старше 1 дня, но в каждом репозитории оставляем минимум 1 последний', 'singular');
eq(lifecycleSentence({ enabled: true, keep_days: 21, keep_min: 0, exclude_tags: ['latest', ' stable ', 'latest', ''] }),
  'Удаляем образы старше 21 дня; теги latest, stable не трогаем', 'days only, tags normalized');
eq(lifecycleSentence({ enabled: true, keep_days: 0, keep_min: 3 }), 'Удаляем все образы, кроме 3 последних в каждом репозитории', 'min only');
eq(lifecycleSentence({ enabled: true, keep_days: 0, keep_min: 1 }), 'Удаляем все образы, кроме 1 последнего в каждом репозитории', 'min only, singular');
eq(lifecycleSentence({ enabled: false, keep_days: 90 }), 'Автоматическая очистка выключена — образы не удаляются', 'disabled');
eq(lifecycleSentence(null), 'Автоматическая очистка выключена — образы не удаляются', 'null');
eq(lifecycleSentence({ enabled: true, keep_days: 0, keep_min: 0 }), 'Срок хранения и минимум не заданы — политика ничего не удаляет', 'nothing set');
eq(lifecycleSentence({ enabled: true, keep_days: 30, keep_min: 0, exclude_tags: ['latest'], include_tags: ['*dev*', 'team-dev*'] }),
  'Удаляем образы старше 30 дней; теги latest не трогаем; только образы с тегами *dev*, team-dev*', 'include scope sentence');

const good = { audit_retention_days: '365', scan_report_retention_days: '0', notification_log_retention_days: '', lifecycle_interval_hours: '24',
  lifecycle_default: { enabled: true, keep_days: '90', keep_min: '10', exclude_tags: ['latest', 'release-*'], include_tags: ['*dev*'] } };
const v = validateSettings(good);
eq(v.errors, {}, 'valid settings');
eq(v.body, { audit_retention_days: 365, scan_report_retention_days: 0, notification_log_retention_days: 0, lifecycle_interval_hours: 24,
  lifecycle_default: { enabled: true, keep_days: 90, keep_min: 10, exclude_tags: ['latest', 'release-*'], include_tags: ['*dev*'] } }, 'settings body');
const bad = validateSettings({ audit_retention_days: '-1', scan_report_retention_days: '1.5', notification_log_retention_days: 'abc', lifecycle_interval_hours: '0',
  lifecycle_default: { enabled: true, keep_days: '0', keep_min: '0', exclude_tags: ['a b'], include_tags: ['x y'] } });
eq(Object.keys(bad.errors).sort(), ['audit_retention_days', 'lifecycle_default.exclude_tags', 'lifecycle_default.include_tags', 'lifecycle_default.keep_days', 'lifecycle_interval_hours',
  'notification_log_retention_days', 'scan_report_retention_days'], 'invalid settings');
eq(validateSettings(Object.assign({}, good, { lifecycle_interval_hours: '' })).errors.lifecycle_interval_hours, 'Укажите значение', 'interval required');
eq(validateSettings(Object.assign({}, good, { audit_retention_days: '36501' })).errors.audit_retention_days, 'Допустимо от 0 до 36500', 'retention max');
eq(validateLifecycle({ enabled: false, keep_days: '0', keep_min: '0' }).errors, {}, 'disabled policy needs no limits');
eq(validateLifecycle({ keep_days: '30', keep_min: '', exclude_tags: [] }).body, { enabled: true, keep_days: 30, keep_min: 0, exclude_tags: [], include_tags: [] }, 'custom policy body');
eq(validateLifecycle({ keep_days: '30', keep_min: '1', include_tags: ['*dev*', ' team-dev* ', '*dev*'] }).body,
  { enabled: true, keep_days: 30, keep_min: 1, exclude_tags: [], include_tags: ['*dev*', 'team-dev*'] }, 'include tags normalized');
eq(validateLifecycle({ keep_days: '30', include_tags: ['bad tag'] }).errors.include_tags,
  'Недопустимый тег «bad tag»: буквы, цифры, «.», «_», «-» и маски * ?', 'include tag invalid');

eq([parseScore('7,5').value, parseScore('').value, parseScore('10').value, !!parseScore('11').error, !!parseScore('-1').error, !!parseScore('x').error], [7.5, 0, 10, true, true, true], 'scores');
eq(scoreHint(9), 'балл ≥ 9.0 — Critical', 'hint critical');
eq(scoreHint(7), 'балл ≥ 7.0 — High и выше', 'hint high');
eq(scoreHint(4.5), 'балл ≥ 4.5 — Medium и выше', 'hint medium');
eq(scoreHint(0), 'все уязвимости, включая без балла', 'hint all');

const tg = { type: 'telegram', name: ' Дежурные ', enabled: true, min_score: '7', events: ['scan_vulnerable', 'policy_block', 'evil'],
  config: { bot_token: '123456789:' + 'A'.repeat(35), chat_id: '-1001234567890', message_thread_id: '' } };
let c = validateChannel(tg, null);
eq(c.errors, {}, 'valid telegram');
eq(c.body, { type: 'telegram', name: 'Дежурные', enabled: true, min_score: 7, events: ['scan_vulnerable', 'policy_block'],
  config: { bot_token: '123456789:' + 'A'.repeat(35), chat_id: '-1001234567890', message_thread_id: null } }, 'telegram body');
eq(validateChannel(Object.assign({}, tg, { config: { chat_id: '@my_channel', message_thread_id: '42' } }), null).errors, { 'config.bot_token': 'Обязательное поле' }, 'new channel needs the token');
const stored = { id: 3, type: 'telegram', config: { bot_token: { set: true }, chat_id: '-100' } };
c = validateChannel(Object.assign({}, tg, { config: { bot_token: '', chat_id: '@my_channel', message_thread_id: '42' } }), stored);
eq(c.errors, {}, 'stored secret may stay empty');
eq(c.body.config, { chat_id: '@my_channel', message_thread_id: 42 }, 'empty secret omitted (kept), thread id numeric');
eq(Object.keys(validateChannel(Object.assign({}, tg, { name: '', min_score: '11', events: [], config: { bot_token: 'nope', chat_id: 'abc' } }), null).errors).sort(),
  ['config.bot_token', 'config.chat_id', 'events', 'min_score', 'name'], 'invalid telegram');
eq(validateChannel({ type: 'slack', name: 's', enabled: true, min_score: '0', events: ['scan_vulnerable'], config: { webhook_url: 'http://hooks.slack.com/x' } }, null).errors,
  { 'config.webhook_url': 'Нужен адрес https://…' }, 'slack is https only');
eq(validateChannel({ type: 'bitrix24', name: 'b', enabled: true, min_score: '4', events: ['policy_block'], config: { webhook_url: 'https://portal.bitrix24.ru/x/', dialog_id: 'chat12' } }, null).errors,
  { 'config.webhook_url': 'Ожидается адрес вида https://portal.bitrix24.ru/rest/1/<ключ>/' }, 'bitrix needs /rest/');
eq(validateChannel({ type: 'bitrix24', name: 'b', enabled: true, min_score: '4', events: ['policy_block'], config: { webhook_url: 'https://portal.bitrix24.ru/rest/1/key/', dialog_id: 'chat12' } }, null).errors, {}, 'valid bitrix');
const wh = validateChannel({ type: 'webhook', name: 'w', enabled: false, min_score: '', events: ['scan_vulnerable'],
  config: { url: 'https://ci.example.com/hook', secret: '', headers: 'X-Token: abc\n\nX-Env: prod' } }, null);
eq(wh.errors, {}, 'valid webhook');
eq(wh.body.config, { url: 'https://ci.example.com/hook', headers: { 'X-Token': 'abc', 'X-Env': 'prod' } }, 'webhook: empty optional secret omitted, headers parsed');
eq(Object.keys(validateChannel({ type: 'webhook', name: 'w', enabled: true, min_score: '0', events: ['scan_vulnerable'],
  config: { url: 'https://u:p@ci.example.com/', headers: 'Content-Type: x' } }, null).errors).sort(), ['config.headers', 'config.url'], 'credentials in URL, reserved header');
eq(validateChannel({ type: 'evil', name: 'x', min_score: '0', events: ['scan_vulnerable'] }, null).errors.type, 'Выберите тип канала', 'unknown type');
eq(validateChannel({ type: '__proto__', name: 'x', min_score: '0', events: ['scan_vulnerable'] }, null).errors.type, 'Выберите тип канала', 'prototype type');
eq(reportName('images', 'svc/x', 'csv', new Date(2026, 9, 22)), 'anchorage-vulnerabilities-images-svc_x-2026-10-22.csv', 'report name');
eq(reportName('packages', '', 'json', new Date(2026, 0, 2)), 'anchorage-vulnerabilities-packages-2026-01-02.json', 'report name, all projects');
`)
}

// Report download: fetched with the session's credentials, saved through a
// Blob URL and a temporary <a download> (never HTML); CSV gets a UTF-8 BOM
// for Excel; an HTTP error is an ApiError.
func TestDownloadReport(t *testing.T) {
	src := jsDeclsFrom(t, "static/admin-settings.js", "saveBlob", "downloadReport")
	if regexp.MustCompile(`innerHTML|outerHTML|insertAdjacentHTML|document\.write|location\s*=|window\.open`).MatchString(src) {
		t.Fatalf("download helpers must not parse HTML or navigate:\n%s", src)
	}
	runNode(t, src+`
const fail = (m) => { console.log(m); process.exit(1); };
class ApiError extends Error { constructor(status, msg, detail) { super(msg); this.status = status; this.detail = detail; } }
const humanStatus = (s) => 'HTTP ' + s;
const events = [];
let saved = null;
URL.createObjectURL = (b) => { saved = b; events.push('create'); return 'blob:test-1'; };
URL.revokeObjectURL = (u) => events.push('revoke ' + u);
globalThis.setTimeout = (f) => f();
const made = [];
globalThis.document = {
  createElement: (tag) => { const el = { tag, style: {}, click() { events.push('click ' + this.href + ' ' + this.download); }, remove() { events.push('remove'); } }; made.push(el); return el; },
  body: { appendChild: (el) => events.push('append ' + el.tag) },
};
let calls = [];
let reply = { ok: true, status: 200, blob: async () => new Blob(['\ufeffимя,балл\nnginx,9.8\n']), json: async () => ({}) };
globalThis.request = async (...args) => { calls.push(args); return reply; };
(async () => {
  await downloadReport('/api/v1/reports/vulnerabilities?type=images&format=csv', 'r.csv', 'csv');
  if (JSON.stringify(calls[0]) !== JSON.stringify(['GET', '/api/v1/reports/vulnerabilities?type=images&format=csv', null, 'text/csv'])) fail('request ' + JSON.stringify(calls[0]));
  if (made.length !== 1 || made[0].tag !== 'a' || made[0].download !== 'r.csv' || made[0].href !== 'blob:test-1') fail('anchor ' + JSON.stringify(made));
  if (events.join('|') !== 'create|append a|click blob:test-1 r.csv|remove|revoke blob:test-1') fail('events ' + events.join('|'));
  const bytes = new Uint8Array(await saved.arrayBuffer());
  if (bytes[0] !== 0xef || bytes[1] !== 0xbb || bytes[2] !== 0xbf || bytes[3] === 0xef) fail('CSV must start with exactly one UTF-8 BOM: ' + bytes.slice(0, 6));
  if (!/^text\/csv/.test(saved.type)) fail('csv type ' + saved.type);
  if ((await saved.text()).replace(/^\ufeff/, '') !== 'имя,балл\nnginx,9.8\n') fail('csv body');
  reply = { ok: true, status: 200, blob: async () => new Blob(['{"items":[]}']) };
  await downloadReport('/x?format=json', 'r.json', 'json');
  if (saved.type !== 'application/json' || (await saved.text()) !== '{"items":[]}') fail('json blob');
  reply = { ok: false, status: 403, json: async () => ({ error: 'нет прав' }) };
  try { await downloadReport('/x', 'r.csv', 'csv'); fail('no error'); } catch (e) {
    if (!(e instanceof ApiError) || e.status !== 403 || e.detail !== 'нет прав') fail('error ' + e);
  }
})().catch((e) => fail(String(e && e.stack || e)));
`)
}

func getDocsList(t *testing.T, url string) []struct{ Slug, Title, File string } {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(resp.Header.Get("Content-Type"), "application/json") {
		t.Fatalf("%s: %d %q", url, resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	var list []struct{ Slug, Title, File string }
	if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
		t.Fatal(err)
	}
	return list
}

func getDocBody(t *testing.T, url string) (int, string) {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode == 200 {
		if ct := resp.Header.Get("Content-Type"); ct != "text/markdown; charset=utf-8" {
			t.Errorf("%s: content-type %q", url, ct)
		}
		if resp.Header.Get("X-Content-Type-Options") != "nosniff" || !strings.Contains(resp.Header.Get("Content-Security-Policy"), "sandbox") {
			t.Errorf("%s: missing nosniff/sandbox headers", url)
		}
	}
	return resp.StatusCode, string(b)
}

func TestDocsEndpointsLanguages(t *testing.T) {
	srv := newServer(t)
	ruList := getDocsList(t, srv.URL+"/ui/docs")
	enList := getDocsList(t, srv.URL+"/ui/docs?lang=en")
	if len(ruList) != len(docs.Pages) || len(enList) != len(docs.Pages) {
		t.Fatalf("lists: ru %d, en %d, want %d", len(ruList), len(enList), len(docs.Pages))
	}
	for i, p := range docs.Pages {
		if ruList[i].Slug != p.Slug || ruList[i].Title != p.Title || ruList[i].File != p.File {
			t.Errorf("ru %d: %+v", i, ruList[i])
		}
		if enList[i].Slug != p.Slug || enList[i].Title != p.TitleEn || enList[i].Title == "" || enList[i].File != p.File {
			t.Errorf("en %d: %+v, want title %q", i, enList[i], p.TitleEn)
		}
	}
	// Unknown / malformed lang means the default (Russian).
	for _, q := range []string{"?lang=", "?lang=de", "?lang=EN", "?lang=en-US", "?lang=ru", "?lang[]=en"} {
		list := getDocsList(t, srv.URL+"/ui/docs"+q)
		for i, p := range docs.Pages {
			if list[i].Title != p.Title {
				t.Errorf("%s: page %d title %q, want %q", q, i, list[i].Title, p.Title)
			}
		}
	}

	for _, p := range docs.Pages {
		_, ru, _ := docs.Lookup(p.Slug)
		_, en, _ := docs.LookupLang(p.Slug, "en")
		wantEn, err := docs.FS.ReadFile(p.FileEn)
		if err != nil || string(en) != string(wantEn) || string(en) == string(ru) {
			t.Fatalf("%s: English source not distinct (%v)", p.Slug, err)
		}
		if code, body := getDocBody(t, srv.URL+"/ui/docs/"+p.Slug+"?lang=en"); code != 200 || body != string(en) {
			t.Errorf("%s en: %d (%d bytes)", p.Slug, code, len(body))
		}
		for _, q := range []string{"", "?lang=ru", "?lang=xx", "?lang=En"} {
			if code, body := getDocBody(t, srv.URL+"/ui/docs/"+p.Slug+q); code != 200 || body != string(ru) {
				t.Errorf("%s%s: %d, want Russian body", p.Slug, q, code)
			}
		}
	}

	for _, bad := range []string{"nope", "REVIEW", "review", "PLAN", "plan", "REVIEW.md", "en", "..%2FREVIEW.md", "en%2FGUIDE.md", "GUIDE.md"} {
		for _, q := range []string{"", "?lang=en"} {
			if code, _ := getDocBody(t, srv.URL+"/ui/docs/"+bad+q); code != http.StatusNotFound {
				t.Errorf("%s%s: status %d, want 404", bad, q, code)
			}
		}
	}
}

func TestDocsEnglishFallback(t *testing.T) {
	saved := docs.Pages
	t.Cleanup(func() { docs.Pages = saved })
	docs.Pages = append(append([]docs.Page(nil), saved...),
		docs.Page{Slug: "untranslated", Title: "Без перевода", File: "GUIDE.md", FileEn: "en/MISSING.md"})
	srv := newServer(t)

	_, ru, _ := docs.Lookup("guide")
	if code, body := getDocBody(t, srv.URL+"/ui/docs/untranslated?lang=en"); code != 200 || body != string(ru) {
		t.Errorf("fallback: %d, body is Russian guide: %v", code, body == string(ru))
	}
	list := getDocsList(t, srv.URL+"/ui/docs?lang=en")
	if last := list[len(list)-1]; last.Slug != "untranslated" || last.Title != "Без перевода" {
		t.Errorf("fallback title: %+v", last)
	}
}

// Images tab: multi-arch structure helpers (platform labels from index
// metadata, attestation entries skipped, total size, layer type names,
// attestation summary) and the disclosure wiring.
func TestImageStructureHelpers(t *testing.T) {
	runNode(t, jsDecls(t, "isAttestationDesc", "platformLabel", "imagePlatforms", "imageSize", "layerType", "layersTotal", "attestationSummary")+`
const fail = (m) => { console.log(m); process.exit(1); };
const eq = (a, b, msg) => { if (JSON.stringify(a) !== JSON.stringify(b)) fail(msg + ': ' + JSON.stringify(a) + ' != ' + JSON.stringify(b)); };
const meta = { manifests: [
  { digest: 'sha256:a', platform: { os: 'linux', architecture: 'amd64' } },
  { digest: 'sha256:b', platform: { os: 'linux', architecture: 'arm64', variant: 'v8' } },
  { digest: 'sha256:c', platform: { os: 'unknown', architecture: 'unknown' }, annotations: { 'vnd.docker.reference.type': 'attestation-manifest' } },
  { digest: 'sha256:d', annotations: { 'vnd.docker.reference.type': 'attestation-manifest' } },
  { digest: 'sha256:e' },
  null,
] };
eq(imagePlatforms(meta), ['linux/amd64', 'linux/arm64/v8', '—'], 'platforms of an index');
eq(imagePlatforms({ tags: ['x'] }), [], 'single image');
eq(imagePlatforms(null), [], 'no metadata');
eq(imagePlatforms({ manifests: 'x' }), [], 'bad manifests');
eq(isAttestationDesc({ platform: { os: 'unknown', architecture: 'unknown' } }), true, 'unknown platform');
eq(isAttestationDesc({ platform: { os: 'linux', architecture: 'unknown' } }), false, 'half unknown');
eq(platformLabel({ os: 'windows', architecture: 'amd64', variant: '' }), 'windows/amd64', 'empty variant');
eq(platformLabel({}), '—', 'empty platform');
eq(platformLabel({ os: 5 }), '—', 'non-string');
eq(imageSize({ size: 10, total_size: 300 }), 300, 'total size');
eq(imageSize({ size: 10 }), 10, 'older server');
eq(imageSize({ size: 10, total_size: null }), 10, 'null total');
eq(imageSize({ size: 10, total_size: 'x' }), 10, 'bad total');
eq(imageSize(null), 0, 'null');
eq(layerType('application/vnd.oci.image.layer.v1.tar+gzip'), 'tar+gzip', 'oci gzip');
eq(layerType('application/vnd.oci.image.layer.v1.tar+zstd'), 'tar+zstd', 'oci zstd');
eq(layerType('application/vnd.docker.image.rootfs.diff.tar.gzip'), 'tar.gzip', 'docker');
eq(layerType('application/vnd.docker.image.rootfs.foreign.diff.tar.gzip'), 'внешний tar.gzip', 'foreign');
eq(layerType('application/vnd.oci.image.layer.nondistributable.v1.tar+gzip'), 'внешний tar+gzip', 'nondistributable');
eq(layerType('application/vnd.in-toto+json'), 'in-toto', 'in-toto');
eq(layerType('application/vnd.cncf.helm.chart.content.v1.tar+gzip'), 'cncf.helm.chart.content.v1.tar+gzip', 'unknown type');
eq(layerType(''), '—', 'empty');
eq(layersTotal([{ size: 5 }, { size: '7' }, { size: -3 }, null, {}]), 12, 'layers total');
eq(layersTotal(undefined), 0, 'no layers');
eq(attestationSummary([{ type: 'attestation', types: ['provenance', 'sbom'] }, { type: 'signature', types: ['signature'] }, { type: 'sbom' }]),
  'provenance, SBOM, подпись', 'summary');
eq(attestationSummary([{ type: '__proto__' }, {}]), 'аттестация', 'unknown kinds');
eq(attestationSummary(null), '', 'none');
setLang('en');
eq(attestationSummary([{ types: ['signature', 'attestation'] }]), 'signature, attestation', 'english');
eq(layerType('application/vnd.docker.image.rootfs.foreign.diff.tar.gzip'), 'foreign tar.gzip', 'english foreign');
`)
	b, _ := files.ReadFile("static/app.js")
	src := string(b)
	for _, want := range []string{
		"'aria-expanded': 'false', 'aria-controls': panel.id", // disclosures name their panel
		"imgDisclosure(t('Слои ({n})'",                        // collapsed «Слои» per platform / image
		"imageStructure(full, mayScan,",                       // rendered in the detail row
		"fmtBytes(imageSize(a))",                              // the row shows the total of an index
		"imagePlatforms(a.metadata)",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("app.js lacks %q", want)
		}
	}
}

// Image repositories: the repository route keeps '/' in names, the old
// images tab still resolves; links, sort parameter, the pull command (R8-1
// validation and quoting) and the compact platform summary.
func TestImageRepoRoutesAndHelpers(t *testing.T) {
	b, err := files.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	block := regexp.MustCompile(`(?s)\nconst routes = \[.*?\n\];\n`).Find(b)
	if block == nil {
		t.Fatal("routes not found in app.js")
	}
	var stubs []string
	for _, m := range regexp.MustCompile(`fn: (view\w+)`).FindAllSubmatch(block, -1) {
		stubs = append(stubs, "function "+string(m[1])+"() {}")
	}
	runNode(t, strings.Join(stubs, "\n")+string(block)+jsDecls(t, "const REPO_SORTS", "imageRepoHref", "repoSortParam", "repoPullCommand", "nPlatforms",
		"isAttestationDesc", "platformLabel", "imagePlatforms", "imagePlatformSummary")+`
const fail = (m) => { console.log(m); process.exit(1); };
const eq = (a, b, msg) => { if (JSON.stringify(a) !== JSON.stringify(b)) fail(msg + ': ' + JSON.stringify(a) + ' != ' + JSON.stringify(b)); };
const resolve = (path) => {
  const r = routes.find((x) => x.re.test(path));
  if (!r) return null;
  return [r.fn.name, ...path.match(r.re).slice(1).map((x) => (x === undefined ? undefined : decodeURIComponent(x)))];
};
eq(resolve('/projects/global/images'), ['viewProject', 'global', 'images'], 'level 1');
eq(resolve('/projects/global'), ['viewProject', 'global', undefined], 'project');
eq(resolve('/projects/global/images/composer'), ['viewImageRepo', 'global', 'composer'], 'level 2');
eq(resolve('/projects/global/images/tools/php%20x'), ['viewImageRepo', 'global', 'tools/php x'], 'level 2 with slash');
if (!routes.find((r) => r.fn.name === 'viewImageRepo').pub) fail('repository route must be public like the project page');

eq(imageRepoHref('global', 'tools/composer'), '#/projects/global/images/tools/composer', 'href');
eq(imageRepoHref('a b', 'x/y z', 'artifact=5'), '#/projects/a%20b/images/x/y%20z?artifact=5', 'href with query');
eq(imageRepoHref('p', 'r', new URLSearchParams({ digest: 'sha256:ab' })), '#/projects/p/images/r?digest=sha256%3Aab', 'href with params');
eq(repoSortParam('size'), 'size', 'sort size');
eq(repoSortParam('__proto__'), 'updated', 'sort proto');
eq(repoSortParam(null), 'updated', 'sort none');

const dg = 'sha256:' + 'a'.repeat(64);
eq(repoPullCommand('reg.example:5000', 'global', 'composer', { tags: ['2', 'latest'], digest: dg }), "docker pull 'reg.example:5000/global/composer:latest'", 'latest preferred');
eq(repoPullCommand('reg', 'global', 'tools/php', { tags: ["x'$(id)'", '8.2-apache'], digest: dg }), "docker pull 'reg/global/tools/php:8.2-apache'", 'bad tag skipped');
eq(repoPullCommand('reg', 'global', 'php', { tags: [], digest: dg }), "docker pull 'reg/global/php@" + dg + "'", 'digest fallback');
eq(repoPullCommand('reg', 'global', 'php', null), '', 'no latest');
eq(repoPullCommand('reg', 'global', 'PHP', { tags: ['1'] }), '', 'invalid repository');
eq(repoPullCommand('reg', "g'x", 'php', { tags: ['1'] }), '', 'invalid project');
eq(repoPullCommand('reg host', 'g', 'php', { tags: ['1'] }), '', 'invalid host');

const idx = { manifests: [
  { digest: 'sha256:a', platform: { os: 'linux', architecture: 'amd64' } },
  { digest: 'sha256:b', platform: { os: 'linux', architecture: 'arm', variant: 'v6' } },
  { digest: 'sha256:c', platform: { os: 'unknown', architecture: 'unknown' } },
] };
eq(imagePlatformSummary(idx), { label: '2 платформы', list: ['linux/amd64', 'linux/arm/v6'] }, 'index summary');
eq(imagePlatformSummary({ os: 'linux', architecture: 'amd64' }), { label: 'linux/amd64', list: ['linux/amd64'] }, 'single image');
eq(imagePlatformSummary({}), null, 'unknown');
eq(imagePlatformSummary(null), null, 'no metadata');
eq(nPlatforms(6), '6 платформ', 'ru many');
setLang('en');
eq(nPlatforms(1), '1 platform', 'en one');
eq(nPlatforms(6), '6 platforms', 'en many');
`)
	src := string(b)
	for _, want := range []string{
		"repo ? tabImageRepo(pp, b, repo) : tabImages(pp, b)",            // the images tab has two levels
		"countOf(p, 'repositories') ?? countOf(p, 'images')",             // the tab badge counts repositories
		"'/repositories?' + qs",                                          // level 1: server-side search, sort, pages
		"repository: repo,",                                              // level 2: exact repository filter
		"query.get('artifact')",                                          // deep links open one image
		"'aria-expanded': 'false', 'aria-controls': detail.id",           // expanders
		"location.replace(imageRepoHref(p.name, query.get('repo'), qs))", // old ?repo= links
	} {
		if !strings.Contains(src, want) {
			t.Errorf("app.js lacks %q", want)
		}
	}
	css, _ := files.ReadFile("static/app.css")
	if !strings.Contains(string(css), "table.stack-sm td[data-label]::before { content: attr(data-label);") {
		t.Error("app.css lacks the stacked rows of narrow screens")
	}
}

// Seal text and size: every count up to 9999 is shown exactly, larger ones
// in whole thousands / millions (rounded down, at most four characters);
// the size step follows the text length (2: round seal, 3 and 4: ovals).
func TestCveSealSizing(t *testing.T) {
	runNode(t, jsDecls(t, "cveCount", "sealSize")+`
const fail = (m) => { console.log(m); process.exit(1); };
const eq = (a, b, msg) => { if (JSON.stringify(a) !== JSON.stringify(b)) fail(msg + ': ' + JSON.stringify(a) + ' != ' + JSON.stringify(b)); };
const ns = [0, 7, 42, 318, 1204, 9999, 10000, 10999, 54321, 999999, 1000000, 3500000, 999999999, 1e9, 5e12, -3, 'x', null, undefined, 12.7, '318'];
eq(ns.map(cveCount), ['0', '7', '42', '318', '1204', '9999', '10k', '10k', '54k', '999k', '1M', '3M', '999M', '1B+', '1B+', '0', '0', '0', '0', '12', '318'], 'cveCount');
for (const n of ns) if (cveCount(n).length > 4) fail('more than four characters: ' + n + ' -> ' + cveCount(n));
eq(['0', '7', '42', '318', '1204', '9999', '10k', '999k', '1B+'].map(sealSize), [2, 2, 2, 3, 4, 4, 3, 4, 3], 'sealSize');
eq(sealSize(''), 2, 'empty text');
`)
	// Every size step has its CSS, with a text size of at least 11px.
	b, _ := files.ReadFile("static/app.css")
	css := string(b)
	for _, want := range []string{".cve.s3 {", ".cve.s4 {", "font-size: 11.5px", "preserveAspectRatio='none'"} {
		if !strings.Contains(css, want) {
			t.Errorf("app.css lacks %q", want)
		}
	}
	for _, m := range regexp.MustCompile(`\.cve(?:\.s\d)? \{[^}]*font-size: ([\d.]+)px`).FindAllStringSubmatch(css, -1) {
		if v, _ := strconv.ParseFloat(m[1], 64); v < 11 {
			t.Errorf("seal text below 11px: %s", m[0])
		}
	}
}

// Copy controls: one icon button (copyButton) everywhere — no text
// «Копировать» buttons and no hand-made copy buttons left in the scripts.
func TestCopyButtons(t *testing.T) {
	for _, f := range i18nScripts {
		b, err := files.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		src := string(b)
		for _, bad := range []string{"t('Копировать'))", "'⧉'", "copyText(r.", "copyText(res.", "copy-dg"} {
			if strings.Contains(src, bad) {
				t.Errorf("%s still has %q", f, bad)
			}
		}
		if f != "static/app.js" && strings.Contains(src, "copyText(") {
			t.Errorf("%s calls copyText directly: use copyButton", f)
		}
	}
	b, _ := files.ReadFile("static/app.js")
	if n := strings.Count(string(b), "copyText("); n != 2 { // the definition and copyButton
		t.Errorf("copyText used outside copyButton: %d occurrences", n)
	}
}
