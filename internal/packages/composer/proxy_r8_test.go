package composer

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"anchorage/internal/app"
	"anchorage/internal/packages/pkgutil/pkgtest"
	"anchorage/internal/store"
)

func TestSafeProxyVersion(t *testing.T) {
	for _, v := range []string{"1.0.0", "v2.0.0-beta1", "1.0.0.0", "dev-main", "dev-feature/x", "dev-a/b/c",
		"1.x-dev", "9999999-dev", "1.9999999.9999999.9999999-dev", "2.0.0+build.1", "dev-fix_1"} {
		if !SafeProxyVersion(v) {
			t.Errorf("%q rejected", v)
		}
	}
	for _, v := range []string{"", "dev-x'$(id)'", "1.0`id`", "1.0;id", "1.0 0", "dev-x|sh", "dev-$HOME", "-1.0",
		".1", "~1.0", "1.0/x", "feature/x-dev", "dev-a//b", "dev-a/", "dev-a/.b", "1..0", "1.0.", "dev-x\n",
		"dev-ü", "1.0&", "dev-{a,b}", "dev-a\\b", "dev-a%2Fb", "dev-a:b", "dev-a@b", "dev-a#b", "dev-a?b", "dev-a*",
		strings.Repeat("1", 129)} {
		if SafeProxyVersion(v) {
			t.Errorf("%q accepted", v)
		}
	}
}

// logBuf is a concurrency-safe log sink.
type logBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// R8-1: upstream versions with shell metacharacters are not served in p2,
// not downloaded by proxy-dist and logged once.
func TestR8ProxyDropsUnsafeVersions(t *testing.T) {
	const evil = "dev-x'$(id)'"
	const evilNorm = "1.0.0.0;id" // safe version, unsafe version_normalized
	good := makeZip(t, "", `{"name":"evil/pkg"}`, nil)
	var distHit atomic.Int32
	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("GET /p2/evil/{file}", func(w http.ResponseWriter, r *http.Request) {
		var vs []map[string]any
		d := func(v string) map[string]any {
			return map[string]any{"type": "zip", "url": srv.URL + "/dists/" + url.PathEscape(v), "shasum": sha1hex(good), "reference": "r"}
		}
		if strings.HasSuffix(r.PathValue("file"), "~dev.json") {
			vs = []map[string]any{
				{"name": "evil/pkg", "version": evil, "version_normalized": evil, "dist": d(evil)},
				{"version": "dev-main", "version_normalized": "dev-main", "dist": d("dev-main")},
				{"version": "dev-ok/branch", "version_normalized": "dev-ok/branch", "dist": d("dev-ok/branch")},
			}
		} else {
			vs = []map[string]any{
				{"name": "evil/pkg", "version": "1.0.0", "version_normalized": "1.0.0.0", "dist": d("1.0.0")},
				{"version": "1.0.1", "version_normalized": evilNorm, "dist": d("1.0.1")},
				{"version": "1.0.2", "version_normalized": 102, "dist": d("1.0.2")},
			}
		}
		json.NewEncoder(w).Encode(map[string]any{"minified": "composer/2.0", "packages": map[string]any{"evil/pkg": vs}})
	})
	mux.HandleFunc("GET /dists/{v}", func(w http.ResponseWriter, r *http.Request) {
		distHit.Add(1)
		w.Write(good)
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	logs := &logBuf{}
	var m *Module
	e := pkgtest.New(t, func(d *app.Deps, mx *http.ServeMux) {
		d.Log = slog.New(slog.NewTextHandler(logs, nil))
		m = New(d)
		m.px.allowHTTP, m.px.allowPrivate = true, true
		m.Register(mx)
	})
	e.Private.ComposerProxyURL = srv.URL
	if err := e.Store.UpdateProject(context.Background(), e.Private); err != nil {
		t.Fatal(err)
	}

	r := e.Do("GET", "/repository/composer/proj/p2/evil/pkg~dev.json", pkgtest.Guest, nil)
	e.Expect(r, 200, "p2 dev")
	vs := versionsByVer(t, r, "evil/pkg")
	if len(vs) != 2 || vs["dev-main"] == nil || vs["dev-ok/branch"] == nil || strings.Contains(r.String(), "$(") {
		t.Fatalf("dev p2 must contain only dev-main and dev-ok/branch: %s", r)
	}
	r = e.Do("GET", "/repository/composer/proj/p2/evil/pkg.json", pkgtest.Guest, nil)
	e.Expect(r, 200, "p2")
	vs = versionsByVer(t, r, "evil/pkg")
	if len(vs) != 1 || vs["1.0.0"] == nil || strings.Contains(r.String(), ";id") {
		t.Fatalf("p2 must contain only 1.0.0: %s", r)
	}
	// Logged once per package and upstream document.
	e.Expect(e.Do("GET", "/repository/composer/proj/p2/evil/pkg~dev.json", pkgtest.Guest, nil), 200, "p2 dev again")
	if n := strings.Count(logs.String(), "unsafe characters"); n != 2 {
		t.Fatalf("want 2 warnings (stable and dev document), got %d:\n%s", n, logs)
	}
	if !strings.Contains(logs.String(), `package=evil/pkg`) {
		t.Fatalf("warning without package: %s", logs)
	}

	for _, v := range []string{evil, "1.0.1", "1.0.2"} {
		r = e.Do("GET", "/repository/composer/proj/proxy-dist/evil/pkg/"+url.PathEscape(v)+".zip", pkgtest.Guest, nil)
		e.Expect(r, 404, "proxy-dist "+v)
	}
	if distHit.Load() != 0 {
		t.Fatalf("unsafe versions downloaded from upstream (%d)", distHit.Load())
	}
	if _, err := e.Store.FindArtifact(context.Background(), e.Private.ID, store.FormatComposer, "evil/pkg", evil); err == nil {
		t.Fatal("unsafe version cached")
	}
	e.Expect(e.Do("GET", "/repository/composer/proj/proxy-dist/evil/pkg/dev-ok%2Fbranch.zip", pkgtest.Guest, nil), 200, "safe dev branch")
	e.Expect(e.Do("GET", "/repository/composer/proj/proxy-dist/evil/pkg/1.0.0.zip", pkgtest.Guest, nil), 200, "safe version")
	if distHit.Load() != 2 {
		t.Fatalf("dist hits %d", distHit.Load())
	}
}
