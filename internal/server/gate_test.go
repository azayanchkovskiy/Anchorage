package server_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"anchorage/internal/config"
	"anchorage/internal/server"
	"anchorage/internal/storage"
	"anchorage/internal/store/storetest"
)

// By default (ui.anonymous_browse off) the web panel needs a login: the
// REST API and the docs answer 401 to anonymous callers, while the
// sign-in endpoints, the login page itself and anonymous pulls of public
// images and packages keep working.
func TestLoginGate(t *testing.T) {
	ctx := context.Background()
	st, err := storetest.Open(t)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	blobs, err := storage.NewFS(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var handler http.Handler
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { handler.ServeHTTP(w, r) }))
	defer ts.Close()
	cfg := config.Default()
	cfg.ExternalURL = ts.URL
	cfg.Admin.Username, cfg.Admin.Password = "admin", "Adminpass123"
	srv, err := server.New(ctx, cfg, st, blobs, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	handler = srv.Handler

	do := func(method, path, user string, body string, ui bool) (*http.Response, string) {
		t.Helper()
		req, _ := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
		if user != "" {
			req.SetBasicAuth(user, "Adminpass123")
		}
		if ui {
			req.Header.Set("X-Requested-With", "XMLHttpRequest")
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp, string(b)
	}
	// A public project with nothing in it: anonymous pulls are still allowed.
	if resp, b := do("POST", "/api/v1/projects", "admin", `{"name":"pub","public":true}`, false); resp.StatusCode != 201 {
		t.Fatalf("create: %d %s", resp.StatusCode, b)
	}

	for _, p := range []string{"/api/v1/projects", "/api/v1/projects/pub", "/api/v1/search?q=x", "/api/v1/ecosystems", "/api/v1/groups", "/ui/docs"} {
		resp, b := do("GET", p, "", "", true)
		if resp.StatusCode != 401 {
			t.Errorf("anonymous %s: %d %s", p, resp.StatusCode, b)
		}
		if resp.Header.Get("WWW-Authenticate") != "" {
			t.Errorf("%s: the web UI must get no Basic challenge", p)
		}
		if resp, _ := do("GET", p, "", "", false); resp.Header.Get("WWW-Authenticate") == "" {
			t.Errorf("%s: API clients get a Basic challenge", p)
		}
		if resp, b := do("GET", p, "admin", "", false); resp.StatusCode != 200 {
			t.Errorf("signed in %s: %d %s", p, resp.StatusCode, b)
		}
	}
	// The login window: index, static files, reduced system information.
	for _, p := range []string{"/", "/ui/"} {
		if resp, _ := do("GET", p, "", "", false); resp.StatusCode != 200 {
			t.Errorf("%s: %d", p, resp.StatusCode)
		}
	}
	resp, b := do("GET", "/api/v1/systeminfo", "", "", true)
	var info map[string]any
	if resp.StatusCode != 200 || json.Unmarshal([]byte(b), &info) != nil || info["limited"] != true || info["version"] != nil || info["storage_driver"] != nil {
		t.Fatalf("anonymous systeminfo: %d %s", resp.StatusCode, b)
	}
	if resp, b := do("GET", "/api/v1/systeminfo", "admin", "", false); resp.StatusCode != 200 || !strings.Contains(b, `"version"`) {
		t.Fatalf("signed-in systeminfo: %d %s", resp.StatusCode, b)
	}
	if resp, _ := do("GET", "/api/v1/me", "", "", true); resp.StatusCode != 401 {
		t.Errorf("anonymous me: %d", resp.StatusCode)
	}
	if resp, b := do("GET", "/api/v1/auth/providers", "", "", true); resp.StatusCode != 200 {
		t.Errorf("providers: %d %s", resp.StatusCode, b)
	}
	if resp, b := do("POST", "/api/v1/auth/login", "", `{"username":"admin","password":"Adminpass123"}`, true); resp.StatusCode != 200 {
		t.Errorf("login: %d %s", resp.StatusCode, b)
	}
	// Registry and package protocols keep anonymous access to public projects.
	if resp, b := do("GET", "/v2/pub/app/tags/list", "", "", false); resp.StatusCode == 401 {
		t.Errorf("anonymous docker pull of a public project: %d %s", resp.StatusCode, b)
	}
	if resp, b := do("GET", "/repository/pypi/pub/simple/", "", "", false); resp.StatusCode == 401 {
		t.Errorf("anonymous pypi index of a public project: %d %s", resp.StatusCode, b)
	}
}
