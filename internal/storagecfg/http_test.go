package storagecfg_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"anchorage/internal/auth"
	"anchorage/internal/config"
	"anchorage/internal/server"
	"anchorage/internal/storage"
	"anchorage/internal/store"
	"anchorage/internal/store/storetest"
)

type apiEnv struct {
	t   *testing.T
	srv *httptest.Server
	st  *store.Store
	s   *server.Server
}

func newAPI(t *testing.T) *apiEnv {
	t.Helper()
	st, err := storetest.Open(t)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	cfg := config.Default()
	cfg.Database.Path = ":memory:"
	cfg.ExternalURL = "http://registry.test"
	cfg.Admin.Password = "Admin12345"
	cfg.Scanner.Enabled = false
	blobs, err := storage.NewFS(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s, err := server.New(context.Background(), cfg, st, blobs, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Storage.Close)
	h, _ := auth.HashPassword("Alice12345")
	if err := st.CreateUser(context.Background(), &store.User{Username: "alice", PasswordHash: h}); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(s.Handler)
	t.Cleanup(srv.Close)
	return &apiEnv{t: t, srv: srv, st: st, s: s}
}

func (e *apiEnv) call(user, pass, method, path string, body any) (int, string) {
	e.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, e.srv.URL+path, rd)
	req.Header.Set("X-Requested-With", "XMLHttpRequest")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if user != "" {
		req.SetBasicAuth(user, pass)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func (e *apiEnv) admin(method, path string, body any, want int) map[string]any {
	e.t.Helper()
	code, s := e.call("admin", "Admin12345", method, path, body)
	if code != want {
		e.t.Fatalf("%s %s: %d (want %d): %s", method, path, code, want, s)
	}
	var out map[string]any
	_ = json.Unmarshal([]byte(s), &out)
	return out
}

const base = "/api/v1/admin/storage"

func TestStorageAPIPermissions(t *testing.T) {
	e := newAPI(t)
	for _, r := range []struct{ method, path string }{
		{"GET", base},
		{"POST", base + "/backends"},
		{"PUT", base + "/backends/1"},
		{"DELETE", base + "/backends/1"},
		{"POST", base + "/backends/1/test"},
		{"POST", base + "/test"},
		{"POST", base + "/backends/1/activate"},
		{"GET", base + "/migration"},
		{"POST", base + "/migration/cancel"},
	} {
		var body any
		if r.method != "GET" && r.method != "DELETE" {
			body = map[string]any{}
		}
		if code, s := e.call("alice", "Alice12345", r.method, r.path, body); code != http.StatusForbidden {
			t.Errorf("alice %s %s: %d %s", r.method, r.path, code, s)
		}
		if code, _ := e.call("", "", r.method, r.path, body); code != http.StatusUnauthorized {
			t.Errorf("anonymous %s %s: %d", r.method, r.path, code)
		}
	}
}

func TestStorageAPIFlow(t *testing.T) {
	e := newAPI(t)
	ov := e.admin("GET", base, nil, 200)
	backends := ov["backends"].([]any)
	if len(backends) != 1 || ov["current_driver"] != "filesystem" || ov["locked"] != false || ov["usage"] == nil {
		t.Fatalf("overview: %v", ov)
	}

	// Secrets are accepted but never returned.
	b := e.admin("POST", base+"/backends", map[string]any{"kind": "smb", "name": "NAS", "config": map[string]any{
		"host": "nas.local", "share": "registry", "path": "anchorage", "user": "svc", "password": "Top-Secret-1"}}, 201)
	raw, _ := json.Marshal(b)
	if strings.Contains(string(raw), "Top-Secret-1") {
		t.Fatalf("password returned: %s", raw)
	}
	if b["secrets"].(map[string]any)["password"].(map[string]any)["set"] != true {
		t.Fatalf("secret flag: %s", raw)
	}
	id := int64(b["id"].(float64))
	_, all := e.call("admin", "Admin12345", "GET", base, nil)
	if strings.Contains(all, "Top-Secret-1") {
		t.Fatal("password in overview")
	}
	var dbCfg string
	e.st.DB.QueryRow(`SELECT config FROM storage_backends WHERE id=?`, id).Scan(&dbCfg)
	if strings.Contains(dbCfg, "Top-Secret-1") {
		t.Fatalf("password stored in clear: %s", dbCfg)
	}

	// Update without password keeps it.
	path := base + "/backends/" + itoa(id)
	u := e.admin("PUT", path, map[string]any{"name": "NAS-2", "config": map[string]any{"host": "nas.local", "share": "registry", "user": "svc"}}, 200)
	if u["name"] != "NAS-2" || u["secrets"].(map[string]any)["password"].(map[string]any)["set"] != true {
		t.Fatalf("update: %v", u)
	}

	// Validation and conflicts, in Russian.
	if code, s := e.call("admin", "Admin12345", "POST", base+"/backends", map[string]any{"kind": "nfs", "name": "x", "config": map[string]any{"server": "s"}}); code != 400 || !strings.Contains(s, "экспорт") {
		t.Fatalf("nfs validation: %d %s", code, s)
	}
	if code, _ := e.call("admin", "Admin12345", "POST", base+"/backends", map[string]any{"kind": "smb", "name": "NAS-2", "config": map[string]any{"host": "h", "share": "s", "user": "u"}}); code != 409 {
		t.Fatalf("duplicate: %d", code)
	}

	// Connection check of the unreachable SMB server reports an error, not a 5xx.
	rep := e.admin("POST", base+"/test", map[string]any{"kind": "smb", "config": map[string]any{"host": "127.0.0.1", "port": 1, "share": "s", "user": "u"}}, 200)
	if rep["ok"] != false || rep["error"] == "" {
		t.Fatalf("smb test: %v", rep)
	}

	// Filesystem backend: test, activate with migration, progress, flip.
	ctx := context.Background()
	e.s.Deps.Blobs.Put(ctx, "packages/pypi/p/x/1.0/x-1.0.tar.gz", strings.NewReader("pkg"), 3)
	root := filepath.Join(t.TempDir(), "new")
	fsb := e.admin("POST", base+"/backends", map[string]any{"kind": "filesystem", "name": "Диск 2", "config": map[string]any{"root": root}}, 201)
	fsPath := base + "/backends/" + itoa(int64(fsb["id"].(float64)))
	if r := e.admin("POST", fsPath+"/test", nil, 200); r["ok"] != true {
		t.Fatalf("fs test: %v", r)
	}
	act := e.admin("POST", fsPath+"/activate", map[string]any{"migrate": true}, 202)
	if act["migration_running"] != true {
		t.Fatalf("activate: %v", act)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		m := e.admin("GET", base+"/migration", nil, 200)
		if m["migration_running"] == false {
			if m["migration"].(map[string]any)["state"] != "done" {
				t.Fatalf("migration: %v", m)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("migration timeout")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if code, _ := e.call("admin", "Admin12345", "POST", base+"/migration/cancel", nil); code != 409 {
		t.Fatalf("cancel without job: %d", code)
	}
	nfs, _ := storage.NewFS(root)
	if _, err := nfs.Stat(ctx, "packages/pypi/p/x/1.0/x-1.0.tar.gz"); err != nil {
		t.Fatalf("object not migrated: %v", err)
	}
	ov = e.admin("GET", base, nil, 200)
	if int64(ov["active_id"].(float64)) != int64(fsb["id"].(float64)) {
		t.Fatalf("active: %v", ov["active_id"])
	}
	// The active backend can't be deleted; an inactive one can.
	if code, _ := e.call("admin", "Admin12345", "DELETE", fsPath, nil); code != 409 {
		t.Fatalf("delete active: %d", code)
	}
	e.admin("DELETE", path, nil, 204)

	var n int
	e.st.DB.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE action LIKE 'storage_%'`).Scan(&n)
	if n < 5 {
		t.Fatalf("audit entries: %d", n)
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

// Round 14 S1: neither the check nor the update of a saved backend sends
// the stored secret to a different host.
func TestStorageAPISecretNotReusedForNewHost(t *testing.T) {
	e := newAPI(t)
	b := e.admin("POST", base+"/backends", map[string]any{"kind": "smb", "name": "NAS", "config": map[string]any{
		"host": "nas.local", "share": "registry", "user": "svc", "password": "Top-Secret-1"}}, 201)
	id := int64(b["id"].(float64))
	moved := map[string]any{"host": "127.0.0.1", "port": 1, "share": "registry", "user": "svc"}
	code, s := e.call("admin", "Admin12345", "POST", base+"/test", map[string]any{"id": id, "kind": "smb", "config": moved})
	if code != 400 || !strings.Contains(s, "пароль заново") {
		t.Fatalf("test with a new host: %d %s", code, s)
	}
	code, s = e.call("admin", "Admin12345", "PUT", base+"/backends/"+itoa(id), map[string]any{"name": "NAS", "config": moved})
	if code != 400 || !strings.Contains(s, "пароль заново") {
		t.Fatalf("update with a new host: %d %s", code, s)
	}
	// Clearing the password explicitly (guest access) is allowed.
	u := e.admin("PUT", base+"/backends/"+itoa(id), map[string]any{"name": "NAS", "config": map[string]any{"host": "nas2.local", "share": "registry", "user": "guest"},
		"clear_secrets": []string{"password"}}, 200)
	if u["secrets"].(map[string]any)["password"].(map[string]any)["set"] != false {
		t.Fatalf("clear_secrets: %v", u)
	}
	if ov := e.admin("GET", base, nil, 200); ov["secret_key_weak"] == nil {
		t.Fatalf("overview lacks secret_key_weak: %v", ov)
	}
}
