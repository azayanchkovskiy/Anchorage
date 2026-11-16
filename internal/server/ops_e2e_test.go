package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"anchorage/internal/config"
	"anchorage/internal/notify"
	"anchorage/internal/scan"
	"anchorage/internal/server"
	"anchorage/internal/storage"
	"anchorage/internal/store"
	"anchorage/internal/store/storetest"
)

type opsScanner struct{}

func (opsScanner) Name() string                    { return "ops-fake" }
func (opsScanner) Supports(a *store.Artifact) bool { return true }
func (opsScanner) Scan(context.Context, *store.Artifact) ([]store.Vulnerability, error) {
	return []store.Vulnerability{
		{VulnID: "CVE-2026-1", Package: "openssl", InstalledVersion: "3.0.0", Severity: "CRITICAL"},
		{VulnID: "CVE-2026-2", Package: "zlib", InstalledVersion: "1.2", Severity: "LOW"},
	}, nil
}

// A finished scan reaches a webhook channel through the full server
// wiring (scan service -> notifier queue -> delivery), with the severity
// fallback score applied and the channel threshold respected.
func TestOpsScanNotificationEndToEnd(t *testing.T) {
	var mu sync.Mutex
	var got []map[string]any
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p map[string]any
		_ = json.NewDecoder(r.Body).Decode(&p)
		mu.Lock()
		got = append(got, p)
		mu.Unlock()
	}))
	defer hook.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	st, err := storetest.Open(t)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	blobs, _ := storage.NewFS(t.TempDir())
	cfg := config.Default()
	cfg.Admin.Password = "Admin12345"
	cfg.ExternalURL = "https://registry.example"
	cfg.Notifications.AllowPrivateWebhooks = true
	srv, err := server.New(ctx, cfg, st, blobs, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if notify.For(srv.Deps) != srv.Notify {
		t.Fatal("notifier not attached to deps")
	}
	srv.Scanner.Scanners = []scan.Scanner{opsScanner{}}
	srv.Scanner.SweepInterval = 50 * time.Millisecond
	var bg sync.WaitGroup
	bg.Add(2)
	go func() { defer bg.Done(); srv.Scanner.Start(ctx) }()
	go func() { defer bg.Done(); srv.Notify.Start(ctx) }()
	defer func() { cancel(); bg.Wait() }()
	hs := httptest.NewServer(srv.Handler)
	defer hs.Close()

	call := func(method, path string, body any) (int, []byte) {
		var rd io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rd = bytes.NewReader(b)
		}
		req, _ := http.NewRequest(method, hs.URL+path, rd)
		req.SetBasicAuth("admin", "Admin12345")
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, b
	}
	if code, b := call("POST", "/api/v1/projects", map[string]any{"name": "svc"}); code != 201 {
		t.Fatalf("project: %d %s", code, b)
	}
	if code, b := call("POST", "/api/v1/projects/svc/notifications/channels", map[string]any{
		"type": "webhook", "name": "siem", "min_score": 9, "config": map[string]any{"url": hook.URL}}); code != 201 {
		t.Fatalf("channel: %d %s", code, b)
	}
	p, _ := st.GetProjectByName(ctx, "svc")
	a := &store.Artifact{ProjectID: p.ID, Format: store.FormatPyPI, Name: "lib", Version: "1.0"}
	if err := st.UpsertArtifact(ctx, a); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.Scanner.Schedule(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		mu.Lock()
		n := len(got)
		mu.Unlock()
		if n > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no notification delivered")
		}
		time.Sleep(20 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	pl := got[0]
	vulns, _ := pl["vulnerabilities"].([]any)
	if pl["event"] != "scan_vulnerable" || pl["max_score"] != 9.0 || len(vulns) != 1 ||
		pl["link"] != "https://registry.example/#/packages/python/lib" {
		t.Fatalf("payload: %v", pl)
	}
	if code, b := call("GET", "/api/v1/projects/svc/notifications/log", nil); code != 200 || !bytes.Contains(b, []byte(`"status":"sent"`)) {
		t.Fatalf("log: %d %s", code, b)
	}
	if code, b := call("GET", "/api/v1/admin/settings", nil); code != 200 || !bytes.Contains(b, []byte(`"lifecycle_interval_hours":24`)) {
		t.Fatalf("settings: %d %s", code, b)
	}
}
