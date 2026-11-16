package server_test

import (
	"bytes"
	"context"
	"log/slog"
	"regexp"
	"strings"
	"testing"

	"anchorage/internal/auth"
	"anchorage/internal/config"
	"anchorage/internal/server"
	"anchorage/internal/storage"
	"anchorage/internal/store/storetest"
)

func TestBootstrapAdminGeneratesPassword(t *testing.T) {
	ctx := context.Background()
	st, err := storetest.Open(t)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	blobs, err := storage.NewFS(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Admin.Password = ""
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	if _, err := server.New(ctx, cfg, st, blobs, log); err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`level=WARN .*GENERATED password.* username=admin password=(\S+)`).FindStringSubmatch(buf.String())
	if m == nil {
		t.Fatalf("generated password not logged at WARN: %s", buf.String())
	}
	pw := m[1]
	if len(pw) < 16 {
		t.Fatalf("weak generated password %q", pw)
	}
	u, err := st.GetUserByName(ctx, "admin")
	if err != nil || !u.IsAdmin || !auth.CheckPassword(u.PasswordHash, pw) {
		t.Fatalf("admin not created with the logged password: %v %+v", err, u)
	}

	// Second start: admin exists, nothing is generated or logged again.
	buf.Reset()
	if _, err := server.New(ctx, cfg, st, blobs, log); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "GENERATED") {
		t.Fatalf("password logged again: %s", buf.String())
	}
}

func TestBootstrapAdminUsesConfiguredPassword(t *testing.T) {
	ctx := context.Background()
	st, err := storetest.Open(t)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	blobs, _ := storage.NewFS(t.TempDir())
	cfg := config.Default()
	cfg.Admin.Password = "Configured123"
	var buf bytes.Buffer
	if _, err := server.New(ctx, cfg, st, blobs, slog.New(slog.NewTextHandler(&buf, nil))); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "Configured123") || strings.Contains(buf.String(), "GENERATED") {
		t.Fatalf("configured password must not be logged: %s", buf.String())
	}
	u, _ := st.GetUserByName(ctx, "admin")
	if u == nil || !auth.CheckPassword(u.PasswordHash, "Configured123") {
		t.Fatal("configured password not used")
	}
}
