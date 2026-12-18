package perf

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestDiagnosticBuild(t *testing.T) {
	if os.Getenv("ANCHORAGE_PERF_INTEGRATION") != "1" {
		t.Skip("requires local Go toolchain")
	}
	ctx := context.Background()
	root, err := command(ctx, "", localEnv(), "git", "rev-parse", "--show-toplevel")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	if err = os.Mkdir(src, 0700); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(dir, "app.tar")
	if _, err = command(ctx, root, localEnv(), "git", "archive", "--output="+archive, "v0.7.2"); err != nil {
		t.Fatal(err)
	}
	if _, err = command(ctx, src, localEnv(), "tar", "-xf", archive); err != nil {
		t.Fatal(err)
	}
	path, err := diagnosticOverlay(ctx, root, src)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("go", "build", "-mod=readonly", "-trimpath", "-overlay", path, "-o", filepath.Join(dir, "server"), "./cmd/anchorage")
	cmd.Dir = src
	cmd.Env = append(localEnv(), "CGO_ENABLED=0", "GOOS=linux", "GOWORK=off", "GOENV=off")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	if err = os.WriteFile(filepath.Join(src, "internal/storage/s3.go"), []byte("package storage"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = diagnosticOverlay(ctx, root, src); err == nil {
		t.Fatal("unreviewed instrumentation accepted")
	}
}
