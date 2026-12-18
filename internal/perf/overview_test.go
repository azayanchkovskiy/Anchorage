package perf

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestOverviewSnapshot(t *testing.T) {
	root := t.TempDir()
	dest := t.TempDir()
	for _, dir := range []string{root, dest} {
		if err := os.MkdirAll(filepath.Join(dir, "internal/ui/static"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(root, "internal/ui/static/app.js")
	outside := filepath.Join(t.TempDir(), "other")
	if err := os.WriteFile(outside, []byte("outside"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, path); err != nil {
		t.Fatal(err)
	}
	if err := overlayOverview(root, dest); err == nil {
		t.Fatal("accepted symlink")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("candidate"), 0600); err != nil {
		t.Fatal(err)
	}
	linked := t.TempDir()
	if err := os.Symlink(filepath.Join(root, "internal"), filepath.Join(linked, "internal")); err != nil {
		t.Fatal(err)
	}
	if err := overlayOverview(linked, dest); err == nil {
		t.Fatal("accepted linked parent")
	}
	if err := overlayOverview(root, dest); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(filepath.Join(dest, "internal/ui/static/app.js")); err != nil || string(data) != "candidate" {
		t.Fatal(string(data), err)
	}
}

func checkOverviewRequests(t *testing.T, v Sample, candidate bool) {
	t.Helper()
	want := 1
	switch v.Scenario {
	case "ui.login", "ui.overview":
		if !candidate {
			want = 2
		}
	case "ui.return":
	default:
		return
	}
	for _, endpoint := range []string{"/api/v1/projects", "/api/v1/groups", "/api/v1/ecosystems"} {
		if got := v.Requests[endpoint]; got != want {
			t.Errorf("%s %s %s %s: got %d requests, want %d", v.Series, v.Role, v.Scenario, endpoint, got, want)
		}
	}
}

func overviewBench(t *testing.T, data Dataset, arm string) *bench {
	t.Helper()
	db := "sqlite"
	if arm == "G" {
		db = "postgres"
	}
	b, err := prepareBench(t.Context(), Config{Ref: "v0.7.2", DB: db, Seed: data.Seed, overviewArm: arm}, data)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := b.stack.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	return b
}

func TestOverviewRequestsByRevision(t *testing.T) {
	mode := os.Getenv("ANCHORAGE_PERF_OVERVIEW")
	if mode != "smoke" && mode != "server-smoke" && mode != "store-smoke" {
		t.Skip("requires local Docker and Chromium")
	}
	arm := "C"
	if mode == "server-smoke" {
		arm = "D"
	}
	if mode == "store-smoke" {
		arm = "E"
	}
	b := overviewBench(t, Dataset{10, 100, "uniform", 1729}, arm)
	for _, role := range []string{"admin", "restricted"} {
		sc := Scenario{Role: role, Clients: 1, Manifest: b.fixture, Series: "candidate", OverviewTiming: true}
		run := func() error {
			return RunBrowser(t.Context(), b.stack, sc, func(v Sample) { checkOverviewRequests(t, v, true) })
		}
		if mode == "server-smoke" || mode == "store-smoke" {
			counters, err := CaptureAround(t.Context(), b.stack, run)
			if err != nil {
				t.Fatal(err)
			}
			peak, err := overviewHighWater(t.Context(), b.stack)
			if err != nil || peak <= 0 || counters.CPUTimeNS <= 0 {
				t.Fatal("invalid counters", err)
			}
			if role == "admin" {
				r := overviewResources{}
				sc.Repeats = 1
				r.checkAPI(t, b.stack, sc, true)
				if r.Responses["admin"] == r.Responses["restricted"] {
					t.Fatal("fixture roles should have different totals")
				}
			}
		} else if err := run(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestOverviewStageOneDigest(t *testing.T) {
	if validStageOne([]byte("changed")) {
		t.Fatal("accepted a different stage one snapshot")
	}
}

func TestOverviewServerOverlay(t *testing.T) {
	root, dest := t.TempDir(), t.TempDir()
	for _, base := range []string{root, dest} {
		if err := os.MkdirAll(filepath.Join(base, "internal/api"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := overlayOverviewFile(root, dest, "internal/api/other.go"); err == nil {
		t.Fatal("unexpected file accepted")
	}
	p := filepath.Join(root, overviewAPI)
	if err := os.Symlink(filepath.Join(root, "x"), p); err != nil {
		t.Fatal(err)
	}
	if err := overlayOverviewFile(root, dest, overviewAPI); err == nil {
		t.Fatal("symlink accepted")
	}
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("candidate"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := overlayOverviewFile(root, dest, overviewAPI); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(dest, overviewAPI)); err != nil || string(b) != "candidate" {
		t.Fatal(err)
	}
}
