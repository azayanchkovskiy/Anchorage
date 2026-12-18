package perf

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

type pageTiming struct {
	Client                   int
	Start, Ready, API, Bytes float64
}

func measurePage(t *testing.T, b *bench, root, scenario string, n int, pageOutput string) {
	t.Helper()
	ctx, s := t.Context(), b.stack
	if err := Restore(ctx, s, b.fixture); err != nil {
		t.Fatal(err)
	}
	tokens := make([]string, n)
	for i := range tokens {
		var err error
		tokens[i], err = PrepareSession(ctx, s, "admin")
		if err != nil {
			t.Fatal(err)
		}
	}
	input, err := json.Marshal(map[string]any{"origin": s.URL, "tokens": tokens, "scenario": scenario})
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, "node", "pages.mjs")
	cmd.Dir = filepath.Join(root, "scripts", "perf", "ui")
	cmd.Env = localEnv()
	cmd.Stdin = bytes.NewReader(input)
	cmd.Stderr = os.Stderr
	var readings poolCounters
	var ts []pageTiming
	err = readings.capture(ctx, s, func() error {
		out, err := cmd.Output()
		if err != nil {
			return err
		}
		return json.Unmarshal(out, &ts)
	})
	if err != nil || len(ts) != n || readings.CPUUsec <= 0 {
		t.Fatal("invalid page wave", err)
	}
	last, first := 0., math.Inf(1)
	for i, v := range ts {
		if i != v.Client || v.Start <= 0 || v.API <= 0 || v.Bytes <= 0 || v.Ready <= 0 {
			t.Fatal("invalid measurement", v)
		}
		last = max(last, v.Start)
		first = min(first, v.Start+v.Ready)
	}
	if last >= first {
		t.Fatal("no overlap")
	}
	t.Log(scenario, n, ts[0].Ready, readings.CPUUsec)
	if err := saveJSON(pageOutput, map[string]any{"timings": ts, "containers": readings}); err != nil {
		t.Fatal(err)
	}
}

func TestPageWaves(t *testing.T) {
	arms, rounds := []string{"H", "A", "I"}, 3
	switch os.Getenv("ANCHORAGE_PERF_OVERVIEW") {
	case "pages":
	case "pages-history":
		arms, rounds = []string{"B", "C", "D", "E", "F", "G"}, 1
	default:
		t.Skip("requires local Docker and Chromium")
	}
	root, err := command(t.Context(), "", localEnv(), "git", "rev-parse", "--show-toplevel")
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp(filepath.Join(root, "dist", "perf"), "pages-")
	if err != nil {
		t.Fatal(err)
	}
	t.Log("results:", dir)
	for _, arm := range arms {
		t.Run(arm, func(t *testing.T) {
			b := overviewBench(t, Dataset{100, 100000, "uniform", 1729}, arm)
			h := b.images
			h["fixture"] = b.fixture.Checksum
			h["revision"] = b.stack.Revision
			if err := saveJSON(filepath.Join(dir, arm+"-manifest.json"), h); err != nil {
				t.Fatal(err)
			}
			for i := 1; i <= rounds; i++ {
				for _, scenario := range []string{"project", "search", "catalog"} {
					for _, n := range []int{1, 10} {
						pageOutput := filepath.Join(dir, fmt.Sprintf("%s-%s-%d-%d.json", arm, scenario, n, i))
						measurePage(t, b, root, scenario, n, pageOutput)
					}
				}
			}
			if arm == "I" {
				token, err := PrepareSession(t.Context(), b.stack, "admin")
				if err != nil {
					t.Fatal(err)
				}
				input, err := json.Marshal(map[string]string{"origin": b.stack.URL, "token": token})
				if err != nil {
					t.Fatal(err)
				}
				cmd := exec.CommandContext(t.Context(), "node", "pages-check.mjs")
				cmd.Dir = filepath.Join(root, "scripts", "perf", "ui")
				cmd.Env = localEnv()
				cmd.Stdin = bytes.NewReader(input)
				out, err := cmd.CombinedOutput()
				if err != nil || string(out) != "ok" {
					t.Fatalf("catalog interactions: %v %.600s", err, out)
				}
				t.Log("catalog interactions passed")
			}

		})
	}
}
