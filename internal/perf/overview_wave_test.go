package perf

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestValidateOverviewWave(t *testing.T) {
	row := waveTiming{Client: 0, Cards: 50, Packages: 400, Start: 1e12, Requests: map[string]int{"/api/v1/projects": 1, "/api/v1/groups": 1, "/api/v1/ecosystems": 1}}
	if err := validateWave([]waveTiming{row}, 1, "E"); err != nil {
		t.Fatal(err)
	}
	if validateWave([]waveTiming{row}, 10, "E") == nil || validateWave([]waveTiming{row}, 1, "A") == nil {
		t.Fatal("accepted incomplete load")
	}
	rows := make([]waveTiming, 10)
	for i := range rows {
		rows[i] = row
		rows[i].Client = i
	}
	if err := validateWave(rows, 10, "E"); err != nil {
		t.Fatal(err)
	}
	rows[9].Client = 0
	if validateWave(rows, 10, "E") == nil {
		t.Fatal("duplicate client")
	}
	rows[9].Client = 9
	rows[9].Start += 1e4
	if validateWave(rows, 10, "E") == nil {
		t.Fatal("non-overlapping clients")
	}
}

type waveTiming struct {
	Client   int            `json:"client"`
	Cards    float64        `json:"cards_ms"`
	Packages float64        `json:"packages_ms"`
	Start    float64        `json:"start_ms"`
	Requests map[string]int `json:"requests"`
}

func validateWave(rows []waveTiming, clients int, arm string) error {
	if len(rows) != clients || clients != 1 && clients != 10 {
		return errors.New("incomplete wave")
	}
	seen := make([]bool, clients)
	var last float64
	firstDone := math.Inf(1)
	want := 1
	if arm == "A" {
		want = 2
	}
	for _, v := range rows {
		if v.Client < 0 || v.Client >= clients || seen[v.Client] || v.Start <= 0 || v.Cards <= 0 || v.Packages <= 0 {
			return errors.New("invalid client timing")
		}
		seen[v.Client] = true
		last = max(last, v.Start)
		firstDone = min(firstDone, v.Start+v.Packages)
		for _, key := range []string{"projects", "groups", "ecosystems"} {
			if v.Requests["/api/v1/"+key] != want {
				return fmt.Errorf("unexpected %s request count for client %d", key, v.Client)
			}
		}
	}
	if last >= firstDone {
		return errors.New("client loads did not overlap")
	}
	return nil
}

type waveResult struct {
	Containers *poolCounters `json:"containers,omitempty"`
	Timings    []waveTiming  `json:"timings"`
	Process    Counters      `json:"process"`
	HighWater  int64         `json:"vmhwm_bytes"`
	Peak       int64         `json:"peak_bytes"`
}

func measureWave(t *testing.T, b *bench, arm, root string, n int, warm bool) waveResult {
	t.Helper()
	ctx := t.Context()
	s := b.stack
	if !warm {
		if err := Restore(ctx, s, b.fixture); err != nil {
			t.Fatal(err)
		}
	}
	tokens := make([]string, n)
	for i := range tokens {
		token, err := PrepareSession(ctx, s, "admin")
		if err != nil {
			t.Fatal(err)
		}
		tokens[i] = token
	}
	input, err := json.Marshal(map[string]any{"origin": s.URL, "count": len(b.fixture.Counts), "tokens": tokens})
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, "node", "wave.mjs")
	cmd.Dir = filepath.Join(root, "scripts", "perf", "ui")
	cmd.Env = localEnv()
	cmd.Stdin = bytes.NewReader(input)
	var result waveResult
	run := func() error {
		out, err := cmd.Output()
		if err != nil {
			return fmt.Errorf("Chromium wave failed: %w", err)
		}
		dec := json.NewDecoder(bytes.NewReader(out))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&result.Timings); err != nil {
			return err
		}
		return validateWave(result.Timings, n, arm)
	}
	if strings.HasPrefix(os.Getenv("ANCHORAGE_PERF_OVERVIEW"), "pool") {
		result.Containers = &poolCounters{}
		result.Process, err = CaptureAround(ctx, s, func() error { return result.Containers.capture(ctx, s, run) })
	} else {
		result.Process, err = CaptureAround(ctx, s, run)
	}
	if err != nil {
		t.Fatal(err)
	}
	result.HighWater, err = overviewHighWater(ctx, s)
	if err != nil || result.Process.CPUTimeNS <= 0 {
		t.Fatal("missing process counters", err)
	}
	result.Peak = max(result.HighWater, result.Process.PeakRSSBytes)
	return result
}

func TestOverviewWaves(t *testing.T) {
	mode := os.Getenv("ANCHORAGE_PERF_OVERVIEW")
	pageRun := mode == "pool-pages" || mode == "pool-pages-reverse"
	cacheRun := mode == "pool-cache" || pageRun
	pools := cacheRun || mode == "pools" || mode == "pool-smoke" || mode == "pool-history"
	if mode != "waves" && mode != "wave-smoke" && !pools {
		t.Skip("requires local Docker and Chromium")
	}
	ctx := t.Context()
	root, err := command(ctx, "", localEnv(), "git", "rev-parse", "--show-toplevel")
	if err != nil {
		t.Fatal(err)
	}
	dataset := Dataset{100, 100000, "uniform", 1729}
	stages := "DAECB"
	rounds := 3
	if mode == "wave-smoke" {
		dataset = Dataset{10, 100, "uniform", 1729}
		stages = "E"
		rounds = 1
	}
	if pools {
		stages = "GEF"
		if cacheRun {
			stages = "EH"
			if pageRun {
				stages = "HI"
				if mode == "pool-pages-reverse" {
					stages = "IH"
				}
			}
		}
		if mode == "pool-history" {
			stages = "DACB"
		}
		if mode == "pool-smoke" {
			dataset = Dataset{10, 100, "uniform", 1729}
			rounds = 1
			stages = "GF"
		}
	}
	dir, err := os.MkdirTemp(filepath.Join(root, "dist", "perf"), "waves-")
	if err != nil {
		t.Fatal(err)
	}
	t.Log("results:", dir)
	var previous map[string]string
	seen := map[string]bool{}
	expected := map[string]string{}
	for _, arm := range strings.Split(stages, "") {
		if !t.Run(arm, func(t *testing.T) {
			b := overviewBench(t, dataset, arm)
			h := b.images
			h["revision"] = b.stack.Revision
			h["fixture"] = b.fixture.Checksum
			files := []string{overviewApp, overviewLocale, overviewAPI, overviewStore, overviewDB}
			if arm == "H" {
				files = append([]string{overviewApp, overviewLocale}, overviewCacheFiles...)
			}
			if arm == "I" {
				files = append([]string{overviewApp, overviewLocale}, pageFiles...)
			}
			for _, file := range files {
				src := filepath.Join(b.stack.dir, "src", file)
				sha, err := digestFile(src)
				if err != nil {
					t.Fatal(err)
				}
				h[filepath.Base(file)] = sha
				if (arm == "E" && !pools) || arm == "F" || (arm == "H" && !pageRun) || arm == "I" {
					data, err := os.ReadFile(src)
					if err != nil {
						t.Fatal(err)
					}
					if err := atomicFile(filepath.Join(dir, filepath.Base(file)+".txt"), data); err != nil {
						t.Fatal(err)
					}
				}
			}
			if previous != nil {
				for _, key := range []string{"fixture", "revision", "app-base", "gateway", "seaweedfs"} {
					if h[key] == "" || h[key] != previous[key] {
						t.Fatal("environment mismatch", key)
					}
				}
			}
			if seen[h["app"]] && !(arm == "E" && pools && previous["app"] == h["app"]) {
				t.Fatal("duplicate binary")
			}
			seen[h["app"]] = true
			if arm >= "C" && arm != "I" && (h["app.js"] != "ffaec64f6e8feffb3b521154afb3d6bad49f982eef07bf077ef8136b547b26fe" || h["i18n.js"] != "0407a7c497635daf72a50abfa039bd7273d1c77c88a274663dc7edc87f382fa2") {
				t.Fatal("stage two UI mismatch")
			}
			if pools && !cacheRun && arm == "E" && previous["app"] != h["app"] {
				t.Fatal("configuration binary mismatch")
			}
			if err := saveJSON(filepath.Join(dir, arm+"-manifest.json"), map[string]any{"db": b.stack.Config.DB, "hashes": h, "dataset": dataset, "rounds": rounds}); err != nil {
				t.Fatal(err)
			}
			previous = h
			for i := 1; i <= rounds; i++ {
				for _, n := range []int{1, 10} {
					name := fmt.Sprintf("%s-%d-%d", arm, n, i)
					t.Log(name)
					start := time.Now()
					wave := measureWave(t, b, arm, root, n, false)
					if cacheRun {
						warm := measureWave(t, b, arm, root, n, true)
						if (arm == "H" || arm == "I") && time.Since(start) >= 15*time.Second {
							t.Fatal("warm wave outside TTL")
						}
						if err := saveJSON(filepath.Join(dir, name+"-warm.json"), warm); err != nil {
							t.Fatal(err)
						}
					}
					if err := saveJSON(filepath.Join(dir, name+".json"), wave); err != nil {
						t.Fatal(err)
					}
				}
			}
			sc := Scenario{Role: "admin", Clients: 1, Manifest: b.fixture, Series: arm, Repeats: 3, OverviewTiming: true}
			var r overviewResources
			r.checkAPI(t, b.stack, sc, true)
			for role, digest := range r.Responses {
				if prev := expected[role]; prev != "" && prev != digest {
					t.Fatal("response mismatch", role)
				}
				expected[role] = digest
			}
			if expected["admin"] == expected["restricted"] {
				t.Fatal("fixture visibility mismatch")
			}
			if cacheRun || mode == "waves" || mode == "pools" || mode == "pool-history" {
				if err := Restore(ctx, b.stack, b.fixture); err != nil {
					t.Fatal(err)
				}
				sc.Phase = "ui"
				var samples []Sample
				if err := RunBrowser(ctx, b.stack, sc, func(v Sample) {
					checkOverviewRequests(t, v, arm != "A")
					samples = append(samples, v)
				}); err != nil {
					t.Fatal(err)
				}
				if err := saveJSON(filepath.Join(dir, arm+"-ui.json"), samples); err != nil {
					t.Fatal(err)
				}
			}
			if err := saveJSON(filepath.Join(dir, arm+"-api.json"), r); err != nil {
				t.Fatal(err)
			}
		}) {
			t.FailNow()
		}
	}
}
