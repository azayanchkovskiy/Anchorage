package perf

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

type overviewMetric struct {
	LatencyNS []int64        `json:"latency_ns"`
	MedianNS  int64          `json:"median_ns"`
	Requests  map[string]int `json:"total_requests"`
	Errors    int            `json:"errors"`
}

func TestOverviewMedian(t *testing.T) {
	m := &overviewMetric{}
	for _, n := range []int64{10, 1, 7, 3, 2, 9} {
		m.add(Sample{Status: 200, DurationNS: n, Requests: map[string]int{"/api/v1/projects": 2, "logical:/api/v1/projects": 2}})
	}
	if m.MedianNS != 5 || m.Requests["/api/v1/projects"] != 12 || len(m.Requests) != 1 || m.LatencyNS[0] != 10 || m.Errors != 0 {
		t.Fatal(m)
	}
}

func (m *overviewMetric) add(v Sample) {
	if m.Requests == nil {
		m.Requests = make(map[string]int)
	}
	if v.Status != 200 || v.Error != "" {
		m.Errors++
		return
	}
	for k, n := range v.Requests {
		if !strings.HasPrefix(k, "logical:") {
			m.Requests[k] += n
		}
	}
	m.LatencyNS = append(m.LatencyNS, v.DurationNS)
	values := slices.Clone(m.LatencyNS)
	slices.Sort(values)
	n := len(values)
	m.MedianNS = (values[(n-1)/2] + values[n/2]) / 2
}

func TestOverviewComparison(t *testing.T) {
	mode := os.Getenv("ANCHORAGE_PERF_OVERVIEW")
	if mode != "compare" && mode != "stages" && mode != "server" {
		t.Skip("requires local Docker and Chromium")
	}
	ctx := t.Context()
	data := Dataset{100, 100000, "uniform", 1729}
	order := []string{"AC", "CA", "AC"}
	candidate := "C"
	files := []string{overviewApp, overviewLocale}
	if mode == "server" {
		order = []string{"ABCD", "DCBA", "BDAC"}
		candidate = "D"
		files = append(files, overviewAPI)
	}
	if mode == "stages" {
		order = []string{"ABC", "BCA", "CAB"}
	}
	arms := map[string]*bench{}
	digests := map[string]map[string]string{}
	summary := map[string]map[string]*overviewMetric{}
	for _, arm := range strings.Split(order[0], "") {
		b := overviewBench(t, data, arm)
		arms[arm] = b
		digests[arm] = b.images
		for _, file := range files {
			sha, err := digestFile(filepath.Join(b.stack.dir, "src", file))
			if err != nil {
				t.Fatal(err)
			}
			digests[arm][filepath.Base(file)] = sha
		}
		summary[arm] = make(map[string]*overviewMetric)
	}
	a := arms["A"]
	for arm, b := range arms {
		if a.stack.Revision != b.stack.Revision || a.fixture.Checksum != b.fixture.Checksum {
			t.Fatal("revision or dataset differs")
		}
		for _, key := range []string{"app-base", "gateway", "seaweedfs"} {
			if a.images[key] == "" || a.images[key] != b.images[key] {
				t.Fatalf("missing or different infrastructure image for %s", key)
			}
		}
		for other, c := range arms {
			if arm != other && b.images["app"] == c.images["app"] {
				t.Fatal("expected distinct binaries")
			}
		}
	}
	if mode == "server" {
		if digests["C"]["app.js"] != "ffaec64f6e8feffb3b521154afb3d6bad49f982eef07bf077ef8136b547b26fe" || digests["C"]["i18n.js"] != "0407a7c497635daf72a50abfa039bd7273d1c77c88a274663dc7edc87f382fa2" {
			t.Fatal("stage two UI mismatch")
		}
		for _, key := range []string{"app.js", "i18n.js"} {
			if digests["C"][key] != digests["D"][key] {
				t.Fatal("UI differs between stage two and server candidate")
			}
		}
		if digests["C"]["ecosystems.go"] == digests["D"]["ecosystems.go"] {
			t.Fatal("unchanged handler")
		}
	}
	dir, err := os.MkdirTemp(filepath.Dir(a.stack.dir), "overview-")
	if err != nil {
		t.Fatal(err)
	}
	t.Log("results:", dir)
	for _, file := range files {
		data, err := os.ReadFile(filepath.Join(arms[candidate].stack.dir, "src", file))
		if err != nil {
			t.Fatal(err)
		}
		name := filepath.Base(file)
		if file == overviewAPI {
			name += ".txt"
		}
		if err := atomicFile(filepath.Join(dir, name), data); err != nil {
			t.Fatal(err)
		}
	}
	const repeats = 2
	meta := map[string]any{"revision": a.stack.Revision, "fixture": a.fixture, "order": order, "sha256": digests, "db": "sqlite", "role": "admin", "clients": 1, "repeats": repeats, "candidate_overlay": files}
	if err := saveJSON(filepath.Join(dir, "manifest.json"), meta); err != nil {
		t.Fatal(err)
	}
	raw, err := os.OpenFile(filepath.Join(dir, "samples.jsonl"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := raw.Close(); err != nil {
			t.Error(err)
		}
	}()
	enc := json.NewEncoder(raw)
	resources := map[string]*overviewResources{}
	expected := map[string]string{}
	for i, pair := range order {
		for _, arm := range strings.Split(pair, "") {
			current := arms[arm]
			if err := Restore(ctx, current.stack, current.fixture); err != nil {
				t.Fatal(err)
			}
			sc := Scenario{Role: "admin", Clients: 1, Manifest: current.fixture, Phase: "ui", Series: fmt.Sprintf("%s%d", arm, i+1), Repeats: repeats, OverviewTiming: true}
			t.Log("series", sc.Series)
			var writeErr error
			run := func() error {
				return RunBrowser(ctx, current.stack, sc, func(v Sample) {
					if writeErr == nil {
						writeErr = enc.Encode(v)
					}
					checkOverviewRequests(t, v, arm != "A")
					metrics := summary[arm]
					if metrics[v.Scenario] == nil {
						metrics[v.Scenario] = &overviewMetric{}
					}
					metrics[v.Scenario].add(v)
				})
			}
			if mode == "server" {
				r := &overviewResources{}
				r.Browser, err = CaptureAround(ctx, current.stack, run)
				if err != nil {
					t.Fatal(err)
				}
				r.HighWater, err = overviewHighWater(ctx, current.stack)
				r.PeakRSS = max(r.HighWater, r.Browser.PeakRSSBytes)
				if err != nil || r.HighWater <= 0 || r.Browser.CPUTimeNS <= 0 {
					t.Fatalf("invalid process counters: HWM=%d CPU=%d err=%v", r.HighWater, r.Browser.CPUTimeNS, err)
				}
				r.checkAPI(t, current.stack, sc, i == 0)
				for role, digest := range r.Responses {
					if prev := expected[role]; prev != "" && prev != digest {
						t.Fatalf("different summary for %s", role)
					}
					expected[role] = digest
				}
				resources[sc.Series] = r
				err = saveJSON(filepath.Join(dir, "resources.json"), resources)
			} else {
				err = run()
			}
			if writeErr != nil {
				t.Fatal(writeErr)
			}
			if err != nil {
				t.Fatal(err)
			}
			if t.Failed() {
				t.FailNow()
			}
		}
	}
	if err := saveJSON(filepath.Join(dir, "summary.json"), summary); err != nil {
		t.Fatal(err)
	}
	for _, step := range []string{"ui.login", "ui.login_packages_ready", "ui.overview", "ui.packages_ready", "ui.return", "ui.return_packages_ready"} {
		for _, arm := range strings.Split(order[0], "") {
			t.Logf("%s %s %.2f ms", step, arm, float64(summary[arm][step].MedianNS)/1e6)
		}
	}
}
