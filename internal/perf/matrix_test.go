package perf

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestMatrixCoverage(t *testing.T) {
	cells, err := matrix(Config{Profile: "baseline", Seed: 1729}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	unique := map[string]bool{}
	sets := map[Dataset]int{}
	for _, c := range cells {
		if unique[c.ID()] || (c.Role != "admin" && c.Role != "restricted") || c.DB != "sqlite" {
			t.Fatal(c)
		}
		unique[c.ID()] = true
		if c.Phase == "warm" {
			sets[c.Data]++
			if c.DurationSec != 60 || c.Warmup != 10 {
				t.Fatal(c)
			}
		}
		if c.Phase == "ui" && c.Repeats != 10 {
			t.Fatal(c)
		}
	}
	if len(sets) != 6 {
		t.Fatal(sets)
	}
	for d, n := range sets {
		if n != 12 {
			t.Fatal(d, n)
		}
	}
	if !slices.Equal(pairOrder, []int{0, 1, 1, 0, 0, 1}) {
		t.Fatal(pairOrder)
	}
	cells, err = matrix(Config{Profile: "postgres", Seed: 1729}, Options{})
	if err != nil || len(cells) != 114 {
		t.Fatalf("postgres cells=%d, error=%v", len(cells), err)
	}
	pgSets := map[Dataset]int{}
	for _, c := range cells {
		if c.DB != "postgres" || unique[c.ID()] {
			t.Fatal(c)
		}
		unique[c.ID()] = true
		pgSets[c.Data]++
	}
	want := map[Dataset]int{{100, 0, "uniform", 1729}: 38, {1000, 100000, "uniform", 1729}: 38, {1000, 100000, "concentrated", 1729}: 38}
	if !reflect.DeepEqual(pgSets, want) {
		t.Fatal(pgSets)
	}
	one, err := matrix(Config{Profile: "postgres", Seed: 1729}, Options{Cell: cells[0].ID()})
	if err != nil || !reflect.DeepEqual(one, cells[:1]) {
		t.Fatal(one, err)
	}
	if _, err = matrix(Config{Profile: "baseline"}, Options{Cell: "../unsafe"}); err == nil {
		t.Fatal("invalid cell accepted")
	}
}

func TestInvalidComparison(t *testing.T) {
	base := runMeta{Fixture: "a", Tool: "b", Revision: "v1", Resources: "2/2", Cell: cell{Phase: "warm"}, Images: map[string]string{"app": "image", "gateway": "hash"}}
	valid := []Counters{{ClientNS: 1, PeakRSSBytes: 1, Process: []ProcessSample{{}, {}}}}
	valid = append(valid, valid[0], valid[0])
	if err := compatible(base, base, valid, valid, "aa"); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*runMeta){
		func(m *runMeta) { m.Fixture = "different" },
		func(m *runMeta) { m.Tool = "different" },
		func(m *runMeta) { m.Resources = "different" },
		func(m *runMeta) { m.Cell.Phase = "cold" },
		func(m *runMeta) { m.Revision = "v2" },
		func(m *runMeta) { m.Diagnostic = true },
		func(m *runMeta) { m.Cell.DB = "postgres" },
		func(m *runMeta) { m.Images = map[string]string{"app": "image", "gateway": "different"} },
	} {
		bad := base
		change(&bad)
		if compatible(base, bad, valid, valid, "aa") == nil {
			t.Fatal("mismatch accepted", bad)
		}
	}
	for _, bad := range [][]Counters{nil, valid[:2], {{}, {}, {}}} {
		if compatible(base, base, valid, bad, "aa") == nil {
			t.Fatal("missing telemetry accepted")
		}
	}
}

func TestMatrixReportStorage(t *testing.T) {
	for _, name := range []string{"..", "/tmp/leak", "foo/bar", ".", ""} {
		if validRunID(name) {
			t.Fatalf("accepted %q", name)
		}
	}
}

func TestMatrixOutputIntegrity(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"samples.jsonl", "counters.jsonl", "summary.json", "manifest.json", "report.md"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("original"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := seal(dir); err != nil {
		t.Fatal(err)
	}
	if err := checkSeal(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "samples.jsonl"), []byte("truncated"), 0600); err != nil {
		t.Fatal(err)
	}
	if checkSeal(dir) == nil {
		t.Fatal("accepted altered raw samples")
	}
}

func TestMatrixExclusiveRun(t *testing.T) {
	dir := t.TempDir()
	first, err := lockRun(dir)
	if err != nil {
		t.Fatal(err)
	}
	if second, err := lockRun(dir); err == nil {
		second.Close()
		t.Fatal("overlapping resume accepted")
	}
	if err = first.Close(); err != nil {
		t.Fatal(err)
	}
	second, err := lockRun(dir)
	if err != nil {
		t.Fatal(err)
	}
	second.Close()
}

func TestMatrixImageDrift(t *testing.T) {
	images := map[string]string{"app-base": "base", "gateway": "proxy", "seaweedfs": "s3", "postgres": "pg", "app": "binary", "app-image": "random"}
	expected := map[string]string{"app-base": "base", "gateway": "proxy", "seaweedfs": "s3", "postgres": "pg"}
	if err := checkImages(images, expected, "postgres"); err != nil {
		t.Fatal(err)
	}
	for k, old := range expected {
		images[k] = "other"
		if checkImages(images, expected, "postgres") == nil {
			t.Fatalf("accepted modified %s", k)
		}
		images[k] = old
	}
}

func TestMatrixAANoise(t *testing.T) {
	a := results{Meta: runMeta{Cell: cell{Phase: "control"}, Tool: "t", Fixture: "f", Resources: "r", Revision: "v", Images: map[string]string{"app": "bin"}}}
	for range 3 {
		a.Counters = append(a.Counters, Counters{ClientNS: 1, PeakRSSBytes: 1, Process: []ProcessSample{{}, {}}})
	}
	sample := func(x float64) map[string]Summary {
		s := Summary{Phase: "control", Scenario: "projects", Ranges: map[string]MetricRange{"p50_ns": {Min: x, Median: x, Max: x}, "mib_per_sec": {Min: 1 / x, Median: 1 / x, Max: 1 / x}}}
		for _, n := range []string{"1", "2", "3"} {
			s.Series = append(s.Series, SeriesSummary{Series: n, Attempts: 1, Successes: 1})
		}
		return map[string]Summary{"projects": s}
	}
	b := a
	a.Groups = sample(100)
	b.Groups = sample(80)
	got, err := compareResults(a, b, "aa")
	if err != nil || strings.Contains(got, "improved") || !strings.Contains(got, "шум") {
		t.Fatal(got, err)
	}
	b.Groups["projects"].Ranges["p95_ns"] = MetricRange{80, 80, 80}
	a.Groups["projects"].Ranges["p95_ns"] = MetricRange{100, 100, 100}
	if _, err := compareResults(a, b, "aa"); err == nil {
		t.Fatal("false p95 improvement accepted")
	}
}
