package perf

import (
	"testing"
	"time"
)

func samples(n int) []Sample {
	s := make([]Sample, n)
	for i := range s {
		s[i] = Sample{Series: "a", Client: i % 2, Status: 200, DurationNS: int64(i+1) * int64(time.Millisecond)}
	}
	return s
}

func summary(t *testing.T, s []Sample) Summary {
	t.Helper()
	v, err := Summarize(s)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestSummaryNearestRank(t *testing.T) {
	v := summary(t, samples(100)).Series[0]
	if v.Attempts != 100 || v.Successes != 100 || v.P50NS != 50e6 || v.P95NS != 95e6 || v.P99NS != 99e6 {
		t.Fatalf("%+v", v)
	}
}

func TestSparseSamples(t *testing.T) {
	for _, n := range []int{1, 19, 20, 99} {
		x := summary(t, samples(n))
		v := x.Series[0]
		if (len(v.RawNS) == n) != (n < 20) || (v.P95NS != 0) != (n >= 20) || v.P99NS != 0 {
			t.Fatalf("n=%d %+v", n, v)
		}
		if _, ok := x.Ranges["p99_ns"]; ok {
			t.Fatal("sparse p99")
		}
	}
}

func TestSummaryWindow(t *testing.T) {
	s := []Sample{
		{Status: 200, StartNS: 1, DurationNS: 1e9, Bytes: 1 << 20},
		{Status: 201, StartNS: 1, DurationNS: 2e9, Bytes: 1 << 20},
		{Status: 429, StartNS: 1, DurationNS: 1e6, Bytes: 1 << 20},
		{Status: 200, StartNS: 1, DurationNS: 1e6, Error: "wrong_body"},
	}
	v := summary(t, s).Series[0]
	if v.Attempts != 4 || v.Successes != 2 || v.ErrorRate != 0.5 || v.MiBPerSec != 1 || v.P50NS != 1e9 {
		t.Fatalf("%+v", v)
	}
	s[1].StartNS = 0
	if summary(t, s).Series[0].MiBPerSec != 0 {
		t.Fatal("missing timestamp used for throughput")
	}
	s[0].Scenario = "other"
	if _, err := Summarize(s); err == nil {
		t.Fatal("mixed scenarios")
	}
}

func TestCompare(t *testing.T) {
	makeSummary := func(values ...int64) Summary {
		var all []Sample
		for i, x := range values {
			run := samples(20)
			for j := range run {
				run[j].Series = string(rune('a' + i))
				run[j].DurationNS = x * 1e6
				run[j].Bytes = 1 << 20
				run[j].StartNS = 1
			}
			all = append(all, run...)
		}
		return summary(t, all)
	}
	before := makeSummary(99, 100, 101)
	for _, tc := range []struct {
		after   Summary
		percent float64
		verdict string
	}{{makeSummary(84, 85, 86), 15, "improved"}, {makeSummary(105, 106, 108), -6, "regressed"}, {makeSummary(80, 85, 99), 15, "inconclusive"}, {makeSummary(85), 15, "inconclusive"}} {
		c, err := Compare(before, tc.after)
		if err != nil {
			t.Fatal(err)
		}
		d := c.Metrics["p95_ns"]
		if d.Percent != tc.percent || d.Verdict != tc.verdict {
			t.Fatalf("%+v", d)
		}
		if tc.verdict == "improved" && c.Metrics["mib_per_sec"].Verdict != "improved" {
			t.Fatal("throughput direction")
		}
	}
	zero := makeSummary(0, 0, 0)
	if _, err := Compare(zero, before); err == nil {
		t.Fatal("zero baseline")
	}
}

func TestCompareErrors(t *testing.T) {
	a := samples(100)
	b := samples(100)
	b[0].Status = 429
	if _, err := Compare(summary(t, a), summary(t, b)); err == nil {
		t.Fatal("comparison ignored failure")
	}
}

func TestThroughputActiveIntervals(t *testing.T) {
	samples := []Sample{
		{Status: 200, StartNS: 10e9, DurationNS: 1e9, Bytes: 1 << 20},
		{Status: 200, StartNS: 2e9, DurationNS: 2e9, Bytes: 1 << 20},
		{Status: 200, StartNS: 1e9, DurationNS: 2e9, Bytes: 1 << 20},
		{Status: 200, StartNS: 2e9, DurationNS: 1e9, Bytes: 1 << 20},
	}
	v := summary(t, samples).Series[0]
	if v.ElapsedNS != 4e9 || v.MiBPerSec != 1 {
		t.Fatalf("%+v", v)
	}
}
