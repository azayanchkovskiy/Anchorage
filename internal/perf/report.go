package perf

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"
	"strings"
)

type runSamples struct {
	SeriesSummary
	values       []int64
	intervals    []interval
	missingStart bool
}

type interval struct{ start, end int64 }

func activeNS(intervals []interval) int64 {
	slices.SortFunc(intervals, func(a, b interval) int { return cmp.Compare(a.start, b.start) })
	var elapsed, end int64
	for _, v := range intervals {
		if v.end > end {
			elapsed += v.end - max(end, v.start)
			end = v.end
		}
	}
	return elapsed
}

func (r *runSamples) add(s Sample) error {
	if s.StartNS < 0 || s.DurationNS < 0 || s.FirstByteNS < 0 || s.Bytes < 0 || s.DurationNS > math.MaxInt64-s.StartNS {
		return errors.New("invalid sample timing or byte count")
	}
	r.Attempts++
	pending := strings.TrimPrefix(s.Scenario, "background.") == "write.first_read" && s.Status == 404
	if s.Error != "" || s.Status < 200 || s.Status >= 400 && !pending {
		return nil
	}
	if pending {
		r.Pending++
	}
	if s.StartNS == 0 {
		r.missingStart = true
	}
	if s.Bytes > 0 && !r.missingStart {
		r.intervals = append(r.intervals, interval{s.StartNS, s.StartNS + s.DurationNS})
	}
	if s.Bytes > math.MaxInt64-r.Bytes {
		return errors.New("series byte count overflow")
	}
	r.Bytes += s.Bytes
	r.Successes++
	r.values = append(r.values, s.DurationNS)
	return nil
}

func (r *runSamples) finish(metrics map[string][]float64) SeriesSummary {
	r.ErrorRate = float64(r.Attempts-r.Successes) / float64(r.Attempts)
	if !r.missingStart {
		r.ElapsedNS = activeNS(r.intervals)
		if r.ElapsedNS > 0 && r.Bytes > 0 {
			r.MiBPerSec = float64(r.Bytes) / (1 << 20) * 1e9 / float64(r.ElapsedNS)
			metrics["mib_per_sec"] = append(metrics["mib_per_sec"], r.MiBPerSec)
		}
	}
	n := r.Successes
	if n == 0 {
		return r.SeriesSummary
	}
	if n < 20 {
		r.RawNS = slices.Clone(r.values)
	}
	slices.Sort(r.values)
	rank := func(p int) int64 { return r.values[(p*n-1)/100] }
	r.P50NS = rank(50)
	metrics["p50_ns"] = append(metrics["p50_ns"], float64(r.P50NS))
	if n >= 20 {
		r.P95NS = rank(95)
		metrics["p95_ns"] = append(metrics["p95_ns"], float64(r.P95NS))
	}
	if n >= 100 {
		r.P99NS = rank(99)
		metrics["p99_ns"] = append(metrics["p99_ns"], float64(r.P99NS))
	}
	return r.SeriesSummary
}

func Summarize(samples []Sample) (Summary, error) {
	if len(samples) == 0 {
		return Summary{}, errors.New("no samples")
	}
	first := samples[0]
	result := Summary{Profile: first.Profile, Role: first.Role, Phase: first.Phase, Scenario: first.Scenario, Ranges: make(map[string]MetricRange)}
	groups := make(map[string]*runSamples)
	for _, s := range samples {
		if first.Profile != s.Profile || first.Role != s.Role || first.Phase != s.Phase || first.Scenario != s.Scenario {
			return Summary{}, errors.New("mixed sample dimensions")
		}
		r := groups[s.Series]
		if r == nil {
			r = &runSamples{}
			r.Series = s.Series
			groups[s.Series] = r
		}
		if err := r.add(s); err != nil {
			return Summary{}, err
		}
	}
	return finishSummary(result, groups), nil
}

func finishSummary(result Summary, groups map[string]*runSamples) Summary {
	metrics := make(map[string][]float64)
	for _, id := range slices.Sorted(maps.Keys(groups)) {
		result.Series = append(result.Series, groups[id].finish(metrics))
	}
	for key, v := range metrics {
		n := len(v)
		if n != len(groups) {
			continue
		}
		slices.Sort(v)
		result.Ranges[key] = MetricRange{Min: v[0], Median: (v[(n-1)/2] + v[n/2]) / 2, Max: v[n-1]}
	}
	return result
}

func Compare(before, after Summary) (Comparison, error) {
	if before.Profile != after.Profile || before.Role != after.Role || before.Phase != after.Phase || before.Scenario != after.Scenario {
		return Comparison{}, errors.New("incompatible scenarios")
	}
	for _, s := range []Summary{before, after} {
		for _, r := range s.Series {
			if r.Successes != r.Attempts || r.Attempts == 0 {
				return Comparison{}, errors.New("failed or empty series")
			}
		}
	}
	result := Comparison{Metrics: make(map[string]Delta)}
	for key, a := range before.Ranges {
		b, ok := after.Ranges[key]
		if !ok {
			continue
		}
		if a.Median <= 0 {
			return Comparison{}, fmt.Errorf("non-positive baseline for %s", key)
		}
		delta := (a.Median - b.Median) * 100 / a.Median
		if key == "mib_per_sec" {
			delta = -delta
		}
		verdict := "inconclusive"
		if len(before.Series) >= 3 && len(before.Series) == len(after.Series) && (a.Max < b.Min || b.Max < a.Min) {
			switch {
			case delta >= 10:
				verdict = "improved"
			case delta < -5:
				verdict = "regressed"
			default:
				verdict = "neutral"
			}
		}
		result.Metrics[key] = Delta{Percent: delta, Verdict: verdict}
	}
	if len(result.Metrics) == 0 {
		return Comparison{}, errors.New("no common metrics")
	}
	return result, nil
}
