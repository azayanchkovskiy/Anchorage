package perf

type Sample struct {
	Profile     string         `json:"profile"`
	Series      string         `json:"series"`
	Role        string         `json:"role"`
	Phase       string         `json:"phase"`
	Scenario    string         `json:"scenario"`
	Client      int            `json:"client"`
	Status      int            `json:"status"`
	StartNS     int64          `json:"start_ns,omitempty"`
	DurationNS  int64          `json:"duration_ns"`
	FirstByteNS int64          `json:"first_byte_ns,omitempty"`
	Requests    map[string]int `json:"requests,omitempty"`
	Bytes       int64          `json:"bytes"`
	Error       string         `json:"error,omitempty"`
}

type SeriesSummary struct {
	Series    string  `json:"series"`
	Attempts  int     `json:"attempts"`
	Pending   int     `json:"pending,omitempty"`
	Successes int     `json:"successes"`
	ErrorRate float64 `json:"error_rate"`
	RawNS     []int64 `json:"raw_ns,omitempty"`
	P50NS     int64   `json:"p50_ns,omitempty"`
	P95NS     int64   `json:"p95_ns,omitempty"`
	P99NS     int64   `json:"p99_ns,omitempty"`
	Bytes     int64   `json:"bytes"`
	ElapsedNS int64   `json:"elapsed_ns,omitempty"`
	MiBPerSec float64 `json:"mib_per_sec,omitempty"`
}

type MetricRange struct {
	Min    float64 `json:"min"`
	Median float64 `json:"median"`
	Max    float64 `json:"max"`
}

type Summary struct {
	Profile  string                 `json:"profile"`
	Role     string                 `json:"role"`
	Phase    string                 `json:"phase"`
	Scenario string                 `json:"scenario"`
	Series   []SeriesSummary        `json:"series"`
	Ranges   map[string]MetricRange `json:"ranges"`
}

type Delta struct {
	Percent float64 `json:"percent"`
	Verdict string  `json:"verdict"`
}

type Comparison struct {
	Metrics map[string]Delta `json:"metrics"`
}
