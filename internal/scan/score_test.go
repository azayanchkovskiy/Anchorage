package scan

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"sync"
	"testing"

	"anchorage/internal/auth"
	"anchorage/internal/store"
)

func TestOSVScore(t *testing.T) {
	mk := func(sev ...[2]string) *osvVuln {
		v := &osvVuln{}
		for _, s := range sev {
			v.Severity = append(v.Severity, struct {
				Type  string `json:"type"`
				Score string `json:"score"`
			}{s[0], s[1]})
		}
		return v
	}
	cases := []struct {
		name string
		v    *osvVuln
		want float64 // -1: nil
		src  string
	}{
		{"v3", mk([2]string{"CVSS_V3", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}), 9.8, ScoreSourceCVSS3},
		{"v3 beats v2", mk([2]string{"CVSS_V2", "AV:N/AC:L/Au:N/C:C/I:C/A:C"}, [2]string{"CVSS_V3", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"}), 3.7, ScoreSourceCVSS3},
		{"v2 only", mk([2]string{"CVSS_V2", "AV:N/AC:L/Au:N/C:P/I:P/A:P"}), 7.5, ScoreSourceCVSS2},
		{"v4 only: no calculator", mk([2]string{"CVSS_V4", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}), -1, ""},
		{"garbage vector", mk([2]string{"CVSS_V3", "nonsense"}), -1, ""},
	}
	for _, c := range cases {
		got, src := osvScore(c.v)
		if c.want < 0 {
			if got != nil {
				t.Errorf("%s: got %v", c.name, *got)
			}
			continue
		}
		if got == nil || *got != c.want || src != c.src {
			t.Errorf("%s: got %v %q, want %v %q", c.name, got, src, c.want, c.src)
		}
	}
	ghsa := &osvVuln{DatabaseSpecific: map[string]any{"severity": "HIGH", "cvss": map[string]any{"score": 8.1}}}
	if s, src := osvScore(ghsa); s == nil || *s != 8.1 || src != ScoreSourceGHSA {
		t.Errorf("ghsa database_specific: %v %q", s, src)
	}
}

func TestTrivyScore(t *testing.T) {
	var cvss map[string]trivyCVSS
	_ = json.Unmarshal([]byte(`{"ghsa":{"V3Score":8.8},"nvd":{"V3Score":9.1,"V2Score":7.5},"redhat":{"V3Score":5.5}}`), &cvss)
	if s, src := trivyScore(cvss); s == nil || *s != 9.1 || src != "nvd" {
		t.Fatalf("nvd preferred: %v %q", s, src)
	}
	delete(cvss, "nvd")
	if s, src := trivyScore(cvss); *s != 8.8 || src != "ghsa" {
		t.Fatalf("ghsa next: %v %q", *s, src)
	}
	delete(cvss, "ghsa")
	if s, src := trivyScore(cvss); *s != 5.5 || src != "redhat" {
		t.Fatalf("vendor: %v %q", *s, src)
	}
	_ = json.Unmarshal([]byte(`{"nvd":{"V3Vector":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}`), &cvss)
	cvss = map[string]trivyCVSS{"nvd": cvss["nvd"]}
	if s, _ := trivyScore(cvss); s == nil || *s != 9.8 {
		t.Fatalf("vector: %v", s)
	}
	if s, _ := trivyScore(map[string]trivyCVSS{"nvd": {V2Score: 6.8}}); s == nil || *s != 6.8 {
		t.Fatalf("v2: %v", s)
	}
	if s, _ := trivyScore(nil); s != nil {
		t.Fatal("no cvss must be nil")
	}
}

func TestFillScores(t *testing.T) {
	f := func(v float64) *float64 { return &v }
	vs := []store.Vulnerability{
		{Severity: SevHigh, Score: f(8.1), ScoreSource: "nvd"},
		{Severity: SevCritical},
		{Severity: SevMedium},
		{Severity: SevLow},
		{Severity: SevUnknown},
		{Severity: SevHigh, Score: f(42), ScoreSource: "bogus"}, // out of range: replaced
	}
	max := FillScores(vs)
	if max == nil || *max != 9.0 {
		t.Fatalf("max %v", max)
	}
	want := []string{"8.1 nvd", "9.0 severity", "5.0 severity", "2.5 severity", "nil ", "7.5 severity"}
	for i, v := range vs {
		got := "nil " + v.ScoreSource
		if v.Score != nil {
			got = strconv.FormatFloat(*v.Score, 'f', 1, 64) + " " + v.ScoreSource
		}
		if got != want[i] {
			t.Errorf("vuln %d: %q want %q", i, got, want[i])
		}
	}
	if FillScores(nil) != nil {
		t.Fatal("empty max")
	}
}

// scoredScanner returns fixed findings.
type scoredScanner struct{ vulns []store.Vulnerability }

func (scoredScanner) Name() string                    { return "fake" }
func (scoredScanner) Supports(a *store.Artifact) bool { return a.Format == store.FormatPyPI }
func (s scoredScanner) Scan(context.Context, *store.Artifact) ([]store.Vulnerability, error) {
	return append([]store.Vulnerability(nil), s.vulns...), nil
}

type fakeNotifier struct {
	mu      sync.Mutex
	reports []int64
	blocked []string
}

func (n *fakeNotifier) ScanFinished(id int64) {
	n.mu.Lock()
	n.reports = append(n.reports, id)
	n.mu.Unlock()
}
func (n *fakeNotifier) PullBlocked(_, _ int64, reason, principal string) {
	n.mu.Lock()
	n.blocked = append(n.blocked, principal+": "+reason)
	n.mu.Unlock()
}

func TestServiceStoresScoresAndNotifies(t *testing.T) {
	e := newEnv(t)
	f := func(v float64) *float64 { return &v }
	e.svc.Scanners = []Scanner{scoredScanner{vulns: []store.Vulnerability{
		{VulnID: "CVE-A", Package: "a", Severity: "high", Score: f(8.8), ScoreSource: "nvd"},
		{VulnID: "CVE-B", Package: "b", Severity: "MODERATE"},
		{VulnID: "CVE-C", Package: "c", Severity: ""},
	}}}
	n := &fakeNotifier{}
	e.svc.Notify = n
	e.start()
	a := e.artifact(store.FormatPyPI, "x", "1", `{}`)
	if _, err := e.svc.Schedule(e.ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	r := e.waitReport(a.ID)
	if r.Status != store.ScanSuccess || r.MaxScore == nil || *r.MaxScore != 8.8 {
		t.Fatalf("report: %+v", r)
	}
	n.mu.Lock()
	got := append([]int64(nil), n.reports...)
	n.mu.Unlock()
	if len(got) != 1 || got[0] != r.ID {
		t.Fatalf("notifier: %v", got)
	}

	e.user("admin", true, "")
	resp, body := e.do("GET", "/api/v1/artifacts/"+itoa(a.ID)+"/vulnerabilities", "admin")
	if resp.StatusCode != 200 {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
	var vr struct {
		Report          store.ScanReport      `json:"report"`
		Vulnerabilities []store.Vulnerability `json:"vulnerabilities"`
	}
	_ = json.Unmarshal(body, &vr)
	if vr.Report.MaxScore == nil || len(vr.Vulnerabilities) != 3 || vr.Vulnerabilities[0].VulnID != "CVE-A" ||
		*vr.Vulnerabilities[1].Score != 5.0 || vr.Vulnerabilities[1].ScoreSource != ScoreSourceSeverity || vr.Vulnerabilities[2].Score != nil {
		t.Fatalf("vulnerabilities: %s", body)
	}
	if !strings.Contains(string(body), `"score":null`) {
		t.Fatalf("unknown score must be null: %s", body)
	}
	_, body = e.do("GET", "/api/v1/artifacts/"+itoa(a.ID)+"/vulnerabilities?min_score=7", "admin")
	_ = json.Unmarshal(body, &vr)
	if len(vr.Vulnerabilities) != 1 {
		t.Fatalf("min_score filter: %s", body)
	}

	// A blocked pull is reported with the principal.
	p := *e.proj
	p.PreventVulnerable, p.SeverityThreshold = true, "HIGH"
	ctx := auth.WithPrincipal(e.ctx, &auth.Principal{Kind: auth.KindUser, Name: "alice"})
	if err := e.svc.CheckPull(ctx, &p, a.ID); err == nil {
		t.Fatal("expected block")
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if len(n.blocked) != 1 || !strings.HasPrefix(n.blocked[0], "alice: 1 уязвимостей уровня HIGH") {
		t.Fatalf("blocked: %v", n.blocked)
	}
}

func itoa(v int64) string { b, _ := json.Marshal(v); return string(b) }
