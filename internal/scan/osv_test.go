package scan

import (
	"context"
	"encoding/json"
	"os"
	"reflect"
	"testing"
	"time"

	"anchorage/internal/store"
)

func TestCVSS3BaseScore(t *testing.T) {
	cases := map[string]float64{
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H":          9.8,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H":          10.0,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N":          6.1,
		"CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H":          7.8,
		"CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N":          3.7,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H":          7.5,
		"CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H":          9.9,
		"CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N":          0,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P/RL:O": 9.8, // temporal ignored
	}
	for v, want := range cases {
		got, err := CVSS3BaseScore(v)
		if err != nil {
			t.Errorf("%s: %v", v, err)
			continue
		}
		if got != want {
			t.Errorf("%s = %v, want %v", v, got, want)
		}
	}
	for _, bad := range []string{"", "CVSS:3.1/AV:N", "AV:N/AC:L/Au:N/C:P/I:P/A:P", "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"} {
		if _, err := CVSS3BaseScore(bad); err == nil {
			t.Errorf("%q: expected error", bad)
		}
	}
}

func TestCVSS2BaseScore(t *testing.T) {
	cases := map[string]float64{
		"AV:N/AC:L/Au:N/C:P/I:P/A:P":   7.5,
		"AV:N/AC:M/Au:N/C:N/I:P/A:N":   4.3,
		"(AV:N/AC:L/Au:N/C:C/I:C/A:C)": 10.0,
		"AV:L/AC:L/Au:N/C:N/I:N/A:N":   0,
	}
	for v, want := range cases {
		got, err := CVSS2BaseScore(v)
		if err != nil || got != want {
			t.Errorf("%s = %v (%v), want %v", v, got, err, want)
		}
	}
}

func TestSeverityMapping(t *testing.T) {
	for score, want := range map[float64]string{9.8: SevCritical, 9.0: SevCritical, 8.9: SevHigh, 7.0: SevHigh, 6.9: SevMedium, 4.0: SevMedium, 3.9: SevLow, 0.1: SevLow, 0: SevUnknown} {
		if got := SeverityFromScore(score); got != want {
			t.Errorf("score %v -> %s, want %s", score, got, want)
		}
	}
	mk := func(js string) *osvVuln {
		var v osvVuln
		if err := json.Unmarshal([]byte(js), &v); err != nil {
			t.Fatal(err)
		}
		return &v
	}
	cases := map[string]string{
		`{"database_specific":{"severity":"MODERATE"}}`: SevMedium,
		`{"database_specific":{"severity":"LOW"},"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}`: SevLow,
		`{"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}`:                                        SevCritical,
		`{"severity":[{"type":"CVSS_V2","score":"AV:N/AC:L/Au:N/C:C/I:C/A:C"}]}`:                                                          SevHigh, // v2 capped
		`{"severity":[{"type":"CVSS_V4","score":"CVSS:4.0/AV:N"}]}`:                                                                       SevUnknown,
		`{"affected":[{"ecosystem_specific":{"severity":"HIGH"}}]}`:                                                                       SevHigh,
		`{}`: SevUnknown,
	}
	for js, want := range cases {
		if got := osvSeverity(mk(js)); got != want {
			t.Errorf("%s -> %s, want %s", js, got, want)
		}
	}
	if SeverityRank("moderate") != SeverityRank(SevMedium) || SeverityRank(SevCritical) <= SeverityRank(SevHigh) || SeverityRank("bogus") != 0 {
		t.Error("rank ordering broken")
	}
}

func TestParseRequiresDist(t *testing.T) {
	got := parseRequiresDist([]string{
		"MarkupSafe (==0.23)",
		"requests==2.19.0 ; python_version >= '3'",
		"Babel>=0.8",
		"foo[extra]==1.0",
		"bar==1.*",
		"baz==1.0,!=1.1",
		"pkg @ https://example.com/pkg.whl",
		"plain",
	})
	want := []depRef{{"markupsafe", "0.23"}, {"requests", "2.19.0"}, {"foo", "1.0"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestParseComposerRequire(t *testing.T) {
	got := parseComposerRequire(map[string]any{
		"php": ">=7.4", "ext-json": "*", "monolog/monolog": "1.0.0", "Symfony/Console": "v5.4.1",
		"guzzlehttp/guzzle": "^7.0", "a/b": "1.2.*", "c/d": "2.0.0-beta1",
	})
	want := []depRef{{"c/d", "2.0.0-beta1"}, {"monolog/monolog", "1.0.0"}, {"symfony/console", "v5.4.1"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestParseGoMod(t *testing.T) {
	mod := `module example.com/m

go 1.21

require golang.org/x/text v0.3.0 // indirect
require (
	golang.org/x/net v0.0.1
	"github.com/quoted/mod" v1.2.3
	// comment
)
replace golang.org/x/net => ../net
`
	got := parseGoMod([]byte(mod))
	want := []depRef{{"golang.org/x/text", "v0.3.0"}, {"golang.org/x/net", "v0.0.1"}, {"github.com/quoted/mod", "v1.2.3"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func findVuln(vs []store.Vulnerability, id string) *store.Vulnerability {
	for i := range vs {
		if vs[i].VulnID == id {
			return &vs[i]
		}
	}
	return nil
}

func TestOSVPyPIWithDependencies(t *testing.T) {
	e := newEnv(t)
	a := e.artifact(store.FormatPyPI, "Jinja2", "2.4.1", `{"requires_dist":["MarkupSafe (==0.23)","Babel>=0.8"]}`)
	o := e.svc.Scanners[0].(*OSVScanner)
	if !o.Supports(a) || o.Supports(&store.Artifact{Format: store.FormatDocker}) {
		t.Fatal("Supports")
	}
	vs, err := o.Scan(context.Background(), a)
	if err != nil {
		t.Fatal(err)
	}
	if len(vs) != 3 {
		t.Fatalf("want 3 vulns (2 pages for jinja2 + markupsafe dep), got %+v", vs)
	}
	if vs[0].VulnID != "PYSEC-jinja-2" || vs[0].Severity != SevCritical || vs[0].FixedVersion != "2.11.3" || vs[0].Title != "Remote code execution in jinja2." {
		t.Errorf("critical first: %+v", vs[0])
	}
	g := findVuln(vs, "GHSA-jinja-1")
	if g == nil || g.Severity != SevMedium || g.FixedVersion != "2.10.1" || g.Package != "jinja2" || g.InstalledVersion != "2.4.1" || g.URL != "https://osv.dev/vulnerability/GHSA-jinja-1" {
		t.Errorf("GHSA: %+v", g)
	}
	m := findVuln(vs, "PYSEC-markupsafe")
	if m == nil || m.Package != "markupsafe" || m.InstalledVersion != "0.23" || m.Severity != SevMedium {
		t.Errorf("dep vuln: %+v", m)
	}
}

func TestOSVGoModDependencies(t *testing.T) {
	e := newEnv(t)
	a := e.artifact(store.FormatGo, "example.com/m", "v1.0.0", `{}`)
	e.addFile(a, "v1.0.0.mod", "packages/go/proj/example.com/m/v1.0.0/v1.0.0.mod", []byte(`module example.com/m

require (
	golang.org/x/text v0.3.0
	golang.org/x/net v0.0.1 // indirect
	golang.org/x/clean v1.0.0
)
`))
	o := e.svc.Scanners[0].(*OSVScanner)
	vs, err := o.Scan(context.Background(), a)
	if err != nil {
		t.Fatal(err)
	}
	if len(vs) != 3 {
		t.Fatalf("want 3 vulns, got %+v", vs)
	}
	x := findVuln(vs, "GO-2020-0015")
	if x == nil || x.Severity != SevHigh || x.Package != "golang.org/x/text" || x.FixedVersion != "0.3.3" {
		t.Errorf("x/text: %+v", x)
	}
	if b := findVuln(vs, "GO-net-b"); b == nil || b.Severity != SevLow { // second batch page
		t.Errorf("x/net page 2: %+v", b)
	}
	calls := e.osv.detailCalls.Load()
	if calls != 3 {
		t.Errorf("detail calls = %d, want 3", calls)
	}
	if _, err := o.Scan(context.Background(), a); err != nil {
		t.Fatal(err)
	}
	if e.osv.detailCalls.Load() != calls {
		t.Error("vuln details were not cached")
	}
}

func TestOSVGoModFromZip(t *testing.T) {
	e := newEnv(t)
	a := e.artifact(store.FormatGo, "example.com/z", "1.0.0", `{}`) // version without "v"
	e.addFile(a, "v1.0.0.zip", "packages/go/proj/example.com/z/v1.0.0/v1.0.0.zip",
		zipBytes(t, map[string]string{"example.com/z@v1.0.0/go.mod": "module example.com/z\nrequire golang.org/x/text v0.3.0\n",
			"example.com/z@v1.0.0/sub/go.mod": "module example.com/z/sub\nrequire golang.org/x/net v0.0.1\n"}))
	vs, err := e.svc.Scanners[0].Scan(context.Background(), a)
	if err != nil {
		t.Fatal(err)
	}
	if len(vs) != 1 || vs[0].VulnID != "GO-2020-0015" {
		t.Fatalf("got %+v", vs)
	}
}

func TestOSVComposer(t *testing.T) {
	e := newEnv(t)
	a := e.artifact(store.FormatComposer, "acme/app", "v2.0.0", `{"name":"acme/app","require":{"php":">=8.0","monolog/monolog":"1.0.0"},"require-dev":{"x/y":"1.0.0"}}`)
	vs, err := e.svc.Scanners[0].Scan(context.Background(), a)
	if err != nil {
		t.Fatal(err)
	}
	if len(vs) != 1 || vs[0].VulnID != "GHSA-composer" || vs[0].Severity != SevCritical {
		t.Fatalf("got %+v", vs)
	}
	found := false
	for _, q := range e.osv.queries {
		if q == "Packagist|acme/app|2.0.0" {
			found = true
		}
	}
	if !found {
		t.Errorf("main package query not normalised: %v", e.osv.queries)
	}
}

func TestOSVServerError(t *testing.T) {
	e := newEnv(t)
	o := NewOSVScanner("http://127.0.0.1:1", e.d.Store, e.d.Blobs)
	o.Client.Timeout = 2 * time.Second
	if _, err := o.Scan(context.Background(), e.artifact(store.FormatPyPI, "x", "1", `{}`)); err == nil {
		t.Fatal("expected error")
	}
}

// TestRealOSV hits https://api.osv.dev; enable with ANCHORAGE_TEST_OSV=1.
func TestRealOSV(t *testing.T) {
	if os.Getenv("ANCHORAGE_TEST_OSV") != "1" {
		t.Skip("set ANCHORAGE_TEST_OSV=1 to query api.osv.dev")
	}
	o := NewOSVScanner("https://api.osv.dev", nil, nil)
	vs, err := o.Scan(context.Background(), &store.Artifact{Format: store.FormatPyPI, Name: "jinja2", Version: "2.4.1",
		Metadata: json.RawMessage(`{"requires_dist":["MarkupSafe (==0.23)"]}`)})
	if err != nil {
		t.Fatal(err)
	}
	if len(vs) == 0 {
		t.Fatal("expected vulnerabilities for jinja2 2.4.1")
	}
	for _, v := range vs {
		t.Logf("%s %s %s %s fixed=%s %s", v.Severity, v.VulnID, v.Package, v.InstalledVersion, v.FixedVersion, v.Title)
	}
}

func TestInheritAliasSeverity(t *testing.T) {
	out := []store.Vulnerability{
		{VulnID: "PYSEC-1", Package: "p", Severity: SevUnknown},
		{VulnID: "GHSA-1", Package: "p", Severity: SevHigh},
		{VulnID: "PYSEC-2", Package: "q", Severity: SevUnknown},
	}
	inheritAliasSeverity(out, [][]string{{"CVE-1", "GHSA-1"}, nil, {"GHSA-1"}})
	if out[0].Severity != SevHigh || out[2].Severity != SevUnknown {
		t.Errorf("%+v", out)
	}
}

// The composer module stores composer.json under metadata["composer"].
func TestOSVComposerNestedMetadata(t *testing.T) {
	e := newEnv(t)
	a := e.artifact(store.FormatComposer, "acme/lib", "1.0.0", `{"composer":{"name":"acme/lib","require":{"monolog/monolog":"v1.0.0"}},"version_normalized":"1.0.0.0"}`)
	vs, err := e.svc.Scanners[0].Scan(context.Background(), a)
	if err != nil || len(vs) != 1 || vs[0].Package != "monolog/monolog" {
		t.Fatalf("%+v %v", vs, err)
	}
}
