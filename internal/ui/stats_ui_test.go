package ui

import (
	"strings"
	"testing"
)

// Pure helpers of the overview statistics, run in node: the stored range,
// the change against the previous period, the sparkline path and the
// series picked per range.
func TestStatsHelpers(t *testing.T) {
	src := jsDecls(t, "const STATS_RANGES", "statsRangeFrom", "statsDelta", "statsDeltaLabel", "sparkPaths", "statsSeries")
	runNode(t, src+`
const fail = (m) => { console.log(m); process.exit(1); };
const eq = (a, b, msg) => { if (JSON.stringify(a) !== JSON.stringify(b)) fail(msg + ': ' + JSON.stringify(a) + ' != ' + JSON.stringify(b)); };
eq(statsRangeFrom('week'), 'week', 'stored range');
eq(statsRangeFrom('year'), 'day', 'unknown range');
eq(statsRangeFrom(''), 'day', 'no range');

eq(statsDelta(5, null), null, 'no previous period');
eq(statsDelta(5, undefined), null, 'previous period missing');
eq(statsDelta(0, 0), { dir: 'flat', pct: 0 }, 'zero to zero');
eq(statsDelta(3, 0), { dir: 'up', pct: null }, 'from zero');
eq(statsDelta(150, 100), { dir: 'up', pct: 50 }, 'growth');
eq(statsDelta(1, 3), { dir: 'down', pct: -67 }, 'decline (rounded)');
eq(statsDelta(1000, 1001), { dir: 'flat', pct: 0 }, 'rounds to zero');
eq(statsDelta(0, 7), { dir: 'down', pct: -100 }, 'to zero');
eq(statsDeltaLabel(statsDelta(150, 100)), '▲ 50 %', 'up label');
eq(statsDeltaLabel(statsDelta(1, 3)), '▼ 67 %', 'down label');
eq(statsDeltaLabel(statsDelta(0, 0)), '= 0 %', 'flat label');
eq(statsDeltaLabel(statsDelta(3, 0)), '▲ новое', 'new label');
eq(statsDeltaLabel(null), '', 'no label');
setLang('en');
eq(statsDeltaLabel(statsDelta(3, 0)), '▲ new', 'new label in English');
setLang('ru');

eq(sparkPaths([], 120, 32), { line: '', area: '' }, 'no values');
eq(sparkPaths([0, 0, 0], 100, 20).line, 'M0 18 L50 18 L100 18', 'all zero: bottom line');
eq(sparkPaths([0, 5, 10], 100, 20).line, 'M0 18 L50 10 L100 2', 'max at the top');
eq(sparkPaths([4], 100, 20).line, 'M0 2 L100 2', 'one value: a flat line');
eq(sparkPaths([1, -3, 'x'], 10, 10, 0).line, 'M0 0 L5 10 L10 10', 'negative and junk count as zero');
eq(sparkPaths([0, 1, 0], 120, 32).area, 'M0 30 L60 2 L120 30 L120 32 L0 32 Z', 'area closes at the bottom');

const ov = { hourly: { data: { downloads: Array.from({ length: 24 }, (_, i) => i) } },
  daily: { data: { downloads: Array.from({ length: 30 }, (_, i) => i) } } };
eq(statsSeries(ov, 'day', 'downloads').length, 24, 'day: hourly');
eq(statsSeries(ov, 'week', 'downloads'), [23, 24, 25, 26, 27, 28, 29], 'week: the last 7 days');
eq(statsSeries(ov, 'month', 'downloads').length, 30, 'month: 30 days');
eq(statsSeries(ov, 'day', 'errors'), [], 'hidden series');
eq(statsSeries(null, 'day', 'downloads'), [], 'no data');
`)
}

// The sparkline is built with createElementNS (no innerHTML: CSP-safe) and
// the statistics range is a remembered preference.
func TestStatsSectionWiring(t *testing.T) {
	b, err := files.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	for _, want := range []string{"document.createElementNS(SVG_NS", "'/api/v1/stats/overview'", "if (state.me) out.push(statsSection(ctx));"} {
		if !strings.Contains(src, want) {
			t.Errorf("app.js lacks %q", want)
		}
	}
	if !strings.Contains(jsDecls(t, "const LS_PREFS"), "'anchorage.statsRange'") {
		t.Error("anchorage.statsRange is not in LS_PREFS")
	}
}

// The overview integrations section reads the dedicated endpoint, is wired into
// the overview, and marks failing channels with the theme's danger class.
func TestIntegrationsSectionWiring(t *testing.T) {
	b, err := files.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	for _, want := range []string{
		"'/api/v1/stats/integrations'",
		"if (state.me) out.push(integrationsSection(ctx));",
		"INTEGRATION_TYPE_LABELS",
		"' failing'",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("app.js lacks %q", want)
		}
	}
	css, err := files.ReadFile("static/app.css")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(css), ".int-card.failing") {
		t.Error("app.css lacks the .int-card.failing danger style")
	}
}
