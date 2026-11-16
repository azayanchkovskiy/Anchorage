package scan

import (
	"context"
	"testing"

	"anchorage/internal/store"
)

func addNpmVulns(f *fakeOSV) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.add("GHSA-vue-1", "npm", "vue", "2.6.0", map[string]any{
		"summary":           "XSS in vue templates",
		"database_specific": map[string]any{"severity": "MODERATE", "cwe_ids": []any{"CWE-79"}},
		"severity":          []any{map[string]any{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"}},
		"affected": []any{map[string]any{
			"package": map[string]any{"name": "vue", "ecosystem": "npm"},
			"ranges": []any{map[string]any{"type": "SEMVER", "events": []any{
				map[string]any{"introduced": "2.0.0"}, map[string]any{"fixed": "2.6.14"},
				map[string]any{"introduced": "3.0.0"}, map[string]any{"last_affected": "3.0.5"}}}},
		}},
	})
	f.add("GHSA-lodash", "npm", "lodash", "4.17.20", map[string]any{
		"summary":           "Prototype pollution in lodash",
		"database_specific": map[string]any{"severity": "HIGH"},
		"affected": []any{map[string]any{
			"package": map[string]any{"name": "lodash", "ecosystem": "npm"},
			"ranges":  []any{map[string]any{"type": "SEMVER", "events": []any{map[string]any{"introduced": "0"}, map[string]any{"fixed": "4.17.21"}}}},
		}},
	})
	f.add("GHSA-minimist", "npm", "minimist", "1.2.0", map[string]any{
		"summary": "minimist", "database_specific": map[string]any{"severity": "CRITICAL"}})
}

// npm versions are scanned with their dependencies resolved from the lock
// file inside the tarball (locked_dependencies) and exact pins; ranges are
// not resolved.
func TestOSVNpmWithDependencies(t *testing.T) {
	e := newEnv(t)
	addNpmVulns(e.osv)
	a := e.artifact(store.FormatNpm, "vue", "2.6.0", `{"locked_dependencies":[{"name":"minimist","version":"1.2.0"}],
		"dependencies":{"lodash":"4.17.20","semver":"^7.0.0"}}`)
	o := e.svc.Scanners[0].(*OSVScanner)
	if !o.Supports(a) {
		t.Fatal("npm not supported")
	}
	vs, err := o.Scan(context.Background(), a)
	if err != nil {
		t.Fatal(err)
	}
	if len(vs) != 3 || vs[0].VulnID != "GHSA-minimist" || vs[0].Severity != SevCritical {
		t.Fatalf("vulns: %+v", vs)
	}
	v := findVuln(vs, "GHSA-vue-1")
	if v == nil || v.Package != "vue" || v.FixedVersion != "2.6.14" || v.Score == nil || v.Severity != SevMedium {
		t.Fatalf("vue: %+v", v)
	}
	if l := findVuln(vs, "GHSA-lodash"); l == nil || l.InstalledVersion != "4.17.20" || l.FixedVersion != "4.17.21" {
		t.Fatalf("lodash: %+v", l)
	}
	for _, q := range e.osv.queries {
		if q == "batch:npm|semver|^7.0.0" {
			t.Fatal("range was queried")
		}
	}
}

func TestNpmAdvisories(t *testing.T) {
	e := newEnv(t)
	addNpmVulns(e.osv)
	out, err := e.svc.NpmAdvisories(context.Background(), map[string][]string{"vue": {"2.6.0", "3.4.0"}, "lodash": {"4.17.20"}, "left-pad": {"1.0.0"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 2 || len(out["vue"]) != 1 || len(out["lodash"]) != 1 {
		t.Fatalf("advisories: %+v", out)
	}
	v := out["vue"][0]
	if v.Severity != "moderate" || v.VulnerableVersions != ">=2.0.0 <2.6.14 || >=3.0.0 <=3.0.5" || v.CVSS == nil || len(v.CWE) != 1 {
		t.Fatalf("vue advisory: %+v", v)
	}
	if l := out["lodash"][0]; l.Severity != "high" || l.VulnerableVersions != "<4.17.21" {
		t.Fatalf("lodash advisory: %+v", l)
	}
}
