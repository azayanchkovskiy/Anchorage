package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"anchorage/internal/packages/npm"
	"anchorage/internal/store"
)

// npmDependencies returns the dependencies of an npm version that are
// scanned: the versions resolved by npm-shrinkwrap.json / package-lock.json
// inside the tarball (recorded by the npm module as locked_dependencies)
// and dependencies declared with an exact version. Version ranges ("^1.2.0")
// are not resolved and not scanned.
func npmDependencies(metadata json.RawMessage) []depRef {
	var md struct {
		Locked   []npm.Dep         `json:"locked_dependencies"`
		Deps     map[string]string `json:"dependencies"`
		Optional map[string]string `json:"optional_dependencies"`
	}
	if len(metadata) == 0 || json.Unmarshal(metadata, &md) != nil {
		return nil
	}
	var out []depRef
	for _, d := range md.Locked {
		out = append(out, depRef{d.Name, d.Version})
	}
	for _, m := range []map[string]string{md.Deps, md.Optional} {
		for name, v := range m {
			v = strings.TrimPrefix(strings.TrimSpace(v), "=")
			if npm.ValidVersion(v) {
				out = append(out, depRef{name, v})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].name != out[j].name {
			return out[i].name < out[j].name
		}
		return out[i].version < out[j].version
	})
	return out
}

// osvScanner returns the configured OSV scanner (nil if none).
func (s *Service) osvScanner() *OSVScanner {
	for _, sc := range s.Scanners {
		if o, ok := sc.(*OSVScanner); ok {
			return o
		}
	}
	return nil
}

// NpmAdvisories implements npm.AdvisoryLookup for `npm audit`
// (POST /-/npm/v1/security/advisories/bulk): the OSV advisories affecting
// any of the given versions of each package, with the affected ranges as
// a semver range ("vulnerable_versions").
func (s *Service) NpmAdvisories(ctx context.Context, pkgs map[string][]string) (map[string][]npm.Advisory, error) {
	o := s.osvScanner()
	if o == nil || !s.enabled() {
		return nil, ErrDisabled
	}
	return o.NpmAdvisories(ctx, pkgs)
}

// NpmAdvisories queries OSV for every name@version (batch) and converts the
// records into npm advisories.
func (o *OSVScanner) NpmAdvisories(ctx context.Context, pkgs map[string][]string) (map[string][]npm.Advisory, error) {
	var deps []depRef
	seen := map[string]bool{}
	for name, vs := range pkgs {
		for _, v := range vs {
			v = osvVersion(store.FormatNpm, v)
			if v == "" || seen[name+"@"+v] {
				continue
			}
			seen[name+"@"+v] = true
			deps = append(deps, depRef{name, v})
		}
	}
	out := map[string][]npm.Advisory{}
	if len(deps) == 0 {
		return out, nil
	}
	ids, err := o.queryBatch(ctx, "npm", deps)
	if err != nil {
		return nil, err
	}
	details, err := o.vulnDetails(ctx, ids)
	if err != nil {
		return nil, err
	}
	added := map[string]bool{}
	for i, d := range deps {
		for _, ref := range ids[i] {
			v := details[ref.ID]
			if v == nil || v.Withdrawn != "" || added[d.name+"\x00"+v.ID] {
				continue
			}
			added[d.name+"\x00"+v.ID] = true
			out[d.name] = append(out[d.name], toNpmAdvisory(v, d.name))
		}
	}
	return out, nil
}

func toNpmAdvisory(v *osvVuln, pkg string) npm.Advisory {
	title := v.Summary
	if title == "" {
		title, _, _ = strings.Cut(strings.TrimSpace(v.Details), "\n")
	}
	sev := strings.ToLower(osvSeverity(v))
	switch sev {
	case "medium":
		sev = "moderate"
	case "low", "high", "critical":
	default:
		sev = "moderate" // unknown rating: npm has no "unknown"
	}
	a := npm.Advisory{ID: v.ID, URL: "https://osv.dev/vulnerability/" + v.ID, Title: title, Severity: sev,
		VulnerableVersions: npmRange(v, pkg), CWE: []string{}}
	if cwes, ok := v.DatabaseSpecific["cwe_ids"].([]any); ok {
		for _, c := range cwes {
			if s, ok := c.(string); ok {
				a.CWE = append(a.CWE, s)
			}
		}
	}
	if score, _ := osvScore(v); score != nil {
		a.CVSS = &struct {
			Score        float64 `json:"score"`
			VectorString string  `json:"vectorString"`
		}{Score: *score}
		for _, sv := range v.Severity {
			if strings.HasPrefix(strings.ToUpper(sv.Type), "CVSS_V3") {
				a.CVSS.VectorString = sv.Score
			}
		}
	}
	return a
}

// npmRange converts the SEMVER/ECOSYSTEM ranges and explicit versions of
// the record's npm entries for pkg into a node-semver range
// (">=1.0.0 <1.2.3 || 2.0.0"). "*" when the record gives no usable range.
func npmRange(v *osvVuln, pkg string) string {
	var parts []string
	for _, af := range v.Affected {
		if !strings.EqualFold(af.Package.Ecosystem, "npm") || af.Package.Name != pkg {
			continue
		}
		for _, r := range af.Ranges {
			if r.Type == "GIT" {
				continue
			}
			var intro string
			open := false
			for _, e := range r.Events {
				switch {
				case e["introduced"] != "":
					intro, open = e["introduced"], true
				case e["fixed"] != "" && open:
					parts = append(parts, lowerBound(intro)+"<"+e["fixed"])
					open = false
				case e["last_affected"] != "" && open:
					parts = append(parts, lowerBound(intro)+"<="+e["last_affected"])
					open = false
				}
			}
			if open {
				if b := strings.TrimSpace(lowerBound(intro)); b != "" {
					parts = append(parts, b)
				} else {
					parts = append(parts, "*")
				}
			}
		}
	}
	if len(parts) == 0 {
		return "*"
	}
	return strings.Join(parts, " || ")
}

func lowerBound(intro string) string {
	if intro == "" || intro == "0" {
		return ""
	}
	return fmt.Sprintf(">=%s ", intro)
}
