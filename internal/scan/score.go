package scan

import (
	"math"
	"sort"
	"strings"

	"anchorage/internal/store"
)

// Score sources (store.Vulnerability.ScoreSource).
const (
	ScoreSourceCVSS3    = "cvss_v3"
	ScoreSourceCVSS2    = "cvss_v2"
	ScoreSourceGHSA     = "ghsa"
	ScoreSourceSeverity = "severity" // representative score derived from the level
)

// SeverityScore returns the representative CVSS score used when a finding
// has no score of its own: CRITICAL 9.0, HIGH 7.5, MEDIUM 5.0, LOW 2.5;
// nil for UNKNOWN.
func SeverityScore(sev string) *float64 {
	var v float64
	switch NormalizeSeverity(sev) {
	case SevCritical:
		v = 9.0
	case SevHigh:
		v = 7.5
	case SevMedium:
		v = 5.0
	case SevLow:
		v = 2.5
	default:
		return nil
	}
	return &v
}

// validScore reports whether v is a usable CVSS base score.
func validScore(v float64) bool { return !math.IsNaN(v) && v > 0 && v <= 10 }

func scorePtr(v float64) *float64 {
	v = math.Round(v*10) / 10
	return &v
}

// FillScores gives findings without a score the representative score of
// their severity (ScoreSource "severity") and returns the highest score
// (nil when no finding has one).
func FillScores(vulns []store.Vulnerability) *float64 {
	var max *float64
	for i := range vulns {
		v := &vulns[i]
		if v.Score != nil && !validScore(*v.Score) {
			v.Score, v.ScoreSource = nil, ""
		}
		if v.Score == nil {
			if s := SeverityScore(v.Severity); s != nil {
				v.Score, v.ScoreSource = s, ScoreSourceSeverity
			}
		}
		if v.Score != nil && (max == nil || *v.Score > *max) {
			m := *v.Score
			max = &m
		}
	}
	return max
}

// osvScore derives the CVSS base score of an OSV record: the highest CVSS
// v3 score of its vectors, else the highest v2 score, else a numeric score
// in database_specific (GHSA style: "cvss": {"score": 9.8} or
// "cvss_score"). CVSS v4 vectors are not computed (the severity fallback
// applies). It returns nil when no score is known.
func osvScore(v *osvVuln) (*float64, string) {
	best3, best2 := -1.0, -1.0
	for _, sv := range v.Severity {
		switch strings.ToUpper(sv.Type) {
		case "CVSS_V3":
			if s, err := CVSS3BaseScore(sv.Score); err == nil && s > best3 {
				best3 = s
			}
		case "CVSS_V2":
			if s, err := CVSS2BaseScore(sv.Score); err == nil && s > best2 {
				best2 = s
			}
		}
	}
	switch {
	case validScore(best3):
		return scorePtr(best3), ScoreSourceCVSS3
	case validScore(best2):
		return scorePtr(best2), ScoreSourceCVSS2
	}
	if s, ok := numField(v.DatabaseSpecific, "cvss_score"); ok {
		return scorePtr(s), ScoreSourceGHSA
	}
	if m, ok := v.DatabaseSpecific["cvss"].(map[string]any); ok {
		if s, ok := numField(m, "score"); ok {
			return scorePtr(s), ScoreSourceGHSA
		}
	}
	return nil, ""
}

func numField(m map[string]any, key string) (float64, bool) {
	f, ok := m[key].(float64)
	if !ok || !validScore(f) {
		return 0, false
	}
	return f, true
}

// trivyCVSS is one vendor entry of a Trivy finding's "CVSS" object.
type trivyCVSS struct {
	V2Score  float64 `json:"V2Score"`
	V3Score  float64 `json:"V3Score"`
	V3Vector string  `json:"V3Vector"`
	V40Score float64 `json:"V40Score"`
}

// trivyScore picks the score of a Trivy finding: the NVD v3 score first,
// then GHSA, then any other vendor (alphabetically), then a score computed
// from a v3 vector, then NVD's v2 score. It returns nil when none is known.
func trivyScore(cvss map[string]trivyCVSS) (*float64, string) {
	if len(cvss) == 0 {
		return nil, ""
	}
	order := []string{"nvd", "ghsa"}
	var rest []string
	for k := range cvss {
		if k != "nvd" && k != "ghsa" {
			rest = append(rest, k)
		}
	}
	sort.Strings(rest)
	order = append(order, rest...)
	for _, k := range order {
		if c, ok := cvss[k]; ok && validScore(c.V3Score) {
			return scorePtr(c.V3Score), k
		}
	}
	for _, k := range order {
		if c, ok := cvss[k]; ok && c.V3Vector != "" {
			if s, err := CVSS3BaseScore(c.V3Vector); err == nil && validScore(s) {
				return scorePtr(s), k
			}
		}
	}
	for _, k := range order {
		if c, ok := cvss[k]; ok && validScore(c.V40Score) {
			return scorePtr(c.V40Score), k
		}
	}
	for _, k := range order {
		if c, ok := cvss[k]; ok && validScore(c.V2Score) {
			return scorePtr(c.V2Score), k
		}
	}
	return nil, ""
}
