package scan

import (
	"fmt"
	"math"
	"strings"
)

// Severity levels, ordered UNKNOWN < LOW < MEDIUM < HIGH < CRITICAL.
const (
	SevUnknown  = "UNKNOWN"
	SevLow      = "LOW"
	SevMedium   = "MEDIUM"
	SevHigh     = "HIGH"
	SevCritical = "CRITICAL"
)

// Severities lists all levels from most to least severe.
var Severities = []string{SevCritical, SevHigh, SevMedium, SevLow, SevUnknown}

// SeverityRank returns 0 for UNKNOWN .. 4 for CRITICAL (unrecognised = 0).
func SeverityRank(s string) int {
	switch NormalizeSeverity(s) {
	case SevLow:
		return 1
	case SevMedium:
		return 2
	case SevHigh:
		return 3
	case SevCritical:
		return 4
	}
	return 0
}

// NormalizeSeverity maps vendor labels (GHSA "MODERATE", lower case, ...)
// onto Anchorage levels.
func NormalizeSeverity(s string) string {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "CRITICAL":
		return SevCritical
	case "HIGH", "IMPORTANT":
		return SevHigh
	case "MEDIUM", "MODERATE":
		return SevMedium
	case "LOW", "NEGLIGIBLE", "MINOR":
		return SevLow
	}
	return SevUnknown
}

// SeverityFromScore maps a CVSS base score onto a level.
func SeverityFromScore(score float64) string {
	switch {
	case score >= 9:
		return SevCritical
	case score >= 7:
		return SevHigh
	case score >= 4:
		return SevMedium
	case score > 0:
		return SevLow
	}
	return SevUnknown
}

// ---------- CVSS ----------

// CVSS3BaseScore computes the CVSS v3.0/v3.1 base score of a vector such as
// "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" (temporal/environmental
// metrics are ignored).
func CVSS3BaseScore(vector string) (float64, error) {
	m, err := parseVector(vector)
	if err != nil {
		return 0, err
	}
	if !strings.HasPrefix(m["CVSS"], "3") {
		return 0, fmt.Errorf("cvss: not a v3 vector: %q", vector)
	}
	lookup := func(metric string, table map[string]float64) (float64, error) {
		v, ok := table[m[metric]]
		if !ok {
			return 0, fmt.Errorf("cvss: bad or missing %s in %q", metric, vector)
		}
		return v, nil
	}
	scope := m["S"]
	if scope != "U" && scope != "C" {
		return 0, fmt.Errorf("cvss: bad or missing S in %q", vector)
	}
	changed := scope == "C"
	pr := map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}
	if changed {
		pr = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.5}
	}
	cia := map[string]float64{"H": 0.56, "L": 0.22, "N": 0}
	var vals [7]float64
	for i, x := range []struct {
		k string
		t map[string]float64
	}{
		{"AV", map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}},
		{"AC", map[string]float64{"L": 0.77, "H": 0.44}},
		{"PR", pr},
		{"UI", map[string]float64{"N": 0.85, "R": 0.62}},
		{"C", cia}, {"I", cia}, {"A", cia},
	} {
		if vals[i], err = lookup(x.k, x.t); err != nil {
			return 0, err
		}
	}
	av, ac, prv, ui, c, i, a := vals[0], vals[1], vals[2], vals[3], vals[4], vals[5], vals[6]
	iss := 1 - (1-c)*(1-i)*(1-a)
	var impact float64
	if changed {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	} else {
		impact = 6.42 * iss
	}
	if impact <= 0 {
		return 0, nil
	}
	exploit := 8.22 * av * ac * prv * ui
	if changed {
		return roundUp(math.Min(1.08*(impact+exploit), 10)), nil
	}
	return roundUp(math.Min(impact+exploit, 10)), nil
}

// roundUp implements the CVSS v3.1 "Roundup" function (smallest number with
// one decimal place >= x, robust against floating point error).
func roundUp(x float64) float64 {
	n := int64(math.Round(x * 100000))
	if n%10000 == 0 {
		return float64(n) / 100000
	}
	return (math.Floor(float64(n)/10000) + 1) / 10
}

// CVSS2BaseScore computes the CVSS v2 base score of a vector such as
// "AV:N/AC:L/Au:N/C:P/I:P/A:P" (optionally wrapped in parentheses).
func CVSS2BaseScore(vector string) (float64, error) {
	m, err := parseVector(strings.Trim(vector, "()"))
	if err != nil {
		return 0, err
	}
	cia := map[string]float64{"N": 0, "P": 0.275, "C": 0.660}
	var vals [6]float64
	for i, x := range []struct {
		k string
		t map[string]float64
	}{
		{"AV", map[string]float64{"L": 0.395, "A": 0.646, "N": 1.0}},
		{"AC", map[string]float64{"H": 0.35, "M": 0.61, "L": 0.71}},
		{"Au", map[string]float64{"M": 0.45, "S": 0.56, "N": 0.704}},
		{"C", cia}, {"I", cia}, {"A", cia},
	} {
		v, ok := x.t[m[x.k]]
		if !ok {
			return 0, fmt.Errorf("cvss: bad or missing %s in %q", x.k, vector)
		}
		vals[i] = v
	}
	impact := 10.41 * (1 - (1-vals[3])*(1-vals[4])*(1-vals[5]))
	exploit := 20 * vals[0] * vals[1] * vals[2]
	f := 1.176
	if impact == 0 {
		f = 0
	}
	score := (0.6*impact + 0.4*exploit - 1.5) * f
	return math.Round(score*10) / 10, nil
}

func parseVector(v string) (map[string]string, error) {
	m := map[string]string{}
	for _, part := range strings.Split(strings.TrimSpace(v), "/") {
		k, val, ok := strings.Cut(part, ":")
		if !ok || k == "" {
			return nil, fmt.Errorf("cvss: malformed vector %q", v)
		}
		m[k] = val
	}
	return m, nil
}
