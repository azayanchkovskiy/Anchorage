package npm

import (
	"strconv"
	"strings"
)

// semver is a parsed Semantic Versioning 2.0.0 version (npm "node-semver"
// strict form: no leading "v", no leading zeros in numeric parts).
type semver struct {
	major, minor, patch uint64
	pre                 []string
	build               string
}

const maxVersionLen = 256

func parseSemver(v string) (semver, bool) {
	var s semver
	if v == "" || len(v) > maxVersionLen {
		return s, false
	}
	core, build, hasBuild := strings.Cut(v, "+")
	if hasBuild {
		if !validIdents(build, false) {
			return s, false
		}
		s.build = build
	}
	core, pre, hasPre := strings.Cut(core, "-")
	if hasPre {
		if !validIdents(pre, true) {
			return s, false
		}
		s.pre = strings.Split(pre, ".")
	}
	parts := strings.Split(core, ".")
	if len(parts) != 3 {
		return s, false
	}
	nums := [3]uint64{}
	for i, p := range parts {
		if !numeric(p) || (len(p) > 1 && p[0] == '0') || len(p) > 16 {
			return s, false
		}
		n, err := strconv.ParseUint(p, 10, 64)
		if err != nil {
			return s, false
		}
		nums[i] = n
	}
	s.major, s.minor, s.patch = nums[0], nums[1], nums[2]
	return s, true
}

func numeric(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// validIdents checks dot-separated identifiers [0-9A-Za-z-]+; numeric
// pre-release identifiers must not have leading zeros.
func validIdents(s string, pre bool) bool {
	if s == "" {
		return false
	}
	for _, id := range strings.Split(s, ".") {
		if id == "" {
			return false
		}
		for i := 0; i < len(id); i++ {
			c := id[i]
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '-') {
				return false
			}
		}
		if pre && numeric(id) && len(id) > 1 && id[0] == '0' {
			return false
		}
	}
	return true
}

// ValidVersion reports whether v is a strict semver version as npm stores it.
func ValidVersion(v string) bool {
	_, ok := parseSemver(v)
	return ok
}

// IsPrerelease reports whether v has a pre-release part.
func IsPrerelease(v string) bool {
	s, ok := parseSemver(v)
	return ok && len(s.pre) > 0
}

// CleanVersion returns v without surrounding spaces and a leading "v" or
// "=" ("" if the rest is not a valid version), like semver.clean.
func CleanVersion(v string) string {
	v = strings.TrimSpace(v)
	v = strings.TrimLeft(v, "=v")
	if !ValidVersion(v) {
		return ""
	}
	return v
}

// CompareVersions orders versions by semver precedence (build metadata
// ignored, then compared as strings for a stable order). Invalid versions
// sort before valid ones and among themselves as strings.
func CompareVersions(a, b string) int {
	sa, oka := parseSemver(a)
	sb, okb := parseSemver(b)
	switch {
	case !oka && !okb:
		return strings.Compare(a, b)
	case !oka:
		return -1
	case !okb:
		return 1
	}
	if c := cmpU(sa.major, sb.major); c != 0 {
		return c
	}
	if c := cmpU(sa.minor, sb.minor); c != 0 {
		return c
	}
	if c := cmpU(sa.patch, sb.patch); c != 0 {
		return c
	}
	if c := comparePre(sa.pre, sb.pre); c != 0 {
		return c
	}
	return strings.Compare(sa.build, sb.build)
}

func cmpU(a, b uint64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

func comparePre(a, b []string) int {
	switch {
	case len(a) == 0 && len(b) == 0:
		return 0
	case len(a) == 0:
		return 1 // a release is newer than its pre-releases
	case len(b) == 0:
		return -1
	}
	for i := 0; i < len(a) && i < len(b); i++ {
		x, y := a[i], b[i]
		nx, ny := numeric(x), numeric(y)
		switch {
		case nx && ny:
			ix, _ := strconv.ParseUint(x, 10, 64)
			iy, _ := strconv.ParseUint(y, 10, 64)
			if c := cmpU(ix, iy); c != 0 {
				return c
			}
		case nx:
			return -1
		case ny:
			return 1
		default:
			if c := strings.Compare(x, y); c != 0 {
				return c
			}
		}
	}
	return cmpU(uint64(len(a)), uint64(len(b)))
}

// LatestVersion returns the highest stable version of vs (the highest
// pre-release when none is stable; "" for an empty list).
func LatestVersion(vs []string) string {
	best, bestPre := "", ""
	for _, v := range vs {
		if IsPrerelease(v) || !ValidVersion(v) {
			if bestPre == "" || CompareVersions(v, bestPre) > 0 {
				bestPre = v
			}
			continue
		}
		if best == "" || CompareVersions(v, best) > 0 {
			best = v
		}
	}
	if best != "" {
		return best
	}
	return bestPre
}
