package upstream

import (
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

// Version ordering shared by image tags and package versions. It covers
// semver (1.2.3, v1.2.3-rc.1), PEP 440 (1.2.3rc1, 1.2.post1, 1.2.dev3) and
// Go module versions (v1.2.3, pseudo-versions count as pre-releases).

var preRe = regexp.MustCompile(`(?i)(^|[^a-z])(a|alpha|b|beta|c|rc|pre|preview|dev|snapshot|canary|next|nightly|insiders|ea|m)(\d|[^a-z]|$)`)

// splitVersion returns the leading dotted release numbers and the rest
// ("1.27.3-alpine" → [1 27 3], "-alpine"). ok is false when v does not start
// with a number (after an optional "v").
func splitVersion(v string) (nums []int, rest string, ok bool) {
	s := strings.TrimSpace(v)
	if len(s) > 1 && (s[0] == 'v' || s[0] == 'V') && s[1] >= '0' && s[1] <= '9' {
		s = s[1:]
	}
	i := 0
	for {
		j := i
		for j < len(s) && s[j] >= '0' && s[j] <= '9' {
			j++
		}
		if j == i || j-i > 9 {
			if len(nums) == 0 {
				return nil, "", false
			}
			return nums, s[i-1:], true
		}
		n, _ := strconv.Atoi(s[i:j])
		nums = append(nums, n)
		if j < len(s) && s[j] == '.' && j+1 < len(s) && s[j+1] >= '0' && s[j+1] <= '9' {
			i = j + 1
			continue
		}
		return nums, s[j:], true
	}
}

// stripBuild drops semver build metadata ("+build.5") and a PEP 440 local
// version ("+ubuntu1").
func stripBuild(rest string) string {
	if i := strings.IndexByte(rest, '+'); i >= 0 {
		return rest[:i]
	}
	return rest
}

// IsVersion reports whether v starts with a release number.
func IsVersion(v string) bool { _, _, ok := splitVersion(v); return ok }

// IsPrerelease reports whether v is a pre-release (alpha, beta, rc, dev,
// snapshot, Go pseudo-version, …).
func IsPrerelease(v string) bool {
	_, rest, ok := splitVersion(v)
	if !ok {
		return false
	}
	rest = stripBuild(rest)
	if rest == "" {
		return false
	}
	if goPseudoRe.MatchString(rest) {
		return true
	}
	if isPostRelease(rest) {
		return false
	}
	return preRe.MatchString(rest)
}

var goPseudoRe = regexp.MustCompile(`^-(?:0\.)?(?:[0-9a-z.]*\.)?\d{14}-[0-9a-f]{12}$`)

func isPostRelease(rest string) bool {
	r := strings.ToLower(strings.TrimLeft(rest, ".-_"))
	return strings.HasPrefix(r, "post") || strings.HasPrefix(r, "pl") || strings.HasPrefix(r, "p") && len(r) > 1 && unicode.IsDigit(rune(r[1]))
}

// CompareVersions orders two versions: -1 if a < b, 0 if equal, 1 if a > b.
// Release numbers are compared numerically (missing ones count as 0); with
// equal numbers a pre-release sorts before the release and a post-release
// after it; suffixes are compared piecewise (numbers numerically).
func CompareVersions(a, b string) int {
	an, ar, aok := splitVersion(a)
	bn, br, bok := splitVersion(b)
	switch {
	case !aok && !bok:
		return strings.Compare(a, b)
	case !aok:
		return -1
	case !bok:
		return 1
	}
	for i := 0; i < len(an) || i < len(bn); i++ {
		x, y := 0, 0
		if i < len(an) {
			x = an[i]
		}
		if i < len(bn) {
			y = bn[i]
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	ar, br = stripBuild(ar), stripBuild(br)
	rank := func(r string) int {
		switch {
		case r == "":
			return 1
		case isPostRelease(r):
			return 2
		case preRe.MatchString(r) || goPseudoRe.MatchString(r):
			return 0
		}
		return 1 // a variant suffix ("-alpine") ranks as a release
	}
	if x, y := rank(ar), rank(br); x != y {
		if x < y {
			return -1
		}
		return 1
	}
	return comparePieces(ar, br)
}

var pieceRe = regexp.MustCompile(`\d+|[A-Za-z]+`)

func comparePieces(a, b string) int {
	pa, pb := pieceRe.FindAllString(strings.ToLower(a), -1), pieceRe.FindAllString(strings.ToLower(b), -1)
	for i := 0; i < len(pa) && i < len(pb); i++ {
		x, y := pa[i], pb[i]
		xn, xerr := strconv.Atoi(x)
		yn, yerr := strconv.Atoi(y)
		switch {
		case xerr == nil && yerr == nil:
			if xn != yn {
				if xn < yn {
					return -1
				}
				return 1
			}
		case xerr == nil:
			return 1
		case yerr == nil:
			return -1
		default:
			if c := strings.Compare(x, y); c != 0 {
				return c
			}
		}
	}
	switch {
	case len(pa) < len(pb):
		return -1
	case len(pa) > len(pb):
		return 1
	}
	return 0
}

// NewestVersion returns the greatest version in list newer than current,
// or "" if none. Pre-releases count only when current is a pre-release.
func NewestVersion(current string, list []string) string {
	pre := IsPrerelease(current)
	best := ""
	for _, v := range list {
		if !IsVersion(v) || (!pre && IsPrerelease(v)) {
			continue
		}
		if CompareVersions(v, current) <= 0 {
			continue
		}
		if best == "" || CompareVersions(v, best) > 0 {
			best = v
		}
	}
	return best
}

// tagShape is how an image tag is built: number of release components and
// the suffix ("1.27-alpine" → 2, "-alpine").
func tagShape(tag string) (n int, suffix string, ok bool) {
	nums, rest, ok := splitVersion(tag)
	if !ok {
		return 0, "", false
	}
	return len(nums), stripBuild(rest), true
}

// NewestTag returns the newest image tag of the same shape as current
// (same number of release components and the same variant suffix, e.g.
// 1.27-alpine → 1.28-alpine, not 1.28 or 1.27.3-alpine), or "" if none.
// Pre-release tags (rc, beta, …) count only when current is one; then any
// pre-release or release of the same component count qualifies.
func NewestTag(current string, tags []string) string {
	n, suffix, ok := tagShape(current)
	if !ok {
		return ""
	}
	pre := IsPrerelease(current)
	vprefix := strings.HasPrefix(strings.ToLower(current), "v")
	best := ""
	for _, t := range tags {
		tn, ts, ok := tagShape(t)
		if !ok || tn != n || strings.HasPrefix(strings.ToLower(t), "v") != vprefix {
			continue
		}
		if pre {
			if ts != "" && !IsPrerelease(t) {
				continue
			}
		} else if ts != suffix {
			continue
		}
		if CompareVersions(t, current) <= 0 {
			continue
		}
		if best == "" || CompareVersions(t, best) > 0 {
			best = t
		}
	}
	return best
}
