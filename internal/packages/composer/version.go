package composer

import (
	"fmt"
	"regexp"
	"strings"
)

var (
	nameRe       = regexp.MustCompile(`^[a-z0-9]([_.-]?[a-z0-9]+)*/[a-z0-9](([_.]|-{1,2})?[a-z0-9]+)*$`)
	versionChars = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]*$`)
	// subset of Composer's VersionParser::normalize
	classicalRe = regexp.MustCompile(`(?i)^v?(\d{1,5})(\.\d+)?(\.\d+)?(\.\d+)?` +
		`(?:[._-]?(stable|beta|b|rc|alpha|a|patch|pl|p)((?:[.-]?\d+)*))?([.-]?dev)?$`)
	branchRe = regexp.MustCompile(`(?i)^v?(\d+)((?:\.(?:\d+|[x*]))*)[.-]dev$`)
	devRe    = regexp.MustCompile(`^dev-[A-Za-z0-9._+-]+$`)
	// proxyVersionRe is the alphabet accepted for versions (and normalized
	// versions) coming from a proxy upstream (R8-1): no shell or URL
	// metacharacters. "/" is only allowed in dev branch names (see
	// SafeProxyVersion).
	proxyVersionRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+/-]{0,127}$`)
)

// SafeProxyVersion reports whether v (a version or version_normalized from
// the upstream metadata) may be cached and served by the proxy. Upstream
// versions are controlled by package authors (branch names, tags) and end up
// in URLs, blob keys and the UI "how to install" snippets, so only
// [A-Za-z0-9._+-] is accepted, plus "/" inside "dev-" branch names
// (e.g. dev-feature/x; no empty segments). ".." and a trailing "." are
// rejected like for hosted versions.
func SafeProxyVersion(v string) bool {
	if !proxyVersionRe.MatchString(v) || strings.Contains(v, "..") || strings.HasSuffix(v, ".") {
		return false
	}
	if strings.Contains(v, "/") {
		if !strings.HasPrefix(v, "dev-") || strings.Contains(v, "//") || strings.HasSuffix(v, "/") || strings.Contains(v, "/.") {
			return false
		}
	}
	return true
}

// ValidName reports whether n is a valid "vendor/package" name (lowercase).
func ValidName(n string) bool { return len(n) <= 200 && nameRe.MatchString(n) }

// NormalizeVersion returns Composer's normalized form of v (e.g. "1.2" ->
// "1.2.0.0", "v2.0.0-beta1" -> "2.0.0.0-beta1", "1.x-dev" -> "1.9999999.9999999.9999999-dev").
func NormalizeVersion(v string) (string, error) {
	v = strings.TrimSpace(v)
	// ".." (and a trailing ".", which yields "<pkg>-<v>..zip") would make
	// an invalid blob key.
	if len(v) == 0 || len(v) > 128 || !versionChars.MatchString(v) || strings.Contains(v, "..") || strings.HasSuffix(v, ".") {
		return "", fmt.Errorf("invalid version %q", v)
	}
	if devRe.MatchString(v) {
		return v, nil
	}
	if m := classicalRe.FindStringSubmatch(v); m != nil {
		out := m[1]
		for _, p := range m[2:5] {
			if p == "" {
				p = ".0"
			}
			out += p
		}
		if stab := strings.ToLower(m[5]); stab != "" && stab != "stable" {
			switch stab {
			case "a":
				stab = "alpha"
			case "b":
				stab = "beta"
			case "rc":
				stab = "RC"
			case "p", "pl":
				stab = "patch"
			}
			out += "-" + stab + strings.TrimLeft(m[6], ".-")
		}
		if m[7] != "" {
			out += "-dev"
		}
		return out, nil
	}
	if m := branchRe.FindStringSubmatch(v); m != nil {
		parts := []string{m[1]}
		for _, p := range strings.Split(strings.TrimPrefix(m[2], "."), ".") {
			if p == "" {
				continue
			}
			if p == "x" || p == "X" || p == "*" {
				p = "9999999"
			}
			parts = append(parts, p)
		}
		for len(parts) < 4 {
			parts = append(parts, "9999999")
		}
		if len(parts) > 4 {
			return "", fmt.Errorf("invalid version %q", v)
		}
		return strings.Join(parts, ".") + "-dev", nil
	}
	return "", fmt.Errorf("invalid version %q", v)
}

// IsDev reports whether a normalized version is a development version
// (served from the ~dev metadata file).
func IsDev(normalized string) bool {
	return strings.HasPrefix(normalized, "dev-") || strings.HasSuffix(normalized, "-dev")
}

// stabilityRank orders Composer stabilities (dev < alpha < beta < RC <
// stable < patch).
func stabilityRank(s string) int {
	switch strings.ToLower(s) {
	case "dev":
		return 0
	case "alpha":
		return 1
	case "beta":
		return 2
	case "rc":
		return 3
	case "", "stable":
		return 4
	case "patch":
		return 5
	}
	return 4
}

type composerVersion struct {
	nums  [4]int64
	stab  int
	stabN []int64
	dev   bool // "-dev" suffix (branch alias or "1.0.x-dev")
}

func parseComposer(v string) (composerVersion, bool) {
	n, err := NormalizeVersion(v)
	if err != nil || strings.HasPrefix(n, "dev-") {
		return composerVersion{}, false
	}
	var cv composerVersion
	if strings.HasSuffix(n, "-dev") {
		cv.dev = true
		n = strings.TrimSuffix(n, "-dev")
	}
	base, suffix, _ := strings.Cut(n, "-")
	for i, p := range strings.SplitN(base, ".", 4) {
		fmt.Sscan(p, &cv.nums[i])
	}
	cv.stab = stabilityRank("")
	if suffix != "" {
		j := strings.IndexFunc(suffix, func(r rune) bool { return r >= '0' && r <= '9' })
		label, rest := suffix, ""
		if j >= 0 {
			label, rest = suffix[:j], suffix[j:]
		}
		cv.stab = stabilityRank(label)
		for _, p := range strings.FieldsFunc(rest, func(r rune) bool { return r == '.' || r == '-' }) {
			var x int64
			fmt.Sscan(p, &x)
			cv.stabN = append(cv.stabN, x)
		}
	}
	if cv.dev {
		cv.stab = stabilityRank("dev")
	}
	return cv, true
}

// CompareVersions orders Composer versions by their normalized form:
// numeric parts, then stability (dev < alpha < beta < RC < stable < patch)
// and its number. Branch versions ("dev-main") sort below every numbered
// version, between themselves by name; invalid versions sort first.
func CompareVersions(a, b string) int {
	va, oka := parseComposer(a)
	vb, okb := parseComposer(b)
	switch {
	case !oka && !okb:
		da, db := strings.HasPrefix(a, "dev-"), strings.HasPrefix(b, "dev-")
		if da != db { // invalid < dev-branch
			if da {
				return 1
			}
			return -1
		}
		return strings.Compare(a, b)
	case !oka:
		return -1
	case !okb:
		return 1
	}
	for i := range va.nums {
		if va.nums[i] != vb.nums[i] {
			if va.nums[i] < vb.nums[i] {
				return -1
			}
			return 1
		}
	}
	if va.stab != vb.stab {
		if va.stab < vb.stab {
			return -1
		}
		return 1
	}
	for i := 0; i < len(va.stabN) || i < len(vb.stabN); i++ {
		var x, y int64
		if i < len(va.stabN) {
			x = va.stabN[i]
		}
		if i < len(vb.stabN) {
			y = vb.stabN[i]
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}
