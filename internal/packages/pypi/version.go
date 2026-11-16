package pypi

import (
	"regexp"
	"strconv"
	"strings"
)

var (
	nameRe      = regexp.MustCompile(`(?i)^([a-z0-9]|[a-z0-9][a-z0-9._-]*[a-z0-9])$`)
	normalizeRe = regexp.MustCompile(`[-_.]+`)
	// PEP 440 (from packaging.version.VERSION_PATTERN).
	pep440Re = regexp.MustCompile(`(?i)^\s*v?(?:(?:(?P<epoch>[0-9]+)!)?(?P<release>[0-9]+(?:\.[0-9]+)*)` +
		`(?P<pre>[-_\.]?(?P<pre_l>alpha|beta|preview|pre|a|b|c|rc)[-_\.]?(?P<pre_n>[0-9]+)?)?` +
		`(?P<post>(?:-(?P<post_n1>[0-9]+))|(?:[-_\.]?(?P<post_l>post|rev|r)[-_\.]?(?P<post_n2>[0-9]+)?))?` +
		`(?P<dev>[-_\.]?(?P<dev_l>dev)[-_\.]?(?P<dev_n>[0-9]+)?)?)` +
		`(?:\+(?P<local>[a-z0-9]+(?:[-_\.][a-z0-9]+)*))?\s*$`)
)

// Normalize implements PEP 503 name normalization.
func Normalize(name string) string {
	return strings.ToLower(normalizeRe.ReplaceAllString(name, "-"))
}

// ValidName reports whether name is a valid PEP 508 project name.
func ValidName(name string) bool { return len(name) <= 200 && nameRe.MatchString(name) }

// pyVersion is a parsed PEP 440 version used for ordering.
type pyVersion struct {
	epoch   int
	release []int
	pre     [2]int // [phase, n]; phase -1 = dev-only (sorts lowest), 3 = none
	post    int    // -1 = none
	dev     int    // maxInt = none
	local   string
}

const noDev = int(^uint(0) >> 1)

func atoi(s string) int {
	n, _ := strconv.Atoi(s)
	return n
}

func parseVersion(v string) (*pyVersion, bool) {
	m := pep440Re.FindStringSubmatch(v)
	if m == nil {
		return nil, false
	}
	g := func(name string) string { return m[pep440Re.SubexpIndex(name)] }
	pv := &pyVersion{epoch: atoi(g("epoch")), post: -1, dev: noDev, local: strings.ToLower(g("local"))}
	for _, p := range strings.Split(g("release"), ".") {
		pv.release = append(pv.release, atoi(p))
	}
	for len(pv.release) > 1 && pv.release[len(pv.release)-1] == 0 {
		pv.release = pv.release[:len(pv.release)-1]
	}
	if g("pre") != "" {
		phase := 0
		switch strings.ToLower(g("pre_l")) {
		case "b", "beta":
			phase = 1
		case "c", "rc", "pre", "preview":
			phase = 2
		}
		pv.pre = [2]int{phase, atoi(g("pre_n"))}
	} else {
		pv.pre = [2]int{3, 0}
	}
	if g("post") != "" {
		pv.post = atoi(g("post_n1") + g("post_n2"))
	}
	if g("dev") != "" {
		pv.dev = atoi(g("dev_n"))
		if g("pre") == "" && g("post") == "" {
			pv.pre = [2]int{-1, 0}
		}
	}
	return pv, true
}

// ValidVersion reports whether v is a PEP 440 version safe to use in paths.
func ValidVersion(v string) bool {
	if len(v) > 128 || strings.ContainsAny(v, "/\\ \t\n\r\f\v") || strings.Contains(v, "..") {
		return false
	}
	_, ok := parseVersion(v)
	return ok
}

func (v *pyVersion) prerelease() bool { return v.pre[0] != 3 || v.dev != noDev }

func cmpInt(a, b int) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// CompareVersions orders PEP 440 versions; unparsable versions sort first, lexically.
func CompareVersions(a, b string) int {
	va, oka := parseVersion(a)
	vb, okb := parseVersion(b)
	switch {
	case !oka && !okb:
		return strings.Compare(a, b)
	case !oka:
		return -1
	case !okb:
		return 1
	}
	if c := cmpInt(va.epoch, vb.epoch); c != 0 {
		return c
	}
	for i := 0; i < len(va.release) || i < len(vb.release); i++ {
		var x, y int
		if i < len(va.release) {
			x = va.release[i]
		}
		if i < len(vb.release) {
			y = vb.release[i]
		}
		if c := cmpInt(x, y); c != 0 {
			return c
		}
	}
	for _, c := range []int{cmpInt(va.pre[0], vb.pre[0]), cmpInt(va.pre[1], vb.pre[1]), cmpInt(va.post, vb.post), cmpInt(va.dev, vb.dev)} {
		if c != 0 {
			return c
		}
	}
	return strings.Compare(va.local, vb.local)
}

// IsPrerelease reports whether v is a pre- or dev-release.
func IsPrerelease(v string) bool {
	pv, ok := parseVersion(v)
	return ok && pv.prerelease()
}

// CanonicalVersion returns the canonical PEP 440 form of v (as
// packaging.utils.canonicalize_version: lowercase, "v" and separators
// normalized, trailing ".0" release components dropped), so versions that
// compare equal ("1.0", "1.0.0", "v1.0") have the same form. ok is false
// for versions that are not PEP 440.
func CanonicalVersion(v string) (string, bool) {
	if !ValidVersion(v) {
		return "", false
	}
	pv, _ := parseVersion(v)
	var b strings.Builder
	if pv.epoch != 0 {
		b.WriteString(strconv.Itoa(pv.epoch) + "!")
	}
	for i, n := range pv.release {
		if i > 0 {
			b.WriteByte('.')
		}
		b.WriteString(strconv.Itoa(n))
	}
	if pv.pre[0] >= 0 && pv.pre[0] <= 2 {
		b.WriteString([]string{"a", "b", "rc"}[pv.pre[0]] + strconv.Itoa(pv.pre[1]))
	}
	if pv.post >= 0 {
		b.WriteString(".post" + strconv.Itoa(pv.post))
	}
	if pv.dev != noDev {
		b.WriteString(".dev" + strconv.Itoa(pv.dev))
	}
	if pv.local != "" {
		b.WriteString("+" + strings.NewReplacer("-", ".", "_", ".").Replace(pv.local))
	}
	return b.String(), true
}
