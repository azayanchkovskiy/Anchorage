package goproxy

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// ---------- case escaping (golang.org/x/mod/module) ----------

// EscapePath encodes uppercase letters as "!" + lowercase ("github.com/Azure/x" -> "github.com/!azure/x").
func EscapePath(s string) string {
	var b strings.Builder
	for _, r := range s {
		if 'A' <= r && r <= 'Z' {
			b.WriteByte('!')
			b.WriteRune(r + 'a' - 'A')
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// UnescapePath decodes "!x" into "X"; bare uppercase letters or a "!" not
// followed by a lowercase letter are invalid.
func UnescapePath(s string) (string, error) {
	var b strings.Builder
	bang := false
	for _, r := range s {
		if r >= utf8.RuneSelf {
			return "", fmt.Errorf("invalid escaped path %q: non-ASCII", s)
		}
		if bang {
			bang = false
			if r < 'a' || r > 'z' {
				return "", fmt.Errorf("invalid escaped path %q", s)
			}
			b.WriteRune(r + 'A' - 'a')
			continue
		}
		if r == '!' {
			bang = true
			continue
		}
		if 'A' <= r && r <= 'Z' {
			return "", fmt.Errorf("invalid escaped path %q: uppercase letter", s)
		}
		b.WriteRune(r)
	}
	if bang {
		return "", fmt.Errorf("invalid escaped path %q", s)
	}
	return b.String(), nil
}

// CheckModulePath validates a (decoded) module path.
func CheckModulePath(p string) error {
	if p == "" || len(p) > 512 {
		return errors.New("invalid module path length")
	}
	for _, elem := range strings.Split(p, "/") {
		if elem == "" || elem[0] == '.' || elem[len(elem)-1] == '.' || strings.Contains(elem, "..") {
			return fmt.Errorf("invalid module path %q: bad element %q", p, elem)
		}
		for _, r := range elem {
			ok := 'a' <= r && r <= 'z' || 'A' <= r && r <= 'Z' || '0' <= r && r <= '9' || strings.ContainsRune("-._~", r)
			if !ok {
				return fmt.Errorf("invalid module path %q: character %q", p, r)
			}
		}
	}
	return nil
}

// ---------- semver ----------

var (
	semverRe = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)` +
		`(?:-((?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*))?` +
		`(\+incompatible)?$`)
	pseudoRe    = regexp.MustCompile(`^v[0-9]+\.(0\.0-|\d+\.\d+-([^+]*\.)?0\.)\d{14}-[A-Za-z0-9]+(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$`)
	pathMajorRe = regexp.MustCompile(`/v([0-9]+)$`)
	gopkgRe     = regexp.MustCompile(`^gopkg\.in/.*\.v([0-9]+)(-unstable)?$`)
)

type semver struct {
	major, minor, patch string
	pre                 string
	incompatible        bool
}

func parseSemver(v string) (semver, bool) {
	m := semverRe.FindStringSubmatch(v)
	if m == nil {
		return semver{}, false
	}
	return semver{m[1], m[2], m[3], m[4], m[5] != ""}, true
}

// ValidVersion reports whether v is a canonical module version (vX.Y.Z[-pre][+incompatible]).
func ValidVersion(v string) bool {
	_, ok := parseSemver(v)
	return ok
}

func IsPseudo(v string) bool { return strings.Count(v, "-") >= 2 && pseudoRe.MatchString(v) }

func cmpNum(a, b string) int {
	if len(a) != len(b) {
		if len(a) < len(b) {
			return -1
		}
		return 1
	}
	return strings.Compare(a, b)
}

func isNum(s string) bool {
	_, err := strconv.ParseUint(s, 10, 64)
	return err == nil
}

func cmpPre(a, b string) int {
	switch {
	case a == b:
		return 0
	case a == "":
		return 1
	case b == "":
		return -1
	}
	as, bs := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(as) && i < len(bs); i++ {
		x, y := as[i], bs[i]
		if x == y {
			continue
		}
		xn, yn := isNum(x), isNum(y)
		switch {
		case xn && yn:
			return cmpNum(x, y)
		case xn:
			return -1
		case yn:
			return 1
		default:
			return strings.Compare(x, y)
		}
	}
	return cmpNum(strconv.Itoa(len(as)), strconv.Itoa(len(bs)))
}

// CompareVersions compares canonical semver strings (invalid ones sort first).
func CompareVersions(a, b string) int {
	va, oka := parseSemver(a)
	vb, okb := parseSemver(b)
	switch {
	case !oka && !okb:
		return strings.Compare(a, b)
	case !oka:
		return -1
	case !okb:
		return 1
	}
	for _, c := range []int{cmpNum(va.major, vb.major), cmpNum(va.minor, vb.minor), cmpNum(va.patch, vb.patch)} {
		if c != 0 {
			return c
		}
	}
	return cmpPre(va.pre, vb.pre)
}

func SortVersions(vs []string) {
	sort.SliceStable(vs, func(i, j int) bool { return CompareVersions(vs[i], vs[j]) < 0 })
}

// CheckPathMajor enforces semantic import versioning between module path and version.
func CheckPathMajor(mod, ver string) error {
	sv, ok := parseSemver(ver)
	if !ok {
		return fmt.Errorf("invalid version %q: must be vX.Y.Z[-pre][+incompatible]", ver)
	}
	if m := gopkgRe.FindStringSubmatch(mod); m != nil {
		if sv.incompatible {
			return errors.New("+incompatible is not allowed for gopkg.in paths")
		}
		if sv.major != m[1] && !(m[1] == "0" && m[2] != "") {
			return fmt.Errorf("version %s does not match gopkg.in major version .v%s", ver, m[1])
		}
		return nil
	}
	if m := pathMajorRe.FindStringSubmatch(mod); m != nil && m[1] != "0" && m[1] != "1" {
		if sv.incompatible {
			return errors.New("+incompatible is not allowed for module paths with a /vN suffix")
		}
		if sv.major != m[1] {
			return fmt.Errorf("version %s does not match module path major version v%s", ver, m[1])
		}
		return nil
	}
	if sv.major == "0" || sv.major == "1" {
		if sv.incompatible {
			return errors.New("+incompatible is only valid for major versions >= 2")
		}
		return nil
	}
	if !sv.incompatible {
		return fmt.Errorf("version %s requires module path suffix /v%s (or +incompatible)", ver, sv.major)
	}
	return nil
}

// ---------- go.sum hashes (golang.org/x/mod/sumdb/dirhash Hash1) ----------

type hashedFile struct {
	name   string
	sha256 [32]byte
}

func hash1(files []hashedFile) string {
	sort.Slice(files, func(i, j int) bool { return files[i].name < files[j].name })
	h := sha256.New()
	for _, f := range files {
		fmt.Fprintf(h, "%x  %s\n", f.sha256, f.name)
	}
	return "h1:" + base64.StdEncoding.EncodeToString(h.Sum(nil))
}

// modulePathFromGoMod returns the path from the "module" directive.
func modulePathFromGoMod(data []byte) string {
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if i := strings.Index(line, "//"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		rest, ok := strings.CutPrefix(line, "module")
		if !ok || (rest != "" && rest[0] != ' ' && rest[0] != '\t' && rest[0] != '"' && rest[0] != '`') {
			continue
		}
		rest = strings.TrimSpace(rest)
		if uq, err := strconv.Unquote(rest); err == nil {
			return uq
		}
		return rest
	}
	return ""
}
