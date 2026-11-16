package npm

import "strings"

const maxNameLen = 214

// ValidName reports whether name is a valid npm package name for a new
// (hosted) package: at most 214 bytes, optionally scoped ("@scope/name"),
// lowercase URL-safe characters only (a-z 0-9 - . _ ~), no leading "." or
// "_" (validate-npm-package-name).
func ValidName(name string) bool { return validName(name, false) }

// ValidLegacyName additionally accepts uppercase letters, which old
// packages of the public registry have (e.g. "JSONStream"). Used for names
// coming from a proxy upstream or an image inventory.
func ValidLegacyName(name string) bool { return validName(name, true) }

func validName(name string, legacy bool) bool {
	if name == "" || len(name) > maxNameLen {
		return false
	}
	pkg := name
	if strings.HasPrefix(name, "@") {
		scope, rest, ok := strings.Cut(name[1:], "/")
		if !ok || !validPart(scope, legacy) || !validPart(rest, legacy) {
			return false
		}
		pkg = rest
	} else if !validPart(name, legacy) {
		return false
	}
	switch strings.ToLower(pkg) {
	case "node_modules", "favicon.ico":
		return false
	}
	return true
}

func validPart(s string, legacy bool) bool {
	if s == "" || s[0] == '.' || s[0] == '_' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '.', c == '_', c == '~':
		case legacy && c >= 'A' && c <= 'Z':
		default:
			return false
		}
	}
	return true
}

// Scope returns the "@scope" part of a scoped name ("" if unscoped).
func Scope(name string) string {
	if !strings.HasPrefix(name, "@") {
		return ""
	}
	scope, _, _ := strings.Cut(name, "/")
	return scope
}

// baseName is the name without its scope ("@vue/shared" -> "shared").
func baseName(name string) string {
	if i := strings.LastIndexByte(name, '/'); i >= 0 {
		return name[i+1:]
	}
	return name
}

// TarballName is the file name of a version's tarball, as the npm CLI
// names it: "<base name>-<version>.tgz".
func TarballName(name, version string) string { return baseName(name) + "-" + version + ".tgz" }

// versionFromTarball extracts the version from a tarball file name of name
// ("" if the file name does not belong to name).
func versionFromTarball(name, file string) string {
	v, ok := strings.CutPrefix(file, baseName(name)+"-")
	if !ok {
		return ""
	}
	v, ok = strings.CutSuffix(v, ".tgz")
	if !ok || !ValidVersion(v) {
		return ""
	}
	return v
}

// validTag reports whether tag may be used as a dist-tag: a short name of
// safe characters that is not itself a version (npm refuses those too).
func validTag(tag string) bool {
	if tag == "" || len(tag) > 64 || ValidVersion(CleanVersion(tag)) || ValidVersion(tag) {
		return false
	}
	if tag[0] == '.' || tag[0] == '-' {
		return false
	}
	for i := 0; i < len(tag); i++ {
		c := tag[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_') {
			return false
		}
	}
	return true
}
