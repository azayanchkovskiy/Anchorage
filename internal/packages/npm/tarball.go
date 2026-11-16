package npm

import (
	"archive/tar"
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"path"
	"sort"
	"strings"
)

const (
	maxPackageJSON  = 1 << 20  // package.json
	maxLockFile     = 32 << 20 // npm-shrinkwrap.json / package-lock.json
	maxTarEntries   = 200000
	maxUnpacked     = 4 << 30 // bytes read from the decompressed stream
	maxLockedDeps   = 5000
	lockShrinkwrap  = "npm-shrinkwrap.json"
	lockPackageLock = "package-lock.json"
)

// tarballInfo is what Anchorage reads from a package tarball.
type tarballInfo struct {
	PackageJSON map[string]any // decoded package.json
	Raw         json.RawMessage
	// Locked are the dependencies pinned by npm-shrinkwrap.json (preferred)
	// or package-lock.json at the package root, without dev dependencies.
	Locked     []Dep
	LockFile   string // which lock file Locked came from ("" if none)
	Shrinkwrap bool   // npm-shrinkwrap.json present
	FileCount  int
	Unpacked   int64
}

// Dep is a resolved dependency (name@version).
type Dep struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

var errNoPackageJSON = errors.New("package.json not found in the tarball root directory")

// readTarball parses a gzip-compressed npm package tarball. Entries live in
// a single top-level directory ("package/" for npm pack); package.json and
// lock files are read only from that directory.
func readTarball(r io.Reader) (*tarballInfo, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return nil, errors.New("tarball is not gzip-compressed")
	}
	defer gz.Close()
	lr := &io.LimitedReader{R: gz, N: maxUnpacked}
	tr := tar.NewReader(lr)
	info := &tarballInfo{}
	var top string
	locks := map[string]map[string][]byte{} // dir -> lock file name -> content
	for n := 0; ; n++ {
		if n > maxTarEntries {
			return nil, errors.New("tarball has too many entries")
		}
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			if lr.N <= 0 {
				return nil, errors.New("tarball is too large when unpacked")
			}
			return nil, errors.New("tarball is not a valid tar archive")
		}
		name := strings.TrimPrefix(h.Name, "./")
		if strings.HasPrefix(name, "/") || strings.Contains(name, "\\") || strings.Contains("/"+name+"/", "/../") {
			return nil, errors.New("tarball contains unsafe paths")
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		info.FileCount++
		info.Unpacked += h.Size
		dir, file := path.Split(path.Clean(name))
		dir = strings.TrimSuffix(dir, "/")
		if dir == "" || strings.Contains(dir, "/") {
			continue // root-level or nested files
		}
		if top != "" && dir != top {
			continue
		}
		switch file {
		case "package.json":
			if info.Raw != nil {
				continue
			}
			b, err := readLimited(tr, maxPackageJSON)
			if err != nil {
				return nil, errors.New("package.json is too large")
			}
			var pj map[string]any
			if err := json.Unmarshal(b, &pj); err != nil || pj == nil {
				return nil, errors.New("package.json is not a JSON object")
			}
			info.PackageJSON, info.Raw = pj, b
			top = dir
		case lockShrinkwrap, lockPackageLock:
			b, err := readLimited(tr, maxLockFile)
			if err != nil {
				continue // too large: not used for scanning
			}
			if locks[dir] == nil {
				if len(locks) >= 4 {
					continue
				}
				locks[dir] = map[string][]byte{}
			}
			locks[dir][file] = b
		}
	}
	if info.PackageJSON == nil {
		return nil, errNoPackageJSON
	}
	if b, ok := locks[top][lockShrinkwrap]; ok {
		info.Locked, info.LockFile, info.Shrinkwrap = parseLock(b), lockShrinkwrap, true
	} else if b, ok := locks[top][lockPackageLock]; ok {
		info.Locked, info.LockFile = parseLock(b), lockPackageLock
	}
	return info, nil
}

func readLimited(r io.Reader, limit int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, errors.New("too large")
	}
	return b, nil
}

// parseLock extracts the non-dev dependencies of an npm lock file:
// lockfileVersion 2/3 ("packages": {"node_modules/x": {...}}) or 1 (nested
// "dependencies"). Links, bundled-but-unversioned entries, aliases to other
// registries and non-semver versions (git, file, URLs) are skipped.
func parseLock(b []byte) []Dep {
	var doc struct {
		Packages     map[string]lockEntry `json:"packages"`
		Dependencies map[string]lockEntry `json:"dependencies"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []Dep
	add := func(name, version string) {
		// "npm:real-name@1.2.3" aliases.
		if alias, ok := strings.CutPrefix(version, "npm:"); ok {
			i := strings.LastIndexByte(alias, '@')
			if i <= 0 {
				return
			}
			name, version = alias[:i], alias[i+1:]
		}
		if !ValidLegacyName(name) || !ValidVersion(version) || len(out) >= maxLockedDeps {
			return
		}
		k := name + "@" + version
		if !seen[k] {
			seen[k] = true
			out = append(out, Dep{name, version})
		}
	}
	if len(doc.Packages) > 0 {
		for key, e := range doc.Packages {
			i := strings.LastIndex(key, "node_modules/")
			if key == "" || i < 0 || e.Dev || e.Link {
				continue
			}
			name := key[i+len("node_modules/"):]
			if e.Name != "" {
				name = e.Name
			}
			add(name, e.Version)
		}
	} else {
		var walk func(deps map[string]lockEntry, depth int)
		walk = func(deps map[string]lockEntry, depth int) {
			if depth > 64 {
				return
			}
			for name, e := range deps {
				if e.Dev {
					continue
				}
				add(name, e.Version)
				walk(e.Dependencies, depth+1)
			}
		}
		walk(doc.Dependencies, 0)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Version < out[j].Version
	})
	return out
}

type lockEntry struct {
	Name         string               `json:"name"`
	Version      string               `json:"version"`
	Dev          bool                 `json:"dev"`
	Link         bool                 `json:"link"`
	Dependencies map[string]lockEntry `json:"dependencies"`
}

// pinnedDeps returns the dependencies of a manifest declared with an exact
// version ("1.2.3" or "=1.2.3"); ranges are not resolved.
func pinnedDeps(pj map[string]any) []Dep {
	var out []Dep
	for _, key := range []string{"dependencies", "optionalDependencies"} {
		m, _ := pj[key].(map[string]any)
		for name, v := range m {
			s, _ := v.(string)
			s = strings.TrimPrefix(strings.TrimSpace(s), "=")
			if ValidLegacyName(name) && ValidVersion(s) {
				out = append(out, Dep{name, s})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// stringMap returns the string values of an object field (dependencies).
func stringMap(pj map[string]any, key string) map[string]string {
	m, _ := pj[key].(map[string]any)
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		if s, ok := v.(string); ok {
			out[k] = s
		}
	}
	return out
}

// stringList returns the strings of an array field (keywords).
func stringList(pj map[string]any, key string) []string {
	var out []string
	switch v := pj[key].(type) {
	case []any:
		for _, x := range v {
			if s, ok := x.(string); ok && s != "" {
				out = append(out, s)
			}
		}
	case string: // some old packages use a comma separated string
		for _, s := range strings.Split(v, ",") {
			if s = strings.TrimSpace(s); s != "" {
				out = append(out, s)
			}
		}
	}
	return out
}

// license returns the SPDX expression of a manifest ("license" string or
// the legacy {"type": ...} / "licenses" forms).
func license(pj map[string]any) string {
	switch v := pj["license"].(type) {
	case string:
		return v
	case map[string]any:
		s, _ := v["type"].(string)
		return s
	}
	if l, ok := pj["licenses"].([]any); ok {
		var parts []string
		for _, x := range l {
			if m, ok := x.(map[string]any); ok {
				if s, _ := m["type"].(string); s != "" {
					parts = append(parts, s)
				}
			}
		}
		if len(parts) == 1 {
			return parts[0]
		}
		if len(parts) > 1 {
			return "(" + strings.Join(parts, " OR ") + ")"
		}
	}
	return ""
}

// vueKeywords are package.json keywords that mark a Vue package.
var vueKeywords = map[string]bool{"vue": true, "vuejs": true, "vue2": true, "vue3": true, "nuxt": true, "nuxtjs": true}

// DetectFrameworks returns the framework markers of a package: "vue" for
// vue itself, @vue/*, nuxt / nuxt-* / @nuxt/*, and packages that depend on
// (or peer-depend on) vue or nuxt or are tagged with a Vue keyword.
func DetectFrameworks(name string, pj map[string]any) []string {
	lower := strings.ToLower(name)
	isVue := lower == "vue" || strings.HasPrefix(lower, "@vue/") || lower == "nuxt" || strings.HasPrefix(lower, "nuxt-") ||
		strings.HasPrefix(lower, "@nuxt/") || strings.HasPrefix(lower, "@nuxtjs/")
	if !isVue {
		for _, key := range []string{"dependencies", "peerDependencies"} {
			m, _ := pj[key].(map[string]any)
			if _, ok := m["vue"]; ok {
				isVue = true
			}
			if _, ok := m["nuxt"]; ok {
				isVue = true
			}
		}
	}
	if !isVue {
		for _, k := range stringList(pj, "keywords") {
			if vueKeywords[strings.ToLower(k)] {
				isVue = true
				break
			}
		}
	}
	if isVue {
		return []string{"vue"}
	}
	return nil
}
