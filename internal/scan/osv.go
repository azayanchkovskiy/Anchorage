package scan

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"anchorage/internal/storage"
	"anchorage/internal/store"
)

// OSVScanner checks PyPI, Composer, Go and npm artifacts (and their pinned
// dependencies) against the OSV.dev database (https://osv.dev).
type OSVScanner struct {
	BaseURL string
	Client  *http.Client
	Store   *store.Store
	Blobs   storage.Driver

	mu    sync.Mutex
	cache map[string]*osvVuln // vuln id -> details (keyed with modified time)
}

// NewOSVScanner creates an OSV scanner talking to baseURL (e.g. https://api.osv.dev).
func NewOSVScanner(baseURL string, st *store.Store, blobs storage.Driver) *OSVScanner {
	if baseURL == "" {
		baseURL = "https://api.osv.dev"
	}
	return &OSVScanner{
		BaseURL: strings.TrimRight(baseURL, "/"),
		Client:  &http.Client{Timeout: 60 * time.Second},
		Store:   st,
		Blobs:   blobs,
		cache:   map[string]*osvVuln{},
	}
}

func (o *OSVScanner) Name() string { return "osv" }

func (o *OSVScanner) Supports(a *store.Artifact) bool { return osvEcosystem(a.Format) != "" }

func osvEcosystem(format string) string {
	switch format {
	case store.FormatPyPI:
		return "PyPI"
	case store.FormatComposer:
		return "Packagist"
	case store.FormatGo:
		return "Go"
	case store.FormatNpm:
		return "npm"
	}
	return ""
}

// Health performs a cheap query to verify that the OSV API is reachable.
func (o *OSVScanner) Health(ctx context.Context) error {
	var resp osvQueryResponse
	return o.post(ctx, "/v1/query", osvQuery{Package: osvPackage{Name: "anchorage-health-check", Ecosystem: "PyPI"}, Version: "0.0.0"}, &resp)
}

// ---------- OSV API types ----------

type osvPackage struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
}

type osvQuery struct {
	Package   osvPackage `json:"package"`
	Version   string     `json:"version,omitempty"`
	PageToken string     `json:"page_token,omitempty"`
}

type osvQueryResponse struct {
	Vulns         []*osvVuln `json:"vulns"`
	NextPageToken string     `json:"next_page_token"`
}

type osvBatchResponse struct {
	Results []struct {
		Vulns []struct {
			ID       string `json:"id"`
			Modified string `json:"modified"`
		} `json:"vulns"`
		NextPageToken string `json:"next_page_token"`
	} `json:"results"`
}

type osvVuln struct {
	ID        string   `json:"id"`
	Summary   string   `json:"summary"`
	Details   string   `json:"details"`
	Aliases   []string `json:"aliases"`
	Modified  string   `json:"modified"`
	Withdrawn string   `json:"withdrawn"`
	Severity  []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	Affected []struct {
		Package osvPackage `json:"package"`
		Ranges  []struct {
			Type   string              `json:"type"`
			Events []map[string]string `json:"events"`
		} `json:"ranges"`
		EcosystemSpecific map[string]any `json:"ecosystem_specific"`
		DatabaseSpecific  map[string]any `json:"database_specific"`
	} `json:"affected"`
	DatabaseSpecific map[string]any `json:"database_specific"`
}

// ---------- scanning ----------

type depRef struct {
	name, version string
}

func (o *OSVScanner) Scan(ctx context.Context, a *store.Artifact) ([]store.Vulnerability, error) {
	eco := osvEcosystem(a.Format)
	if eco == "" {
		return nil, fmt.Errorf("osv: unsupported format %q", a.Format)
	}
	name, version := osvName(a.Format, a.Name), osvVersion(a.Format, a.Version)
	if name == "" || version == "" {
		return nil, fmt.Errorf("osv: artifact has no name/version")
	}
	// 1. The artifact itself (full vulnerability records via /v1/query).
	vulns, err := o.queryAll(ctx, osvQuery{Package: osvPackage{Name: name, Ecosystem: eco}, Version: version})
	if err != nil {
		return nil, err
	}
	var out []store.Vulnerability
	var aliases [][]string // parallel to out
	seen := map[string]bool{}
	add := func(pkg, ver string, v *osvVuln) {
		if v == nil || v.Withdrawn != "" {
			return
		}
		key := v.ID + "\x00" + pkg + "\x00" + ver
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, toVulnerability(v, eco, pkg, ver))
		aliases = append(aliases, v.Aliases)
	}
	for _, v := range vulns {
		add(name, version, v)
	}

	// 2. Pinned dependencies (batch query, then details per id).
	deps, err := o.dependencies(ctx, a)
	if err != nil {
		return nil, fmt.Errorf("osv: dependencies: %w", err)
	}
	var filtered []depRef
	dseen := map[string]bool{name + "@" + version: true}
	for _, d := range deps {
		d.name, d.version = osvName(a.Format, d.name), osvVersion(a.Format, d.version)
		k := d.name + "@" + d.version
		if d.name == "" || d.version == "" || dseen[k] {
			continue
		}
		dseen[k] = true
		filtered = append(filtered, d)
		if len(filtered) >= 5000 {
			break
		}
	}
	if len(filtered) > 0 {
		ids, err := o.queryBatch(ctx, eco, filtered)
		if err != nil {
			return nil, err
		}
		details, err := o.vulnDetails(ctx, ids)
		if err != nil {
			return nil, err
		}
		for i, d := range filtered {
			for _, id := range ids[i] {
				add(d.name, d.version, details[id.ID])
			}
		}
	}
	inheritAliasSeverity(out, aliases)
	sort.SliceStable(out, func(i, j int) bool {
		ri, rj := SeverityRank(out[i].Severity), SeverityRank(out[j].Severity)
		if ri != rj {
			return ri > rj
		}
		if out[i].Package != out[j].Package {
			return out[i].Package < out[j].Package
		}
		return out[i].VulnID < out[j].VulnID
	})
	return out, nil
}

// inheritAliasSeverity gives findings without a rating (typical for PYSEC /
// GO records) the severity of an alias found for the same package (GHSA),
// and findings without a CVSS score the score of such an alias.
func inheritAliasSeverity(out []store.Vulnerability, aliases [][]string) {
	sev := map[string]string{}
	type scored struct {
		score *float64
		src   string
	}
	scores := map[string]scored{}
	for _, v := range out {
		if v.Severity != SevUnknown {
			sev[v.Package+"\x00"+v.VulnID] = v.Severity
		}
		if v.Score != nil {
			scores[v.Package+"\x00"+v.VulnID] = scored{v.Score, v.ScoreSource}
		}
	}
	for i := range out {
		if out[i].Score == nil {
			for _, al := range aliases[i] {
				if sc, ok := scores[out[i].Package+"\x00"+al]; ok {
					s := *sc.score
					out[i].Score, out[i].ScoreSource = &s, sc.src
					break
				}
			}
		}
		if out[i].Severity != SevUnknown {
			continue
		}
		for _, al := range aliases[i] {
			if s, ok := sev[out[i].Package+"\x00"+al]; ok {
				out[i].Severity = s
				break
			}
		}
	}
}

func (o *OSVScanner) post(ctx context.Context, path string, body, out any) error {
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, o.BaseURL+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	return o.do(req, out)
}

func (o *OSVScanner) do(req *http.Request, out any) error {
	req.Header.Set("User-Agent", "anchorage-scanner")
	resp, err := o.Client.Do(req)
	if err != nil {
		return fmt.Errorf("osv: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("osv: %s %s: %s: %s", req.Method, req.URL.Path, resp.Status, strings.TrimSpace(string(msg)))
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 256<<20)).Decode(out); err != nil {
		return fmt.Errorf("osv: decode %s: %w", req.URL.Path, err)
	}
	return nil
}

func (o *OSVScanner) queryAll(ctx context.Context, q osvQuery) ([]*osvVuln, error) {
	var all []*osvVuln
	for page := 0; page < 100; page++ {
		var resp osvQueryResponse
		if err := o.post(ctx, "/v1/query", q, &resp); err != nil {
			return nil, err
		}
		all = append(all, resp.Vulns...)
		if resp.NextPageToken == "" {
			break
		}
		q.PageToken = resp.NextPageToken
	}
	for _, v := range all {
		o.remember(v)
	}
	return all, nil
}

type vulnRef struct{ ID, Modified string }

// queryBatch returns, for each dependency, the ids of affecting vulns.
func (o *OSVScanner) queryBatch(ctx context.Context, eco string, deps []depRef) ([][]vulnRef, error) {
	out := make([][]vulnRef, len(deps))
	const chunk = 500
	for start := 0; start < len(deps); start += chunk {
		end := min(start+chunk, len(deps))
		// pending holds indexes (into deps) of queries still to run, plus page tokens.
		idx := make([]int, 0, end-start)
		tokens := map[int]string{}
		for i := start; i < end; i++ {
			idx = append(idx, i)
		}
		for round := 0; len(idx) > 0 && round < 100; round++ {
			qs := make([]osvQuery, len(idx))
			for k, i := range idx {
				qs[k] = osvQuery{Package: osvPackage{Name: deps[i].name, Ecosystem: eco}, Version: deps[i].version, PageToken: tokens[i]}
			}
			var resp osvBatchResponse
			if err := o.post(ctx, "/v1/querybatch", map[string]any{"queries": qs}, &resp); err != nil {
				return nil, err
			}
			if len(resp.Results) != len(qs) {
				return nil, fmt.Errorf("osv: querybatch returned %d results for %d queries", len(resp.Results), len(qs))
			}
			var next []int
			for k, res := range resp.Results {
				i := idx[k]
				for _, v := range res.Vulns {
					out[i] = append(out[i], vulnRef{v.ID, v.Modified})
				}
				if res.NextPageToken != "" {
					tokens[i] = res.NextPageToken
					next = append(next, i)
				}
			}
			idx = next
		}
	}
	return out, nil
}

func (o *OSVScanner) remember(v *osvVuln) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if len(o.cache) > 20000 {
		o.cache = map[string]*osvVuln{}
	}
	o.cache[v.ID] = v
}

func (o *OSVScanner) cached(ref vulnRef) *osvVuln {
	o.mu.Lock()
	defer o.mu.Unlock()
	v := o.cache[ref.ID]
	if v != nil && ref.Modified != "" && v.Modified != "" && !sameTime(v.Modified, ref.Modified) {
		return nil // stale
	}
	return v
}

func sameTime(a, b string) bool {
	ta, err1 := time.Parse(time.RFC3339Nano, a)
	tb, err2 := time.Parse(time.RFC3339Nano, b)
	if err1 != nil || err2 != nil {
		return a == b
	}
	return ta.Equal(tb)
}

// vulnDetails fetches GET /v1/vulns/{id} for every referenced id (memory cached).
func (o *OSVScanner) vulnDetails(ctx context.Context, refs [][]vulnRef) (map[string]*osvVuln, error) {
	out := map[string]*osvVuln{}
	var todo []vulnRef
	for _, rs := range refs {
		for _, r := range rs {
			if _, ok := out[r.ID]; ok {
				continue
			}
			if v := o.cached(r); v != nil {
				out[r.ID] = v
				continue
			}
			out[r.ID] = nil
			todo = append(todo, r)
		}
	}
	var (
		mu       sync.Mutex
		wg       sync.WaitGroup
		firstErr error
		sem      = make(chan struct{}, 8)
	)
	for _, r := range todo {
		wg.Add(1)
		sem <- struct{}{}
		go func(id string) {
			defer wg.Done()
			defer func() { <-sem }()
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, o.BaseURL+"/v1/vulns/"+url.PathEscape(id), nil)
			var v osvVuln
			if err == nil {
				err = o.do(req, &v)
			}
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				return
			}
			if v.ID == "" {
				v.ID = id
			}
			out[id] = &v
			o.remember(&v)
		}(r.ID)
	}
	wg.Wait()
	return out, firstErr
}

// toVulnerability converts an OSV record into a stored finding for pkg@ver.
func toVulnerability(v *osvVuln, eco, pkg, ver string) store.Vulnerability {
	title := v.Summary
	if title == "" {
		title, _, _ = strings.Cut(strings.TrimSpace(v.Details), "\n")
		if len(title) > 200 {
			title = title[:200] + "…"
		}
	}
	score, src := osvScore(v)
	return store.Vulnerability{
		Score:            score,
		ScoreSource:      src,
		VulnID:           v.ID,
		Package:          pkg,
		InstalledVersion: ver,
		FixedVersion:     fixedVersions(v, eco, pkg),
		Severity:         osvSeverity(v),
		Title:            title,
		URL:              "https://osv.dev/vulnerability/" + url.PathEscape(v.ID),
	}
}

func fixedVersions(v *osvVuln, eco, pkg string) string {
	var fixed []string
	seen := map[string]bool{}
	for _, af := range v.Affected {
		if af.Package.Name != "" && (!strings.EqualFold(af.Package.Ecosystem, eco) || !samePackage(eco, af.Package.Name, pkg)) {
			continue
		}
		for _, r := range af.Ranges {
			for _, e := range r.Events {
				if f := e["fixed"]; f != "" && !seen[f] && r.Type != "GIT" {
					seen[f] = true
					fixed = append(fixed, f)
				}
			}
		}
	}
	return strings.Join(fixed, ", ")
}

func samePackage(eco, a, b string) bool {
	if eco == "PyPI" {
		return normalizePyPI(a) == normalizePyPI(b)
	}
	return strings.EqualFold(a, b)
}

// osvSeverity derives a level: database_specific.severity (GHSA style) first,
// then CVSS v3 / v2 vectors, then per-package ecosystem/database severity.
func osvSeverity(v *osvVuln) string {
	if s := strField(v.DatabaseSpecific, "severity"); s != "" {
		if n := NormalizeSeverity(s); n != SevUnknown {
			return n
		}
	}
	best := -1.0
	v2 := false
	for _, sv := range v.Severity {
		var score float64
		var err error
		switch strings.ToUpper(sv.Type) {
		case "CVSS_V3":
			score, err = CVSS3BaseScore(sv.Score)
		case "CVSS_V2":
			score, err = CVSS2BaseScore(sv.Score)
		default:
			continue
		}
		if err == nil && score > best {
			best = score
			v2 = strings.ToUpper(sv.Type) == "CVSS_V2"
		}
	}
	if best >= 0 {
		s := SeverityFromScore(best)
		if v2 && s == SevCritical { // CVSS v2 has no "critical" rating
			s = SevHigh
		}
		return s
	}
	for _, af := range v.Affected {
		for _, m := range []map[string]any{af.EcosystemSpecific, af.DatabaseSpecific} {
			if s := NormalizeSeverity(strField(m, "severity")); s != SevUnknown {
				return s
			}
		}
	}
	return SevUnknown
}

func strField(m map[string]any, key string) string {
	if s, ok := m[key].(string); ok {
		return s
	}
	return ""
}

// ---------- names & versions ----------

var pypiNormRe = regexp.MustCompile(`[-_.]+`)

// normalizePyPI applies PEP 503 name normalisation.
func normalizePyPI(n string) string {
	return strings.ToLower(pypiNormRe.ReplaceAllString(strings.TrimSpace(n), "-"))
}

func osvName(format, name string) string {
	switch format {
	case store.FormatPyPI:
		return normalizePyPI(name)
	case store.FormatComposer:
		return strings.ToLower(strings.TrimSpace(name))
	}
	return strings.TrimSpace(name)
}

func osvVersion(format, v string) string {
	v = strings.TrimSpace(v)
	switch format {
	case store.FormatGo:
		if v != "" && !strings.HasPrefix(v, "v") {
			v = "v" + v
		}
	case store.FormatComposer, store.FormatNpm:
		if len(v) > 1 && (v[0] == 'v' || v[0] == 'V') && v[1] >= '0' && v[1] <= '9' {
			v = v[1:]
		}
	}
	return v
}

// ---------- dependency extraction ----------

const maxArchive = 512 << 20

func (o *OSVScanner) dependencies(ctx context.Context, a *store.Artifact) ([]depRef, error) {
	var meta any
	if len(a.Metadata) > 0 {
		_ = json.Unmarshal(a.Metadata, &meta)
	}
	switch a.Format {
	case store.FormatPyPI:
		if reqs, ok := findKey(meta, 3, "requires_dist", "requires-dist", "Requires-Dist", "requiresdist"); ok {
			return parseRequiresDist(stringList(reqs)), nil
		}
		return o.fromArchive(ctx, a, func(name string) bool {
			return strings.HasSuffix(name, ".whl")
		}, func(path string) bool {
			dir, base, _ := strings.Cut(path, "/")
			return strings.HasSuffix(dir, ".dist-info") && base == "METADATA"
		}, func(b []byte) []depRef { return parseRequiresDist(metadataRequires(b)) })
	case store.FormatComposer:
		if req, ok := findKey(meta, 3, "require"); ok {
			if m, ok := req.(map[string]any); ok {
				return parseComposerRequire(m), nil
			}
		}
		return o.fromArchive(ctx, a, func(name string) bool {
			return strings.HasSuffix(strings.ToLower(name), ".zip")
		}, func(path string) bool {
			return path == "composer.json" || strings.Count(path, "/") == 1 && strings.HasSuffix(path, "/composer.json")
		}, func(b []byte) []depRef {
			var cj struct {
				Require map[string]any `json:"require"`
			}
			_ = json.Unmarshal(b, &cj)
			return parseComposerRequire(cj.Require)
		})
	case store.FormatNpm:
		return npmDependencies(a.Metadata), nil
	case store.FormatGo:
		files, err := o.Store.ListArtifactFiles(ctx, a.ID)
		if err != nil {
			return nil, err
		}
		for _, f := range files {
			if strings.HasSuffix(f.Filename, ".mod") || f.Filename == "go.mod" {
				b, err := readBlob(ctx, o.Blobs, f.BlobKey, 16<<20)
				if err != nil {
					return nil, err
				}
				return parseGoMod(b), nil
			}
		}
		return o.fromArchive(ctx, a, func(name string) bool {
			return strings.HasSuffix(name, ".zip")
		}, func(path string) bool {
			// module zips contain "<module>@<version>/go.mod"
			i := strings.Index(path, "@")
			return i >= 0 && strings.HasSuffix(path, "/go.mod") && !strings.Contains(path[i:len(path)-len("/go.mod")], "/")
		}, parseGoMod)
	}
	return nil, nil
}

// fromArchive opens the first artifact file accepted by isArchive as a zip
// and parses the first member accepted by isMember.
func (o *OSVScanner) fromArchive(ctx context.Context, a *store.Artifact, isArchive func(string) bool, isMember func(string) bool, parse func([]byte) []depRef) ([]depRef, error) {
	if o.Store == nil || o.Blobs == nil {
		return nil, nil
	}
	files, err := o.Store.ListArtifactFiles(ctx, a.ID)
	if err != nil {
		return nil, err
	}
	for _, f := range files {
		if !isArchive(f.Filename) || f.Size > maxArchive {
			continue
		}
		deps, err := zipMember(ctx, o.Blobs, f.BlobKey, isMember, parse)
		if err != nil {
			return nil, err
		}
		if deps != nil {
			return deps, nil
		}
	}
	return nil, nil
}

func zipMember(ctx context.Context, blobs storage.Driver, key string, isMember func(string) bool, parse func([]byte) []depRef) ([]depRef, error) {
	rc, err := blobs.Get(ctx, key)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	tmp, err := os.CreateTemp("", "anchorage-scan-*.zip")
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	n, err := io.Copy(tmp, io.LimitReader(rc, maxArchive+1))
	if err != nil {
		return nil, err
	}
	if n > maxArchive {
		return nil, nil
	}
	zr, err := zip.NewReader(tmp, n)
	if err != nil {
		return nil, nil // not a zip: nothing to extract
	}
	for _, zf := range zr.File {
		if !isMember(zf.Name) || zf.UncompressedSize64 > 16<<20 {
			continue
		}
		r, err := zf.Open()
		if err != nil {
			return nil, err
		}
		b, err := io.ReadAll(io.LimitReader(r, 16<<20))
		r.Close()
		if err != nil {
			return nil, err
		}
		deps := parse(b)
		if deps == nil {
			deps = []depRef{}
		}
		return deps, nil
	}
	return nil, nil
}

func readBlob(ctx context.Context, blobs storage.Driver, key string, limit int64) ([]byte, error) {
	rc, err := blobs.Get(ctx, key)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	b, err := io.ReadAll(io.LimitReader(rc, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("blob %s exceeds %d bytes", key, limit)
	}
	return b, nil
}

// findKey searches a decoded JSON value (maps up to depth levels deep) for
// the first of keys (compared case-insensitively).
func findKey(v any, depth int, keys ...string) (any, bool) {
	m, ok := v.(map[string]any)
	if !ok || depth < 0 {
		return nil, false
	}
	for k, val := range m {
		for _, want := range keys {
			if strings.EqualFold(k, want) && val != nil {
				return val, true
			}
		}
	}
	names := make([]string, 0, len(m))
	for k := range m {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		if strings.EqualFold(k, "require-dev") {
			continue
		}
		if r, ok := findKey(m[k], depth-1, keys...); ok {
			return r, true
		}
	}
	return nil, false
}

func stringList(v any) []string {
	switch t := v.(type) {
	case string:
		return strings.Split(t, "\n")
	case []any:
		var out []string
		for _, x := range t {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// metadataRequires extracts Requires-Dist headers from a wheel METADATA file.
func metadataRequires(b []byte) []string {
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			break // end of headers; body follows
		}
		if k, v, ok := strings.Cut(line, ":"); ok && strings.EqualFold(strings.TrimSpace(k), "Requires-Dist") {
			out = append(out, strings.TrimSpace(v))
		}
	}
	return out
}

var (
	reqNameRe  = regexp.MustCompile(`^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*\(?\s*(.*?)\s*\)?\s*$`)
	pinVersion = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+!_-]*$`)
)

// parseRequiresDist keeps requirements pinned with a single "==" specifier,
// e.g. "requests (==2.19.0)", "urllib3==1.24; python_version<'3'".
func parseRequiresDist(reqs []string) []depRef {
	var out []depRef
	for _, r := range reqs {
		r, _, _ = strings.Cut(r, ";") // drop environment markers
		r = strings.TrimSpace(r)
		if r == "" || strings.Contains(r, "@") {
			continue // direct URL references
		}
		m := reqNameRe.FindStringSubmatch(r)
		if m == nil {
			continue
		}
		spec := strings.TrimSpace(m[3])
		if !strings.HasPrefix(spec, "==") || strings.HasPrefix(spec, "===") || strings.Contains(spec, ",") {
			continue
		}
		ver := strings.TrimSpace(strings.TrimPrefix(spec, "=="))
		if !pinVersion.MatchString(ver) || strings.Contains(ver, "*") {
			continue
		}
		out = append(out, depRef{normalizePyPI(m[1]), ver})
	}
	return out
}

var composerExact = regexp.MustCompile(`^v?\d+(\.\d+){0,3}(-(alpha|beta|rc|RC|p|pl|patch)\.?\d*)?$`)

// parseComposerRequire keeps "vendor/package": "<exact version>" entries.
func parseComposerRequire(req map[string]any) []depRef {
	var out []depRef
	for name, v := range req {
		s, ok := v.(string)
		if !ok || !strings.Contains(name, "/") {
			continue // php, ext-*, lib-* platform packages
		}
		s = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(s), "=="))
		s = strings.TrimSpace(strings.TrimPrefix(s, "="))
		if !composerExact.MatchString(s) {
			continue
		}
		out = append(out, depRef{strings.ToLower(name), s})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out
}

// parseGoMod extracts "require" directives (single-line and block form).
func parseGoMod(b []byte) []depRef {
	var out []depRef
	inBlock := false
	for _, line := range strings.Split(string(b), "\n") {
		if i := strings.Index(line, "//"); i >= 0 {
			line = line[:i]
		}
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if inBlock {
			if f[0] == ")" {
				inBlock = false
				continue
			}
			if len(f) >= 2 {
				out = append(out, depRef{unquote(f[0]), unquote(f[1])})
			}
			continue
		}
		if f[0] != "require" {
			continue
		}
		if len(f) >= 2 && f[1] == "(" {
			inBlock = true
			continue
		}
		if len(f) >= 3 {
			out = append(out, depRef{unquote(f[1]), unquote(f[2])})
		}
	}
	return out
}

func unquote(s string) string { return strings.Trim(s, "\"`") }
