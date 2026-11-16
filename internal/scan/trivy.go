package scan

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"anchorage/internal/packages/composer"
	"anchorage/internal/packages/goproxy"
	"anchorage/internal/packages/npm"
	"anchorage/internal/packages/pypi"
	"anchorage/internal/storage"
	"anchorage/internal/store"
)

// ErrTrivyMissing is returned when no trivy binary is configured or on PATH.
var ErrTrivyMissing = errors.New("trivy not installed")

// TrivyScanner scans docker/OCI images with Aqua Trivy
// (https://trivy.dev). The image is reconstructed from Anchorage blob
// storage as an OCI image layout in a temporary directory and passed to
// `trivy image --input <dir>`.
//
// Storage assumption: manifests (and image indexes) are stored by the
// docker registry module in the same content-addressed blob store as layers,
// i.e. under "docker/blobs/sha256/<first 2 hex>/<hex>" of the manifest
// digest (PLAN.md contract 6). Artifact.Digest (or Artifact.Version when it
// looks like a digest) is the manifest digest. As a fallback the scanner also
// looks for an artifact file whose sha256 equals the digest.
type TrivyScanner struct {
	Path  string // configured binary path ("" = look up "trivy" in PATH)
	Store *store.Store
	Blobs storage.Driver
	// ExtraArgs are appended to the trivy command line (tests, cache dirs...).
	ExtraArgs []string
	// MaxOutput caps the size of the trivy JSON report that is parsed (0 =
	// DefaultMaxTrivyOutput; scanner.trivy_max_report_bytes). The report is
	// streamed from a file, so this is a sanity limit, not a memory bound.
	// See ScanInventory.
	MaxOutput int64
	// runMu serialises trivy processes. They share one on-disk cache
	// (TRIVY_CACHE_DIR / the default), whose BoltDB is single-writer, so two
	// concurrent scan workers otherwise collide on the cache lock and both
	// fail with "cache may be in use by another process". Package (OSV) scans
	// do not use trivy and still run in parallel.
	runMu sync.Mutex
}

// DefaultMaxTrivyOutput is the default cap of the trivy report parsed
// (R11-3; raised from 64 MiB once the report was streamed from a file).
const DefaultMaxTrivyOutput = 1 << 30

// Inventory limits (R11-3): packages per image, name and version length.
const (
	MaxInventoryPackages = store.MaxImagePackages
	maxPkgNameLen        = 214
	maxPkgVersionLen     = 128
)

func NewTrivyScanner(path string, st *store.Store, blobs storage.Driver) *TrivyScanner {
	return &TrivyScanner{Path: path, Store: st, Blobs: blobs}
}

func (t *TrivyScanner) Name() string { return "trivy" }

func (t *TrivyScanner) Supports(a *store.Artifact) bool { return a.Format == store.FormatDocker }

// Binary resolves the trivy executable.
func (t *TrivyScanner) Binary() (string, error) {
	if t.Path != "" {
		if p, err := exec.LookPath(t.Path); err == nil {
			return p, nil
		}
		return "", fmt.Errorf("%w (trivy_path %q not executable)", ErrTrivyMissing, t.Path)
	}
	p, err := exec.LookPath("trivy")
	if err != nil {
		return "", ErrTrivyMissing
	}
	return p, nil
}

func (t *TrivyScanner) Health(ctx context.Context) error {
	_, err := t.Binary()
	return err
}

// ---------- OCI layout reconstruction ----------

type ociDescriptor struct {
	MediaType string            `json:"mediaType,omitempty"`
	Digest    string            `json:"digest"`
	Size      int64             `json:"size"`
	URLs      []string          `json:"urls,omitempty"`
	Platform  *ociPlatform      `json:"platform,omitempty"`
	Annots    map[string]string `json:"annotations,omitempty"`
}

type ociPlatform struct {
	Architecture string `json:"architecture"`
	OS           string `json:"os"`
	Variant      string `json:"variant,omitempty"`
}

type ociManifest struct {
	SchemaVersion int             `json:"schemaVersion"`
	MediaType     string          `json:"mediaType"`
	ArtifactType  string          `json:"artifactType,omitempty"`
	Config        *ociDescriptor  `json:"config"`
	Layers        []ociDescriptor `json:"layers"`
	Manifests     []ociDescriptor `json:"manifests"`
}

const maxManifest = 8 << 20

func dockerBlobKey(digest string) (string, error) {
	algo, hexd, ok := strings.Cut(digest, ":")
	if !ok || algo != "sha256" || len(hexd) != 64 {
		return "", fmt.Errorf("unsupported digest %q", digest)
	}
	if _, err := hex.DecodeString(hexd); err != nil {
		return "", fmt.Errorf("invalid digest %q", digest)
	}
	return "docker/blobs/sha256/" + hexd[:2] + "/" + hexd, nil
}

func artifactDigest(a *store.Artifact) string {
	if strings.HasPrefix(a.Digest, "sha256:") {
		return a.Digest
	}
	if strings.HasPrefix(a.Version, "sha256:") {
		return a.Version
	}
	return a.Digest
}

// readManifest loads manifest bytes for digest, verifying the content hash.
func (t *TrivyScanner) readManifest(ctx context.Context, a *store.Artifact, digest string) ([]byte, error) {
	key, err := dockerBlobKey(digest)
	if err != nil {
		return nil, err
	}
	b, err := readBlob(ctx, t.Blobs, key, maxManifest)
	if errors.Is(err, storage.ErrNotFound) && a != nil && t.Store != nil {
		files, ferr := t.Store.ListArtifactFiles(ctx, a.ID)
		if ferr != nil {
			return nil, ferr
		}
		hexd := strings.TrimPrefix(digest, "sha256:")
		for _, f := range files {
			if f.SHA256 == hexd || f.SHA256 == digest {
				b, err = readBlob(ctx, t.Blobs, f.BlobKey, maxManifest)
				break
			}
		}
	}
	if err != nil {
		return nil, fmt.Errorf("manifest %s: %w", digest, err)
	}
	sum := sha256.Sum256(b)
	if "sha256:"+hex.EncodeToString(sum[:]) != digest {
		return nil, fmt.Errorf("manifest %s: digest mismatch", digest)
	}
	return b, nil
}

// ErrNotImage: the manifest is not a container image (an attestation,
// signature, SBOM or other OCI artifact); BuildLayout refuses it before
// trivy runs (trivy would fail on its layers: "invalid tar header").
var ErrNotImage = errors.New("not a container image")

// checkImageManifest returns ErrNotImage unless m has an image config and
// filesystem tarball layers only (the rules of store.IsDockerNonImage).
func checkImageManifest(m *ociManifest) error {
	if m.ArtifactType != "" {
		return fmt.Errorf("%w (artifactType %s)", ErrNotImage, m.ArtifactType)
	}
	if mt := m.Config.MediaType; mt != "" && mt != store.MediaTypeDockerImageConfig && mt != store.MediaTypeOCIImageConfig {
		return fmt.Errorf("%w (config %s)", ErrNotImage, mt)
	}
	for _, l := range m.Layers {
		if !store.IsTarLayer(l.MediaType) {
			return fmt.Errorf("%w (layer %s)", ErrNotImage, l.MediaType)
		}
	}
	return nil
}

func isIndex(m *ociManifest) bool {
	return len(m.Manifests) > 0 || strings.Contains(m.MediaType, "manifest.list") || strings.Contains(m.MediaType, "image.index")
}

// pickChild chooses linux/amd64 from an index, else the first image entry.
// The index's own report is thus the report of that platform: it is the
// aggregate shown for a multi-arch image in lists (the other platforms can
// be scanned on their own, each with its own report).
func pickChild(m *ociManifest) (ociDescriptor, bool) {
	var first *ociDescriptor
	for i := range m.Manifests {
		d := &m.Manifests[i]
		if d.Platform != nil && (d.Platform.OS == "unknown" || d.Platform.Architecture == "unknown") {
			continue // attestation manifests (buildx)
		}
		if d.Annots[store.DockerRefTypeAnnotation] != "" {
			continue // annotated attestation / auxiliary entry
		}
		if first == nil {
			first = d
		}
		if d.Platform != nil && d.Platform.OS == "linux" && d.Platform.Architecture == "amd64" {
			return *d, true
		}
	}
	if first == nil {
		return ociDescriptor{}, false
	}
	return *first, true
}

// BuildLayout writes an OCI image layout for the artifact into dir and
// returns the digest of the image manifest it contains.
func (t *TrivyScanner) BuildLayout(ctx context.Context, a *store.Artifact, dir string) (string, error) {
	digest := artifactDigest(a)
	raw, err := t.readManifest(ctx, a, digest)
	if err != nil {
		return "", err
	}
	var m ociManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return "", fmt.Errorf("manifest %s: %w", digest, err)
	}
	if isIndex(&m) {
		child, ok := pickChild(&m)
		if !ok {
			return "", fmt.Errorf("image index %s has no image manifests", digest)
		}
		digest = child.Digest
		if raw, err = t.readManifest(ctx, a, digest); err != nil {
			return "", err
		}
		m = ociManifest{}
		if err := json.Unmarshal(raw, &m); err != nil {
			return "", fmt.Errorf("manifest %s: %w", digest, err)
		}
		if isIndex(&m) {
			return "", fmt.Errorf("nested image index %s is not supported", digest)
		}
	}
	if m.SchemaVersion != 2 || m.Config == nil {
		return "", fmt.Errorf("manifest %s: unsupported schema (need schemaVersion 2 image manifest)", digest)
	}
	if err := checkImageManifest(&m); err != nil {
		return "", fmt.Errorf("manifest %s: %w", digest, err)
	}
	mt := m.MediaType
	if mt == "" {
		mt = "application/vnd.oci.image.manifest.v1+json"
	}
	blobDir := filepath.Join(dir, "blobs", "sha256")
	if err := os.MkdirAll(blobDir, 0o755); err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(blobDir, strings.TrimPrefix(digest, "sha256:")), raw, 0o644); err != nil {
		return "", err
	}
	descs := append([]ociDescriptor{*m.Config}, m.Layers...)
	for _, d := range descs {
		if len(d.URLs) > 0 {
			// foreign (non-distributable) layer: copy only if we have it
			_ = t.copyBlob(ctx, d.Digest, blobDir)
			continue
		}
		if err := t.copyBlob(ctx, d.Digest, blobDir); err != nil {
			return "", err
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "oci-layout"), []byte(`{"imageLayoutVersion":"1.0.0"}`), 0o644); err != nil {
		return "", err
	}
	idx := map[string]any{
		"schemaVersion": 2,
		"mediaType":     "application/vnd.oci.image.index.v1+json",
		"manifests": []ociDescriptor{{
			MediaType: mt, Digest: digest, Size: int64(len(raw)),
			Annots: map[string]string{"org.opencontainers.image.ref.name": "latest"},
		}},
	}
	ib, _ := json.Marshal(idx)
	return digest, os.WriteFile(filepath.Join(dir, "index.json"), ib, 0o644)
}

func (t *TrivyScanner) copyBlob(ctx context.Context, digest, blobDir string) error {
	key, err := dockerBlobKey(digest)
	if err != nil {
		return err
	}
	dst := filepath.Join(blobDir, strings.TrimPrefix(digest, "sha256:"))
	if _, err := os.Stat(dst); err == nil {
		return nil
	}
	rc, err := t.Blobs.Get(ctx, key)
	if err != nil {
		return fmt.Errorf("blob %s: %w", digest, err)
	}
	defer rc.Close()
	f, err := os.Create(dst)
	if err != nil {
		return err
	}
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(f, h), rc); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if "sha256:"+hex.EncodeToString(h.Sum(nil)) != digest {
		return fmt.Errorf("blob %s: digest mismatch", digest)
	}
	return nil
}

// ---------- running trivy ----------

// trivyPkg and trivyVuln are the fields of a trivy JSON report that are
// used; everything else is skipped while streaming (see parseTrivyStream).
type trivyPkg struct {
	Name    string `json:"Name"`
	Version string `json:"Version"`
}

type trivyVuln struct {
	VulnerabilityID  string               `json:"VulnerabilityID"`
	PkgName          string               `json:"PkgName"`
	InstalledVersion string               `json:"InstalledVersion"`
	FixedVersion     string               `json:"FixedVersion"`
	Severity         string               `json:"Severity"`
	Title            string               `json:"Title"`
	CVSS             map[string]trivyCVSS `json:"CVSS"`
	PrimaryURL       string               `json:"PrimaryURL"`
}

func (t *TrivyScanner) Scan(ctx context.Context, a *store.Artifact) ([]store.Vulnerability, error) {
	vulns, _, err := t.ScanInventory(ctx, a)
	return vulns, err
}

// limitedBuffer keeps the first max bytes written to it and discards (but
// accepts) the rest, so the writer (trivy) is not killed by a broken pipe
// and memory stays bounded.
type limitedBuffer struct {
	buf      bytes.Buffer
	max      int64
	overflow bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if room := b.max - int64(b.buf.Len()); int64(len(p)) > room {
		b.overflow = true
		if room > 0 {
			b.buf.Write(p[:room])
		}
		return len(p), nil
	}
	return b.buf.Write(p)
}

// ScanInventory runs one trivy scan that returns both the vulnerabilities
// and the image's PHP / Go / Python package inventory (--list-all-pkgs).
//
// Trivy writes its JSON report to a file in the scan's temporary directory
// (--output), which is streamed (parseTrivyStream): the report is never held
// in memory. Reports over MaxOutput bytes are not parsed: trivy is run
// again without --list-all-pkgs, the vulnerabilities are kept and the
// inventory is reported empty and truncated.
func (t *TrivyScanner) ScanInventory(ctx context.Context, a *store.Artifact) ([]store.Vulnerability, store.ImageInventory, error) {
	bin, err := t.Binary()
	if err != nil {
		return nil, store.ImageInventory{}, err
	}
	dir, err := os.MkdirTemp("", "anchorage-oci-*")
	if err != nil {
		return nil, store.ImageInventory{}, err
	}
	defer os.RemoveAll(dir)
	layout := filepath.Join(dir, "layout")
	if err := os.Mkdir(layout, 0o755); err != nil {
		return nil, store.ImageInventory{}, err
	}
	if _, err := t.BuildLayout(ctx, a, layout); err != nil {
		return nil, store.ImageInventory{}, fmt.Errorf("trivy: build OCI layout: %w", err)
	}
	report := filepath.Join(dir, "report.json")
	overflow, err := t.run(ctx, bin, layout, report, true)
	if err != nil {
		return nil, store.ImageInventory{}, err
	}
	if !overflow {
		return parseTrivyFile(report)
	}
	if overflow, err = t.run(ctx, bin, layout, report, false); err != nil {
		return nil, store.ImageInventory{}, err
	}
	if overflow {
		return nil, store.ImageInventory{}, fmt.Errorf("trivy: report exceeds %d bytes (scanner.trivy_max_report_bytes)", t.maxOutput())
	}
	vulns, _, err := parseTrivyFile(report)
	return vulns, store.ImageInventory{Packages: []store.ImagePackage{}, Truncated: true}, err
}

func parseTrivyFile(path string) ([]store.Vulnerability, store.ImageInventory, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, store.ImageInventory{}, fmt.Errorf("trivy: report: %w", err)
	}
	defer f.Close()
	return parseTrivyStream(bufio.NewReaderSize(f, 1<<16))
}

func (t *TrivyScanner) maxOutput() int64 {
	if t.MaxOutput > 0 {
		return t.MaxOutput
	}
	return DefaultMaxTrivyOutput
}

// run executes trivy on the OCI layout in dir, writing the JSON report to
// report (replaced), and tells whether the report is larger than
// MaxOutput. Stdout and stderr are capped (error messages only).
func (t *TrivyScanner) run(ctx context.Context, bin, dir, report string, listAll bool) (bool, error) {
	_ = os.Remove(report)
	args := []string{"image", "--input", dir, "--format", "json", "--output", report, "--quiet", "--skip-db-update=false", "--scanners", "vuln"}
	if listAll {
		args = append(args, "--list-all-pkgs")
	}
	args = append(args, t.ExtraArgs...)
	cmd := exec.CommandContext(ctx, bin, args...)
	// After cancellation (shutdown, timeout) the process is killed; don't let
	// a lingering child holding stdout/stderr keep Wait (and the worker) blocked.
	cmd.WaitDelay = 5 * time.Second
	stdout := &limitedBuffer{max: 64 << 10}
	stderr := &limitedBuffer{max: 64 << 10}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	cmd.Env = append(trivyEnv(os.Environ()), "TRIVY_NO_PROGRESS=true")
	// One trivy process at a time: the shared cache cannot take concurrent writers.
	t.runMu.Lock()
	err := cmd.Run()
	t.runMu.Unlock()
	if err != nil {
		msg := strings.TrimSpace(stderr.buf.String())
		if msg == "" {
			msg = strings.TrimSpace(stdout.buf.String())
		}
		if len(msg) > 1000 {
			msg = msg[len(msg)-1000:]
		}
		return false, fmt.Errorf("trivy: %v: %s", err, msg)
	}
	info, err := os.Stat(report)
	if err != nil {
		return false, fmt.Errorf("trivy: no report written: %w", err)
	}
	return info.Size() > t.maxOutput(), nil
}

func parseTrivy(b []byte) ([]store.Vulnerability, error) {
	vulns, _, err := parseTrivyReport(b)
	return vulns, err
}

// trivyEcosystems maps trivy language result types to package ecosystems.
var trivyEcosystems = map[string]string{
	"composer":        store.EcosystemPHP,
	"composer-vendor": store.EcosystemPHP,
	"gomod":           store.EcosystemGo,
	"gobinary":        store.EcosystemGo,
	"pip":             store.EcosystemPython,
	"pipenv":          store.EcosystemPython,
	"poetry":          store.EcosystemPython,
	"python-pkg":      store.EcosystemPython,
	"uv":              store.EcosystemPython,
	"npm":             store.EcosystemNode,
	"node-pkg":        store.EcosystemNode,
	"yarn":            store.EcosystemNode,
	"pnpm":            store.EcosystemNode,
	"bun":             store.EcosystemNode,
}

// NormalizeImagePackage normalizes a package found in an image the way
// Anchorage stores packages of that ecosystem: PyPI names per PEP 503,
// Composer names lowercase, npm names as-is (clean semver), Go module paths as-is with a "v" version
// prefix. ok is false for entries that are not packages (Go "stdlib") and
// for junk (R11-3): names longer than 214 bytes or versions longer than 128,
// control / format characters (bidi overrides, zero-width), invalid UTF-8,
// and names that are not valid for the ecosystem (PEP 508 name, Composer
// vendor/package, Go module path).
func NormalizeImagePackage(ecosystem, name, version string) (store.ImagePackage, bool) {
	name, version = strings.TrimSpace(name), strings.TrimSpace(version)
	if name == "" || len(name) > maxPkgNameLen || len(version) > maxPkgVersionLen || !cleanText(name) || !cleanText(version) {
		return store.ImagePackage{}, false
	}
	switch ecosystem {
	case store.EcosystemPython:
		if !pypi.ValidName(name) {
			return store.ImagePackage{}, false
		}
		name = pypi.Normalize(name)
	case store.EcosystemPHP:
		name = strings.ToLower(name)
		if !composer.ValidName(name) {
			return store.ImagePackage{}, false
		}
	case store.EcosystemGo:
		if name == "stdlib" || goproxy.CheckModulePath(name) != nil {
			return store.ImagePackage{}, false
		}
		if version == "(devel)" {
			version = ""
		}
		if version != "" && version[0] >= '0' && version[0] <= '9' {
			version = "v" + version
		}
	case store.EcosystemNode:
		if !npm.ValidLegacyName(name) {
			return store.ImagePackage{}, false
		}
		if c := npm.CleanVersion(version); c != "" {
			version = c
		}
	default:
		return store.ImagePackage{}, false
	}
	return store.ImagePackage{Ecosystem: ecosystem, Name: name, Version: version}, true
}

// cleanText reports whether s is valid UTF-8 without control (Cc) or
// format (Cf: bidi controls, zero-width characters) runes.
func cleanText(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cf, r) {
			return false
		}
	}
	return true
}

func parseTrivyReport(b []byte) ([]store.Vulnerability, store.ImageInventory, error) {
	return parseTrivyStream(bytes.NewReader(b))
}

// trivyParse accumulates a report while it is streamed.
type trivyParse struct {
	inv     store.ImageInventory
	seenPkg map[store.ImagePackage]bool
	vulns   []store.Vulnerability
	seen    map[string]bool
}

// parseTrivyStream decodes a trivy JSON report token by token: only the
// used fields of each package and vulnerability are kept (one element is
// decoded at a time, everything else is skipped without buffering), so
// memory follows the number of findings and packages, not the report size
// (a --list-all-pkgs report of a large image exceeds 64 MiB). The
// inventory limit (MaxInventoryPackages) applies while streaming.
func parseTrivyStream(r io.Reader) ([]store.Vulnerability, store.ImageInventory, error) {
	p := &trivyParse{inv: store.ImageInventory{Packages: []store.ImagePackage{}}, seenPkg: map[store.ImagePackage]bool{}, seen: map[string]bool{}}
	dec := json.NewDecoder(r)
	if err := p.report(dec); err != nil {
		return nil, store.ImageInventory{}, fmt.Errorf("trivy: parse output: %w", err)
	}
	return p.vulns, p.inv, nil
}

func expectDelim(dec *json.Decoder, want json.Delim) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if d, ok := tok.(json.Delim); !ok || d != want {
		return fmt.Errorf("expected %q, got %v", want, tok)
	}
	return nil
}

// skipValue consumes the next JSON value without keeping it.
func skipValue(dec *json.Decoder) error {
	depth := 0
	for {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		if d, ok := tok.(json.Delim); ok {
			if d == '{' || d == '[' {
				depth++
			} else {
				depth--
			}
		}
		if depth == 0 {
			return nil
		}
	}
}

// eachElement calls fn for every element of the array at the decoder (a
// JSON null is an empty array). fn must consume exactly one value.
func eachElement(dec *json.Decoder, fn func() error) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if tok == nil {
		return nil
	}
	if d, ok := tok.(json.Delim); !ok || d != '[' {
		return fmt.Errorf("expected an array, got %v", tok)
	}
	for dec.More() {
		if err := fn(); err != nil {
			return err
		}
	}
	_, err = dec.Token() // ']'
	return err
}

// eachKey calls fn with every key of the object at the decoder; fn must
// consume the value.
func eachKey(dec *json.Decoder, fn func(key string) error) error {
	if err := expectDelim(dec, '{'); err != nil {
		return err
	}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		key, _ := tok.(string)
		if err := fn(key); err != nil {
			return err
		}
	}
	_, err := dec.Token() // '}'
	return err
}

func (p *trivyParse) report(dec *json.Decoder) error {
	return eachKey(dec, func(key string) error {
		if key != "Results" {
			return skipValue(dec)
		}
		return eachElement(dec, func() error { return p.result(dec) })
	})
}

// result streams one element of Results. Packages count for the inventory
// only for language types (trivyEcosystems); when "Type" comes after
// "Packages" they are held until the type is known.
func (p *trivyParse) result(dec *json.Decoder) error {
	typ, typed := "", false
	var pending []trivyPkg
	err := eachKey(dec, func(key string) error {
		switch key {
		case "Type":
			if err := dec.Decode(&typ); err != nil {
				return err
			}
			typed = true
			return nil
		case "Packages":
			return eachElement(dec, func() error {
				var pk trivyPkg
				if err := dec.Decode(&pk); err != nil {
					return err
				}
				if !typed {
					pending = append(pending, pk)
				} else if eco, ok := trivyEcosystems[typ]; ok {
					p.addPackage(eco, pk)
				}
				return nil
			})
		case "Vulnerabilities":
			return eachElement(dec, func() error {
				var v trivyVuln
				if err := dec.Decode(&v); err != nil {
					return err
				}
				p.addVuln(v)
				return nil
			})
		}
		return skipValue(dec)
	})
	if eco, ok := trivyEcosystems[typ]; ok {
		for _, pk := range pending {
			p.addPackage(eco, pk)
		}
	}
	return err
}

func (p *trivyParse) addPackage(eco string, pk trivyPkg) {
	if p.inv.Truncated {
		return
	}
	ip, ok := NormalizeImagePackage(eco, pk.Name, pk.Version)
	if !ok || p.seenPkg[ip] {
		return
	}
	if len(p.inv.Packages) == MaxInventoryPackages {
		p.inv.Truncated = true
		return
	}
	p.seenPkg[ip] = true
	p.inv.Packages = append(p.inv.Packages, ip)
}

func (p *trivyParse) addVuln(v trivyVuln) {
	key := v.VulnerabilityID + "\x00" + v.PkgName + "\x00" + v.InstalledVersion
	if p.seen[key] {
		return
	}
	p.seen[key] = true
	u := v.PrimaryURL
	if u == "" && v.VulnerabilityID != "" {
		u = "https://avd.aquasec.com/nvd/" + strings.ToLower(v.VulnerabilityID)
	}
	score, src := trivyScore(v.CVSS)
	p.vulns = append(p.vulns, store.Vulnerability{
		Score:            score,
		ScoreSource:      src,
		VulnID:           v.VulnerabilityID,
		Package:          v.PkgName,
		InstalledVersion: v.InstalledVersion,
		FixedVersion:     v.FixedVersion,
		Severity:         NormalizeSeverity(v.Severity),
		Title:            v.Title,
		URL:              u,
	})
}

// trivyEnvKeys are the variables of the server's environment passed to
// trivy besides TRIVY_*: paths, locale, CA certificates and proxies for the
// vulnerability database download. Everything else (ANCHORAGE_* with the
// database DSN, secret key, admin password and S3 keys, AWS_*, ...) stays
// out of the subprocess (R15: least privilege for the scanner process).
var trivyEnvKeys = map[string]bool{
	"PATH": true, "HOME": true, "TMPDIR": true, "TZ": true, "LANG": true, "LC_ALL": true,
	"SSL_CERT_FILE": true, "SSL_CERT_DIR": true, "XDG_CACHE_HOME": true,
	"HTTP_PROXY": true, "HTTPS_PROXY": true, "NO_PROXY": true,
	"http_proxy": true, "https_proxy": true, "no_proxy": true,
}

// trivyEnv filters env (KEY=value entries) down to what trivy needs.
func trivyEnv(env []string) []string {
	out := make([]string, 0, 16)
	for _, kv := range env {
		k, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		if trivyEnvKeys[k] || strings.HasPrefix(k, "TRIVY_") {
			out = append(out, kv)
		}
	}
	return out
}
