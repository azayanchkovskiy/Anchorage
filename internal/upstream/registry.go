package upstream

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

// Manifest media types accepted from upstream registries.
const (
	MediaTypeDockerManifest     = "application/vnd.docker.distribution.manifest.v2+json"
	MediaTypeDockerManifestList = "application/vnd.docker.distribution.manifest.list.v2+json"
	MediaTypeOCIManifest        = "application/vnd.oci.image.manifest.v1+json"
	MediaTypeOCIIndex           = "application/vnd.oci.image.index.v1+json"
)

// MaxManifestSize bounds a manifest read from upstream (same as pushes).
const MaxManifestSize = 4 << 20

var manifestAccept = strings.Join([]string{MediaTypeOCIIndex, MediaTypeOCIManifest, MediaTypeDockerManifestList, MediaTypeDockerManifest}, ", ")

// IsIndex reports whether mt is a multi-platform index / manifest list.
func IsIndex(mt string) bool { return mt == MediaTypeOCIIndex || mt == MediaTypeDockerManifestList }

// IsManifestType reports whether mt is a supported manifest media type.
func IsManifestType(mt string) bool {
	switch mt {
	case MediaTypeDockerManifest, MediaTypeDockerManifestList, MediaTypeOCIManifest, MediaTypeOCIIndex:
		return true
	}
	return false
}

// Docker Hub names.
const (
	DockerHub    = "docker.io"
	DockerHubAPI = "registry-1.docker.io"
)

// Ref is a parsed image reference.
type Ref struct {
	Registry   string // as written, normalized: "docker.io", "ghcr.io", "quay.io:443"
	Host       string // host[:port] the API is served at ("registry-1.docker.io" for Docker Hub)
	Repository string // "library/nginx"
	Tag        string // "" when Digest is set without a tag
	Digest     string // "sha256:…" or ""
}

// Reference is the tag or digest to fetch (the digest wins).
func (r Ref) Reference() string {
	if r.Digest != "" {
		return r.Digest
	}
	return r.Tag
}

// String is the canonical reference, e.g. "docker.io/library/nginx:1.27".
func (r Ref) String() string {
	s := r.Registry + "/" + r.Repository
	if r.Tag != "" {
		s += ":" + r.Tag
	}
	if r.Digest != "" {
		s += "@" + r.Digest
	}
	return s
}

// Repo is the reference without tag and digest ("docker.io/library/nginx").
func (r Ref) Repo() string { return r.Registry + "/" + r.Repository }

// WithTag returns r pointing at tag (no digest).
func (r Ref) WithTag(tag string) Ref { r.Tag, r.Digest = tag, ""; return r }

var (
	repoComponentRe = regexp.MustCompile(`^[a-z0-9]+(?:(?:\.|_|__|-+)[a-z0-9]+)*$`)
	tagRe           = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9._-]{0,127}$`)
	digestRe        = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	hostRe          = regexp.MustCompile(`^[a-zA-Z0-9.-]+(?::[0-9]{1,5})?$`)
)

// ValidTag reports whether s is a valid tag.
func ValidTag(s string) bool { return tagRe.MatchString(s) }

// ParseRef parses an image reference the way docker does: "nginx",
// "nginx:1.27", "library/nginx", "docker.io/library/nginx:1.27",
// "ghcr.io/org/app@sha256:…", "quay.io/org/app:v1@sha256:…". Without a
// registry it is Docker Hub; one-component Docker Hub names get library/.
// Without tag and digest the tag is "latest".
func ParseRef(s string) (Ref, error) {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "https://")
	if s == "" || len(s) > 512 || strings.ContainsAny(s, " \t\r\n\\?#") || strings.HasPrefix(s, "http://") {
		return Ref{}, fmt.Errorf("invalid image reference %q", s)
	}
	var r Ref
	if i := strings.IndexByte(s, '@'); i >= 0 {
		r.Digest = s[i+1:]
		s = s[:i]
		if !digestRe.MatchString(r.Digest) {
			return Ref{}, fmt.Errorf("invalid digest %q (sha256:<64 hex> expected)", r.Digest)
		}
	}
	if i := strings.LastIndexByte(s, ':'); i >= 0 && !strings.Contains(s[i:], "/") {
		r.Tag = s[i+1:]
		s = s[:i]
		if !tagRe.MatchString(r.Tag) {
			return Ref{}, fmt.Errorf("invalid tag %q", r.Tag)
		}
	}
	first, rest, hasSlash := strings.Cut(s, "/")
	if hasSlash && (strings.ContainsAny(first, ".:") || first == "localhost") {
		if !hostRe.MatchString(first) {
			return Ref{}, fmt.Errorf("invalid registry host %q", first)
		}
		r.Registry = strings.ToLower(first)
		s = rest
	} else {
		r.Registry = DockerHub
	}
	switch r.Registry {
	case "index.docker.io", DockerHubAPI, "docker.io":
		r.Registry, r.Host = DockerHub, DockerHubAPI
		if !strings.Contains(s, "/") {
			s = "library/" + s
		}
	default:
		r.Host = r.Registry
	}
	if s == "" || len(s) > 255 {
		return Ref{}, fmt.Errorf("invalid repository name %q", s)
	}
	for _, c := range strings.Split(s, "/") {
		if !repoComponentRe.MatchString(c) {
			return Ref{}, fmt.Errorf("invalid repository name %q (lowercase letters, digits, separators)", s)
		}
	}
	r.Repository = s
	if r.Tag == "" && r.Digest == "" {
		r.Tag = "latest"
	}
	return r, nil
}

// Credentials authenticate to a registry (Basic or for the token service).
type Credentials struct {
	Username string
	Password string
}

// Registry is a minimal OCI distribution client for one upstream registry
// host. It answers Bearer challenges (the WWW-Authenticate realm/service/
// scope token flow of Docker Hub, GHCR, Quay, …) anonymously or with the
// credentials, and Basic challenges with the credentials. Tokens are kept
// per scope for the life of the value.
type Registry struct {
	HTTP  *http.Client
	Creds *Credentials
	// Scheme is "https" (default); tests may use another.
	Scheme    string
	UserAgent string

	mu     sync.Mutex
	tokens map[string]string // scope -> bearer token
	basic  bool              // the registry asked for Basic
}

// Error is an upstream HTTP error.
type Error struct {
	Status int
	URL    string
	Msg    string
}

func (e *Error) Error() string {
	if e.Msg != "" {
		return fmt.Sprintf("upstream %s: HTTP %d: %s", e.URL, e.Status, e.Msg)
	}
	return fmt.Sprintf("upstream %s: HTTP %d", e.URL, e.Status)
}

// IsNotFound reports whether err is an upstream 404.
func IsNotFound(err error) bool {
	var ue *Error
	return errors.As(err, &ue) && ue.Status == http.StatusNotFound
}

// IsUnauthorized reports whether err is an upstream 401/403.
func IsUnauthorized(err error) bool {
	var ue *Error
	return errors.As(err, &ue) && (ue.Status == http.StatusUnauthorized || ue.Status == http.StatusForbidden)
}

func (c *Registry) scheme() string {
	if c.Scheme != "" {
		return c.Scheme
	}
	return "https"
}

func (c *Registry) url(ref Ref, path string) string {
	return c.scheme() + "://" + ref.Host + "/v2/" + ref.Repository + path
}

func (c *Registry) client() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return guardedDefault()
}

// do sends a request built by mk, authenticating on a 401 challenge.
func (c *Registry) do(ctx context.Context, ref Ref, mk func() (*http.Request, error)) (*http.Response, error) {
	scope := "repository:" + ref.Repository + ":pull"
	for attempt := 0; attempt < 2; attempt++ {
		req, err := mk()
		if err != nil {
			return nil, err
		}
		req = req.WithContext(ctx)
		if c.UserAgent != "" {
			req.Header.Set("User-Agent", c.UserAgent)
		}
		c.mu.Lock()
		tok, basic := c.tokens[scope], c.basic
		c.mu.Unlock()
		switch {
		case tok != "":
			req.Header.Set("Authorization", "Bearer "+tok)
		case basic && c.Creds != nil:
			req.SetBasicAuth(c.Creds.Username, c.Creds.Password)
		}
		resp, err := c.client().Do(req)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != http.StatusUnauthorized || attempt > 0 {
			return resp, nil
		}
		ch := resp.Header.Get("WWW-Authenticate")
		drain(resp)
		scheme, params := parseChallenge(ch)
		switch scheme {
		case "bearer":
			tok, err := c.fetchToken(ctx, params, scope)
			if err != nil {
				return nil, err
			}
			c.mu.Lock()
			if c.tokens == nil {
				c.tokens = map[string]string{}
			}
			c.tokens[scope] = tok
			c.mu.Unlock()
		case "basic":
			if c.Creds == nil {
				return nil, &Error{Status: http.StatusUnauthorized, URL: req.URL.Redacted(), Msg: "registry requires credentials"}
			}
			c.mu.Lock()
			c.basic = true
			c.mu.Unlock()
		default:
			return nil, &Error{Status: http.StatusUnauthorized, URL: req.URL.Redacted(), Msg: "unsupported authentication challenge"}
		}
	}
	return nil, errors.New("unreachable")
}

// fetchToken runs the token flow of a Bearer challenge.
func (c *Registry) fetchToken(ctx context.Context, params map[string]string, scope string) (string, error) {
	realm := params["realm"]
	u, err := url.Parse(realm)
	if err != nil || u.Host == "" || u.Scheme != c.scheme() {
		return "", fmt.Errorf("invalid token realm %q", realm)
	}
	q := u.Query()
	if s := params["service"]; s != "" {
		q.Set("service", s)
	}
	if s := params["scope"]; s != "" {
		scope = s
	}
	q.Set("scope", scope)
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", err
	}
	if c.UserAgent != "" {
		req.Header.Set("User-Agent", c.UserAgent)
	}
	if c.Creds != nil {
		req.SetBasicAuth(c.Creds.Username, c.Creds.Password)
	}
	resp, err := c.client().Do(req)
	if err != nil {
		return "", err
	}
	defer drain(resp)
	if resp.StatusCode != http.StatusOK {
		msg := "token request refused"
		if resp.StatusCode == http.StatusUnauthorized {
			msg = "invalid credentials"
		}
		return "", &Error{Status: resp.StatusCode, URL: u.Scheme + "://" + u.Host + u.Path, Msg: msg}
	}
	var tr struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&tr); err != nil {
		return "", fmt.Errorf("token response: %w", err)
	}
	if tr.Token == "" {
		tr.Token = tr.AccessToken
	}
	if tr.Token == "" {
		return "", errors.New("token response without a token")
	}
	return tr.Token, nil
}

// parseChallenge parses `Bearer realm="…",service="…",scope="…"`.
func parseChallenge(h string) (string, map[string]string) {
	scheme, rest, _ := strings.Cut(strings.TrimSpace(h), " ")
	params := map[string]string{}
	for rest != "" {
		rest = strings.TrimLeft(rest, " ,")
		k, v, ok := strings.Cut(rest, "=")
		if !ok {
			break
		}
		k = strings.ToLower(strings.TrimSpace(k))
		v = strings.TrimSpace(v)
		if strings.HasPrefix(v, `"`) {
			end := strings.IndexByte(v[1:], '"')
			if end < 0 {
				params[k] = v[1:]
				break
			}
			params[k] = v[1 : end+1]
			rest = v[end+2:]
		} else {
			val, r, _ := strings.Cut(v, ",")
			params[k] = val
			rest = r
		}
	}
	return strings.ToLower(scheme), params
}

func drain(resp *http.Response) {
	_, _ = io.CopyN(io.Discard, resp.Body, 64<<10)
	resp.Body.Close()
}

func errorFor(resp *http.Response) error {
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	msg := ""
	var e struct {
		Errors []struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"errors"`
	}
	if json.Unmarshal(b, &e) == nil && len(e.Errors) > 0 {
		msg = strings.TrimSpace(e.Errors[0].Code + " " + e.Errors[0].Message)
	}
	if len(msg) > 300 {
		msg = msg[:300]
	}
	return &Error{Status: resp.StatusCode, URL: resp.Request.URL.Scheme + "://" + resp.Request.URL.Host + resp.Request.URL.Path, Msg: msg}
}

// Manifest is a manifest fetched from upstream.
type Manifest struct {
	Body      []byte
	MediaType string
	Digest    string // sha256 of Body
}

// Manifest fetches the manifest ref.Reference() (tag or digest). The
// content is verified: by digest it must hash to it, by tag it must match
// the Docker-Content-Digest header when the registry sends one.
func (c *Registry) Manifest(ctx context.Context, ref Ref, reference string) (*Manifest, error) {
	u := c.url(ref, "/manifests/"+reference)
	resp, err := c.do(ctx, ref, func() (*http.Request, error) {
		req, err := http.NewRequest(http.MethodGet, u, nil)
		if err == nil {
			req.Header.Set("Accept", manifestAccept)
		}
		return req, err
	})
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, errorFor(resp)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxManifestSize+1))
	if err != nil {
		return nil, err
	}
	if len(body) > MaxManifestSize {
		return nil, fmt.Errorf("manifest %s is larger than %d bytes", reference, MaxManifestSize)
	}
	sum := sha256.Sum256(body)
	dg := "sha256:" + hex.EncodeToString(sum[:])
	if strings.HasPrefix(reference, "sha256:") && dg != reference {
		return nil, fmt.Errorf("manifest digest mismatch: requested %s, received %s", reference, dg)
	}
	if h := resp.Header.Get("Docker-Content-Digest"); strings.HasPrefix(h, "sha256:") && h != dg {
		return nil, fmt.Errorf("manifest digest mismatch: registry announced %s, received %s", h, dg)
	}
	mt, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if !IsManifestType(mt) {
		var probe struct {
			SchemaVersion int             `json:"schemaVersion"`
			MediaType     string          `json:"mediaType"`
			Manifests     json.RawMessage `json:"manifests"`
			Config        json.RawMessage `json:"config"`
		}
		if json.Unmarshal(body, &probe) != nil {
			return nil, errors.New("upstream manifest is not valid JSON")
		}
		switch {
		case IsManifestType(probe.MediaType):
			mt = probe.MediaType
		case probe.SchemaVersion == 2 && probe.Manifests != nil:
			mt = MediaTypeOCIIndex
		case probe.SchemaVersion == 2 && probe.Config != nil:
			mt = MediaTypeOCIManifest
		default:
			return nil, fmt.Errorf("unsupported manifest type %q (docker schema 1 is not supported)", mt)
		}
	}
	return &Manifest{Body: body, MediaType: mt, Digest: dg}, nil
}

// HeadDigest returns the digest of manifest reference (HEAD; falls back to
// GET when the registry sends no Docker-Content-Digest).
func (c *Registry) HeadDigest(ctx context.Context, ref Ref, reference string) (string, error) {
	u := c.url(ref, "/manifests/"+reference)
	resp, err := c.do(ctx, ref, func() (*http.Request, error) {
		req, err := http.NewRequest(http.MethodHead, u, nil)
		if err == nil {
			req.Header.Set("Accept", manifestAccept)
		}
		return req, err
	})
	if err != nil {
		return "", err
	}
	drain(resp)
	if resp.StatusCode == http.StatusOK {
		if h := resp.Header.Get("Docker-Content-Digest"); digestRe.MatchString(h) {
			return h, nil
		}
	} else if resp.StatusCode != http.StatusMethodNotAllowed {
		return "", &Error{Status: resp.StatusCode, URL: u}
	}
	m, err := c.Manifest(ctx, ref, reference)
	if err != nil {
		return "", err
	}
	return m.Digest, nil
}

// Blob opens blob dg; the caller verifies the content and closes it.
// Registries usually redirect to a CDN: the redirect is followed (https
// only, public addresses only with the guarded client).
func (c *Registry) Blob(ctx context.Context, ref Ref, dg string) (io.ReadCloser, int64, error) {
	u := c.url(ref, "/blobs/"+dg)
	resp, err := c.do(ctx, ref, func() (*http.Request, error) { return http.NewRequest(http.MethodGet, u, nil) })
	if err != nil {
		return nil, 0, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, 0, errorFor(resp)
	}
	return resp.Body, resp.ContentLength, nil
}

// MaxTags bounds the tag list read from upstream.
const MaxTags = 20000

// Tags lists the repository's tags (following Link pagination).
func (c *Registry) Tags(ctx context.Context, ref Ref) ([]string, error) {
	next := c.url(ref, "/tags/list?n=1000")
	var out []string
	for pages := 0; next != "" && pages < 50; pages++ {
		u := next
		resp, err := c.do(ctx, ref, func() (*http.Request, error) { return http.NewRequest(http.MethodGet, u, nil) })
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != http.StatusOK {
			return nil, errorFor(resp)
		}
		var tl struct {
			Tags []string `json:"tags"`
		}
		err = json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&tl)
		link := resp.Header.Get("Link")
		drain(resp)
		if err != nil {
			return nil, fmt.Errorf("tag list: %w", err)
		}
		out = append(out, tl.Tags...)
		if len(out) >= MaxTags {
			return out[:MaxTags], nil
		}
		next = nextLink(u, link)
	}
	return out, nil
}

// nextLink resolves the rel="next" target of a Link header against base
// (same host only).
func nextLink(base, link string) string {
	if link == "" {
		return ""
	}
	start, end := strings.IndexByte(link, '<'), strings.IndexByte(link, '>')
	if start < 0 || end < start || !strings.Contains(link[end:], `rel="next"`) {
		return ""
	}
	b, err := url.Parse(base)
	if err != nil {
		return ""
	}
	n, err := b.Parse(link[start+1 : end])
	if err != nil || n.Host != b.Host || n.Scheme != b.Scheme {
		return ""
	}
	return n.String()
}

// Descriptor is a manifest/index entry.
type Descriptor struct {
	MediaType    string            `json:"mediaType,omitempty"`
	Digest       string            `json:"digest"`
	Size         int64             `json:"size"`
	URLs         []string          `json:"urls,omitempty"`
	Platform     *Platform         `json:"platform,omitempty"`
	ArtifactType string            `json:"artifactType,omitempty"`
	Annotations  map[string]string `json:"annotations,omitempty"`
}

// Platform of an index entry.
type Platform struct {
	Architecture string `json:"architecture"`
	OS           string `json:"os"`
	Variant      string `json:"variant,omitempty"`
}

// String is "os/arch[/variant]".
func (p *Platform) String() string {
	if p == nil {
		return ""
	}
	s := p.OS + "/" + p.Architecture
	if p.Variant != "" {
		s += "/" + p.Variant
	}
	return s
}

// ParsedManifest is the part of a manifest or index the importer needs.
type ParsedManifest struct {
	SchemaVersion int          `json:"schemaVersion"`
	MediaType     string       `json:"mediaType,omitempty"`
	Config        *Descriptor  `json:"config,omitempty"`
	Layers        []Descriptor `json:"layers,omitempty"`
	Manifests     []Descriptor `json:"manifests,omitempty"`
	Subject       *Descriptor  `json:"subject,omitempty"`
}

// Parse decodes the manifest body.
func (m *Manifest) Parse() (*ParsedManifest, error) {
	var pm ParsedManifest
	if err := json.Unmarshal(m.Body, &pm); err != nil {
		return nil, fmt.Errorf("manifest %s: %w", m.Digest, err)
	}
	return &pm, nil
}

// IsAttestation reports whether an index entry is an attestation manifest
// (buildx provenance / SBOM: platform unknown/unknown with the
// vnd.docker.reference.type annotation).
func IsAttestation(d Descriptor) bool {
	if d.Annotations["vnd.docker.reference.type"] == "attestation-manifest" {
		return true
	}
	return d.Platform != nil && d.Platform.OS == "unknown" && d.Platform.Architecture == "unknown"
}

// FormatSize renders a byte count for error messages.
func FormatSize(n int64) string {
	const unit = 1024
	if n < unit {
		return strconv.FormatInt(n, 10) + " B"
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}
