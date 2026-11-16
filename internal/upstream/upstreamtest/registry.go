// Package upstreamtest provides fake upstream registries (an OCI
// distribution server over TLS with optional Docker Hub style token
// authentication) for tests of imports and watches.
package upstreamtest

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"sync"
	"testing"
)

// Media types.
const (
	DockerManifest = "application/vnd.docker.distribution.manifest.v2+json"
	DockerList     = "application/vnd.docker.distribution.manifest.list.v2+json"
	OCIManifest    = "application/vnd.oci.image.manifest.v1+json"
	OCIIndex       = "application/vnd.oci.image.index.v1+json"
	DockerConfig   = "application/vnd.docker.container.image.v1+json"
	DockerLayer    = "application/vnd.docker.image.rootfs.diff.tar.gzip"
)

type manifest struct {
	mediaType string
	body      []byte
}

// Registry is a fake registry.
type Registry struct {
	Server *httptest.Server
	Host   string // 127.0.0.1:port

	// Token: answer 401 with a Bearer challenge and serve tokens at
	// /token; with Username set the token endpoint requires those Basic
	// credentials.
	Token    bool
	Username string
	Password string

	mu        sync.Mutex
	manifests map[string]map[string]*manifest // repo -> tag/digest -> manifest
	blobs     map[string][]byte
	corrupt   map[string]bool
	hits      map[string]int // "blob", "manifest", "token", "tags"
	blobHits  map[string]int
}

// New starts a fake registry (closed when the test ends).
func New(t testing.TB) *Registry {
	r := &Registry{manifests: map[string]map[string]*manifest{}, blobs: map[string][]byte{}, corrupt: map[string]bool{},
		hits: map[string]int{}, blobHits: map[string]int{}}
	r.Server = httptest.NewTLSServer(http.HandlerFunc(r.serve))
	t.Cleanup(r.Server.Close)
	u, _ := url.Parse(r.Server.URL)
	r.Host = u.Host
	return r
}

// Client trusts the server's certificate (no address guard).
func (r *Registry) Client() *http.Client { return r.Server.Client() }

// Hits returns how many requests of a kind were served.
func (r *Registry) Hits(kind string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.hits[kind]
}

// BlobHits returns how many times blob dg was downloaded.
func (r *Registry) BlobHits(dg string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.blobHits[dg]
}

// Digest of b.
func Digest(b []byte) string {
	s := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(s[:])
}

// AddBlob stores a blob and returns its digest.
func (r *Registry) AddBlob(b []byte) string {
	dg := Digest(b)
	r.mu.Lock()
	r.blobs[dg] = b
	r.mu.Unlock()
	return dg
}

// Corrupt makes the server send wrong bytes for blob dg.
func (r *Registry) Corrupt(dg string) {
	r.mu.Lock()
	r.corrupt[dg] = true
	r.mu.Unlock()
}

// PutManifest stores a manifest body under its digest and, if tag is not
// empty, the tag.
func (r *Registry) PutManifest(repo, tag, mediaType string, body []byte) string {
	dg := Digest(body)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.manifests[repo] == nil {
		r.manifests[repo] = map[string]*manifest{}
	}
	m := &manifest{mediaType: mediaType, body: body}
	r.manifests[repo][dg] = m
	if tag != "" {
		r.manifests[repo][tag] = m
	}
	return dg
}

// AddTag adds a tag pointing to manifest dg of repo.
func (r *Registry) AddTag(repo, tag, dg string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.manifests[repo][tag] = r.manifests[repo][dg]
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

// Image is a single-platform image added by AddImage.
type Image struct {
	Digest string // manifest digest
	Config string
	Layers []string
	Size   int64 // config + layers + manifest
	Body   []byte
}

// AddImage creates a single-platform image ("linux/amd64") with layers
// of the given sizes; tag may be empty (index child).
func (r *Registry) AddImage(repo, tag, platform string, layerSizes ...int) *Image {
	osName, arch, variant := splitPlatform(platform)
	cfg, _ := json.Marshal(map[string]any{"architecture": arch, "os": osName, "variant": variant, "created": "2026-01-02T03:04:05Z",
		"rootfs": map[string]any{"type": "layers"}, "nonce": hex.EncodeToString(randomBytes(8))})
	im := &Image{Config: r.AddBlob(cfg), Size: int64(len(cfg))}
	layers := []map[string]any{}
	for _, n := range layerSizes {
		b := randomBytes(n)
		dg := r.AddBlob(b)
		im.Layers = append(im.Layers, dg)
		im.Size += int64(n)
		layers = append(layers, map[string]any{"mediaType": DockerLayer, "digest": dg, "size": n})
	}
	body, _ := json.Marshal(map[string]any{"schemaVersion": 2, "mediaType": DockerManifest,
		"config": map[string]any{"mediaType": DockerConfig, "digest": im.Config, "size": len(cfg)}, "layers": layers})
	im.Body = body
	im.Size += int64(len(body))
	im.Digest = r.PutManifest(repo, tag, DockerManifest, body)
	return im
}

func splitPlatform(p string) (string, string, string) {
	parts := strings.Split(p, "/")
	for len(parts) < 3 {
		parts = append(parts, "")
	}
	return parts[0], parts[1], parts[2]
}

// Index is a multi-platform image added by AddIndex.
type Index struct {
	Digest   string
	Children map[string]*Image // platform -> image
}

// AddIndex creates a manifest list with one image per platform (one
// layer of layerSize bytes each).
func (r *Registry) AddIndex(repo, tag string, layerSize int, platforms ...string) *Index {
	ix := &Index{Children: map[string]*Image{}}
	var entries []map[string]any
	for _, p := range platforms {
		im := r.AddImage(repo, "", p, layerSize)
		ix.Children[p] = im
		osName, arch, variant := splitPlatform(p)
		plat := map[string]any{"os": osName, "architecture": arch}
		if variant != "" {
			plat["variant"] = variant
		}
		entries = append(entries, map[string]any{"mediaType": DockerManifest, "digest": im.Digest, "size": len(im.Body), "platform": plat})
	}
	body, _ := json.Marshal(map[string]any{"schemaVersion": 2, "mediaType": DockerList, "manifests": entries})
	ix.Digest = r.PutManifest(repo, tag, DockerList, body)
	return ix
}

func (r *Registry) count(kind string) {
	r.mu.Lock()
	r.hits[kind]++
	r.mu.Unlock()
}

func writeErr(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	fmt.Fprintf(w, `{"errors":[{"code":%q,"message":"%s"}]}`, code, strings.ToLower(code))
}

const testToken = "fake-token-123"

func (r *Registry) serve(w http.ResponseWriter, req *http.Request) {
	if req.URL.Path == "/token" {
		r.count("token")
		if r.Username != "" {
			u, p, ok := req.BasicAuth()
			if !ok || u != r.Username || p != r.Password {
				writeErr(w, http.StatusUnauthorized, "UNAUTHORIZED")
				return
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"token": testToken})
		return
	}
	if !strings.HasPrefix(req.URL.Path, "/v2/") {
		http.NotFound(w, req)
		return
	}
	if r.Token && req.Header.Get("Authorization") != "Bearer "+testToken {
		w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer realm="https://%s/token",service="fake-registry",scope="repository:x:pull"`, r.Host))
		writeErr(w, http.StatusUnauthorized, "UNAUTHORIZED")
		return
	}
	p := strings.TrimPrefix(req.URL.Path, "/v2/")
	segs := strings.Split(p, "/")
	n := len(segs)
	switch {
	case n >= 3 && segs[n-2] == "manifests":
		r.count("manifest")
		repo := strings.Join(segs[:n-2], "/")
		r.mu.Lock()
		m := r.manifests[repo][segs[n-1]]
		r.mu.Unlock()
		if m == nil {
			writeErr(w, http.StatusNotFound, "MANIFEST_UNKNOWN")
			return
		}
		w.Header().Set("Content-Type", m.mediaType)
		w.Header().Set("Docker-Content-Digest", Digest(m.body))
		w.Header().Set("Content-Length", fmt.Sprint(len(m.body)))
		if req.Method == http.MethodHead {
			return
		}
		_, _ = w.Write(m.body)
	case n >= 3 && segs[n-2] == "blobs":
		r.count("blob")
		dg := segs[n-1]
		r.mu.Lock()
		b, ok := r.blobs[dg]
		bad := r.corrupt[dg]
		r.blobHits[dg]++
		r.mu.Unlock()
		if !ok {
			writeErr(w, http.StatusNotFound, "BLOB_UNKNOWN")
			return
		}
		if bad {
			b = append([]byte{}, b...)
			b[0] ^= 0xff
		}
		w.Header().Set("Content-Length", fmt.Sprint(len(b)))
		_, _ = w.Write(b)
	case n >= 3 && segs[n-2] == "tags" && segs[n-1] == "list":
		r.count("tags")
		repo := strings.Join(segs[:n-2], "/")
		r.mu.Lock()
		var tags []string
		for k := range r.manifests[repo] {
			if !strings.HasPrefix(k, "sha256:") {
				tags = append(tags, k)
			}
		}
		r.mu.Unlock()
		sort.Strings(tags)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"name": repo, "tags": tags})
	default:
		writeErr(w, http.StatusNotFound, "NAME_UNKNOWN")
	}
}
