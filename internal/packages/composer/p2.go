package composer

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"anchorage/internal/app"
	"anchorage/internal/auth"
	"anchorage/internal/packages/pkgutil"
	"anchorage/internal/store"
)

// rendered is a cached p2 response (gzip-compressed JSON).
type rendered struct {
	sig      string // inputs the response was built from
	etag     string
	modified time.Time
	gz       []byte
	size     int64 // uncompressed length
}

func (m *Module) p2(w http.ResponseWriter, r *http.Request) {
	p, ok := pkgutil.Project(m.d, w, r, auth.ActionPull)
	if !ok {
		return
	}
	file := r.PathValue("file")
	if !strings.HasSuffix(file, ".json") {
		app.WriteError(w, http.StatusNotFound, "not found")
		return
	}
	base := strings.TrimSuffix(file, ".json")
	dev := strings.HasSuffix(base, "~dev")
	base = strings.TrimSuffix(base, "~dev")
	name := strings.ToLower(r.PathValue("vendor") + "/" + base)
	if !ValidName(name) {
		app.WriteError(w, http.StatusNotFound, "package "+name+" not found")
		return
	}
	arts, err := m.d.Store.ListArtifacts(r.Context(), store.ArtifactFilter{ProjectID: p.ID, Format: store.FormatComposer, Name: name})
	if err != nil {
		pkgutil.InternalError(m.d, w, err)
		return
	}
	// Hosted names are canonical (dependency confusion): the upstream is not
	// consulted and versions cached from it earlier are hidden. The name
	// stays reserved after its last hosted version is deleted (R6-1).
	reserved, changed, err := m.d.Store.ComposerNameState(r.Context(), p.ID, name)
	if err != nil {
		pkgutil.InternalError(m.d, w, err)
		return
	}
	hosted := reserved || hasHosted(arts)
	visible := arts
	if hosted {
		visible = visible[:0:0]
		for _, a := range arts {
			if !artifactMeta(a).Proxied {
				visible = append(visible, a)
			}
		}
	}
	var up *p2Cache
	if p.ComposerProxyURL != "" && !hosted {
		up, err = m.px.upstreamP2(r.Context(), m.d, p, name, dev)
		if err != nil {
			if len(visible) == 0 {
				if m.d.Log != nil {
					m.d.Log.Warn("composer proxy: upstream p2 unavailable", "project", p.Name, "package", name, "err", err)
				}
				app.WriteError(w, http.StatusBadGateway, "upstream unavailable")
				return
			}
			up = nil // serve cached versions only
		}
	}
	if up == nil && len(visible) == 0 {
		if hosted {
			app.WriteError(w, http.StatusNotFound, "package "+name+" not found (the name is reserved for packages uploaded to this project; upstream versions are not served)")
			return
		}
		app.WriteError(w, http.StatusNotFound, "package "+name+" not found")
		return
	}

	baseURL := pkgutil.BaseURL(m.d, r)
	sig := renderSig(baseURL, p, dev, visible, up, changed)
	rkey := fmt.Sprintf("r\x00%d\x00%s\x00%t", p.ID, name, dev)
	var out *rendered
	if v, ok := m.px.mem.get(rkey); ok {
		if rr, _ := v.(*rendered); rr != nil && rr.sig == sig {
			out = rr
		}
	}
	if out == nil {
		// Concurrent requests for the same response build it once; at most
		// renderConcurrency responses are built at a time.
		v, err := m.px.flight.do(rkey+"\x00"+sig, func() (any, error) {
			m.px.render <- struct{}{}
			defer func() { <-m.px.render }()
			rr, err := m.renderP2(r, p, name, dev, visible, up, changed)
			if err != nil {
				return nil, err
			}
			rr.sig = sig
			m.px.mem.put(rkey, rr, int64(len(rr.gz))+512)
			return rr, nil
		})
		out, _ = v.(*rendered)
		if err != nil || out == nil {
			pkgutil.InternalError(m.d, w, fmt.Errorf("render p2 %s: %v", name, err))
			return
		}
	}
	serveRendered(w, r, out)
}

// renderSig identifies everything a p2 response depends on.
func renderSig(baseURL string, p *store.Project, dev bool, arts []*store.Artifact, up *p2Cache, changed time.Time) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s\x00%s\x00%s\x00%t\x00%d\x00", baseURL, p.Name, p.ComposerProxyURL, dev, changed.Unix())
	for _, a := range arts {
		fmt.Fprintf(h, "%d\x00%s\x00%d\x00%d\x00", a.ID, a.Version, a.UpdatedAt.UnixNano(), len(a.Metadata))
	}
	if up != nil {
		fmt.Fprintf(h, "up\x00%s\x00%s", up.Hash, up.LastModified)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// changed is the monotonic change time of the name (store.ComposerNameState):
// Last-Modified is never older than it, so it does not go back when a
// version is deleted or the upstream changes (R6-2).
func (m *Module) renderP2(r *http.Request, p *store.Project, name string, dev bool, arts []*store.Artifact, up *p2Cache, changed time.Time) (*rendered, error) {
	var ups []map[string]any
	upByVer := map[string]map[string]any{}
	if up != nil {
		ups = m.upstreamVersions(p, name, up)
		for _, v := range ups {
			if s, _ := v["version"].(string); s != "" {
				upByVer[s] = v
			}
		}
	}
	// A cached dev version whose branch moved upstream is replaced by the
	// upstream entry (its proxy-dist URL re-downloads the new commit).
	skip := func(a *store.Artifact, md *meta) bool {
		if !md.Proxied || !looksDev(a.Version) {
			return false
		}
		uv := upByVer[a.Version]
		return uv != nil && devStale(uv, md)
	}
	versions, norms, lastMod := m.hostedVersions(r, p, name, dev, arts, skip)
	baseURL := pkgutil.BaseURL(m.d, r)
	for _, v := range ups {
		if raw, _ := v["version"].(string); norms[versionKey(v)] || norms[raw] {
			continue // already cached version wins
		}
		versions = append(versions, m.rewriteUpstream(baseURL, p, name, v))
	}
	b, err := json.Marshal(map[string]any{"packages": map[string]any{name: versions}})
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(b)
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(b); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	mod := lastMod
	if changed.After(mod) {
		mod = changed
	}
	if up != nil {
		if t := up.modified(); t.After(mod) {
			mod = t
		}
	}
	return &rendered{etag: `W/"` + hex.EncodeToString(sum[:20]) + `"`, modified: mod, gz: buf.Bytes(), size: int64(len(b))}, nil
}

// lastModified is the Last-Modified of rr at time now, or zero if it must
// not be sent: Last-Modified has one-second resolution, so a value from the
// current second could be followed by another change within that second
// that a client revalidating with If-Modified-Since would miss.
func (rr *rendered) lastModified(now time.Time) time.Time {
	mod := rr.modified.Truncate(time.Second)
	if mod.IsZero() || !mod.Before(now.Truncate(time.Second)) {
		return time.Time{}
	}
	return mod
}

func serveRendered(w http.ResponseWriter, r *http.Request, rr *rendered) {
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("ETag", rr.etag)
	h.Add("Vary", "Accept-Encoding")
	lm := rr.lastModified(time.Now())
	if !lm.IsZero() {
		h.Set("Last-Modified", lm.UTC().Format(http.TimeFormat))
	}
	if notModified(r, rr.etag, lm) {
		h.Del("Content-Type")
		w.WriteHeader(http.StatusNotModified)
		return
	}
	if acceptsGzip(r) {
		h.Set("Content-Encoding", "gzip")
		h.Set("Content-Length", strconv.Itoa(len(rr.gz)))
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = w.Write(rr.gz)
		}
		return
	}
	h.Set("Content-Length", strconv.FormatInt(rr.size, 10))
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	zr, err := gzip.NewReader(bytes.NewReader(rr.gz))
	if err != nil {
		return
	}
	_, _ = io.Copy(w, zr)
}

func notModified(r *http.Request, etag string, lm time.Time) bool {
	if inm := r.Header.Get("If-None-Match"); inm != "" {
		want := strings.TrimPrefix(etag, "W/")
		for _, t := range strings.Split(inm, ",") {
			t = strings.TrimSpace(t)
			if t == "*" || strings.TrimPrefix(t, "W/") == want {
				return true
			}
		}
		return false
	}
	if ims := r.Header.Get("If-Modified-Since"); ims != "" && !lm.IsZero() {
		if t, err := http.ParseTime(ims); err == nil && !lm.After(t) {
			return true
		}
	}
	return false
}

func acceptsGzip(r *http.Request) bool {
	for _, part := range strings.Split(r.Header.Get("Accept-Encoding"), ",") {
		enc, params, _ := strings.Cut(strings.TrimSpace(part), ";")
		enc = strings.ToLower(strings.TrimSpace(enc))
		if enc != "gzip" && enc != "x-gzip" {
			continue
		}
		if k, v, ok := strings.Cut(strings.TrimSpace(params), "="); ok && strings.TrimSpace(k) == "q" {
			if q, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err == nil && q == 0 {
				return false
			}
		}
		return true
	}
	return false
}

// hostedVersions renders the stored artifacts of name (stable or dev) as
// Composer version objects, except those skip selects. norms holds their
// normalized (and raw) versions.
func (m *Module) hostedVersions(r *http.Request, p *store.Project, name string, dev bool, arts []*store.Artifact, skip func(*store.Artifact, *meta) bool) ([]map[string]any, map[string]bool, time.Time) {
	versions := []map[string]any{}
	norms := map[string]bool{}
	var lastMod time.Time
	for _, a := range arts {
		var md meta
		if err := json.Unmarshal(a.Metadata, &md); err != nil {
			continue
		}
		if md.Dev != dev || (skip != nil && skip(a, &md)) {
			continue
		}
		// Proxied versions cached before R8-1 may contain unsafe characters.
		if md.Proxied && (!SafeProxyVersion(a.Version) || !SafeProxyVersion(md.VersionNormalized)) {
			continue
		}
		v := map[string]any{}
		for k, val := range md.Composer {
			v[k] = val
		}
		v["name"] = name
		v["version"] = a.Version
		v["version_normalized"] = md.VersionNormalized
		if _, ok := v["time"].(string); !ok || !md.Proxied {
			v["time"] = a.CreatedAt.UTC().Format(time.RFC3339)
		}
		ref := md.SHA1
		if md.Reference != "" {
			ref = md.Reference
		}
		v["dist"] = map[string]any{"type": "zip", "url": m.distURL(r, p, name, a.Version), "shasum": md.SHA1, "reference": ref}
		versions = append(versions, v)
		norms[md.VersionNormalized] = true
		norms[a.Version] = true
		if a.UpdatedAt.After(lastMod) {
			lastMod = a.UpdatedAt
		}
	}
	sort.SliceStable(versions, func(i, j int) bool {
		ti, _ := versions[i]["time"].(string)
		tj, _ := versions[j]["time"].(string)
		return ti > tj
	})
	return versions, norms, lastMod
}
