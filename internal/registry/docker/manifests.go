package docker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"

	"anchorage/internal/auth"
	"anchorage/internal/stats"
	"anchorage/internal/store"
)

// Supported manifest media types.
const (
	MediaTypeDockerManifest     = "application/vnd.docker.distribution.manifest.v2+json"
	MediaTypeDockerManifestList = "application/vnd.docker.distribution.manifest.list.v2+json"
	MediaTypeOCIManifest        = "application/vnd.oci.image.manifest.v1+json"
	MediaTypeOCIIndex           = "application/vnd.oci.image.index.v1+json"

	mediaTypeDockerConfig = "application/vnd.docker.container.image.v1+json"
	mediaTypeOCIConfig    = "application/vnd.oci.image.config.v1+json"
)

const (
	maxManifestSize = 4 << 20
	maxConfigRead   = 1 << 20
)

func isIndexType(mt string) bool { return mt == MediaTypeDockerManifestList || mt == MediaTypeOCIIndex }

func isManifestType(mt string) bool {
	switch mt {
	case MediaTypeDockerManifest, MediaTypeDockerManifestList, MediaTypeOCIManifest, MediaTypeOCIIndex:
		return true
	}
	return false
}

type platform struct {
	Architecture string `json:"architecture"`
	OS           string `json:"os"`
	Variant      string `json:"variant,omitempty"`
	OSVersion    string `json:"os.version,omitempty"`
}

// imageConfig is the part of an image config blob kept in Metadata.
type imageConfig struct {
	platform
	Created string `json:"created,omitempty"`
}

type descriptor struct {
	MediaType    string            `json:"mediaType,omitempty"`
	Digest       string            `json:"digest"`
	Size         int64             `json:"size"`
	URLs         []string          `json:"urls,omitempty"`
	Platform     *platform         `json:"platform,omitempty"`
	ArtifactType string            `json:"artifactType,omitempty"`
	Annotations  map[string]string `json:"annotations,omitempty"`
}

type manifest struct {
	SchemaVersion int               `json:"schemaVersion"`
	MediaType     string            `json:"mediaType,omitempty"`
	ArtifactType  string            `json:"artifactType,omitempty"`
	Config        *descriptor       `json:"config,omitempty"`
	Layers        []descriptor      `json:"layers,omitempty"`
	Manifests     []descriptor      `json:"manifests,omitempty"`
	Subject       *descriptor       `json:"subject,omitempty"`
	Annotations   map[string]string `json:"annotations,omitempty"`
}

// references returns every digest a manifest refers to (config, layers,
// child manifests, subject).
func (mf *manifest) references() []string {
	var out []string
	if mf.Config != nil {
		out = append(out, mf.Config.Digest)
	}
	for _, l := range mf.Layers {
		out = append(out, l.Digest)
	}
	for _, c := range mf.Manifests {
		out = append(out, c.Digest)
	}
	return out
}

// Metadata stored in store.Artifact.Metadata for docker manifests.
type Metadata struct {
	Repository      string            `json:"repository"` // "<project>/<repo>"
	Tags            []string          `json:"tags"`
	ManifestSize    int64             `json:"manifest_size"`
	Config          string            `json:"config,omitempty"`
	ConfigMediaType string            `json:"config_media_type,omitempty"`
	Layers          []descriptor      `json:"layers,omitempty"`
	Manifests       []descriptor      `json:"manifests,omitempty"`
	Architecture    string            `json:"architecture,omitempty"`
	OS              string            `json:"os,omitempty"`
	Variant         string            `json:"variant,omitempty"`
	Created         string            `json:"created,omitempty"` // image config "created" (RFC 3339), if any
	Subject         string            `json:"subject,omitempty"`
	ArtifactType    string            `json:"artifact_type,omitempty"`
	Annotations     map[string]string `json:"annotations,omitempty"`
}

func sha256Digest(b []byte) string {
	s := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(s[:])
}

// lookupManifest resolves a tag or digest reference within the repository.
// It writes the error response and returns nil on failure.
func (m *Module) lookupManifest(w http.ResponseWriter, r *http.Request, rc *repoCtx, ref string) *store.Artifact {
	ctx := r.Context()
	var a *store.Artifact
	var err error
	switch {
	case strings.Contains(ref, ":"):
		if !isDigest(ref) {
			writeErr(w, http.StatusBadRequest, codeDigestInvalid, "invalid digest", map[string]string{"digest": ref})
			return nil
		}
		a, err = m.d.Store.FindArtifact(ctx, rc.project.ID, store.FormatDocker, rc.repo, ref)
	case tagRe.MatchString(ref):
		a, err = m.d.Store.ResolveDockerTag(ctx, rc.project.ID, rc.repo, ref)
	default:
		writeErr(w, http.StatusBadRequest, codeTagInvalid, "invalid tag", map[string]string{"tag": ref})
		return nil
	}
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, codeManifestUnknown, "manifest unknown", map[string]string{"name": rc.full, "reference": ref})
		return nil
	}
	if err != nil {
		m.internal(w, r, err)
		return nil
	}
	return a
}

func (m *Module) getManifest(w http.ResponseWriter, r *http.Request, rc *repoCtx, ref string) {
	ctx := r.Context()
	if !m.pullThrough(w, r, rc, ref) {
		return
	}
	a := m.lookupManifest(w, r, rc, ref)
	if a == nil {
		return
	}
	// A HEAD only confirms the manifest exists and reports its media type,
	// digest and size — all recorded at push time. Answer from metadata so
	// the existence probe (docker/CI send it before every pull) does not
	// fetch the manifest blob and therefore does not fail when the blob store
	// is briefly unreachable. GET still reads and returns the body below.
	if r.Method == http.MethodHead && a.MediaType != "" {
		var meta struct {
			ManifestSize int64 `json:"manifest_size"`
		}
		if json.Unmarshal(a.Metadata, &meta) == nil && meta.ManifestSize > 0 {
			h := w.Header()
			h.Set("Content-Type", a.MediaType)
			h.Set("Docker-Content-Digest", a.Digest)
			h.Set("ETag", `"`+a.Digest+`"`)
			h.Set("Content-Length", strconv.FormatInt(meta.ManifestSize, 10))
			w.WriteHeader(http.StatusOK)
			return
		}
	}
	if r.Method == http.MethodGet && m.d.Policy != nil {
		if err := m.d.Policy.CheckPull(ctx, rc.project, a.ID); err != nil {
			writeErr(w, http.StatusPreconditionFailed, codeDenied, err.Error(), map[string]string{"digest": a.Digest})
			return
		}
	}
	rd, err := m.d.Blobs.Get(ctx, BlobKey(a.Digest))
	if err != nil {
		m.internal(w, r, err)
		return
	}
	defer rd.Close()
	body, err := io.ReadAll(io.LimitReader(rd, maxManifestSize+1))
	if err != nil {
		m.internal(w, r, err)
		return
	}
	h := w.Header()
	h.Set("Content-Type", a.MediaType)
	h.Set("Docker-Content-Digest", a.Digest)
	h.Set("ETag", `"`+a.Digest+`"`)
	h.Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(body)
		m.d.Stats.Add(rc.project.ID, stats.Downloads, 1)
		m.d.Stats.Add(rc.project.ID, stats.DownloadBytes, int64(len(body)))
	}
}

const msgImagesRefused = "project is a package repository; push images to a service project"

// imagesRefused answers 403 DENIED when rc's project is a package
// repository (store.ImagesAllowed), which holds no images.
func imagesRefused(w http.ResponseWriter, rc *repoCtx) bool {
	if store.ImagesAllowed(rc.project) {
		return false
	}
	writeErr(w, http.StatusForbidden, codeDenied, msgImagesRefused, nil)
	return true
}

// errImagesRefused: the project became a package repository while an
// image was being pushed into it (R8-2).
var errImagesRefused = errors.New("project is a package repository")

// recheckImages re-reads rc's project and fails with errImagesRefused if it
// no longer accepts images (kind changed to packages after the request
// started). The caller holds lockProject(rc.project), which the kind switch
// (api updateProject) holds too, so the check stays valid until the caller
// releases it.
func (m *Module) recheckImages(ctx context.Context, rc *repoCtx) error {
	fresh, err := m.d.Store.GetProject(ctx, rc.project.ID)
	if err != nil {
		return err
	}
	if !store.ImagesAllowed(fresh) {
		return errImagesRefused
	}
	return nil
}

// writeRecheckErr answers a recheckImages error.
func (m *Module) writeRecheckErr(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, errImagesRefused):
		writeErr(w, http.StatusForbidden, codeDenied, msgImagesRefused, nil)
	case errors.Is(err, store.ErrNotFound):
		writeErr(w, http.StatusNotFound, codeNameUnknown, "project not found", nil)
	default:
		m.internal(w, r, err)
	}
}

func (m *Module) putManifest(w http.ResponseWriter, r *http.Request, rc *repoCtx, ref string) {
	if imagesRefused(w, rc) {
		return
	}
	ctx := r.Context()
	body, err := io.ReadAll(io.LimitReader(r.Body, maxManifestSize+1))
	if err != nil {
		writeErr(w, http.StatusBadRequest, codeManifestInvalid, "failed to read manifest", nil)
		return
	}
	res, err := m.storeManifest(ctx, rc, body, r.Header.Get("Content-Type"), ref)
	if err != nil {
		m.writeOpErr(w, r, err)
		return
	}
	h := w.Header()
	h.Set("Location", "/v2/"+rc.full+"/manifests/"+res.digest)
	h.Set("Docker-Content-Digest", res.digest)
	if res.subject != "" {
		h.Set("OCI-Subject", res.subject)
	}
	h.Set("Content-Length", "0")
	w.WriteHeader(http.StatusCreated)
}

// regError is a registry error answered with its HTTP status and OCI
// error code (see writeOpErr).
type regError struct {
	status int
	code   string
	msg    string
	detail any
}

func (e *regError) Error() string { return strings.ToLower(e.code) + ": " + e.msg }

func newRegErr(status int, code, msg string, detail any) *regError {
	return &regError{status: status, code: code, msg: msg, detail: detail}
}

// writeOpErr answers an error of storeManifest / completeUpload: registry
// errors with their status, quota errors with 413, the kind re-check
// (writeRecheckErr) and anything else as an internal error.
func (m *Module) writeOpErr(w http.ResponseWriter, r *http.Request, err error) {
	var re *regError
	if errors.As(err, &re) {
		writeErr(w, re.status, re.code, re.msg, re.detail)
		return
	}
	if asQuotaErr(w, err) {
		return
	}
	m.writeRecheckErr(w, r, err)
}

// manifestResult is a manifest stored by storeManifest.
type manifestResult struct {
	artifact *store.Artifact
	digest   string
	subject  string // digest of the manifest's subject, if any
}

// storeManifest validates and stores a manifest body pushed to rc under ref
// (a tag or the manifest's digest): the body is written to blob storage,
// the artifact row and its tag are written, the metadata (tags, platform,
// layers, children, subject) is filled and OnPush runs. It is the single
// write path of manifests: registry pushes (putManifest) and server-side
// imports (ImportManifest) produce identical records.
func (m *Module) storeManifest(ctx context.Context, rc *repoCtx, body []byte, contentType, ref string) (*manifestResult, error) {
	if len(body) > maxManifestSize {
		return nil, newRegErr(http.StatusRequestEntityTooLarge, codeSizeInvalid, "manifest too large", map[string]int{"limit": maxManifestSize})
	}
	dg := sha256Digest(body)
	tag := ""
	switch {
	case strings.Contains(ref, ":"):
		if !isDigest(ref) {
			return nil, newRegErr(http.StatusBadRequest, codeDigestInvalid, "invalid digest", map[string]string{"digest": ref})
		}
		if ref != dg {
			return nil, newRegErr(http.StatusBadRequest, codeDigestInvalid, "manifest digest does not match reference",
				map[string]string{"expected": ref, "actual": dg})
		}
	case tagRe.MatchString(ref):
		tag = ref
	default:
		return nil, newRegErr(http.StatusBadRequest, codeTagInvalid, "invalid tag", map[string]string{"tag": ref})
	}

	var mf manifest
	if err := json.Unmarshal(body, &mf); err != nil {
		return nil, newRegErr(http.StatusBadRequest, codeManifestInvalid, "manifest is not valid JSON", err.Error())
	}
	mt, msg := detectMediaType(contentType, &mf)
	if msg != "" {
		return nil, newRegErr(http.StatusBadRequest, codeManifestInvalid, msg, nil)
	}

	meta := Metadata{Repository: rc.full, Tags: []string{}, ManifestSize: int64(len(body)),
		ArtifactType: mf.ArtifactType, Annotations: mf.Annotations}
	size := int64(len(body))
	if mf.Subject != nil {
		if !isDigest(mf.Subject.Digest) {
			return nil, newRegErr(http.StatusBadRequest, codeManifestInvalid, "invalid subject digest", nil)
		}
		meta.Subject = mf.Subject.Digest
	}
	var unknown []string
	var linked []descriptor // blobs whose repository link the manifest relies on
	if isIndexType(mt) {
		if mf.Config != nil || len(mf.Layers) > 0 {
			return nil, newRegErr(http.StatusBadRequest, codeManifestInvalid, "index must not contain config or layers", nil)
		}
		for _, c := range mf.Manifests {
			if !isDigest(c.Digest) {
				return nil, newRegErr(http.StatusBadRequest, codeManifestInvalid, "invalid child manifest digest", map[string]string{"digest": c.Digest})
			}
			if _, err := m.d.Store.FindArtifact(ctx, rc.project.ID, store.FormatDocker, rc.repo, c.Digest); errors.Is(err, store.ErrNotFound) {
				unknown = append(unknown, c.Digest)
			} else if err != nil {
				return nil, err
			}
		}
		meta.Manifests = mf.Manifests
	} else {
		if mf.Config == nil || !isDigest(mf.Config.Digest) {
			return nil, newRegErr(http.StatusBadRequest, codeManifestInvalid, "manifest config descriptor missing or invalid", nil)
		}
		if len(mf.Manifests) > 0 {
			return nil, newRegErr(http.StatusBadRequest, codeManifestInvalid, "image manifest must not contain manifests", nil)
		}
		blobs := append([]descriptor{*mf.Config}, mf.Layers...)
		for i, b := range blobs {
			if !isDigest(b.Digest) {
				return nil, newRegErr(http.StatusBadRequest, codeManifestInvalid, "invalid layer digest", map[string]string{"digest": b.Digest})
			}
			if len(b.URLs) > 0 { // foreign / non-distributable layer
				if i > 0 {
					size += b.Size
				}
				continue
			}
			lsize, err := m.d.Store.DockerBlobLink(ctx, rc.project.ID, rc.repo, b.Digest)
			if errors.Is(err, store.ErrNotFound) {
				unknown = append(unknown, b.Digest)
				continue
			} else if err != nil {
				return nil, err
			}
			linked = append(linked, descriptor{Digest: b.Digest, Size: lsize})
			if i > 0 {
				size += lsize
			}
		}
		meta.Config, meta.ConfigMediaType, meta.Layers = mf.Config.Digest, mf.Config.MediaType, mf.Layers
		if meta.ArtifactType == "" && mf.Config.MediaType != mediaTypeDockerConfig && mf.Config.MediaType != mediaTypeOCIConfig {
			meta.ArtifactType = mf.Config.MediaType
		}
	}
	if len(unknown) > 0 {
		return nil, newRegErr(http.StatusBadRequest, codeManifestBlobUnknown, "manifest references unknown blobs or manifests", map[string]any{"digests": unknown})
	}
	if !isIndexType(mt) {
		if p := m.readPlatform(ctx, mf.Config); p != nil {
			meta.Architecture, meta.OS, meta.Variant, meta.Created = p.Architecture, p.OS, p.Variant, p.Created
		}
	}

	_, ferr := m.d.Store.FindArtifact(ctx, rc.project.ID, store.FormatDocker, rc.repo, dg)
	isNew := errors.Is(ferr, store.ErrNotFound)
	if ferr != nil && !isNew {
		return nil, ferr
	}
	// Referenced blobs are linked to the repository and thus already counted;
	// a new manifest adds its own body. The project lock is held until the
	// artifact row exists so concurrent pushes cannot overshoot the quota,
	// and so that the kind cannot change to packages between the re-check
	// below and the artifact write (R8-2).
	unlock := m.lockProject(rc.project)
	if err := m.recheckImages(ctx, rc); err != nil {
		unlock()
		return nil, err
	}
	if q := rc.project.EffectiveQuota(); q > 0 && isNew {
		used, err := m.ledger().Usage(ctx, rc.project.ID, "")
		if err != nil {
			unlock()
			return nil, err
		}
		if mb := int64(len(body)); used+mb > q {
			unlock()
			return nil, &quotaError{Quota: q, Used: used, Requested: mb}
		}
	}

	key := BlobKey(dg)
	if info, err := m.d.Blobs.Stat(ctx, key); err != nil || info.Size != int64(len(body)) {
		if err := m.d.Blobs.Put(ctx, key, bytes.NewReader(body), int64(len(body))); err != nil {
			unlock()
			return nil, err
		}
	}
	metaJSON, _ := json.Marshal(meta)
	a := &store.Artifact{ProjectID: rc.project.ID, Format: store.FormatDocker, Name: rc.repo, Version: dg, Digest: dg,
		Size: size, MediaType: mt, Metadata: metaJSON, PushedBy: auth.FromContext(ctx).Name}
	err := m.d.Store.UpsertArtifact(ctx, a)
	unlock()
	if err != nil {
		return nil, err
	}
	// GC drops old links that no manifest references; one checked above may
	// have been dropped before the artifact row existed. Restore them (the
	// manifest now references them, so GC keeps them from here on).
	for _, b := range linked {
		if err := m.d.Store.LinkDockerBlob(ctx, rc.project.ID, rc.repo, b.Digest, b.Size); err != nil {
			return nil, err
		}
	}
	if tag != "" {
		prev, err := m.d.Store.SetDockerTag(ctx, rc.project.ID, rc.repo, tag, a.ID)
		if err != nil {
			return nil, err
		}
		if prev != 0 && prev != a.ID {
			m.refreshTags(ctx, prev)
		}
	}
	m.refreshTags(ctx, a.ID)
	if fresh, err := m.d.Store.GetArtifact(ctx, a.ID); err == nil {
		a = fresh
	}
	m.d.OnPush(ctx, rc.project, a)
	// Statistics: an image counts as pushed when its manifest is pushed by
	// tag (platform manifests of a multi-arch image are pushed by digest
	// before the tagged index).
	m.d.Stats.Add(rc.project.ID, stats.UploadBytes, int64(len(body)))
	if tag != "" {
		m.d.Stats.Add(rc.project.ID, stats.ImagesPushed, 1)
		m.d.Stats.Add(rc.project.ID, stats.Uploads, 1)
	}
	res := &manifestResult{artifact: a, digest: dg}
	if mf.Subject != nil {
		res.subject = mf.Subject.Digest
	}
	return res, nil
}

// detectMediaType determines the manifest media type from the request
// Content-Type and the manifest's own mediaType field.
func detectMediaType(contentType string, mf *manifest) (string, string) {
	ct, _, _ := mime.ParseMediaType(contentType)
	if strings.HasPrefix(ct, "application/vnd.docker.distribution.manifest.v1") {
		return "", "docker schema1 manifests are not supported"
	}
	if mf.SchemaVersion != 2 {
		return "", "unsupported schemaVersion (only 2 is supported)"
	}
	mt := ""
	switch {
	case isManifestType(ct):
		mt = ct
		if mf.MediaType != "" && mf.MediaType != ct {
			return "", "manifest mediaType does not match Content-Type"
		}
	case mf.MediaType != "":
		if !isManifestType(mf.MediaType) {
			return "", "unsupported manifest media type " + mf.MediaType
		}
		mt = mf.MediaType
	case mf.Manifests != nil:
		mt = MediaTypeOCIIndex
	case mf.Config != nil:
		mt = MediaTypeOCIManifest
	default:
		return "", "cannot determine manifest media type"
	}
	return mt, ""
}

// readPlatform reads architecture/os/variant and the creation time from an
// image config blob.
func (m *Module) readPlatform(ctx context.Context, cfg *descriptor) *imageConfig {
	if cfg == nil || (cfg.MediaType != mediaTypeDockerConfig && cfg.MediaType != mediaTypeOCIConfig) || cfg.Size > maxConfigRead {
		return nil
	}
	rd, err := m.d.Blobs.Get(ctx, BlobKey(cfg.Digest))
	if err != nil {
		return nil
	}
	defer rd.Close()
	var p imageConfig
	if err := json.NewDecoder(io.LimitReader(rd, maxConfigRead)).Decode(&p); err != nil || (p.Architecture == "" && p.OS == "") {
		return nil
	}
	if len(p.Created) > 64 {
		p.Created = ""
	}
	return &p
}

// refreshTags rewrites the "tags" field of an artifact's metadata.
func (m *Module) refreshTags(ctx context.Context, artifactID int64) {
	tags, err := m.d.Store.ListDockerTags(ctx, artifactID)
	if err != nil {
		return
	}
	a, err := m.d.Store.GetArtifact(ctx, artifactID)
	if err != nil {
		return
	}
	meta := map[string]json.RawMessage{}
	_ = json.Unmarshal(a.Metadata, &meta)
	meta["tags"], _ = json.Marshal(tags)
	b, err := json.Marshal(meta)
	if err != nil {
		return
	}
	_ = m.d.Store.UpdateArtifactMetadata(ctx, artifactID, b)
}

func (m *Module) deleteManifest(w http.ResponseWriter, r *http.Request, rc *repoCtx, ref string) {
	ctx := r.Context()
	pr := auth.FromContext(ctx)
	if !strings.Contains(ref, ":") {
		if !tagRe.MatchString(ref) {
			writeErr(w, http.StatusBadRequest, codeTagInvalid, "invalid tag", map[string]string{"tag": ref})
			return
		}
		id, err := m.d.Store.DeleteDockerTag(ctx, rc.project.ID, rc.repo, ref)
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, codeManifestUnknown, "manifest unknown", map[string]string{"name": rc.full, "reference": ref})
			return
		}
		if err != nil {
			m.internal(w, r, err)
			return
		}
		m.refreshTags(ctx, id)
		m.d.Store.Audit(ctx, store.AuditEntry{Username: pr.Name, ProjectID: &rc.project.ID, Action: "delete",
			Resource: "docker:" + rc.full + ":" + ref})
		w.Header().Set("Content-Length", "0")
		w.WriteHeader(http.StatusAccepted)
		return
	}
	a := m.lookupManifest(w, r, rc, ref)
	if a == nil {
		return
	}
	if err := m.d.Store.DeleteArtifact(ctx, a.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
		m.internal(w, r, err)
		return
	}
	m.d.Store.Audit(ctx, store.AuditEntry{Username: pr.Name, ProjectID: &rc.project.ID, Action: "delete",
		Resource: "docker:" + rc.full + "@" + a.Digest})
	w.Header().Set("Content-Length", "0")
	w.WriteHeader(http.StatusAccepted)
}

// referrers implements GET /v2/<name>/referrers/<digest> (OCI 1.1).
func (m *Module) referrers(w http.ResponseWriter, r *http.Request, rc *repoCtx, dg string) {
	if !isDigest(dg) {
		writeErr(w, http.StatusBadRequest, codeDigestInvalid, "invalid digest", map[string]string{"digest": dg})
		return
	}
	ctx := r.Context()
	filter := r.URL.Query().Get("artifactType")
	as, err := m.d.Store.ListArtifacts(ctx, store.ArtifactFilter{ProjectID: rc.project.ID, Format: store.FormatDocker, Name: rc.repo})
	if err != nil {
		m.internal(w, r, err)
		return
	}
	out := []descriptor{}
	for _, a := range as {
		var meta Metadata
		if json.Unmarshal(a.Metadata, &meta) != nil || meta.Subject != dg {
			continue
		}
		if filter != "" && meta.ArtifactType != filter {
			continue
		}
		out = append(out, descriptor{MediaType: a.MediaType, Digest: a.Digest, Size: meta.ManifestSize,
			ArtifactType: meta.ArtifactType, Annotations: meta.Annotations})
	}
	if filter != "" {
		w.Header().Set("OCI-Filters-Applied", "artifactType")
	}
	w.Header().Set("Content-Type", MediaTypeOCIIndex)
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{"schemaVersion": 2, "mediaType": MediaTypeOCIIndex, "manifests": out})
}
