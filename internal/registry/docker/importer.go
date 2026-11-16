package docker

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"

	"anchorage/internal/auth"
	"anchorage/internal/store"
)

// Server-side writes for image imports (internal/imports). They go through
// the same code as registry pushes: blobs through an upload session (quota
// reservation, digest verification, commit, repository link), manifests
// through storeManifest (tags, children, platform metadata, OnPush), so an
// imported image is indistinguishable from a pushed one. The principal
// written as pusher and in the audit log is auth.FromContext(ctx).

// ErrImagesRefused: the project is a package repository and holds no
// images.
var ErrImagesRefused = errImagesRefused

// ImportError is a registry error of an import write (invalid manifest,
// digest mismatch, unknown referenced blob).
type ImportError struct {
	Status int
	Code   string
	Msg    string
}

func (e *ImportError) Error() string { return e.Code + ": " + e.Msg }

// importErr converts an internal registry error for import callers.
func importErr(err error) error {
	var re *regError
	if errors.As(err, &re) {
		return &ImportError{Status: re.status, Code: re.code, Msg: re.msg}
	}
	return err
}

// ValidRepository reports whether repo (without the project prefix) is a
// valid repository name inside project.
func ValidRepository(project, repo string) bool { return repo != "" && validName(project+"/"+repo) }

// ValidTag reports whether tag is a valid registry tag.
func ValidTag(tag string) bool { return tagRe.MatchString(tag) }

// ValidDigest reports whether s is a sha256 digest (the only algorithm
// stored).
func ValidDigest(s string) bool { return sha256Re.MatchString(s) }

func importCtx(p *store.Project, repo string) *repoCtx {
	return &repoCtx{project: p, full: p.Name + "/" + repo, repo: repo}
}

// LinkExistingBlob makes blob dg available in repository repo of project p
// without transferring it when the project already holds it: linked in repo
// (true at once) or in another repository of the same project (linked after
// the quota and kind checks). Blobs of other projects are never linked this
// way (an upstream manifest could name the digest of a private layer): the
// caller downloads and verifies them, storage deduplicates the bytes.
func (m *Module) LinkExistingBlob(ctx context.Context, p *store.Project, repo, dg string) (bool, error) {
	if !ValidDigest(dg) {
		return false, fmt.Errorf("invalid digest %q", dg)
	}
	if _, err := m.d.Store.DockerBlobLink(ctx, p.ID, repo, dg); err == nil {
		return true, nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return false, err
	}
	size, found, err := m.d.Store.DockerProjectBlobSize(ctx, p.ID, dg)
	if err != nil || !found {
		return false, err
	}
	if info, err := m.d.Blobs.Stat(ctx, BlobKey(dg)); err != nil || info.Size != size {
		return false, nil
	}
	rc := importCtx(p, repo)
	unlock := m.lockProject(p)
	defer unlock()
	if err := m.recheckImages(ctx, rc); err != nil {
		return false, err
	}
	if err := m.checkBlobQuota(ctx, p, dg, size, ""); err != nil {
		return false, err
	}
	if err := m.d.Store.LinkDockerBlob(ctx, p.ID, repo, dg, size); err != nil {
		return false, err
	}
	return true, nil
}

// ImportBlob streams size bytes of blob dg from body into repository repo
// of project p: an upload session reserves the bytes in the quota as they
// arrive, the content is verified against dg, committed (an identical
// stored blob is reused) and linked to the repository. No database
// transaction is open while body is read.
func (m *Module) ImportBlob(ctx context.Context, p *store.Project, repo, dg string, size int64, body io.Reader) error {
	if !ValidDigest(dg) {
		return fmt.Errorf("invalid digest %q", dg)
	}
	if size < 0 {
		return fmt.Errorf("blob %s: unknown size", dg)
	}
	if !store.ImagesAllowed(p) {
		return errImagesRefused
	}
	u := &store.DockerUpload{UUID: newUUID(), ProjectID: p.ID, Repository: repo, CreatedBy: auth.FromContext(ctx).Name}
	if msg, _, err := m.createUpload(ctx, u); err != nil {
		return err
	} else if msg != "" {
		return &ImportError{Status: http.StatusTooManyRequests, Code: codeTooManyRequests, Msg: msg}
	}
	defer m.lockUpload(u.UUID)()
	if err := m.appendChunk(ctx, p, u, body, size, 0); err != nil {
		m.abortUpload(ctx, u)
		return err
	}
	if u.Size != size {
		m.abortUpload(ctx, u)
		return &ImportError{Status: http.StatusBadRequest, Code: codeSizeInvalid,
			Msg: fmt.Sprintf("blob %s: received %d bytes, expected %d", dg, u.Size, size)}
	}
	return importErr(m.completeUpload(ctx, importCtx(p, repo), u, dg))
}

// HasManifest reports whether manifest dg is stored in repository repo of
// project p.
func (m *Module) HasManifest(ctx context.Context, p *store.Project, repo, dg string) (bool, error) {
	_, err := m.d.Store.FindArtifact(ctx, p.ID, store.FormatDocker, repo, dg)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

// ImportManifest stores a manifest body (media type mediaType) in
// repository repo of project p under ref (a tag or its digest), exactly as
// a registry manifest PUT does. Referenced blobs and child manifests must
// be imported first.
func (m *Module) ImportManifest(ctx context.Context, p *store.Project, repo, ref, mediaType string, body []byte) (*store.Artifact, error) {
	if !store.ImagesAllowed(p) {
		return nil, errImagesRefused
	}
	res, err := m.storeManifest(ctx, importCtx(p, repo), body, mediaType, ref)
	if err != nil {
		return nil, importErr(err)
	}
	return res.artifact, nil
}

// DigestOf returns the sha256 digest of a manifest body.
func DigestOf(body []byte) string { return sha256Digest(body) }
