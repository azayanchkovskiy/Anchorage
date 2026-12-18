package docker

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"anchorage/internal/auth"
	"anchorage/internal/stats"
	"anchorage/internal/storage"
	"anchorage/internal/store"
)

// ---------- blobs ----------

func (m *Module) getBlob(w http.ResponseWriter, r *http.Request, rc *repoCtx, dg string) {
	if !isDigest(dg) {
		writeErr(w, http.StatusBadRequest, codeDigestInvalid, "invalid digest", map[string]string{"digest": dg})
		return
	}
	ctx := r.Context()
	size, err := m.d.Store.DockerBlobLink(ctx, rc.project.ID, rc.repo, dg)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, codeBlobUnknown, "blob unknown to registry", map[string]string{"digest": dg})
			return
		}
		m.internal(w, r, err)
		return
	}
	// A HEAD only confirms the blob exists and reports its size. Answer from
	// the size recorded in the blob link so the existence probe (sent before
	// every layer push/pull) does not depend on the blob store being
	// reachable — a transient object-storage outage otherwise surfaces as a
	// 500 on an otherwise cheap check. GET still streams from storage below.
	if r.Method == http.MethodHead && size > 0 {
		h := w.Header()
		h.Set("Docker-Content-Digest", dg)
		h.Set("ETag", `"`+dg+`"`)
		h.Set("Content-Type", "application/octet-stream")
		h.Set("Accept-Ranges", "bytes")
		h.Set("Content-Length", strconv.FormatInt(size, 10))
		w.WriteHeader(http.StatusOK)
		return
	}
	if r.Method == http.MethodGet {
		reason, err := m.layerBlocked(ctx, rc, dg)
		if err != nil {
			m.internal(w, r, err)
			return
		}
		if reason != "" {
			writeErr(w, http.StatusPreconditionFailed, codeDenied, reason, map[string]string{"digest": dg})
			return
		}
	}
	var rd io.ReadCloser
	var info storage.Info
	s := storage.DirectS3(m.d.Blobs)
	if !storage.FullDownload(r) {
		s = nil
	}
	if l := m.downloads; l != nil && s != nil && size >= 1<<20 {
		err := l.take(ctx)
		l.report(ctx, m.d.Log, errors.Is(err, errLayerBusy))
		if err != nil {
			if errors.Is(err, errLayerBusy) {
				w.Header().Set("Retry-After", "1")
				writeErr(w, http.StatusTooManyRequests, codeTooManyRequests, "too many layer downloads", nil)
			}
			return
		}
		s = storage.DirectS3(m.d.Blobs)
		if s == nil {
			l.release()
		} else {
			defer l.release()
		}
	}
	if s != nil {
		rd, info, err = s.OpenStream(ctx, BlobKey(dg))
		if info.Size < 0 {
			info.Size = size
		}
	} else {
		info, err = m.d.Blobs.Stat(ctx, BlobKey(dg))
	}
	if errors.Is(err, storage.ErrNotFound) {
		writeErr(w, http.StatusNotFound, codeBlobUnknown, "blob unknown to registry", map[string]string{"digest": dg})
		return
	}
	if err != nil {
		m.internal(w, r, err)
		return
	}
	h := w.Header()
	h.Set("Docker-Content-Digest", dg)
	h.Set("ETag", `"`+dg+`"`)
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Accept-Ranges", "bytes")
	if r.Method == http.MethodHead {
		h.Set("Content-Length", strconv.FormatInt(info.Size, 10))
		w.WriteHeader(http.StatusOK)
		return
	}
	if rd == nil {
		rd, err = m.d.Blobs.Get(ctx, BlobKey(dg))
		if err != nil {
			m.internal(w, r, err)
			return
		}
	} else if !info.ModTime.IsZero() {
		h.Set("Last-Modified", info.ModTime.UTC().Format(http.TimeFormat))
	}
	defer rd.Close()
	cw := &countingWriter{ResponseWriter: w}
	defer func() {
		if cw.status == http.StatusOK {
			m.d.Stats.Add(rc.project.ID, stats.BlobDownloads, 1)
		}
		if cw.status == http.StatusOK || cw.status == http.StatusPartialContent {
			m.d.Stats.Add(rc.project.ID, stats.DownloadBytes, cw.n)
		}
	}()
	if rs, ok := rd.(io.ReadSeeker); ok {
		http.ServeContent(cw, r, "", info.ModTime, rs)
		return
	}
	h.Set("Content-Length", strconv.FormatInt(info.Size, 10))
	cw.WriteHeader(http.StatusOK)
	_, _ = io.Copy(cw, rd)
}

// countingWriter records the response status and counts the body bytes
// written (download statistics).
type countingWriter struct {
	http.ResponseWriter
	status int
	n      int64
}

func (c *countingWriter) WriteHeader(code int) {
	if c.status == 0 && code >= 200 {
		c.status = code
	}
	c.ResponseWriter.WriteHeader(code)
}

func (c *countingWriter) Write(b []byte) (int, error) {
	if c.status == 0 {
		c.status = http.StatusOK
	}
	n, err := c.ResponseWriter.Write(b)
	c.n += int64(n)
	return n, err
}

func (c *countingWriter) Unwrap() http.ResponseWriter { return c.ResponseWriter }

// layerBlocked enforces the project's vulnerability policy on direct layer
// downloads: when the project prevents vulnerable pulls and dg is a layer of
// at least one manifest in the repository, it may be fetched only if at
// least one of those manifests passes Policy.CheckPull. Config blobs and
// blobs not referenced as a layer are not restricted. It returns the reason
// of the denial, or "" if the download is allowed.
func (m *Module) layerBlocked(ctx context.Context, rc *repoCtx, dg string) (string, error) {
	if m.d.Policy == nil || !rc.project.PreventVulnerable {
		return "", nil
	}
	ids, err := m.d.Store.DockerManifestsWithLayer(ctx, rc.project.ID, rc.repo, dg)
	if err != nil {
		return "", err
	}
	reason := ""
	for _, id := range ids {
		perr := m.d.Policy.CheckPull(ctx, rc.project, id)
		if perr == nil {
			return "", nil
		}
		reason = perr.Error()
	}
	return reason, nil
}

func (m *Module) deleteBlob(w http.ResponseWriter, r *http.Request, rc *repoCtx, dg string) {
	if !isDigest(dg) {
		writeErr(w, http.StatusBadRequest, codeDigestInvalid, "invalid digest", map[string]string{"digest": dg})
		return
	}
	// Only the repository link is removed; storage is reclaimed by GC.
	if err := m.d.Store.UnlinkDockerBlob(r.Context(), rc.project.ID, rc.repo, dg); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, codeBlobUnknown, "blob unknown to registry", map[string]string{"digest": dg})
			return
		}
		m.internal(w, r, err)
		return
	}
	w.Header().Set("Content-Length", "0")
	w.WriteHeader(http.StatusAccepted)
}

// ---------- uploads ----------

func newUUID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

func validUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, c := range s {
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
				return false
			}
		}
	}
	return true
}

type uploadLock struct {
	mu   sync.Mutex
	refs int
}

// lockUpload locks the upload session uuid and returns the unlock function.
// Only requests for the same session wait for each other.
func (m *Module) lockUpload(uuid string) func() {
	m.uploadMu.Lock()
	if m.uploadLocks == nil {
		m.uploadLocks = map[string]*uploadLock{}
	}
	l := m.uploadLocks[uuid]
	if l == nil {
		l = &uploadLock{}
		m.uploadLocks[uuid] = l
	}
	l.refs++
	m.uploadMu.Unlock()
	l.mu.Lock()
	return func() {
		l.mu.Unlock()
		m.uploadMu.Lock()
		if l.refs--; l.refs == 0 {
			delete(m.uploadLocks, uuid)
		}
		m.uploadMu.Unlock()
	}
}

func uploadLocation(rc *repoCtx, uuid string) string {
	return "/v2/" + rc.full + "/blobs/uploads/" + uuid
}

func rangeHeader(size int64) string {
	if size <= 0 {
		return "0-0"
	}
	return "0-" + strconv.FormatInt(size-1, 10)
}

func writeUploadAccepted(w http.ResponseWriter, rc *repoCtx, u *store.DockerUpload, status int) {
	h := w.Header()
	h.Set("Location", uploadLocation(rc, u.UUID))
	h.Set("Range", rangeHeader(u.Size))
	h.Set("Docker-Upload-UUID", u.UUID)
	h.Set("Content-Length", "0")
	w.WriteHeader(status)
}

func writeBlobCreated(w http.ResponseWriter, rc *repoCtx, dg string) {
	h := w.Header()
	h.Set("Location", "/v2/"+rc.full+"/blobs/"+dg)
	h.Set("Docker-Content-Digest", dg)
	h.Set("Content-Length", "0")
	w.WriteHeader(http.StatusCreated)
}

func (m *Module) startUpload(w http.ResponseWriter, r *http.Request, rc *repoCtx, _ string) {
	if imagesRefused(w, rc) {
		return
	}
	ctx := r.Context()
	q := r.URL.Query()
	if mount := q.Get("mount"); mount != "" {
		ok, err := m.tryMount(ctx, rc, mount, q.Get("from"))
		if err != nil {
			if !asQuotaErr(w, err) {
				m.writeRecheckErr(w, r, err)
			}
			return
		}
		if ok {
			writeBlobCreated(w, rc, mount)
			return
		}
		// Fall through: start a regular upload (spec-compliant fallback).
	}
	dg := q.Get("digest")
	if dg != "" && !sha256Re.MatchString(dg) {
		writeErr(w, http.StatusBadRequest, codeDigestInvalid, "invalid or unsupported digest (only sha256 is supported)", map[string]string{"digest": dg})
		return
	}
	u := &store.DockerUpload{UUID: newUUID(), ProjectID: rc.project.ID, Repository: rc.repo, CreatedBy: auth.FromContext(ctx).Name}
	if msg, limit, err := m.createUpload(ctx, u); err != nil {
		m.internal(w, r, err)
		return
	} else if msg != "" {
		writeErr(w, http.StatusTooManyRequests, codeTooManyRequests, msg, map[string]int{"limit": limit})
		return
	}
	if dg == "" {
		writeUploadAccepted(w, rc, u, http.StatusAccepted)
		return
	}
	// Monolithic upload: POST ?digest= with the whole blob as body. If the
	// project already holds this digest, re-uploading it is free (the bytes
	// are deduplicated at commit), so allow its size beyond the quota.
	var free int64
	if rc.project.EffectiveQuota() > 0 {
		size, found, err := m.d.Store.DockerProjectBlobSize(ctx, rc.project.ID, dg)
		if err != nil {
			m.internal(w, r, err)
			return
		}
		if found {
			free = size
		}
	}
	defer m.lockUpload(u.UUID)()
	if err := m.appendChunk(ctx, rc.project, u, r.Body, r.ContentLength, free); err != nil {
		m.abortUpload(ctx, u)
		if !asQuotaErr(w, err) {
			m.internal(w, r, err)
		}
		return
	}
	m.complete(w, r, rc, u, dg)
}

// createUpload stores a new upload session unless its principal already has
// MaxPrincipalUploads or the project MaxProjectUploads sessions active
// within UploadSessionWindow. Otherwise it returns the reason and the limit.
func (m *Module) createUpload(ctx context.Context, u *store.DockerUpload) (msg string, limit int, err error) {
	m.sessMu.Lock()
	defer m.sessMu.Unlock()
	perPrincipal, perProject := MaxPrincipalUploads, MaxProjectUploads
	if m.d.Limits != nil {
		perPrincipal, perProject = m.d.Limits.SessionCaps(u.ProjectID, perPrincipal, perProject)
	}
	if perPrincipal > 0 || perProject > 0 {
		total, own, err := m.d.Store.CountDockerUploads(ctx, u.ProjectID, u.CreatedBy, time.Now().Add(-UploadSessionWindow))
		if err != nil {
			return "", 0, err
		}
		if perPrincipal > 0 && own >= perPrincipal {
			return "too many concurrent uploads by this user in this project (upload_sessions_per_principal)", perPrincipal, nil
		}
		if perProject > 0 && total >= perProject {
			return "too many concurrent uploads in this project (upload_sessions_per_project)", perProject, nil
		}
	}
	return "", 0, m.d.Store.CreateDockerUpload(ctx, u)
}

// tryMount links an existing blob from repository `from` into rc if the
// caller may pull from the source repository and the source project's
// vulnerability policy allows downloading it there (see layerBlocked).
// It returns false (fall back
// to a regular upload) when the blob cannot be mounted, and a *quotaError
// when mounting would exceed the target project's quota.
func (m *Module) tryMount(ctx context.Context, rc *repoCtx, dg, from string) (bool, error) {
	if !isDigest(dg) || from == "" || !validName(from) {
		return false, nil
	}
	projName, repo, ok := strings.Cut(from, "/")
	if !ok {
		return false, nil
	}
	src, err := m.d.Store.GetProjectByName(ctx, projName)
	if err != nil || !m.d.Auth.Can(ctx, auth.FromContext(ctx), src, auth.ActionPull) {
		return false, nil
	}
	size, err := m.d.Store.DockerBlobLink(ctx, src.ID, repo, dg)
	if err != nil {
		return false, nil
	}
	if reason, err := m.layerBlocked(ctx, &repoCtx{project: src, full: from, repo: repo}, dg); err != nil {
		return false, err
	} else if reason != "" {
		return false, nil
	}
	if _, err := m.d.Blobs.Stat(ctx, BlobKey(dg)); err != nil {
		return false, nil
	}
	unlock := m.lockProject(rc.project)
	defer unlock()
	if err := m.recheckImages(ctx, rc); err != nil {
		return false, err
	}
	if err := m.checkBlobQuota(ctx, rc.project, dg, size, ""); err != nil {
		return false, err
	}
	return m.d.Store.LinkDockerBlob(ctx, rc.project.ID, rc.repo, dg, size) == nil, nil
}

// loadUpload fetches an upload belonging to rc, answering 404 otherwise.
func (m *Module) loadUpload(w http.ResponseWriter, r *http.Request, rc *repoCtx, id string) (*store.DockerUpload, bool) {
	if validUUID(id) {
		u, err := m.d.Store.GetDockerUpload(r.Context(), id)
		if err == nil && u.ProjectID == rc.project.ID && u.Repository == rc.repo {
			return u, true
		}
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			m.internal(w, r, err)
			return nil, false
		}
	}
	writeErr(w, http.StatusNotFound, codeBlobUploadUnknown, "blob upload unknown to registry", map[string]string{"uuid": id})
	return nil, false
}

func (m *Module) uploadStatus(w http.ResponseWriter, r *http.Request, rc *repoCtx, id string) {
	u, ok := m.loadUpload(w, r, rc, id)
	if !ok {
		return
	}
	writeUploadAccepted(w, rc, u, http.StatusNoContent)
}

func (m *Module) cancelUpload(w http.ResponseWriter, r *http.Request, rc *repoCtx, id string) {
	defer m.lockUpload(id)()
	u, ok := m.loadUpload(w, r, rc, id)
	if !ok {
		return
	}
	r, releaseUpload := m.guardUpload(w, r, u)
	if releaseUpload == nil {
		return
	}
	defer releaseUpload()

	m.abortUpload(r.Context(), u)
	w.Header().Set("Content-Length", "0")
	w.WriteHeader(http.StatusNoContent)
}

func (m *Module) patchUpload(w http.ResponseWriter, r *http.Request, rc *repoCtx, id string) {
	defer m.lockUpload(id)()
	u, ok := m.loadUpload(w, r, rc, id)
	if !ok {
		return
	}
	r, releaseUpload := m.guardUpload(w, r, u)
	if releaseUpload == nil {
		return
	}
	defer releaseUpload()

	if !m.uploadAllowed(w, r, rc, u) {
		return
	}
	if cr := r.Header.Get("Content-Range"); cr != "" {
		start, end, ok := parseContentRange(cr)
		if !ok || start != u.Size || end < start {
			w.Header().Set("Location", uploadLocation(rc, u.UUID))
			w.Header().Set("Range", rangeHeader(u.Size))
			w.Header().Set("Docker-Upload-UUID", u.UUID)
			writeErr(w, http.StatusRequestedRangeNotSatisfiable, codeBlobUploadInvalid, "content range does not match upload offset", map[string]string{"range": cr})
			return
		}
		if r.ContentLength >= 0 && r.ContentLength != end-start+1 {
			writeErr(w, http.StatusBadRequest, codeSizeInvalid, "Content-Length does not match Content-Range", nil)
			return
		}
	}
	if err := m.appendChunk(r.Context(), rc.project, u, r.Body, r.ContentLength, 0); err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeErr(w, http.StatusRequestedRangeNotSatisfiable, codeBlobUploadInvalid, "concurrent upload", nil)
			return
		}
		if asQuotaErr(w, err) {
			m.abortUpload(r.Context(), u)
			return
		}
		m.internal(w, r, err)
		return
	}
	writeUploadAccepted(w, rc, u, http.StatusAccepted)
}

func parseContentRange(s string) (start, end int64, ok bool) {
	s = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(s), "bytes"))
	s = strings.TrimSpace(strings.TrimPrefix(s, "="))
	if i := strings.IndexByte(s, '/'); i >= 0 {
		s = s[:i]
	}
	a, b, found := strings.Cut(s, "-")
	if !found {
		return 0, 0, false
	}
	var err1, err2 error
	start, err1 = strconv.ParseInt(strings.TrimSpace(a), 10, 64)
	end, err2 = strconv.ParseInt(strings.TrimSpace(b), 10, 64)
	return start, end, err1 == nil && err2 == nil && start >= 0
}

func (m *Module) finishUpload(w http.ResponseWriter, r *http.Request, rc *repoCtx, id string) {
	dg := r.URL.Query().Get("digest")
	if !sha256Re.MatchString(dg) {
		writeErr(w, http.StatusBadRequest, codeDigestInvalid, "missing, invalid or unsupported digest (only sha256 is supported)", map[string]string{"digest": dg})
		return
	}
	defer m.lockUpload(id)()
	u, ok := m.loadUpload(w, r, rc, id)
	if !ok {
		return
	}
	r, releaseUpload := m.guardUpload(w, r, u)
	if releaseUpload == nil {
		return
	}
	defer releaseUpload()

	if !m.uploadAllowed(w, r, rc, u) {
		return
	}
	if r.ContentLength != 0 {
		if err := m.appendChunk(r.Context(), rc.project, u, r.Body, r.ContentLength, 0); err != nil {
			if asQuotaErr(w, err) {
				m.abortUpload(r.Context(), u)
				return
			}
			m.internal(w, r, err)
			return
		}
	}
	m.complete(w, r, rc, u, dg)
}

// complete verifies the digest of the upload, commits it as a blob, links
// it to the repository and removes the upload. Caller holds the upload lock.
func (m *Module) complete(w http.ResponseWriter, r *http.Request, rc *repoCtx, u *store.DockerUpload, dg string) {
	if err := m.completeUpload(r.Context(), rc, u, dg); err != nil {
		m.writeOpErr(w, r, err)
		return
	}
	writeBlobCreated(w, rc, dg)
}

// completeUpload is complete without the HTTP answer (shared with
// server-side imports). On failure the upload is aborted where the
// registry answer requires it and the error is a *regError, a quota
// error, a kind re-check error or an internal error (see writeOpErr).
func (m *Module) completeUpload(ctx context.Context, rc *repoCtx, u *store.DockerUpload, dg string) error {
	h, err := restoreHash(u.HashState)
	if err != nil {
		m.abortUpload(ctx, u)
		return err
	}
	got := "sha256:" + hex.EncodeToString(h.Sum(nil))
	if got != dg {
		m.abortUpload(ctx, u)
		return newRegErr(http.StatusBadRequest, codeDigestInvalid, "provided digest did not match uploaded content",
			map[string]string{"expected": dg, "actual": got})
	}
	// The upload's own bytes are excluded from usage: they either become the
	// new blob or are free because the project already holds this digest.
	// Until the upload row is dropped they stay counted for everybody else,
	// so the blob can be assembled in storage without holding the project
	// lock (it may take long for big layers); the check is repeated under
	// the lock right before linking.
	if err := m.checkBlobQuotaLocked(ctx, rc.project, dg, u); err != nil {
		m.abortUpload(ctx, u)
		return err
	}
	if err := m.commitBlob(ctx, u, dg); err != nil {
		m.abortUpload(ctx, u)
		return err
	}
	// The kind is re-checked under the project lock right before linking
	// (R8-2): the upload may have been started before the project became a
	// package repository.
	var keys []string
	unlock := m.lockProject(rc.project)
	err = m.recheckImages(ctx, rc)
	if err == nil {
		err = m.checkBlobQuota(ctx, rc.project, dg, u.Size, u.UUID)
	}
	if err == nil {
		if u.LeaseOwner == "" {
			err = m.d.Store.LinkDockerBlob(ctx, rc.project.ID, rc.repo, dg, u.Size)
		} else {
			keys, err = m.uploadKeys(ctx, u)
			if err == nil {
				err = m.d.Store.FinishOwnedUpload(ctx, u, dg)
			}
		}
	}
	unlock()
	if err != nil {
		var qe *quotaError
		if errors.As(err, &qe) || errors.Is(err, errImagesRefused) {
			m.abortUpload(ctx, u) // a committed blob is reclaimed by GC
		}
		return err
	}
	m.d.Stats.Add(rc.project.ID, stats.BlobUploads, 1)
	m.d.Stats.Add(rc.project.ID, stats.UploadBytes, u.Size)
	if u.LeaseOwner == "" {
		m.dropUpload(ctx, u)
	} else {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		for _, key := range keys {
			_ = m.d.Blobs.Delete(cleanup, key)
		}
	}
	return nil
}

// uploadAllowed fails an upload session (403 DENIED, session dropped) whose
// project became a package repository after the session was started
// (R8-2). complete re-checks under the project lock before linking.
func (m *Module) uploadAllowed(w http.ResponseWriter, r *http.Request, rc *repoCtx, u *store.DockerUpload) bool {
	err := m.recheckImages(r.Context(), rc)
	if err == nil {
		return true
	}
	if errors.Is(err, errImagesRefused) {
		m.abortUpload(r.Context(), u)
	}
	m.writeRecheckErr(w, r, err)
	return false
}

// checkBlobQuotaLocked is checkBlobQuota for upload u under the project's
// quota lock.
func (m *Module) checkBlobQuotaLocked(ctx context.Context, p *store.Project, dg string, u *store.DockerUpload) error {
	unlock := m.lockQuota(p)
	defer unlock()
	return m.checkBlobQuota(ctx, p, dg, u.Size, u.UUID)
}

// commitBlob concatenates the upload's chunks into the final blob key,
// re-hashing on the way. Existing blobs with the same size are reused.
func (m *Module) commitBlob(ctx context.Context, u *store.DockerUpload, dg string) error {
	key := BlobKey(dg)
	if info, err := m.d.Blobs.Stat(ctx, key); err == nil && info.Size == u.Size {
		return nil
	}
	keys, err := m.uploadKeys(ctx, u)
	if err != nil {
		return err
	}
	parts, e := m.uploadReceipts(u)
	if e != nil {
		return e
	}
	if len(keys) > 1 && len(parts) == len(keys) {
		ok, e := storage.CopyVersionedParts(ctx, m.d.Blobs, keys, key, u.Size, parts)
		if e != nil {
			return e
		}
		if ok {

			return nil
		}
	}
	cr := &chunkReader{ctx: ctx, drv: m.d.Blobs, keys: keys, parts: parts}
	defer cr.Close()
	h := sha256.New()
	if err := m.d.Blobs.Put(ctx, key, io.TeeReader(cr, h), u.Size); err != nil {
		return err
	}
	if got := "sha256:" + hex.EncodeToString(h.Sum(nil)); got != dg {
		_ = m.d.Blobs.Delete(ctx, key)
		return fmt.Errorf("upload %s: stored chunks hash to %s, expected %s", u.UUID, got, dg)
	}
	return nil
}

func attemptKey(key, token string) string {
	if token == "" {
		return key
	}
	return key + "-" + strings.TrimPrefix(token, "ha:")
}
func (m *Module) uploadKeys(ctx context.Context, u *store.DockerUpload) ([]string, error) {
	attempts, err := m.d.Store.UploadAttempts(ctx, u.UUID)
	if err != nil {
		return nil, err
	}
	keys := make([]string, u.Chunks)
	for i := range keys {
		keys[i] = attemptKey(chunkKey(u.UUID, i), attempts[i])
	}
	return keys, nil
}

// appendChunk stores body as the next chunk object and updates the upload's
// size and running hash. The chunk's bytes are reserved in the quota ledger
// before they are accepted: a known length is reserved up front, a streamed
// body incrementally, and the chunk is rejected with a *quotaError as soon
// as it does not fit. free bytes are allowed on top of the quota (used for
// a blob the project already holds). The reservation is released once the
// chunk is recorded in the upload (and so counted as in-progress upload
// bytes). Caller holds the upload lock.
func (m *Module) appendChunk(ctx context.Context, p *store.Project, u *store.DockerUpload, body io.Reader, length, free int64) error {
	var need int64
	if length > free {
		need = length - free
	}
	res, err := m.ledger().Reserve(ctx, p, need)
	if err != nil {
		var qe *quotaError
		if errors.As(err, &qe) {
			qe.Requested = length
		}
		return err
	}
	defer res.Release()
	var rr *reservingReader
	if length >= 0 {
		body = io.LimitReader(body, length)
	} else if p.EffectiveQuota() > 0 {
		rr = &reservingReader{ctx: ctx, r: body, res: res, free: free}
		body = rr
	}
	h, err := restoreHash(u.HashState)
	if err != nil {
		return err
	}
	parts, e := m.uploadReceipts(u)
	if e != nil {
		return e
	}
	cnt := &countingReader{r: io.TeeReader(body, h)}
	key := chunkKey(u.UUID, u.Chunks)
	if u.LeaseOwner != "" && m.d.Store.Dialect() == store.DriverPostgres {
		key = attemptKey(key, u.LeaseOwner)
	}
	stopTouch := m.keepActive(ctx, u.UUID)
	var receipt storage.ChunkReceipt
	if m.d.Secrets != nil && u.Chunks == len(parts) && u.Chunks < 1024 {
		receipt, err = storage.PutWithReceipt(ctx, m.d.Blobs, key, cnt, length)
	} else {
		err = m.d.Blobs.Put(ctx, key, cnt, length)
	}
	stopTouch()
	if err != nil {
		if rr != nil && rr.err != nil {
			_ = m.d.Blobs.Delete(context.WithoutCancel(ctx), key)
			return rr.err
		}
		return err
	}
	if rr != nil && rr.err != nil { // driver swallowed the read error
		_ = m.d.Blobs.Delete(context.WithoutCancel(ctx), key)
		return rr.err
	}
	if cnt.n == 0 {
		return m.d.Blobs.Delete(ctx, key)
	}
	state, err := h.(encoding.BinaryMarshaler).MarshalBinary()
	if err != nil {
		return err
	}
	next := *u
	next.Size += cnt.n
	next.Chunks++
	next.HashState = state
	next.CopyProof = ""
	if receipt.Version != "" && receipt.Size == cnt.n {
		next.CopyProof, err = m.sealReceipts(&next, append(parts, receipt))
		if err != nil {
			return err
		}
	}
	if err = m.d.Store.AppendUploadChunk(ctx, &next, u.Size); err != nil {
		if errors.Is(err, store.ErrConflict) && u.LeaseOwner != "" && m.d.Store.Dialect() == store.DriverPostgres {
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			defer cancel()
			_ = m.d.Blobs.Delete(cleanup, key)
		}
		return err
	}
	*u = next
	return nil
}

// keepActive marks upload uuid as active now and every UploadTouchInterval
// until the returned stop function is called, so that a long PATCH keeps
// its session counted against the session caps and safe from the GC of
// empty sessions.
func (m *Module) keepActive(ctx context.Context, uuid string) (stop func()) {
	_ = m.d.Store.TouchDockerUpload(ctx, uuid)
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		t := time.NewTicker(UploadTouchInterval)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-ctx.Done():
				return
			case <-t.C:
				_ = m.d.Store.TouchDockerUpload(ctx, uuid)
			}
		}
	}()
	return func() { close(done); wg.Wait() }
}

// abortUpload drops an upload session that ends without a blob
// (cancelled, digest mismatch, quota exceeded, failed commit) and counts
// it as an unfinished upload.
func (m *Module) abortUpload(ctx context.Context, u *store.DockerUpload) {
	m.d.Stats.Add(u.ProjectID, stats.UploadsFailed, 1)
	m.dropUpload(ctx, u)
}

// dropUpload deletes an upload's chunks and state.
func (m *Module) dropUpload(ctx context.Context, u *store.DockerUpload) {
	ctx = context.WithoutCancel(ctx)
	keys, err := m.uploadKeys(ctx, u)
	if err != nil {
		return
	}
	if u.LeaseOwner != "" {
		if err := m.d.Store.DropOwnedUpload(ctx, u); err != nil {
			return
		}
	}
	for _, key := range keys {
		_ = m.d.Blobs.Delete(ctx, key)
	}
	if u.LeaseOwner == "" {
		_ = m.d.Store.DeleteDockerUpload(ctx, u.UUID)
	}
}

func restoreHash(state []byte) (hash.Hash, error) {
	h := sha256.New()
	if len(state) > 0 {
		if err := h.(encoding.BinaryUnmarshaler).UnmarshalBinary(state); err != nil {
			return nil, fmt.Errorf("restore upload hash state: %w", err)
		}
	}
	return h, nil
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// chunkReader streams several storage objects back to back.
type chunkReader struct {
	parts []storage.ChunkReceipt
	ctx   context.Context
	drv   storage.Driver
	keys  []string
	cur   io.ReadCloser
}

func (c *chunkReader) Read(p []byte) (int, error) {
	for {
		if c.cur == nil {
			if len(c.keys) == 0 {
				return 0, io.EOF
			}
			var rc io.ReadCloser
			var err error
			if len(c.parts) > 0 {
				rc, err = storage.OpenVersion(c.ctx, c.drv, c.keys[0], c.parts[0])
				c.parts = c.parts[1:]
			} else if s := storage.DirectS3(c.drv); s != nil {
				rc, _, err = s.OpenStream(c.ctx, c.keys[0])
			} else {
				rc, err = c.drv.Get(c.ctx, c.keys[0])
			}
			if err != nil {
				return 0, fmt.Errorf("open upload chunk %s: %w", c.keys[0], err)
			}
			c.cur, c.keys = rc, c.keys[1:]
		}
		n, err := c.cur.Read(p)
		if err == io.EOF {
			c.cur.Close()
			c.cur = nil
			if n > 0 {
				return n, nil
			}
			continue
		}
		return n, err
	}
}

func (c *chunkReader) Close() error {
	if c.cur != nil {
		return c.cur.Close()
	}
	return nil
}

type uploadProof struct {
	UUID, Repo, Owner string
	Project, Size     int64
	State             []byte
	Parts             []storage.ChunkReceipt
}

func (m *Module) uploadReceipts(u *store.DockerUpload) ([]storage.ChunkReceipt, error) {
	if u.CopyProof == "" {
		return nil, nil
	}
	if m.d.Secrets == nil || len(u.CopyProof) > 2<<20 {
		return nil, errors.New("missing upload verifier")
	}
	plain, err := m.d.Secrets.Decrypt(u.CopyProof)
	var p uploadProof
	if err != nil || !strings.HasPrefix(plain, "docker-upload-v1:") || json.Unmarshal([]byte(strings.TrimPrefix(plain, "docker-upload-v1:")), &p) != nil || p.UUID != u.UUID || p.Repo != u.Repository || p.Owner != u.CreatedBy || p.Project != u.ProjectID || p.Size != u.Size || len(p.Parts) != u.Chunks || !bytes.Equal(p.State, u.HashState) {
		return nil, errors.New("invalid upload proof")
	}
	return p.Parts, nil
}
func (m *Module) sealReceipts(u *store.DockerUpload, parts []storage.ChunkReceipt) (string, error) {
	if m.d.Secrets == nil || len(parts) != u.Chunks || u.Chunks > 1024 {
		return "", nil
	}
	data, err := json.Marshal(uploadProof{u.UUID, u.Repository, u.CreatedBy, u.ProjectID, u.Size, u.HashState, parts})
	if err != nil {
		return "", err
	}
	if len(data) > 1<<20 {
		return "", nil
	}
	return m.d.Secrets.Encrypt("docker-upload-v1:" + string(data))
}

var uploadSlots = make(chan struct{}, 12)

func (m *Module) guardUpload(w http.ResponseWriter, r *http.Request, u *store.DockerUpload) (*http.Request, func()) {
	token := newUUID()
	unlock := func() {}
	claimed := false
	defer func() {
		if !claimed {
			unlock()
		}
	}()
	var err error
	if m.d.Store.Dialect() == store.DriverPostgres {
		select {
		case uploadSlots <- struct{}{}:
		default:
			w.Header().Set("Retry-After", "1")
			writeErr(w, 503, codeTooManyRequests, "upload capacity", nil)
			return nil, nil
		}
		tx, e := m.d.Store.DB.BeginTx(r.Context(), &sql.TxOptions{ReadOnly: true})
		if e != nil {
			<-uploadSlots
			m.internal(w, r, e)
			return nil, nil
		}
		unlock = func() { tx.Rollback(); <-uploadSlots }
		var locked bool
		err = tx.QueryRowContext(r.Context(), "SELECT pg_try_advisory_xact_lock(hashtextextended(?,816))", u.UUID).Scan(&locked)
		if err == nil && !locked {
			err = store.ErrConflict
		}
		token = "ha:" + token
	}
	if err == nil {
		err = m.d.Store.ClaimUpload(r.Context(), u, token)
	}
	if errors.Is(err, store.ErrConflict) {
		w.Header().Set("Retry-After", "1")
		writeErr(w, http.StatusConflict, codeBlobUploadInvalid, "upload busy or offset changed", nil)
		return nil, nil
	}
	if err != nil {
		m.internal(w, r, err)
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Minute)
	claimed = true
	return r.WithContext(ctx), func() {
		defer unlock()
		cancel()
		cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer stop()
		if err := m.d.Store.ReleaseUpload(cleanup, u); err != nil && m.d.Log != nil {
			m.d.Log.Warn("upload lease release failed")
		}
	}
}
