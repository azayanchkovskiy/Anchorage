package docker

import (
	"context"
	"errors"
	"io"
	"net/http"
	"time"

	"anchorage/internal/limits"
	"anchorage/internal/store"
)

// Quota accounting.
//
// A project's usage (store.ProjectQuotaUsage) counts every distinct blob
// linked to its repositories, its manifests, and the bytes of uploads that
// are still in progress (uploads idle for longer than store.UploadStaleAfter
// are abandoned and not counted). Links of a deleted manifest's config and
// layers are removed with it (unless another manifest of the repository
// uses them), so deleted images stop counting immediately.
//
// Bytes that are being received are reserved in the store's QuotaLedger
// before they are accepted: a PATCH / monolithic POST / final PUT chunk
// with a known Content-Length reserves it up front (413 if it does not
// fit); a streamed body reserves incrementally (ReserveStep at a time, or
// what is left) and is cut with 413 as soon as the quota is reached. The
// reservation is released once the chunk is recorded in docker_uploads.
// Commits, mounts and manifest writes check usage + reservations under the
// ledger's per-project lock, so concurrent pushes cannot jointly overshoot
// the quota. Package uploads use the same ledger.
//
// Independently of quotas, one principal (user or robot) may have at most
// MaxPrincipalUploads and a project at most MaxProjectUploads upload
// sessions active within UploadSessionWindow (429 otherwise); the web UI
// settings and project limits override both (limits.Manager.SessionCaps). A session is
// active while it is being written to: a PATCH in progress touches it every
// UploadTouchInterval. Abandoned sessions stop counting after the window,
// and GC removes the empty ones after EmptyUploadMaxAge.

var (
	// ReserveStep is how many bytes a streamed chunk reserves at a time.
	ReserveStep int64 = 1 << 20
	// MaxPrincipalUploads caps active upload sessions of one principal in a
	// project, so a misbehaving client only blocks itself.
	MaxPrincipalUploads = limits.DefaultUploadSessionsPerPrincipal
	// MaxProjectUploads caps active upload sessions of all principals in a
	// project.
	MaxProjectUploads = limits.DefaultUploadSessionsPerProject
	// UploadSessionWindow: sessions idle for longer do not count towards
	// the session caps (they still count towards the quota until GC). A
	// PATCH in progress touches its session every UploadTouchInterval, so
	// a few intervals are enough; a longer window makes sessions abandoned
	// by failed pushes (and docker's retries) block the next pushes.
	UploadSessionWindow = 3 * time.Minute
	// UploadTouchInterval is how often a PATCH in progress marks its
	// session as active.
	UploadTouchInterval = time.Minute
	// EmptyUploadMaxAge is the idle age after which GC removes sessions
	// that never received a byte.
	EmptyUploadMaxAge = 10 * time.Minute
)

const codeTooManyRequests = "TOOMANYREQUESTS"

// quotaError reports that an operation would exceed the project quota.
type quotaError = store.QuotaError

func writeQuotaErr(w http.ResponseWriter, qe *quotaError) {
	writeErr(w, http.StatusRequestEntityTooLarge, codeDenied, "project quota exceeded",
		map[string]int64{"quota_bytes": qe.Quota, "used_bytes": qe.Used, "requested_bytes": qe.Requested})
}

// asQuotaErr writes a 413 response if err is a quota error.
func asQuotaErr(w http.ResponseWriter, err error) bool {
	var qe *quotaError
	if errors.As(err, &qe) {
		writeQuotaErr(w, qe)
		return true
	}
	return false
}

func (m *Module) ledger() *store.QuotaLedger { return m.d.Store.Quota() }

// lockQuota serializes quota-relevant commits within project p. Projects
// without a quota need no serialization and get a no-op unlock.
func (m *Module) lockQuota(p *store.Project) func() {
	if p.EffectiveQuota() <= 0 {
		return func() {}
	}
	return m.ledger().Lock(p.ID)
}

// lockProject takes the project's quota lock regardless of the quota: it
// also serializes image writes with the switch of the project kind to
// packages (R8-2, store.SetProjectKind).
func (m *Module) lockProject(p *store.Project) func() { return m.ledger().Lock(p.ID) }

// checkBlobQuota verifies that adding blob dg of size bytes to project p
// stays within quota (counting other writers' reservations). A blob the
// project already holds is free. The caller holds lockQuota(p).
func (m *Module) checkBlobQuota(ctx context.Context, p *store.Project, dg string, size int64, excludeUpload string) error {
	q := p.EffectiveQuota()
	if q <= 0 {
		return nil
	}
	has, err := m.d.Store.DockerProjectHasBlob(ctx, p.ID, dg)
	if err != nil || has {
		return err
	}
	used, err := m.ledger().Usage(ctx, p.ID, excludeUpload)
	if err != nil {
		return err
	}
	if used+size > q {
		return &quotaError{Quota: q, Used: used, Requested: size}
	}
	return nil
}

// reservingReader reserves quota for the bytes it passes through. The
// first free bytes need no reservation. When the quota is exhausted it
// fails with a *quotaError (also kept in err).
type reservingReader struct {
	ctx  context.Context
	r    io.Reader
	res  *store.Reservation
	free int64
	read int64
	err  error
}

func (rr *reservingReader) Read(p []byte) (int, error) {
	if rr.err != nil {
		return 0, rr.err
	}
	n, err := rr.r.Read(p)
	rr.read += int64(n)
	if need := rr.read - rr.free - rr.res.Size(); need > 0 {
		step := ReserveStep
		if step < need {
			step = need
		}
		if _, gerr := rr.res.Grow(rr.ctx, need, step); gerr != nil {
			rr.err = gerr
			return 0, gerr
		}
	}
	return n, err
}
