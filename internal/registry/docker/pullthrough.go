package docker

import (
	"errors"
	"net/http"
	"strings"

	"anchorage/internal/auth"
	"anchorage/internal/store"
)

// Pull-through cache: a project with store.Project.DockerProxyRegistry set
// (e.g. "docker.io") imports an image it does not hold from that registry
// when an authenticated caller with pull access asks for its manifest; the
// image is then an ordinary image of the project (quota, scan-on-push,
// audit, cleanup). Anonymous pulls never trigger a fetch. Tags already in
// the project are served as they are (no upstream check).

// PullThroughError is a failed pull-through fetch; Status is the HTTP
// status answered to the client.
type PullThroughError struct {
	Status int
	Msg    string
}

func (e *PullThroughError) Error() string { return e.Msg }

// pullThrough fetches ref into rc's repository from the project's upstream
// when the project is a pull-through cache and the manifest is missing.
// It reports false after writing an error response.
func (m *Module) pullThrough(w http.ResponseWriter, r *http.Request, rc *repoCtx, ref string) bool {
	ctx := r.Context()
	p := rc.project
	if m.PullThrough == nil || p.DockerProxyRegistry == "" || !store.ImagesAllowed(p) || !auth.FromContext(ctx).Authenticated() {
		return true
	}
	var err error
	switch {
	case strings.Contains(ref, ":"):
		if !isDigest(ref) {
			return true // lookupManifest answers 400
		}
		_, err = m.d.Store.FindArtifact(ctx, p.ID, store.FormatDocker, rc.repo, ref)
	case tagRe.MatchString(ref):
		_, err = m.d.Store.ResolveDockerTag(ctx, p.ID, rc.repo, ref)
	default:
		return true
	}
	if !errors.Is(err, store.ErrNotFound) {
		return true // present, or a database error lookupManifest reports
	}
	err = m.PullThrough(ctx, p, rc.repo, ref)
	if err == nil {
		return true
	}
	if asQuotaErr(w, err) {
		return false
	}
	var pe *PullThroughError
	if errors.As(err, &pe) {
		code := codeUnknown
		if pe.Status == http.StatusNotFound {
			code = codeManifestUnknown
		}
		writeErr(w, pe.Status, code, "pull-through from "+p.DockerProxyRegistry+": "+pe.Msg,
			map[string]string{"name": rc.full, "reference": ref})
		return false
	}
	if ctx.Err() != nil {
		return false // the client went away; the import goes on
	}
	m.internal(w, r, err)
	return false
}
