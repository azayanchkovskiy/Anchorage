package imports

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"anchorage/internal/auth"
	"anchorage/internal/registry/docker"
	"anchorage/internal/store"
)

// Pull-through cache (store.Project.DockerProxyRegistry): a manifest a
// project does not hold is imported from the project's upstream registry
// by an ordinary import job (visible in the project's imports, audited,
// quota, scan-on-push), and the pull waits for it.

var (
	// PullThroughPlatforms are imported from a multi-platform image; an
	// index with none of them is imported whole.
	PullThroughPlatforms = []string{"linux/amd64", "linux/arm64"}
	// PullThroughWait bounds how long a pull waits for its import; the job
	// goes on and a later pull is served from the project.
	PullThroughWait = 15 * time.Minute
	// pullPoll is how often the waiting pull checks the job.
	pullPoll = 300 * time.Millisecond
)

// flight coalesces concurrent pulls of the same missing reference.
type flight struct {
	done chan struct{}
	err  error
}

var (
	flightsMu sync.Mutex
	flights   = map[string]*flight{}
)

// PullThrough imports repo:ref (tag or digest) of project p from its
// upstream registry and returns when the import finished. Errors are
// *docker.PullThroughError (or *store.QuotaError).
func (s *Service) PullThrough(ctx context.Context, p *store.Project, repo, ref string) error {
	key := fmt.Sprintf("%d/%s@%s", p.ID, repo, ref)
	flightsMu.Lock()
	if f := flights[key]; f != nil {
		flightsMu.Unlock()
		select {
		case <-f.done:
			return f.err
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	f := &flight{done: make(chan struct{})}
	flights[key] = f
	flightsMu.Unlock()
	f.err = s.pullThrough(ctx, p, repo, ref)
	flightsMu.Lock()
	delete(flights, key)
	flightsMu.Unlock()
	close(f.done)
	return f.err
}

// upstreamSource is the upstream reference of repo:ref in registry reg.
func upstreamSource(reg, repo, ref string) string {
	src := reg + "/" + repo
	if strings.Contains(ref, ":") {
		return src + "@" + ref
	}
	return src + ":" + ref
}

func (s *Service) pullThrough(ctx context.Context, p *store.Project, repo, ref string) error {
	pr := auth.FromContext(ctx)
	src := upstreamSource(p.DockerProxyRegistry, repo, ref)
	if _, err := s.ParseSource(src); err != nil {
		return &docker.PullThroughError{Status: http.StatusNotFound, Msg: err.Error()}
	}
	req := Request{Source: src, TargetRepository: repo, Platforms: PullThroughPlatforms}
	j, err := s.submitAndWait(ctx, p, req, pr)
	if err == nil && j.Status == store.ImportFailed && strings.Contains(j.Error, "none of the platforms") {
		req.Platforms = nil // e.g. windows-only or arm/v7-only images
		j, err = s.submitAndWait(ctx, p, req, pr)
	}
	if err != nil {
		return err
	}
	if j.Status == store.ImportDone {
		return nil
	}
	status := http.StatusBadGateway
	switch {
	case strings.HasPrefix(j.Error, "not found upstream"), strings.HasPrefix(j.Error, "access denied by the upstream"):
		status = http.StatusNotFound
	case strings.HasPrefix(j.Error, "project quota exceeded"):
		status = http.StatusRequestEntityTooLarge
	case strings.HasPrefix(j.Error, "too many imports"):
		status = http.StatusTooManyRequests
	}
	return &docker.PullThroughError{Status: status, Msg: j.Error}
}

// submitAndWait runs an import job and waits until it finished, the wait
// limit passed (504) or ctx ended.
func (s *Service) submitAndWait(ctx context.Context, p *store.Project, req Request, pr *auth.Principal) (*store.ImageImport, error) {
	j, err := s.Submit(ctx, p, req, pr)
	if err != nil {
		if errors.Is(err, ErrInvalid) || errors.Is(err, ErrHostNotAllowed) {
			return nil, &docker.PullThroughError{Status: http.StatusNotFound, Msg: err.Error()}
		}
		return nil, err
	}
	deadline := time.NewTimer(PullThroughWait)
	defer deadline.Stop()
	tick := time.NewTicker(pullPoll)
	defer tick.Stop()
	for {
		if j.Status == store.ImportDone || j.Status == store.ImportFailed {
			return j, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-deadline.C:
			return nil, &docker.PullThroughError{Status: http.StatusGatewayTimeout,
				Msg: fmt.Sprintf("still importing %s (import #%d); retry the pull later", req.Source, j.ID)}
		case <-tick.C:
		}
		if j, err = s.d.Store.GetImageImport(context.WithoutCancel(ctx), j.ID); err != nil {
			return nil, err
		}
	}
}
