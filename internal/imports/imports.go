// Package imports copies images from upstream registries (Docker Hub,
// GHCR, Quay, registry.k8s.io, …) into a project on the server, like
// `skopeo copy` / `crane copy`, without a docker client.
//
// A job (store.ImageImport) is created by the API and run by a background
// worker: the source manifest (or index, filtered by platform) is fetched
// and verified, every referenced blob is streamed into blob storage through
// the registry's own upload path (quota reservation, sha256 verification,
// deduplication), then the manifests are stored through the same code as a
// docker push (docker.Module.ImportManifest), so tags, index children,
// platform metadata, audit and scan-on-push are identical. Network I/O
// never happens inside a database transaction. Upstream connections reach
// public addresses only and the registry host must be in
// imports.allowed_registries. Credentials given with a job are used for
// that job only and never stored.
//
// Jobs of a stopped process stop refreshing their heartbeat and are failed
// by the next process (or replica) that sweeps them.
package imports

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"anchorage/internal/app"
	"anchorage/internal/auth"
	"anchorage/internal/registry/docker"
	"anchorage/internal/store"
	"anchorage/internal/upstream"
)

// QueueSize bounds the jobs waiting for a worker in one process.
const QueueSize = 256

// MaxPlatforms bounds the child manifests of an imported index.
const MaxPlatforms = 64

// ErrInvalid wraps request validation errors (HTTP 400).
var ErrInvalid = errors.New("invalid import request")

// ErrHostNotAllowed: the registry is not in imports.allowed_registries.
var ErrHostNotAllowed = errors.New("registry is not allowed")

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, a...))
}

// SystemPrincipal is the principal of imports started by watches.
var SystemPrincipal = &auth.Principal{Kind: auth.KindUser, Name: "system"}

// Request describes an import.
type Request struct {
	Source           string
	TargetRepository string // default: DefaultRepository(source)
	TargetTag        string // default: the source tag
	Platforms        []string
	Credentials      *upstream.Credentials
	Watch            bool   // create / update an upstream watch after success
	AutoImport       bool   // the created watch imports new versions itself
	WatchID          *int64 // import started by this watch
}

type task struct {
	id        int64
	creds     *upstream.Credentials
	principal *auth.Principal
	autoWatch bool
}

// Service runs import jobs.
type Service struct {
	d   *app.Deps
	reg *docker.Module
	log *slog.Logger

	// HTTP is the upstream client (default: guarded, public addresses
	// only). Tests replace it to trust a TLS test server.
	HTTP *http.Client
	// AllowHost overrides imports.allowed_registries (tests).
	AllowHost func(host string) bool
	// Heartbeat is how often unfinished jobs of this process are marked
	// alive; StaleAfter is the age after which a job of a stopped process
	// is failed.
	Heartbeat  time.Duration
	StaleAfter time.Duration
	// Workers overrides imports.workers.
	Workers int
	// Finished is called after a job ended (watch bookkeeping).
	Finished func(ctx context.Context, j *store.ImageImport)

	queue chan task

	mu      sync.Mutex
	owned   map[int64]bool
	started bool
	idle    *sync.Cond
	pending int
}

// New creates the service; call Start to run the workers.
func New(d *app.Deps, reg *docker.Module) *Service {
	log := d.Log
	if log == nil {
		log = slog.Default()
	}
	s := &Service{d: d, reg: reg, log: log.With("component", "imports"),
		HTTP:      upstream.NewClient(true, time.Minute),
		Heartbeat: 30 * time.Second, StaleAfter: 2 * time.Minute,
		queue: make(chan task, QueueSize), owned: map[int64]bool{}}
	s.idle = sync.NewCond(&s.mu)
	return s
}

var registry sync.Map // *app.Deps -> *Service

// Attach makes s the service returned by For(d).
func Attach(d *app.Deps, s *Service) { registry.Store(d, s) }

// For returns the service attached to d (nil if none).
func For(d *app.Deps) *Service {
	if v, ok := registry.Load(d); ok {
		return v.(*Service)
	}
	return nil
}

// HostAllowed reports whether images may be imported from host.
func (s *Service) HostAllowed(host string) bool {
	if s.AllowHost != nil {
		return s.AllowHost(host)
	}
	list := []string{"docker.io", "registry-1.docker.io"}
	if s.d.Config != nil {
		list = s.d.Config.ImportRegistries()
	}
	return upstream.HostAllowed(list, host)
}

func (s *Service) maxBytes() int64 {
	if s.d.Config != nil {
		return s.d.Config.ImportMaxBytes()
	}
	return 10 << 30
}

func (s *Service) timeout() time.Duration {
	if s.d.Config != nil {
		return s.d.Config.ImportTimeout()
	}
	return 2 * time.Hour
}

// ParseSource parses and authorizes an image reference.
func (s *Service) ParseSource(src string) (upstream.Ref, error) {
	ref, err := upstream.ParseRef(src)
	if err != nil {
		return ref, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if !s.HostAllowed(ref.Registry) && !s.HostAllowed(ref.Host) {
		return ref, fmt.Errorf("%w: %s (imports.allowed_registries)", ErrHostNotAllowed, ref.Registry)
	}
	return ref, nil
}

// DefaultRepository is the target repository of a source: the image name
// for Docker Hub official images ("nginx"), the full path otherwise
// ("org/app").
func DefaultRepository(ref upstream.Ref) string {
	if ref.Registry == upstream.DockerHub {
		return strings.TrimPrefix(ref.Repository, "library/")
	}
	return ref.Repository
}

// normPlatforms validates a platform filter ("os/arch[/variant]"); nil or
// "all" means every platform.
func normPlatforms(in []string) ([]string, error) {
	out := []string{}
	seen := map[string]bool{}
	for _, p := range in {
		p = strings.ToLower(strings.TrimSpace(p))
		if p == "" || p == "all" {
			continue
		}
		parts := strings.Split(p, "/")
		if len(parts) < 2 || len(parts) > 3 || len(p) > 64 {
			return nil, invalid("platform %q: os/arch[/variant] expected, e.g. linux/amd64", p)
		}
		for _, x := range parts {
			if x == "" || strings.Trim(x, "abcdefghijklmnopqrstuvwxyz0123456789._-") != "" {
				return nil, invalid("platform %q: os/arch[/variant] expected, e.g. linux/amd64", p)
			}
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out, nil
}

// Submit validates req, stores a queued job for project p and hands it to
// a worker. pr is recorded as the pusher.
func (s *Service) Submit(ctx context.Context, p *store.Project, req Request, pr *auth.Principal) (*store.ImageImport, error) {
	if !store.ImagesAllowed(p) {
		return nil, invalid("project %s is a package repository; import images into a service project", p.Name)
	}
	ref, err := s.ParseSource(req.Source)
	if err != nil {
		return nil, err
	}
	repo := strings.Trim(strings.TrimSpace(req.TargetRepository), "/")
	if repo == "" {
		repo = DefaultRepository(ref)
	}
	if !docker.ValidRepository(p.Name, repo) {
		return nil, invalid("target_repository %q is not a valid repository name", repo)
	}
	tag := strings.TrimSpace(req.TargetTag)
	if tag == "" {
		tag = ref.Tag
	}
	if tag != "" && !docker.ValidTag(tag) {
		return nil, invalid("target_tag %q is not a valid tag", tag)
	}
	plats, err := normPlatforms(req.Platforms)
	if err != nil {
		return nil, err
	}
	if c := req.Credentials; c != nil && (c.Username == "" || c.Password == "") {
		req.Credentials = nil
	}
	j := &store.ImageImport{ProjectID: p.ID, Source: ref.String(), TargetRepository: repo, TargetTag: tag, Platforms: plats,
		Watch: req.Watch, WatchID: req.WatchID, CreatedBy: pr.Name}
	if err := s.d.Store.CreateImageImport(ctx, j); err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.pending++
	s.owned[j.ID] = true
	s.mu.Unlock()
	select {
	case s.queue <- task{id: j.ID, creds: req.Credentials, principal: pr, autoWatch: req.AutoImport}:
	default:
		j.Status, j.Error = store.ImportFailed, "too many imports are waiting; try again later"
		_ = s.d.Store.FinishImageImport(context.WithoutCancel(ctx), j)
		s.done(j.ID)
	}
	return j, nil
}

func (s *Service) done(id int64) {
	s.mu.Lock()
	delete(s.owned, id)
	s.pending--
	if s.pending == 0 {
		s.idle.Broadcast()
	}
	s.mu.Unlock()
}

// Wait blocks until every submitted job has finished (tests).
func (s *Service) Wait() {
	s.mu.Lock()
	for s.pending > 0 {
		s.idle.Wait()
	}
	s.mu.Unlock()
}

// SweepStale fails the unfinished jobs whose heartbeat is older than
// StaleAfter (their process stopped) and returns how many.
func (s *Service) SweepStale(ctx context.Context) (int64, error) {
	return s.d.Store.FailStaleImageImports(ctx, time.Now().Add(-s.StaleAfter), "interrupted: the server was restarted or stopped during the import")
}

// Start runs the workers, the heartbeat and the stale-job sweeper until
// ctx is cancelled (blocks).
func (s *Service) Start(ctx context.Context) {
	s.mu.Lock()
	if s.started {
		s.mu.Unlock()
		return
	}
	s.started = true
	s.mu.Unlock()
	if n, err := s.SweepStale(ctx); err != nil && ctx.Err() == nil {
		s.log.Error("import sweep", "err", err)
	} else if n > 0 {
		s.log.Warn("unfinished imports of a previous run marked failed", "count", n)
	}
	n := s.Workers
	if n <= 0 && s.d.Config != nil {
		n = s.d.Config.ImportWorkers()
	}
	if n <= 0 {
		n = 2
	}
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case t := <-s.queue:
					s.run(ctx, t)
					s.done(t.id)
				}
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		hb := s.Heartbeat
		if hb <= 0 {
			hb = 30 * time.Second
		}
		tk := time.NewTicker(hb)
		defer tk.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tk.C:
				s.mu.Lock()
				ids := make([]int64, 0, len(s.owned))
				for id := range s.owned {
					ids = append(ids, id)
				}
				s.mu.Unlock()
				if err := s.d.Store.TouchImageImports(ctx, ids); err != nil && ctx.Err() == nil {
					s.log.Error("import heartbeat", "err", err)
				}
				if _, err := s.SweepStale(ctx); err != nil && ctx.Err() == nil {
					s.log.Error("import sweep", "err", err)
				}
			}
		}
	}()
	wg.Wait()
	// Jobs still queued in this process can no longer run.
	for {
		select {
		case t := <-s.queue:
			if j, err := s.d.Store.GetImageImport(context.WithoutCancel(ctx), t.id); err == nil {
				j.Status, j.Error = store.ImportFailed, "interrupted: the server was stopped before the import started"
				_ = s.d.Store.FinishImageImport(context.WithoutCancel(ctx), j)
			}
			s.done(t.id)
		default:
			return
		}
	}
}

// run executes one job.
func (s *Service) run(ctx context.Context, t task) {
	db := context.WithoutCancel(ctx)
	j, err := s.d.Store.GetImageImport(db, t.id)
	if err != nil {
		return
	}
	ok, err := s.d.Store.StartImageImport(db, j.ID)
	if err != nil || !ok {
		return
	}
	j.Status = store.ImportRunning
	jctx, cancel := context.WithTimeout(auth.WithPrincipal(ctx, t.principal), s.timeout())
	defer cancel()
	func() {
		defer func() {
			if r := recover(); r != nil {
				err = fmt.Errorf("internal error: %v", r)
				s.log.Error("import panic", "id", j.ID, "panic", r)
			}
		}()
		err = s.execute(jctx, j, t.creds)
	}()
	if err != nil {
		j.Status, j.Error = store.ImportFailed, userError(jctx, err)
	} else {
		j.Status, j.Error = store.ImportDone, ""
	}
	if j.Status == store.ImportDone && j.Watch {
		if wid, werr := s.saveWatch(db, j, t); werr != nil {
			s.log.Error("import watch", "id", j.ID, "err", werr)
		} else if wid != 0 {
			j.WatchID = &wid
		}
	}
	if err := s.d.Store.FinishImageImport(db, j); err != nil {
		s.log.Error("import finish", "id", j.ID, "err", err)
	}
	detail := fmt.Sprintf("%s → %s:%s, %s, %d blobs (%d already present), %s", j.Source, j.TargetRepository, j.TargetTag, j.Status,
		j.BlobsTotal, j.BlobsSkipped, upstream.FormatSize(j.BytesDone))
	if j.Error != "" {
		detail += ": " + j.Error
	}
	s.d.Store.Audit(db, store.AuditEntry{Username: t.principal.Name, ProjectID: &j.ProjectID, Action: "image_import",
		Resource: "docker:" + s.projectName(db, j.ProjectID) + "/" + j.TargetRepository, Detail: detail})
	if s.Finished != nil {
		s.Finished(db, j)
	}
}

func (s *Service) projectName(ctx context.Context, id int64) string {
	if p, err := s.d.Store.GetProject(ctx, id); err == nil {
		return p.Name
	}
	return fmt.Sprint(id)
}

// userError renders a job error for the job record (no credentials are
// ever part of it: they are only sent in Authorization headers).
func userError(ctx context.Context, err error) string {
	var qe *store.QuotaError
	var ie *docker.ImportError
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return "timed out (imports.timeout): " + err.Error()
	case errors.As(err, &qe):
		return fmt.Sprintf("project quota exceeded: quota %s, used %s, needed %s more",
			upstream.FormatSize(qe.Quota), upstream.FormatSize(qe.Used), upstream.FormatSize(qe.Requested))
	case errors.Is(err, docker.ErrImagesRefused):
		return "the project is a package repository and holds no images"
	case errors.As(err, &ie):
		return "registry refused the content: " + ie.Error()
	case errors.Is(err, upstream.ErrForbiddenAddr):
		return "upstream address refused: " + err.Error()
	case upstream.IsUnauthorized(err):
		return "access denied by the upstream registry (private image? give credentials): " + err.Error()
	case upstream.IsNotFound(err):
		return "not found upstream: " + err.Error()
	}
	return err.Error()
}

// plan is what an import transfers.
type plan struct {
	top      *upstream.Manifest
	topBody  []byte // possibly the platform-filtered index
	children []*upstream.Manifest
	blobs    []upstream.Descriptor // unique, in transfer order
	total    int64                 // manifests + blobs
}

func (s *Service) client(creds *upstream.Credentials) *upstream.Registry {
	return &upstream.Registry{HTTP: s.HTTP, Creds: creds, UserAgent: "Anchorage-import"}
}

// buildPlan fetches the source manifest(s) and computes what to copy.
func (s *Service) buildPlan(ctx context.Context, c *upstream.Registry, ref upstream.Ref, platforms []string) (*plan, error) {
	top, err := c.Manifest(ctx, ref, ref.Reference())
	if err != nil {
		return nil, err
	}
	pl := &plan{top: top, topBody: top.Body, total: int64(len(top.Body))}
	seen := map[string]bool{}
	addBlobs := func(m *upstream.Manifest) error {
		pm, err := m.Parse()
		if err != nil {
			return err
		}
		if upstream.IsIndex(m.MediaType) {
			return fmt.Errorf("nested index %s is not supported", m.Digest)
		}
		if pm.Config == nil {
			return fmt.Errorf("manifest %s has no config", m.Digest)
		}
		for _, b := range append([]upstream.Descriptor{*pm.Config}, pm.Layers...) {
			if len(b.URLs) > 0 { // foreign layer: stays where it is
				continue
			}
			if !docker.ValidDigest(b.Digest) {
				return fmt.Errorf("manifest %s: unsupported blob digest %q", m.Digest, b.Digest)
			}
			if b.Size < 0 {
				return fmt.Errorf("manifest %s: invalid blob size", m.Digest)
			}
			if !seen[b.Digest] {
				seen[b.Digest] = true
				pl.blobs = append(pl.blobs, b)
				pl.total += b.Size
			}
		}
		return nil
	}
	if !upstream.IsIndex(top.MediaType) {
		return pl, addBlobs(top)
	}
	idx, err := top.Parse()
	if err != nil {
		return nil, err
	}
	want := map[string]bool{}
	for _, p := range platforms {
		want[p] = true
	}
	selected := map[string]bool{}
	var keep []upstream.Descriptor
	for _, d := range idx.Manifests {
		if upstream.IsAttestation(d) {
			continue
		}
		if len(want) > 0 && !platformMatch(want, d.Platform) {
			continue
		}
		selected[d.Digest] = true
		keep = append(keep, d)
	}
	// Attestations (provenance / SBOM) follow the platforms they describe.
	for _, d := range idx.Manifests {
		if upstream.IsAttestation(d) && selected[d.Annotations["vnd.docker.reference.digest"]] {
			keep = append(keep, d)
		}
	}
	if len(keep) == 0 {
		return nil, fmt.Errorf("%w: none of the platforms %s is in the source index (available: %s)", ErrInvalid,
			strings.Join(platforms, ", "), strings.Join(indexPlatforms(idx), ", "))
	}
	if len(keep) > MaxPlatforms {
		return nil, fmt.Errorf("the index has %d manifests; at most %d can be imported, select platforms", len(keep), MaxPlatforms)
	}
	if len(keep) != len(idx.Manifests) {
		body, err := filterIndex(top.Body, keep)
		if err != nil {
			return nil, err
		}
		pl.topBody = body
		pl.total = int64(len(body))
	}
	for _, d := range keep {
		if !docker.ValidDigest(d.Digest) {
			return nil, fmt.Errorf("index: unsupported child digest %q", d.Digest)
		}
		m, err := c.Manifest(ctx, ref, d.Digest)
		if err != nil {
			return nil, err
		}
		pl.children = append(pl.children, m)
		pl.total += int64(len(m.Body))
		if err := addBlobs(m); err != nil {
			return nil, err
		}
	}
	return pl, nil
}

func platformMatch(want map[string]bool, p *upstream.Platform) bool {
	if p == nil {
		return false
	}
	full := strings.ToLower(p.String())
	return want[full] || (p.Variant != "" && want[strings.ToLower(p.OS+"/"+p.Architecture)])
}

func indexPlatforms(idx *upstream.ParsedManifest) []string {
	var out []string
	for _, d := range idx.Manifests {
		if !upstream.IsAttestation(d) && d.Platform != nil {
			out = append(out, d.Platform.String())
		}
	}
	return out
}

// filterIndex rewrites an index body keeping only the given entries (other
// fields untouched).
func filterIndex(body []byte, keep []upstream.Descriptor) ([]byte, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, err
	}
	var entries []json.RawMessage
	if err := json.Unmarshal(raw["manifests"], &entries); err != nil {
		return nil, err
	}
	want := map[string]bool{}
	for _, d := range keep {
		want[d.Digest] = true
	}
	var out []json.RawMessage
	for _, e := range entries {
		var d upstream.Descriptor
		if json.Unmarshal(e, &d) == nil && want[d.Digest] {
			out = append(out, e)
		}
	}
	raw["manifests"], _ = json.Marshal(out)
	return json.MarshalIndent(raw, "", "  ")
}

// progress throttles progress writes of a running job.
type progress struct {
	s    *Service
	j    *store.ImageImport
	last time.Time
}

func (p *progress) add(n int64) {
	p.j.BytesDone += n
	if time.Since(p.last) >= time.Second {
		p.flush()
	}
}

func (p *progress) flush() {
	p.last = time.Now()
	_ = p.s.d.Store.UpdateImageImportProgress(context.Background(), p.j)
}

type countingReader struct {
	r io.Reader
	p *progress
}

func (c *countingReader) Read(b []byte) (int, error) {
	n, err := c.r.Read(b)
	if n > 0 {
		c.p.add(int64(n))
	}
	return n, err
}

// execute runs a job (the caller records the outcome).
func (s *Service) execute(ctx context.Context, j *store.ImageImport, creds *upstream.Credentials) error {
	p, err := s.d.Store.GetProject(ctx, j.ProjectID)
	if err != nil {
		return err
	}
	if !store.ImagesAllowed(p) {
		return docker.ErrImagesRefused
	}
	ref, err := s.ParseSource(j.Source)
	if err != nil {
		return err
	}
	c := s.client(creds)
	pl, err := s.buildPlan(ctx, c, ref, j.Platforms)
	if err != nil {
		return err
	}
	j.SourceDigest = pl.top.Digest
	j.BytesTotal, j.BlobsTotal = pl.total, len(pl.blobs)
	if max := s.maxBytes(); pl.total > max {
		return fmt.Errorf("the image is %s, more than the import limit %s (imports.max_bytes); select fewer platforms",
			upstream.FormatSize(pl.total), upstream.FormatSize(max))
	}
	pr := &progress{s: s, j: j}
	pr.flush()
	// Blobs the project already holds are linked without a transfer; the
	// rest must fit into the quota (checked again for every blob).
	var missing []upstream.Descriptor
	for _, b := range pl.blobs {
		ok, err := s.reg.LinkExistingBlob(ctx, p, j.TargetRepository, b.Digest)
		if err != nil {
			return err
		}
		if ok {
			j.BlobsSkipped++
			j.BlobsDone++
			j.BytesDone += b.Size
			continue
		}
		missing = append(missing, b)
	}
	if q := p.EffectiveQuota(); q > 0 {
		var need int64
		for _, b := range missing {
			need += b.Size
		}
		used, err := s.d.Store.Quota().Usage(ctx, p.ID, "")
		if err != nil {
			return err
		}
		if used+need > q {
			return &store.QuotaError{Quota: q, Used: used, Requested: need}
		}
	}
	pr.flush()
	for _, b := range missing {
		if err := s.copyBlob(ctx, c, ref, p, j.TargetRepository, b, pr); err != nil {
			return fmt.Errorf("blob %s: %w", b.Digest, err)
		}
		j.BlobsDone++
		pr.flush()
	}
	for _, m := range pl.children {
		if _, err := s.reg.ImportManifest(ctx, p, j.TargetRepository, m.Digest, m.MediaType, m.Body); err != nil {
			return fmt.Errorf("manifest %s: %w", m.Digest, err)
		}
		j.BytesDone += int64(len(m.Body))
	}
	refTag := j.TargetTag
	if refTag == "" {
		refTag = docker.DigestOf(pl.topBody)
	}
	a, err := s.reg.ImportManifest(ctx, p, j.TargetRepository, refTag, pl.top.MediaType, pl.topBody)
	if err != nil {
		return fmt.Errorf("manifest: %w", err)
	}
	j.BytesDone += int64(len(pl.topBody))
	j.ManifestDigest = a.Digest
	return nil
}

// copyBlob streams one blob from upstream into the project.
func (s *Service) copyBlob(ctx context.Context, c *upstream.Registry, ref upstream.Ref, p *store.Project, repo string, b upstream.Descriptor, pr *progress) error {
	body, n, err := c.Blob(ctx, ref, b.Digest)
	if err != nil {
		return err
	}
	defer body.Close()
	if n >= 0 && n != b.Size {
		return fmt.Errorf("upstream sends %d bytes, the manifest says %d", n, b.Size)
	}
	start := pr.j.BytesDone
	err = s.reg.ImportBlob(ctx, p, repo, b.Digest, b.Size, &countingReader{r: body, p: pr})
	if err != nil {
		pr.j.BytesDone = start
		return err
	}
	pr.j.BytesDone = start + b.Size
	return nil
}

// saveWatch creates or updates the upstream watch of a finished import.
func (s *Service) saveWatch(ctx context.Context, j *store.ImageImport, t task) (int64, error) {
	ref, err := upstream.ParseRef(j.Source)
	if err != nil {
		return 0, err
	}
	policy := store.PolicyDigest
	if ref.Tag != "" && upstream.IsVersion(ref.Tag) {
		policy = store.PolicySemver
	}
	cur := ref.Tag
	if cur == "" {
		return 0, nil // by digest only: nothing to compare with
	}
	w, err := s.d.Store.FindWatch(ctx, j.ProjectID, store.WatchImage, store.FormatDocker, j.TargetRepository, ref.Repo())
	if errors.Is(err, store.ErrNotFound) {
		w = &store.UpstreamWatch{ProjectID: j.ProjectID, Kind: store.WatchImage, Format: store.FormatDocker, Name: j.TargetRepository,
			Upstream: ref.Repo(), Policy: policy, Current: cur, CurrentDigest: j.SourceDigest, Enabled: true, AutoImport: t.autoWatch,
			CreatedBy: t.principal.Name}
		if err := s.d.Store.CreateWatch(ctx, w); err != nil {
			return 0, err
		}
		return w.ID, nil
	}
	if err != nil {
		return 0, err
	}
	// The imported version becomes the current one when it is not older.
	if w.Policy == store.PolicyDigest || upstream.CompareVersions(cur, w.Current) >= 0 {
		w.Current, w.CurrentDigest = cur, j.SourceDigest
		if w.Policy == store.PolicySemver && !upstream.IsVersion(cur) {
			w.Policy = store.PolicyDigest
		}
	}
	if j.WatchID == nil {
		w.AutoImport = w.AutoImport || t.autoWatch
	}
	if err := s.d.Store.UpdateWatchSettings(ctx, w); err != nil {
		return 0, err
	}
	return w.ID, nil
}

// PlatformInfo is one platform of an inspected index.
type PlatformInfo struct {
	Platform string `json:"platform"`
	Digest   string `json:"digest"`
	Size     int64  `json:"size"`
}

// Inspection describes a source image before import.
type Inspection struct {
	Source           string         `json:"source"`
	Digest           string         `json:"digest"`
	MediaType        string         `json:"media_type"`
	Index            bool           `json:"index"`
	Platforms        []PlatformInfo `json:"platforms"`
	Attestations     int            `json:"attestations"`
	Size             int64          `json:"size"` // all platforms, without attestations
	MaxBytes         int64          `json:"max_bytes"`
	TargetRepository string         `json:"target_repository"`
	TargetTag        string         `json:"target_tag"`
}

// Inspect fetches the source manifest and estimates the import.
func (s *Service) Inspect(ctx context.Context, src string, creds *upstream.Credentials) (*Inspection, error) {
	ref, err := s.ParseSource(src)
	if err != nil {
		return nil, err
	}
	c := s.client(creds)
	top, err := c.Manifest(ctx, ref, ref.Reference())
	if err != nil {
		return nil, err
	}
	out := &Inspection{Source: ref.String(), Digest: top.Digest, MediaType: top.MediaType, Index: upstream.IsIndex(top.MediaType),
		Platforms: []PlatformInfo{}, MaxBytes: s.maxBytes(), TargetRepository: DefaultRepository(ref), TargetTag: ref.Tag}
	size := func(m *upstream.Manifest) (int64, error) {
		pm, err := m.Parse()
		if err != nil {
			return 0, err
		}
		n := int64(len(m.Body))
		if pm.Config != nil {
			n += pm.Config.Size
		}
		for _, l := range pm.Layers {
			n += l.Size
		}
		return n, nil
	}
	if !out.Index {
		n, err := size(top)
		if err != nil {
			return nil, err
		}
		out.Size = n
		return out, nil
	}
	idx, err := top.Parse()
	if err != nil {
		return nil, err
	}
	out.Size = int64(len(top.Body))
	for _, d := range idx.Manifests {
		if upstream.IsAttestation(d) {
			out.Attestations++
			continue
		}
		if len(out.Platforms) >= MaxPlatforms || !docker.ValidDigest(d.Digest) {
			continue
		}
		pi := PlatformInfo{Platform: d.Platform.String(), Digest: d.Digest}
		if m, err := c.Manifest(ctx, ref, d.Digest); err == nil {
			if n, err := size(m); err == nil {
				pi.Size = n
			}
		} else {
			return nil, err
		}
		out.Size += pi.Size
		out.Platforms = append(out.Platforms, pi)
	}
	return out, nil
}
