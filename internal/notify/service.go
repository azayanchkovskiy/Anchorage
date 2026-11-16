package notify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"anchorage/internal/app"
	"anchorage/internal/store"
)

// QueueSize bounds the event queue; events beyond it are dropped (counted).
const QueueSize = 1000

// PolicyBlockInterval is the minimum time between two policy_block
// notifications about the same artifact.
const PolicyBlockInterval = time.Hour

type job struct {
	event      string
	reportID   int64
	projectID  int64
	artifactID int64
	reason     string
	principal  string
	upstream   *UpstreamInfo // upstream_new_version
}

// Service queues notification events and delivers them asynchronously.
// It implements scan.Notifier.
type Service struct {
	d   *app.Deps
	log *slog.Logger

	// Delivery parameters (tests may change them before Start).
	Workers int
	Retries int             // retries after the first attempt
	Backoff []time.Duration // wait before retry i (last value repeats)
	Timeout time.Duration   // per attempt
	Now     func() time.Time

	client        *http.Client // guarded: public addresses only
	trustedClient *http.Client // configured Telegram API, allow_private_webhooks

	queue   chan job
	dropped atomic.Int64

	mu       sync.Mutex
	inflight map[string]bool     // channel+report deliveries in progress
	blocked  map[int64]time.Time // artifact -> last policy_block notification
	started  bool
	idle     *sync.Cond
	pending  int
}

// New creates the service; call Start to process the queue.
func New(d *app.Deps) *Service {
	log := d.Log
	if log == nil {
		log = slog.Default()
	}
	s := &Service{
		d: d, log: log.With("component", "notify"),
		Workers: 2, Retries: 3, Backoff: []time.Duration{time.Second, 2 * time.Second, 4 * time.Second}, Timeout: 10 * time.Second,
		Now:    time.Now,
		client: newClient(true), trustedClient: newClient(false),
		queue: make(chan job, QueueSize), inflight: map[string]bool{}, blocked: map[int64]time.Time{},
	}
	s.idle = sync.NewCond(&s.mu)
	return s
}

// SetHTTPClient replaces both HTTP clients (tests: trust a TLS test server).
func (s *Service) SetHTTPClient(c *http.Client) { s.client, s.trustedClient = c, c }

var registry sync.Map // *app.Deps -> *Service

// Attach makes s the service returned by For(d).
func Attach(d *app.Deps, s *Service) { registry.Store(d, s) }

// For returns the service attached to d, creating (and attaching) an
// unstarted one if none is: test messages are sent synchronously and work
// without Start.
func For(d *app.Deps) *Service {
	if v, ok := registry.Load(d); ok {
		return v.(*Service)
	}
	v, _ := registry.LoadOrStore(d, New(d))
	return v.(*Service)
}

func (s *Service) allowPrivate() bool {
	return s.d.Config != nil && s.d.Config.Notifications.AllowPrivateWebhooks
}

// AllowPrivate reports whether webhooks may target private addresses.
func (s *Service) AllowPrivate() bool { return s.allowPrivate() }

func (s *Service) telegramBase() string {
	if s.d.Config != nil && s.d.Config.Notifications.TelegramAPIURL != "" {
		return strings.TrimRight(s.d.Config.Notifications.TelegramAPIURL, "/")
	}
	return DefaultTelegramAPI
}

// telegramTrusted: an explicitly configured Bot API URL (local Bot API
// server, proxy) is trusted by the administrator.
func (s *Service) telegramTrusted() bool {
	return s.d.Config != nil && s.d.Config.Notifications.TelegramAPIURL != ""
}

// Dropped returns the number of events dropped because the queue was full.
func (s *Service) Dropped() int64 { return s.dropped.Load() }

func (s *Service) enqueue(j job) {
	s.mu.Lock()
	s.pending++
	s.mu.Unlock()
	select {
	case s.queue <- j:
	default:
		s.done()
		if n := s.dropped.Add(1); n == 1 || n%100 == 0 {
			s.log.Warn("notification queue full, event dropped", "event", j.event, "dropped_total", n)
		}
	}
}

func (s *Service) done() {
	s.mu.Lock()
	s.pending--
	if s.pending == 0 {
		s.idle.Broadcast()
	}
	s.mu.Unlock()
}

// Wait blocks until the queue is empty and no event is being processed
// (tests).
func (s *Service) Wait() {
	s.mu.Lock()
	for s.pending > 0 {
		s.idle.Wait()
	}
	s.mu.Unlock()
}

// ScanFinished implements scan.Notifier.
func (s *Service) ScanFinished(reportID int64) {
	s.enqueue(job{event: EventScanVulnerable, reportID: reportID})
}

// PullBlocked implements scan.Notifier. At most one notification per
// artifact per PolicyBlockInterval is queued.
func (s *Service) PullBlocked(projectID, artifactID int64, reason, principal string) {
	now := s.Now()
	s.mu.Lock()
	if last, ok := s.blocked[artifactID]; ok && now.Sub(last) < PolicyBlockInterval {
		s.mu.Unlock()
		return
	}
	s.blocked[artifactID] = now
	if len(s.blocked) > 10000 {
		for id, t := range s.blocked {
			if now.Sub(t) >= PolicyBlockInterval {
				delete(s.blocked, id)
			}
		}
	}
	s.mu.Unlock()
	s.enqueue(job{event: EventPolicyBlock, projectID: projectID, artifactID: artifactID, reason: reason, principal: principal})
}

// Start runs the workers until ctx is cancelled (blocks).
func (s *Service) Start(ctx context.Context) {
	s.mu.Lock()
	if s.started {
		s.mu.Unlock()
		return
	}
	s.started = true
	s.mu.Unlock()
	n := s.Workers
	if n < 1 {
		n = 1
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
				case j := <-s.queue:
					s.handle(ctx, j)
					s.done()
				}
			}
		}()
	}
	wg.Wait()
}

func (s *Service) handle(ctx context.Context, j job) {
	defer func() {
		if r := recover(); r != nil {
			s.log.Error("notification handler panic", "panic", r)
		}
	}()
	var err error
	switch j.event {
	case EventScanVulnerable:
		err = s.HandleScanFinished(ctx, j.reportID)
	case EventPolicyBlock:
		err = s.HandlePullBlocked(ctx, j.projectID, j.artifactID, j.reason, j.principal)
	case EventUpstreamNewVersion:
		_, err = s.HandleNewVersion(ctx, j.projectID, j.upstream)
	}
	if err != nil && ctx.Err() == nil {
		s.log.Error("notification", "event", j.event, "err", err)
	}
}

// target is a channel ready for delivery.
type target struct {
	ch  *store.NotifyChannel
	cfg Config
}

// channelsFor returns the enabled channels subscribed to event that apply
// to the project: its own channels plus the global ones unless the
// project opted out.
func (s *Service) channelsFor(ctx context.Context, projectID int64, event string) ([]*store.NotifyChannel, error) {
	own, err := s.d.Store.ListNotifyChannels(ctx, &projectID)
	if err != nil {
		return nil, err
	}
	all := own
	inherit, err := s.d.Store.ProjectNotifyInherit(ctx, projectID)
	if err != nil {
		return nil, err
	}
	if inherit {
		global, err := s.d.Store.ListNotifyChannels(ctx, nil)
		if err != nil {
			return nil, err
		}
		all = append(all, global...)
	}
	var out []*store.NotifyChannel
	for _, c := range all {
		if !c.Enabled {
			continue
		}
		for _, e := range c.Events {
			if e == event {
				out = append(out, c)
				break
			}
		}
	}
	return out, nil
}

// reportData loads what a message needs about an artifact and its latest
// successful report.
type reportData struct {
	project *store.Project
	art     *store.Artifact
	report  *store.ScanReport
	vulns   []*store.Vulnerability
	tags    []string
}

func (s *Service) loadReport(ctx context.Context, r *store.ScanReport) (*reportData, error) {
	a, err := s.d.Store.GetArtifact(ctx, r.ArtifactID)
	if err != nil {
		return nil, err
	}
	p, err := s.d.Store.GetProject(ctx, a.ProjectID)
	if err != nil {
		return nil, err
	}
	vulns, err := s.d.Store.ListVulnerabilities(ctx, r.ID)
	if err != nil {
		return nil, err
	}
	rd := &reportData{project: p, art: a, report: r, vulns: vulns}
	if a.Format == store.FormatDocker {
		if tags, err := s.d.Store.ListDockerTags(ctx, a.ID); err == nil {
			rd.tags = tags
		}
	}
	return rd, nil
}

// HandleScanFinished delivers scan_vulnerable for a finished report to
// every applicable channel that has findings at or above its threshold.
// Each (channel, report) pair is delivered at most once.
func (s *Service) HandleScanFinished(ctx context.Context, reportID int64) error {
	r, err := s.d.Store.GetScanReport(ctx, reportID)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if r.Status != store.ScanSuccess {
		return nil
	}
	n := 0
	for _, c := range r.Summary {
		n += c
	}
	if n == 0 {
		return nil
	}
	rd, err := s.loadReport(ctx, r)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	chans, err := s.channelsFor(ctx, rd.project.ID, EventScanVulnerable)
	if err != nil {
		return err
	}
	for _, ch := range chans {
		msg := s.message(EventScanVulnerable, rd, ch.MinScore)
		if msg.Total == 0 {
			continue
		}
		s.deliverLogged(ctx, ch, msg, rd, &r.ID)
	}
	return nil
}

// HandlePullBlocked delivers policy_block about an artifact.
func (s *Service) HandlePullBlocked(ctx context.Context, projectID, artifactID int64, reason, principal string) error {
	r, err := s.d.Store.LatestScanReportWithStatus(ctx, artifactID, store.ScanSuccess)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	rd, err := s.loadReport(ctx, r)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	chans, err := s.channelsFor(ctx, rd.project.ID, EventPolicyBlock)
	if err != nil {
		return err
	}
	for _, ch := range chans {
		msg := s.message(EventPolicyBlock, rd, ch.MinScore)
		msg.Reason, msg.Principal = reason, principal
		s.deliverLogged(ctx, ch, msg, rd, nil)
	}
	return nil
}

// message builds the message for a channel threshold.
func (s *Service) message(event string, rd *reportData, minScore float64) *Message {
	a := rd.art
	m := &Message{Event: event, Project: rd.project.Name, MinScore: minScore, Summary: map[string]int{}, At: s.Now().UTC(),
		Artifact: ArtifactRef{Format: a.Format, Name: a.Name, Version: a.Version, Digest: a.Digest, Tags: rd.tags}}
	for _, v := range rd.vulns {
		if minScore > 0 && (v.Score == nil || *v.Score < minScore) {
			continue
		}
		m.Vulns = append(m.Vulns, VulnItem{ID: v.VulnID, Score: v.Score, Severity: v.Severity, Package: v.Package,
			Installed: v.InstalledVersion, Fixed: v.FixedVersion, URL: v.URL})
		m.Summary[v.Severity]++
		m.Total++
		if v.Score != nil && (m.MaxScore == nil || *v.Score > *m.MaxScore) {
			x := *v.Score
			m.MaxScore = &x
		}
	}
	sortVulns(m.Vulns)
	m.Link = ArtifactLink(s.externalURL(), rd.project.Name, a)
	return m
}

func (s *Service) externalURL() string {
	if s.d.Config == nil {
		return ""
	}
	return strings.TrimRight(s.d.Config.ExternalURL, "/")
}

// ArtifactLink returns the UI address of an artifact: the image in the
// project's images tab, or the package page of its ecosystem.
func ArtifactLink(base, project string, a *store.Artifact) string {
	if base == "" {
		return ""
	}
	if a.Format == store.FormatDocker {
		q := url.Values{"repo": {a.Name}}
		if a.Digest != "" {
			q.Set("digest", a.Digest)
		}
		return base + "/#/projects/" + url.PathEscape(project) + "/images?" + q.Encode()
	}
	for _, e := range store.Ecosystems {
		if e.Format == a.Format {
			return base + "/#/packages/" + e.ID + "/" + url.PathEscape(a.Name)
		}
	}
	return base + "/#/projects/" + url.PathEscape(project)
}

func artifactResource(project string, a *store.Artifact) string {
	return a.Format + ":" + project + "/" + a.Name + "@" + a.Version
}

// deliverLogged sends msg to ch (deduplicated by channel and report when
// reportID is set) and writes the outcome to the notification log.
//
// The log entry belongs to the channel's scope: deliveries of a global
// channel are logged with project_id NULL (visible to administrators only;
// the project is kept in context_project_id), so project managers never see
// the errors of channels they cannot manage.
func (s *Service) deliverLogged(ctx context.Context, ch *store.NotifyChannel, msg *Message, rd *reportData, reportID *int64) {
	entry := &store.NotifyLogEntry{ChannelID: ch.ID, ChannelName: ch.Name, Type: ch.Type, ProjectID: ch.ProjectID, Event: msg.Event,
		Artifact: artifactResource(rd.project.Name, rd.art), ArtifactID: &rd.art.ID, ReportID: reportID, ContextProjectID: &rd.project.ID}
	db := context.WithoutCancel(ctx)
	if reportID != nil {
		key := fmt.Sprintf("%d/%d/%s", ch.ID, *reportID, msg.Event)
		s.mu.Lock()
		busy := s.inflight[key]
		if !busy {
			s.inflight[key] = true
		}
		s.mu.Unlock()
		if busy {
			return
		}
		defer func() { s.mu.Lock(); delete(s.inflight, key); s.mu.Unlock() }()
		sent, err := s.d.Store.NotifyAlreadySent(db, ch.ID, *reportID, msg.Event)
		if err != nil {
			s.log.Error("notification dedupe", "err", err)
			return
		}
		if sent {
			entry.Status, entry.Error = store.NotifySkipped, "уже отправлено по этому отчёту"
			_ = s.d.Store.AddNotifyLog(db, entry)
			return
		}
	}
	err := s.Send(ctx, ch, msg)
	entry.Status = store.NotifySent
	if err != nil {
		entry.Status, entry.Error = store.NotifyFailed, err.Error()
	}
	if lerr := s.d.Store.AddNotifyLog(db, entry); lerr != nil {
		s.log.Error("notification log", "err", lerr)
	}
}

// Send delivers msg to ch (decrypting its config) with retries.
func (s *Service) Send(ctx context.Context, ch *store.NotifyChannel, msg *Message) error {
	cfg, err := Open(s.d.Secrets, ch.Type, ch.Config)
	if err != nil {
		return fmt.Errorf("не удалось расшифровать настройки канала: %v", err)
	}
	req, err := s.build(ch.Type, cfg, msg)
	if err != nil {
		return err
	}
	return s.deliver(ctx, req, cfg.secretValues())
}

// TestResult is the outcome of a test message.
type TestResult struct {
	Status string `json:"status"` // sent | failed
	Error  string `json:"error,omitempty"`
}

// Test sends a test message to ch synchronously (no retries) and logs it.
func (s *Service) Test(ctx context.Context, ch *store.NotifyChannel) TestResult {
	msg := &Message{Event: EventTest, Test: true, At: s.Now().UTC(), Summary: map[string]int{}}
	msg.Project = "—"
	if ch.ProjectID != nil {
		if p, err := s.d.Store.GetProject(ctx, *ch.ProjectID); err == nil {
			msg.Project = p.Name
		}
	}
	msg.Link = s.externalURL()
	err := s.sendNoRetry(ctx, ch, msg)
	res := TestResult{Status: store.NotifySent}
	if err != nil {
		res = TestResult{Status: store.NotifyFailed, Error: err.Error()}
	}
	_ = s.d.Store.AddNotifyLog(context.WithoutCancel(ctx), &store.NotifyLogEntry{ChannelID: ch.ID, ChannelName: ch.Name, Type: ch.Type,
		ProjectID: ch.ProjectID, Event: EventTest, Status: res.Status, Error: res.Error})
	return res
}

func (s *Service) sendNoRetry(ctx context.Context, ch *store.NotifyChannel, msg *Message) error {
	cfg, err := Open(s.d.Secrets, ch.Type, ch.Config)
	if err != nil {
		return fmt.Errorf("не удалось расшифровать настройки канала: %v", err)
	}
	req, err := s.build(ch.Type, cfg, msg)
	if err != nil {
		return err
	}
	return redact(s.once(ctx, req), cfg.secretValues())
}

// MarshalStoredConfig is a helper for tests and the API: seal cfg for typ.
func (s *Service) MarshalStoredConfig(typ string, cfg Config) (json.RawMessage, error) {
	return Seal(s.d.Secrets, typ, cfg)
}
