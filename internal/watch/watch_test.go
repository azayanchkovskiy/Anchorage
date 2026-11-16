package watch

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"anchorage/internal/app"
	"anchorage/internal/auth"
	"anchorage/internal/config"
	"anchorage/internal/imports"
	"anchorage/internal/notify"
	"anchorage/internal/registry/docker"
	"anchorage/internal/secrets"
	"anchorage/internal/storage"
	"anchorage/internal/store"
	"anchorage/internal/store/storetest"
	"anchorage/internal/upstream/upstreamtest"
)

type fakeNotifier struct {
	mu   sync.Mutex
	sent []*notify.UpstreamInfo
	proj []int64
}

func (f *fakeNotifier) NewVersion(projectID int64, info *notify.UpstreamInfo) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sent = append(f.sent, info)
	f.proj = append(f.proj, projectID)
}

func (f *fakeNotifier) count() int { f.mu.Lock(); defer f.mu.Unlock(); return len(f.sent) }
func (f *fakeNotifier) last() *notify.UpstreamInfo {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.sent[len(f.sent)-1]
}

type env struct {
	t    *testing.T
	d    *app.Deps
	c    *Checker
	n    *fakeNotifier
	up   *upstreamtest.Registry
	pkg  *httptest.Server
	proj *store.Project
	imp  *imports.Service
}

// packageUpstream serves PyPI, Packagist p2, npm and GOPROXY version lists
// whose contents tests can change.
type packageUpstream struct {
	mu   sync.Mutex
	docs map[string]string
}

func (p *packageUpstream) set(path, body string) { p.mu.Lock(); p.docs[path] = body; p.mu.Unlock() }

func (p *packageUpstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	b, ok := p.docs[r.URL.EscapedPath()]
	p.mu.Unlock()
	if !ok {
		http.NotFound(w, r)
		return
	}
	_, _ = io.WriteString(w, b)
}

func newEnv(t *testing.T) (*env, *packageUpstream) {
	t.Helper()
	st, err := storetest.Open(t)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	blobs, _ := storage.NewFS(t.TempDir())
	box, _ := secrets.New("test-key")
	cfg := config.Default()
	cfg.ExternalURL = "https://registry.example"
	cfg.Notifications.AllowPrivateWebhooks = true
	d := &app.Deps{Config: cfg, Store: st, Blobs: blobs, Auth: auth.New(st), Scans: app.NoopScans{}, Policy: app.AllowAll{}, Secrets: box,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	p := &store.Project{Name: "svc"}
	if err := st.CreateProject(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	up := upstreamtest.New(t)
	pu := &packageUpstream{docs: map[string]string{}}
	ps := httptest.NewTLSServer(pu)
	t.Cleanup(ps.Close)
	imp := imports.New(d, docker.New(d))
	imp.HTTP = up.Client()
	imp.AllowHost = func(string) bool { return true }
	ictx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { imp.Start(ictx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	c := New(d, imp)
	n := &fakeNotifier{}
	c.Notify = n
	c.HTTP = up.Client()
	c.AllowImageHost = func(string) bool { return true }
	c.AllowPackageHost = func(string, string) bool { return true }
	c.Limiter = nil
	return &env{t: t, d: d, c: c, n: n, up: up, pkg: ps, proj: p, imp: imp}, pu
}

func (e *env) watch(w *store.UpstreamWatch) *store.UpstreamWatch {
	e.t.Helper()
	w.ProjectID, w.Enabled = e.proj.ID, true
	if err := e.d.Store.CreateWatch(context.Background(), w); err != nil {
		e.t.Fatal(err)
	}
	return w
}

func (e *env) check(w *store.UpstreamWatch) *Result {
	e.t.Helper()
	w, err := e.d.Store.GetWatch(context.Background(), w.ID)
	if err != nil {
		e.t.Fatal(err)
	}
	res, err := e.c.Check(context.Background(), w)
	if err != nil {
		e.t.Fatal(err)
	}
	return res
}

func TestImageSemverWatch(t *testing.T) {
	e, _ := newEnv(t)
	for _, tag := range []string{"1.27", "1.27.3", "1.28-alpine", "1.29-rc1", "latest"} {
		e.up.AddImage("library/nginx", tag, "linux/amd64", 10)
	}
	w := e.watch(&store.UpstreamWatch{Kind: store.WatchImage, Format: store.FormatDocker, Name: "nginx", Upstream: e.up.Host + "/library/nginx",
		Policy: store.PolicySemver, Current: "1.27"})
	if r := e.check(w); r.New != "" || e.n.count() != 0 {
		t.Fatalf("no newer 1.x tag of the same shape: %+v", r)
	}
	e.up.AddImage("library/nginx", "1.28", "linux/amd64", 10)
	if r := e.check(w); r.New != "1.28" || !r.Notified || e.n.count() != 1 {
		t.Fatalf("1.28: %+v, %d", r, e.n.count())
	}
	info := e.n.last()
	if info.Current != "1.27" || info.New != "1.28" || info.Name != "nginx" || info.Kind != "image" || e.n.proj[0] != e.proj.ID {
		t.Fatalf("info %+v", info)
	}
	// Once per version.
	if r := e.check(w); r.Notified || e.n.count() != 1 {
		t.Fatalf("repeated: %+v", r)
	}
	got, _ := e.d.Store.GetWatch(context.Background(), w.ID)
	if got.Latest != "1.28" || got.LastNotified != "1.28" || got.LastChecked == nil || got.Current != "1.27" {
		t.Fatalf("recorded %+v", got)
	}
	e.up.AddImage("library/nginx", "1.30", "linux/amd64", 10)
	if r := e.check(w); r.New != "1.30" || e.n.count() != 2 {
		t.Fatalf("1.30: %+v", r)
	}
	// Variant tags follow their own line.
	wa := e.watch(&store.UpstreamWatch{Kind: store.WatchImage, Format: store.FormatDocker, Name: "nginx-alpine", Upstream: e.up.Host + "/library/nginx",
		Policy: store.PolicySemver, Current: "1.27-alpine"})
	if r := e.check(wa); r.New != "1.28-alpine" {
		t.Fatalf("alpine: %+v", r)
	}
}

func TestImageDigestWatchAndAutoImport(t *testing.T) {
	e, _ := newEnv(t)
	e.up.AddImage("library/alpine", "latest", "linux/amd64", 10)
	w := e.watch(&store.UpstreamWatch{Kind: store.WatchImage, Format: store.FormatDocker, Name: "alpine", Upstream: e.up.Host + "/library/alpine",
		Policy: store.PolicyDigest, Current: "latest", AutoImport: true})
	if r := e.check(w); r.Notified {
		t.Fatal("first check is the baseline")
	}
	if r := e.check(w); r.Notified {
		t.Fatal("unchanged digest notified")
	}
	im := e.up.AddImage("library/alpine", "latest", "linux/amd64", 20)
	r := e.check(w)
	if !r.Notified || r.New != im.Digest || r.ImportID == 0 || e.n.count() != 1 || !e.n.last().AutoImport {
		t.Fatalf("new digest: %+v", r)
	}
	e.imp.Wait()
	j, _ := e.d.Store.GetImageImport(context.Background(), r.ImportID)
	if j.Status != store.ImportDone || j.ManifestDigest != im.Digest || j.CreatedBy != "system" {
		t.Fatalf("auto import %+v", j)
	}
	a, err := e.d.Store.ResolveDockerTag(context.Background(), e.proj.ID, "alpine", "latest")
	if err != nil || a.Digest != im.Digest {
		t.Fatalf("imported tag: %v", err)
	}
	got, _ := e.d.Store.GetWatch(context.Background(), w.ID)
	if got.CurrentDigest != im.Digest {
		t.Fatalf("current digest after the import: %+v", got)
	}
	if r := e.check(w); r.Notified || e.n.count() != 1 {
		t.Fatalf("after import: %+v", r)
	}
}

func TestPackageWatches(t *testing.T) {
	e, pu := newEnv(t)
	base := e.pkg.URL
	pu.set("/pypi/requests/json", `{"releases":{"2.31.0":[{}],"2.32.0":[{}],"2.33.0rc1":[{}],"2.40.0":[{"yanked":true}]}}`)
	pu.set("/p2/acme/lib.json", `{"packages":{"acme/lib":[{"version":"v1.4.0"},{"version":"1.3.0"},{"version":"dev-main"}]}}`)
	pu.set("/left-pad", `{"versions":{"1.3.0":{},"1.4.0":{},"2.0.0":{"deprecated":"do not use"}}}`)
	pu.set("/github.com/!azure/sdk/@v/list", "v1.0.0\nv1.1.0\nv1.2.0-beta.1\n")
	cases := []struct {
		format, name, current, want string
	}{
		{store.FormatPyPI, "requests", "2.31.0", "2.32.0"},
		{store.FormatComposer, "acme/lib", "1.3.0", "v1.4.0"},
		{store.FormatNpm, "left-pad", "1.3.0", "1.4.0"},
		{store.FormatGo, "github.com/Azure/sdk", "v1.0.0", "v1.1.0"},
	}
	for _, c := range cases {
		w := e.watch(&store.UpstreamWatch{Kind: store.WatchPackage, Format: c.format, Name: c.name, Upstream: base, Policy: store.PolicySemver, Current: c.current})
		r := e.check(w)
		if r.New != c.want || !r.Notified {
			t.Fatalf("%s %s: %+v", c.format, c.name, r)
		}
		if r := e.check(w); r.Notified {
			t.Fatalf("%s: notified twice", c.format)
		}
	}
	if e.n.count() != len(cases) {
		t.Fatalf("notifications: %d", e.n.count())
	}
	// A newer version stored in the project (proxied) advances current.
	_ = e.d.Store.UpsertArtifact(context.Background(), &store.Artifact{ProjectID: e.proj.ID, Format: store.FormatPyPI, Name: "requests", Version: "2.32.0"})
	w, _ := e.d.Store.FindWatch(context.Background(), e.proj.ID, store.WatchPackage, store.FormatPyPI, "requests", base)
	if r := e.check(w); r.New != "" {
		t.Fatalf("up to date: %+v", r)
	}
	got, _ := e.d.Store.GetWatch(context.Background(), w.ID)
	if got.Current != "2.32.0" {
		t.Fatalf("current %q", got.Current)
	}
	// Without a current version the newest stable one is the baseline.
	wb := e.watch(&store.UpstreamWatch{Kind: store.WatchPackage, Format: store.FormatNpm, Name: "left-pad", Upstream: base + "/", Policy: store.PolicySemver})
	if r := e.check(wb); r.Notified {
		t.Fatal("baseline notified")
	}
	got, _ = e.d.Store.GetWatch(context.Background(), wb.ID)
	if got.Current != "1.4.0" {
		t.Fatalf("baseline %q", got.Current)
	}
}

func TestHostedPackageWatch(t *testing.T) {
	e, _ := newEnv(t)
	ctx := context.Background()
	lib := &store.Project{Name: "libs", Kind: store.KindPackages, Internal: true}
	priv := &store.Project{Name: "secret", Kind: store.KindPackages}
	_ = e.d.Store.CreateProject(ctx, lib)
	_ = e.d.Store.CreateProject(ctx, priv)
	v1 := &store.Artifact{ProjectID: lib.ID, Format: store.FormatPyPI, Name: "corelib", Version: "1.0.0"}
	_ = e.d.Store.UpsertArtifact(ctx, v1)
	// The project's robot downloaded 1.0.0.
	rb := &store.Robot{Name: "robot$svc+ci", ProjectID: &e.proj.ID}
	if err := e.d.Store.CreateRobot(ctx, rb); err != nil {
		t.Fatal(err)
	}
	if err := e.d.Store.RecordUsage(ctx, []store.UsageEvent{{ArtifactID: v1.ID, ConsumerProjectID: e.proj.ID, Principal: rb.Name, At: time.Now()}}); err != nil {
		t.Fatal(err)
	}
	w := e.watch(&store.UpstreamWatch{Kind: store.WatchPackage, Format: store.FormatPyPI, Name: "corelib", Policy: store.PolicySemver})
	if r := e.check(w); r.Notified {
		t.Fatal("nothing newer yet")
	}
	// A newer version in a private project the consumer cannot see: no.
	_ = e.d.Store.UpsertArtifact(ctx, &store.Artifact{ProjectID: priv.ID, Format: store.FormatPyPI, Name: "corelib", Version: "9.0.0"})
	if r := e.check(w); r.Notified {
		t.Fatal("private version leaked")
	}
	_ = e.d.Store.UpsertArtifact(ctx, &store.Artifact{ProjectID: lib.ID, Format: store.FormatPyPI, Name: "corelib", Version: "1.1.0"})
	r := e.check(w)
	if !r.Notified || r.New != "1.1.0" || e.n.last().Current != "1.0.0" || e.n.last().Upstream != "" {
		t.Fatalf("%+v %+v", r, e.n.last())
	}
}

func TestRunDueAndJitter(t *testing.T) {
	e, pu := newEnv(t)
	pu.set("/pypi/a/json", `{"releases":{"1.0":[{}],"1.1":[{}]}}`)
	w := e.watch(&store.UpstreamWatch{Kind: store.WatchPackage, Format: store.FormatPyPI, Name: "a", Upstream: e.pkg.URL, Policy: store.PolicySemver, Current: "1.0"})
	e.c.Interval = time.Hour
	if n := e.c.RunDue(context.Background()); n != 1 || e.n.count() != 1 {
		t.Fatalf("first run: %d", n)
	}
	if n := e.c.RunDue(context.Background()); n != 0 {
		t.Fatalf("not due yet: %d", n)
	}
	now := time.Now()
	e.c.Now = func() time.Time { return now.Add(2 * time.Hour) }
	if n := e.c.RunDue(context.Background()); n != 1 || e.n.count() != 1 {
		t.Fatalf("due again: %d, notifications %d", n, e.n.count())
	}
	for id := int64(1); id < 200; id++ {
		if j := jitter(id, time.Hour); j < 54*time.Minute || j >= 66*time.Minute {
			t.Fatalf("jitter %d: %v", id, j)
		}
	}
	_ = w
}

// End to end through notify: project and inherited global channels
// subscribed to upstream_new_version get one signed webhook each, with
// the responsible person; channels without the event get nothing.
func TestNotificationRecipients(t *testing.T) {
	e, pu := newEnv(t)
	ctx := context.Background()
	pu.set("/pypi/django/json", `{"releases":{"4.2":[{}],"5.0":[{}]}}`)
	var mu sync.Mutex
	got := map[string][]map[string]any{}
	recv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		if r.Header.Get("X-Anchorage-Signature") == "" {
			t.Errorf("unsigned webhook")
		}
		mu.Lock()
		got[r.URL.Path] = append(got[r.URL.Path], m)
		mu.Unlock()
	}))
	defer recv.Close()
	svc := notify.New(e.d)
	svc.SetHTTPClient(recv.Client())
	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go svc.Start(sctx)
	e.c.Notify = svc
	mk := func(name string, project bool, events ...string) {
		cfg := notify.Config{URL: recv.URL + "/" + name, Secret: "hmac-secret"}
		raw, err := notify.Seal(e.d.Secrets, notify.TypeWebhook, cfg)
		if err != nil {
			t.Fatal(err)
		}
		c := &store.NotifyChannel{Type: notify.TypeWebhook, Name: name, Enabled: true, MinScore: 7, Events: events, Config: raw}
		if project {
			c.ProjectID = &e.proj.ID
		}
		if err := e.d.Store.CreateNotifyChannel(ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	mk("team", true, notify.EventUpstreamNewVersion)
	mk("infosec", false, notify.EventUpstreamNewVersion, notify.EventScanVulnerable)
	mk("vulns-only", false, notify.EventScanVulnerable)
	owner := &store.User{Username: "olga", DisplayName: "Ольга Иванова", Email: "olga@example.com"}
	_ = e.d.Store.CreateUser(ctx, owner)
	_ = e.d.Store.SetProjectOwner(ctx, e.proj.ID, owner.ID)
	w := e.watch(&store.UpstreamWatch{Kind: store.WatchPackage, Format: store.FormatPyPI, Name: "django", Upstream: e.pkg.URL, Policy: store.PolicySemver, Current: "4.2"})
	e.check(w)
	e.check(w)
	svc.Wait()
	mu.Lock()
	defer mu.Unlock()
	if len(got["/team"]) != 1 || len(got["/infosec"]) != 1 || len(got["/vulns-only"]) != 0 {
		t.Fatalf("deliveries: %v", got)
	}
	m := got["/team"][0]
	up, _ := m["upstream"].(map[string]any)
	if m["event"] != notify.EventUpstreamNewVersion || m["project"] != "svc" || up["new"] != "5.0" || up["current"] != "4.2" ||
		up["owner"] != "olga" || !strings.Contains(m["link"].(string), "/#/packages/") {
		t.Fatalf("payload %v", m)
	}
	log, _ := e.d.Store.ListNotifyLog(ctx, nil, 10)
	if len(log) != 2 {
		t.Fatalf("log entries %d", len(log))
	}
}

func TestNotifyTexts(t *testing.T) {
	u := &notify.UpstreamInfo{Kind: "image", Format: "docker", Name: "nginx", Upstream: "docker.io/library/nginx", Policy: "semver",
		Current: "1.27", New: "1.28", Owner: "olga", OwnerName: "Ольга", UpstreamLink: "https://hub.docker.com/_/nginx/tags?name=1.28"}
	m := &notify.Message{Event: notify.EventUpstreamNewVersion, Project: "svc<x>", Upstream: u, Link: "https://registry.example/#/projects/svc/images?repo=nginx"}
	tg := m.TelegramText()
	for _, s := range []string{"доступна новая версия", "1.27", "1.28", "Ответственный: Ольга (@olga)", "svc&lt;x&gt;", "Открыть в Anchorage"} {
		if !strings.Contains(tg, s) {
			t.Fatalf("telegram: no %q in %s", s, tg)
		}
	}
	if s := m.SlackText(); !strings.Contains(s, "*`1.28`*") || !strings.Contains(s, "@olga") {
		t.Fatalf("slack: %s", s)
	}
	if s := m.BitrixText(); !strings.Contains(s, "[B]1.28[/B]") || !strings.Contains(s, "[URL=") {
		t.Fatalf("bitrix: %s", s)
	}
	var wb map[string]any
	_ = json.Unmarshal(m.WebhookBody(), &wb)
	if wb["event"] != "upstream_new_version" || wb["upstream"].(map[string]any)["new"] != "1.28" {
		t.Fatalf("webhook: %v", wb)
	}
}
