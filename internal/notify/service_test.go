package notify

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"anchorage/internal/app"
	"anchorage/internal/config"
	"anchorage/internal/secrets"
	"anchorage/internal/store"
	"anchorage/internal/store/storetest"
)

const testToken = "123456:ABCDEFGHIJKLMNOPQRSTUVWXYZ_abc"

type hit struct {
	path   string
	header http.Header
	body   []byte
}

// recorder is a fake endpoint that records requests and answers with the
// statuses in plan (then 200).
type recorder struct {
	mu   sync.Mutex
	hits []hit
	plan []int
	body string
}

func (rc *recorder) handler(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	rc.mu.Lock()
	rc.hits = append(rc.hits, hit{r.URL.Path, r.Header.Clone(), b})
	status := 200
	if len(rc.plan) > 0 {
		status, rc.plan = rc.plan[0], rc.plan[1:]
	}
	body := rc.body
	rc.mu.Unlock()
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

func (rc *recorder) count() int {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return len(rc.hits)
}

func (rc *recorder) last() hit {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return rc.hits[len(rc.hits)-1]
}

type env struct {
	t    *testing.T
	d    *app.Deps
	svc  *Service
	proj *store.Project
	art  *store.Artifact
	rep  *store.ScanReport
}

func newEnv(t *testing.T, allowPrivate bool, telegramURL string) *env {
	t.Helper()
	st, err := storetest.Open(t)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	box, _ := secrets.New("test-key")
	cfg := config.Default()
	cfg.ExternalURL = "https://registry.example"
	cfg.Notifications.AllowPrivateWebhooks = allowPrivate
	cfg.Notifications.TelegramAPIURL = telegramURL
	d := &app.Deps{Config: cfg, Store: st, Secrets: box}
	s := New(d)
	s.Backoff = []time.Duration{time.Millisecond}
	s.Timeout = 2 * time.Second
	ctx := context.Background()
	p := &store.Project{Name: "team"}
	if err := st.CreateProject(ctx, p); err != nil {
		t.Fatal(err)
	}
	a := &store.Artifact{ProjectID: p.ID, Format: store.FormatDocker, Name: "web", Version: "sha256:abc", Digest: "sha256:abc"}
	_ = st.UpsertArtifact(ctx, a)
	_, _ = st.SetDockerTag(ctx, p.ID, "web", "1.0", a.ID)
	f := func(v float64) *float64 { return &v }
	r := &store.ScanReport{ArtifactID: a.ID, Status: store.ScanSuccess, Summary: map[string]int{"CRITICAL": 1, "HIGH": 1, "LOW": 1}}
	_ = st.CreateScanReport(ctx, r)
	_ = st.ReplaceVulnerabilities(ctx, r.ID, []store.Vulnerability{
		{VulnID: "CVE-1", Package: "openssl", InstalledVersion: "1", FixedVersion: "2", Severity: "CRITICAL", Score: f(9.8), URL: "https://nvd.example/CVE-1"},
		{VulnID: "CVE-2", Package: "zlib", Severity: "HIGH", Score: f(7.5)},
		{VulnID: "CVE-3", Package: "bash", Severity: "LOW", Score: f(2.5)},
	})
	return &env{t: t, d: d, svc: s, proj: p, art: a, rep: r}
}

func (e *env) channel(project bool, typ string, cfg Config, minScore float64, events ...string) *store.NotifyChannel {
	e.t.Helper()
	if err := cfg.Validate(typ, e.svc.AllowPrivate()); err != nil {
		e.t.Fatal(err)
	}
	raw, err := Seal(e.d.Secrets, typ, cfg)
	if err != nil {
		e.t.Fatal(err)
	}
	if len(events) == 0 {
		events = []string{EventScanVulnerable}
	}
	c := &store.NotifyChannel{Type: typ, Name: typ + "-ch", Enabled: true, MinScore: minScore, Events: events, Config: raw}
	if project {
		c.ProjectID = &e.proj.ID
	}
	if err := e.d.Store.CreateNotifyChannel(context.Background(), c); err != nil {
		e.t.Fatal(err)
	}
	return c
}

func (e *env) log() []*store.NotifyLogEntry {
	l, _ := e.d.Store.ListNotifyLog(context.Background(), nil, 100)
	return l
}

func TestDispatchAllPlatformsDedupe(t *testing.T) {
	tg := &recorder{body: `{"ok":true,"result":{}}`}
	tgSrv := httptest.NewServer(http.HandlerFunc(tg.handler))
	defer tgSrv.Close()
	wh := &recorder{}
	whSrv := httptest.NewServer(http.HandlerFunc(wh.handler))
	defer whSrv.Close()
	sl := &recorder{body: "ok"}
	slSrv := httptest.NewTLSServer(http.HandlerFunc(sl.handler))
	defer slSrv.Close()
	bx := &recorder{body: `{"result":123}`}
	bxSrv := httptest.NewTLSServer(http.HandlerFunc(bx.handler))
	defer bxSrv.Close()

	e := newEnv(t, true, tgSrv.URL)
	e.svc.SetHTTPClient(slSrv.Client())
	e.channel(true, TypeTelegram, Config{BotToken: testToken, ChatID: "-100123", MessageThreadID: 7}, 7)
	e.channel(false, TypeWebhook, Config{URL: whSrv.URL + "/hook", Secret: "s3cr3t", Headers: map[string]string{"X-Team": "sec"}}, 0)
	e.channel(true, TypeSlack, Config{WebhookURL: slSrv.URL + "/services/T/B/X"}, 9)
	e.channel(true, TypeBitrix24, Config{WebhookURL: bxSrv.URL + "/rest/1/key", DialogID: "chat42"}, 7)
	high := e.channel(true, TypeWebhook, Config{URL: whSrv.URL + "/never"}, 9.9) // nothing reaches 9.9
	_ = high
	off := e.channel(true, TypeWebhook, Config{URL: whSrv.URL + "/off"}, 0)
	off.Enabled = false
	_ = e.d.Store.UpdateNotifyChannel(context.Background(), off)
	e.channel(true, TypeWebhook, Config{URL: whSrv.URL + "/block-only"}, 0, EventPolicyBlock)

	ctx := context.Background()
	if err := e.svc.HandleScanFinished(ctx, e.rep.ID); err != nil {
		t.Fatal(err)
	}
	// Telegram: HTML, thread id, token in the path.
	if tg.count() != 1 {
		t.Fatalf("telegram hits %d", tg.count())
	}
	h := tg.last()
	var tgBody map[string]any
	_ = json.Unmarshal(h.body, &tgBody)
	if h.path != "/bot"+testToken+"/sendMessage" || tgBody["parse_mode"] != "HTML" || tgBody["chat_id"] != "-100123" ||
		tgBody["message_thread_id"] != float64(7) || !strings.Contains(tgBody["text"].(string), "CVE-1") || strings.Contains(tgBody["text"].(string), "CVE-3") {
		t.Fatalf("telegram request: %s %v", h.path, tgBody)
	}
	// Webhook: signed JSON with all findings above 0, extra header.
	if wh.count() != 1 {
		t.Fatalf("webhook hits %d", wh.count())
	}
	h = wh.last()
	sig := h.header.Get("X-Anchorage-Signature")
	ts, _, _ := strings.Cut(strings.TrimPrefix(sig, "t="), ",")
	mac := hmac.New(sha256.New, []byte("s3cr3t"))
	mac.Write([]byte(ts + "."))
	mac.Write(h.body)
	if h.path != "/hook" || sig != "t="+ts+",v1="+hex.EncodeToString(mac.Sum(nil)) || Verify("s3cr3t", sig, h.body, time.Now(), 0) != nil ||
		!uuidRe.MatchString(h.header.Get("X-Anchorage-Delivery")) ||
		h.header.Get("X-Anchorage-Event") != EventScanVulnerable || h.header.Get("X-Team") != "sec" {
		t.Fatalf("webhook headers: %s %v", h.path, h.header)
	}
	var p WebhookPayload
	if err := json.Unmarshal(h.body, &p); err != nil {
		t.Fatal(err)
	}
	if p.Project != "team" || p.Total != 3 || len(p.Vulnerabilities) != 3 || p.Vulnerabilities[0].ID != "CVE-1" || *p.MaxScore != 9.8 ||
		p.Artifact.Tags[0] != "1.0" || !strings.HasPrefix(p.Link, "https://registry.example/#/projects/team/images?") {
		t.Fatalf("webhook payload: %+v", p)
	}
	// Slack (min 9): only CVE-1.
	if sl.count() != 1 || !strings.Contains(string(sl.last().body), "CVE-1") || strings.Contains(string(sl.last().body), "CVE-2") {
		t.Fatalf("slack: %d %s", sl.count(), sl.last().body)
	}
	// Bitrix24: im.message.add with DIALOG_ID.
	h = bx.last()
	var bxBody map[string]string
	_ = json.Unmarshal(h.body, &bxBody)
	if h.path != "/rest/1/key/im.message.add.json" || bxBody["DIALOG_ID"] != "chat42" || !strings.Contains(bxBody["MESSAGE"], "[B]") {
		t.Fatalf("bitrix: %s %v", h.path, bxBody)
	}
	logs := e.log()
	if len(logs) != 4 {
		t.Fatalf("log entries %d: %+v", len(logs), logs)
	}
	for _, l := range logs {
		if l.Status != store.NotifySent || l.Event != EventScanVulnerable || l.Artifact != "docker:team/web@sha256:abc" {
			t.Fatalf("log entry %+v", l)
		}
	}
	// Dedupe: the same report is not delivered twice.
	if err := e.svc.HandleScanFinished(ctx, e.rep.ID); err != nil {
		t.Fatal(err)
	}
	if tg.count() != 1 || wh.count() != 1 || sl.count() != 1 || bx.count() != 1 {
		t.Fatal("duplicate delivery")
	}
	skipped := 0
	for _, l := range e.log() {
		if l.Status == store.NotifySkipped {
			skipped++
		}
	}
	if skipped != 4 {
		t.Fatalf("skipped %d", skipped)
	}
}

func TestRetryAndPermanentFailure(t *testing.T) {
	wh := &recorder{plan: []int{500, 502}}
	srv := httptest.NewServer(http.HandlerFunc(wh.handler))
	defer srv.Close()
	e := newEnv(t, true, "")
	e.channel(true, TypeWebhook, Config{URL: srv.URL}, 0)
	if err := e.svc.HandleScanFinished(context.Background(), e.rep.ID); err != nil {
		t.Fatal(err)
	}
	if wh.count() != 3 || e.log()[0].Status != store.NotifySent {
		t.Fatalf("retries: hits %d log %+v", wh.count(), e.log()[0])
	}

	bad := &recorder{plan: []int{400}}
	srv2 := httptest.NewServer(http.HandlerFunc(bad.handler))
	defer srv2.Close()
	e2 := newEnv(t, true, "")
	e2.channel(true, TypeWebhook, Config{URL: srv2.URL}, 0)
	_ = e2.svc.HandleScanFinished(context.Background(), e2.rep.ID)
	if bad.count() != 1 || e2.log()[0].Status != store.NotifyFailed || !strings.Contains(e2.log()[0].Error, "HTTP 400") {
		t.Fatalf("permanent failure: hits %d log %+v", bad.count(), e2.log()[0])
	}

	down := &recorder{plan: []int{503, 503, 503, 503, 503}}
	srv3 := httptest.NewServer(http.HandlerFunc(down.handler))
	defer srv3.Close()
	e3 := newEnv(t, true, "")
	e3.channel(true, TypeWebhook, Config{URL: srv3.URL}, 0)
	_ = e3.svc.HandleScanFinished(context.Background(), e3.rep.ID)
	if down.count() != 4 || e3.log()[0].Status != store.NotifyFailed {
		t.Fatalf("1 + 3 retries expected: hits %d", down.count())
	}
	// A failed delivery is retried by the next event for the same report.
	_ = e3.svc.HandleScanFinished(context.Background(), e3.rep.ID)
	if down.count() != 6 || e3.log()[0].Status != store.NotifySent {
		t.Fatalf("failed delivery deduplicated: %d %+v", down.count(), e3.log()[0])
	}
}

func TestSecretsRedactedFromErrors(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close() // connection refused; the error quotes the URL with the token
	e := newEnv(t, true, url)
	e.svc.Retries = 0
	e.channel(true, TypeTelegram, Config{BotToken: testToken, ChatID: "1"}, 0)
	_ = e.svc.HandleScanFinished(context.Background(), e.rep.ID)
	l := e.log()[0]
	// The URL of a *url.Error is dropped entirely (only the cause is kept).
	if l.Status != store.NotifyFailed || strings.Contains(l.Error, testToken) || strings.Contains(l.Error, "/bot") || l.Error == "" {
		t.Fatalf("error not redacted: %+v", l)
	}
}

func TestSSRFGuard(t *testing.T) {
	wh := &recorder{}
	srv := httptest.NewServer(http.HandlerFunc(wh.handler))
	defer srv.Close()
	// Validation refuses private literals and localhost unless allowed.
	for _, u := range []string{"http://127.0.0.1/x", "http://10.1.2.3/x", "http://[::1]/x", "http://localhost:8080/x",
		"http://169.254.169.254/latest/meta-data", "http://[fd00::1]/", "http://100.64.0.1/"} {
		c := Config{URL: u}
		if err := c.Validate(TypeWebhook, false); err == nil {
			t.Errorf("%s accepted", u)
		}
		if err := c.Validate(TypeWebhook, true); err != nil {
			t.Errorf("%s refused with allow_private: %v", u, err)
		}
	}
	for _, c := range []struct {
		typ string
		cfg Config
	}{
		{TypeWebhook, Config{URL: "ftp://example.com/"}},
		{TypeWebhook, Config{URL: "https://user:pw@example.com/"}},
		{TypeSlack, Config{WebhookURL: "http://hooks.slack.com/services/x"}},
		{TypeBitrix24, Config{WebhookURL: "http://portal.bitrix24.ru/rest/1/k/", DialogID: "1"}},
		{TypeBitrix24, Config{WebhookURL: "https://portal.bitrix24.ru/other/", DialogID: "1"}},
		{TypeBitrix24, Config{WebhookURL: "https://portal.bitrix24.ru/rest/1/k/", DialogID: "chat; drop"}},
		{TypeTelegram, Config{BotToken: "nope", ChatID: "1"}},
		{TypeTelegram, Config{BotToken: testToken, ChatID: "abc"}},
		{TypeWebhook, Config{URL: "https://example.com/", Headers: map[string]string{"Host": "x"}}},
		{TypeWebhook, Config{URL: "https://example.com/", Headers: map[string]string{"X-A": "a\r\nB: c"}}},
	} {
		if err := c.cfg.Validate(c.typ, true); err == nil {
			t.Errorf("%s %+v accepted", c.typ, c.cfg)
		}
	}
	ok := Config{URL: "https://8.8.8.8/hook"}
	if err := ok.Validate(TypeWebhook, false); err != nil {
		t.Fatalf("public literal refused: %v", err)
	}
	// The dialer refuses private addresses even when the name resolves to
	// one (here: a channel stored while private webhooks were allowed).
	e := newEnv(t, true, "")
	e.channel(true, TypeWebhook, Config{URL: srv.URL}, 0)
	e.d.Config.Notifications.AllowPrivateWebhooks = false
	_ = e.svc.HandleScanFinished(context.Background(), e.rep.ID)
	if wh.count() != 0 {
		t.Fatal("request reached a loopback address")
	}
	if l := e.log()[0]; l.Status != store.NotifyFailed || !strings.Contains(l.Error, "внутренней сети") {
		t.Fatalf("log: %+v", l)
	}
}

func TestInheritGlobalAndPolicyBlockRateLimit(t *testing.T) {
	wh := &recorder{}
	srv := httptest.NewServer(http.HandlerFunc(wh.handler))
	defer srv.Close()
	e := newEnv(t, true, "")
	e.channel(false, TypeWebhook, Config{URL: srv.URL + "/global"}, 0, EventScanVulnerable, EventPolicyBlock)
	ctx := context.Background()
	_ = e.d.Store.SetProjectNotifyInherit(ctx, e.proj.ID, false)
	_ = e.svc.HandleScanFinished(ctx, e.rep.ID)
	if wh.count() != 0 {
		t.Fatal("global channel used although inherit_global=false")
	}
	_ = e.d.Store.SetProjectNotifyInherit(ctx, e.proj.ID, true)

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	go e.svc.Start(runCtx)
	clock := time.Now()
	e.svc.Now = func() time.Time { return clock }
	e.svc.PullBlocked(e.proj.ID, e.art.ID, "2 уязвимостей уровня HIGH и выше", "alice")
	e.svc.PullBlocked(e.proj.ID, e.art.ID, "again", "alice")
	e.svc.Wait()
	if wh.count() != 1 {
		t.Fatalf("policy_block hits %d (rate limit)", wh.count())
	}
	var p WebhookPayload
	_ = json.Unmarshal(wh.last().body, &p)
	if p.Event != EventPolicyBlock || p.Principal != "alice" || !strings.Contains(p.Reason, "HIGH") {
		t.Fatalf("policy payload: %+v", p)
	}
	clock = clock.Add(PolicyBlockInterval + time.Second)
	e.svc.PullBlocked(e.proj.ID, e.art.ID, "later", "bob")
	e.svc.ScanFinished(e.rep.ID)
	e.svc.Wait()
	if wh.count() != 3 {
		t.Fatalf("after interval: %d", wh.count())
	}
}

func TestQueueBoundedDrops(t *testing.T) {
	e := newEnv(t, true, "")
	for i := 0; i < QueueSize+5; i++ {
		e.svc.ScanFinished(int64(i))
	}
	if e.svc.Dropped() != 5 {
		t.Fatalf("dropped %d", e.svc.Dropped())
	}
}

func TestMergeSealOpenPublic(t *testing.T) {
	box, _ := secrets.New("k")
	in := map[string]json.RawMessage{"bot_token": json.RawMessage(`"` + testToken + `"`), "chat_id": json.RawMessage(`-100500`)}
	c, err := Merge(TypeTelegram, Config{}, in)
	if err != nil || c.ChatID != "-100500" || c.BotToken != testToken {
		t.Fatalf("merge: %+v %v", c, err)
	}
	raw, err := Seal(box, TypeTelegram, c)
	if err != nil || strings.Contains(string(raw), testToken) {
		t.Fatalf("sealed config leaks the token: %s %v", raw, err)
	}
	pub := Public(TypeTelegram, raw)
	pb, _ := json.Marshal(pub)
	if string(pb) != `{"bot_token":{"set":true},"chat_id":"-100500","message_thread_id":null}` {
		t.Fatalf("public: %s", pb)
	}
	old, err := Open(box, TypeTelegram, raw)
	if err != nil || old.BotToken != testToken {
		t.Fatalf("open: %+v %v", old, err)
	}
	// Placeholder / omitted / null keep the secret; a string replaces it.
	for _, keep := range []string{`{"chat_id":"1"}`, `{"bot_token":{"set":true}}`, `{"bot_token":null}`} {
		var m map[string]json.RawMessage
		_ = json.Unmarshal([]byte(keep), &m)
		c2, err := Merge(TypeTelegram, old, m)
		if err != nil || c2.BotToken != testToken {
			t.Fatalf("%s: %+v %v", keep, c2, err)
		}
	}
	c3, _ := Merge(TypeTelegram, old, map[string]json.RawMessage{"bot_token": json.RawMessage(`"999:ZZZZZZZZZZZZZZZZZZZZZZZZ"`)})
	if c3.BotToken != "999:ZZZZZZZZZZZZZZZZZZZZZZZZ" {
		t.Fatal("secret not replaced")
	}
	if _, err := Merge(TypeTelegram, old, map[string]json.RawMessage{"url": json.RawMessage(`"x"`)}); err == nil {
		t.Fatal("field of another type accepted")
	}
	if _, err := Merge(TypeTelegram, old, map[string]json.RawMessage{"message_thread_id": json.RawMessage(`-1`)}); err == nil {
		t.Fatal("negative thread id accepted")
	}
	wraw, _ := Seal(box, TypeWebhook, Config{URL: "https://x/", Secret: "abc", Headers: map[string]string{"X-A": "1"}})
	wp, _ := json.Marshal(Public(TypeWebhook, wraw))
	if string(wp) != `{"headers":{"X-A":{"set":true}},"secret":{"set":true},"url":"https://x/"}` {
		t.Fatalf("webhook public: %s", wp)
	}
	sraw, _ := Seal(box, TypeSlack, Config{WebhookURL: "https://hooks.slack.com/services/A/B/C"})
	if strings.Contains(string(sraw), "hooks.slack.com") {
		t.Fatal("slack webhook url stored in plain text")
	}
}

func TestSignKnownVector(t *testing.T) {
	// HMAC-SHA256 test vector (RFC 4231 style key/data).
	got := Sign("key", 1700000000, []byte("The quick brown fox jumps over the lazy dog"))
	if got != "t=1700000000,v1=2f658d6aef4f246e91cd741bbcded7479e9605f9d41c9e248122a117e0e1765b" {
		t.Fatalf("signature %s", got)
	}
}

func TestArtifactLink(t *testing.T) {
	img := &store.Artifact{Format: store.FormatDocker, Name: "a/b", Digest: "sha256:1"}
	if got := ArtifactLink("https://r", "p q", img); got != "https://r/#/projects/p%20q/images?digest=sha256%3A1&repo=a%2Fb" {
		t.Fatalf("image link %s", got)
	}
	pkg := &store.Artifact{Format: store.FormatPyPI, Name: "requests"}
	if got := ArtifactLink("https://r", "p", pkg); got != "https://r/#/packages/python/requests" {
		t.Fatalf("package link %s", got)
	}
	if ArtifactLink("", "p", pkg) != "" {
		t.Fatal("link without external_url")
	}
}

func TestTestMessage(t *testing.T) {
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		w.WriteHeader(500)
	}))
	defer srv.Close()
	e := newEnv(t, true, "")
	c := e.channel(true, TypeWebhook, Config{URL: srv.URL}, 0)
	res := e.svc.Test(context.Background(), c)
	if res.Status != store.NotifyFailed || n.Load() != 1 || !strings.Contains(res.Error, "HTTP 500") {
		t.Fatalf("test result %+v hits %d (no retries for tests)", res, n.Load())
	}
	if l := e.log()[0]; l.Event != EventTest || l.Status != store.NotifyFailed {
		t.Fatalf("test log %+v", l)
	}
}
