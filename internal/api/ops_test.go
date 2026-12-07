package api

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"anchorage/internal/config"
	"anchorage/internal/notify"
	"anchorage/internal/secrets"
	"anchorage/internal/store"
)

// get performs a request and returns status, headers and the raw body.
func (e *env) get(c cred, path string) (int, http.Header, []byte) {
	e.t.Helper()
	req, _ := http.NewRequest("GET", e.srv.URL+path, nil)
	if c.user != "" {
		req.SetBasicAuth(c.user, c.pass)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, b
}

func (e *env) teamProjects() {
	e.t.Helper()
	e.expect(alice, "POST", "/api/v1/projects", map[string]any{"name": "team"}, 201)
	e.expect(alice, "POST", "/api/v1/projects/team/members", map[string]any{"username": "bob", "role": "developer"}, 201)
	e.expect(bob, "POST", "/api/v1/projects", map[string]any{"name": "secret"}, 201)
}

func TestOpsSettingsAPI(t *testing.T) {
	e := newEnv(t)
	e.expect(anon, "GET", "/api/v1/admin/settings", nil, 401)
	e.expect(alice, "GET", "/api/v1/admin/settings", nil, 403)
	e.expect(alice, "PUT", "/api/v1/admin/settings", map[string]any{"audit_retention_days": 1}, 403)
	var s store.OpsSettings
	e.do(admin, "GET", "/api/v1/admin/settings", nil, &s)
	if s.AuditRetentionDays != 365 || s.LifecycleDefault.KeepMin != 10 || s.LifecycleIntervalHours != 24 {
		t.Fatalf("defaults: %+v", s)
	}
	code := e.do(admin, "PUT", "/api/v1/admin/settings", map[string]any{"audit_retention_days": 0, "lifecycle_default": map[string]any{"enabled": true, "exclude_tags": []string{"latest", "prod-*"}}}, &s)
	if code != 200 || s.AuditRetentionDays != 0 || !s.LifecycleDefault.Enabled || s.LifecycleDefault.KeepDays != 90 ||
		s.ScanReportRetentionDays != 180 || strings.Join(s.LifecycleDefault.ExcludeTags, ",") != "latest,prod-*" {
		t.Fatalf("partial merge: %d %+v", code, s)
	}
	for _, bad := range []map[string]any{
		{"audit_retention_days": -1},
		{"lifecycle_interval_hours": 0},
		{"lifecycle_default": map[string]any{"keep_min": -5}},
		{"lifecycle_default": map[string]any{"exclude_tags": []string{"bad tag"}}},
		{"unknown_key": 1},
		{"audit_retention_days": "ten"},
	} {
		e.expect(admin, "PUT", "/api/v1/admin/settings", bad, 400)
	}
	e.do(admin, "GET", "/api/v1/admin/settings", nil, &s)
	if s.AuditRetentionDays != 0 {
		t.Fatalf("rejected update changed settings: %+v", s)
	}
	var page struct {
		Items []store.AuditEntry `json:"items"`
	}
	e.do(admin, "GET", "/api/v1/audit?action=update_settings", nil, &page)
	if len(page.Items) != 1 {
		t.Fatalf("audit: %+v", page)
	}
}

// pushImage stores a docker manifest pushed at `at`.
func (e *env) pushImage(project, repo, digest string, at time.Time, tags ...string) *store.Artifact {
	e.t.Helper()
	ctx := context.Background()
	p, _ := e.d.Store.GetProjectByName(ctx, project)
	a := &store.Artifact{ProjectID: p.ID, Format: store.FormatDocker, Name: repo, Version: digest, Digest: digest, Size: 1000,
		Metadata: json.RawMessage(`{"manifest_size":10,"layers":[{"digest":"sha256:l-` + digest[7:] + `","size":1000}]}`)}
	if err := e.d.Store.UpsertArtifact(ctx, a); err != nil {
		e.t.Fatal(err)
	}
	_, _ = e.d.Store.DB.Exec(`UPDATE artifacts SET created_at=?, updated_at=? WHERE id=?`, at, at, a.ID)
	for _, tg := range tags {
		_, _ = e.d.Store.SetDockerTag(ctx, p.ID, repo, tg, a.ID)
		_, _ = e.d.Store.DB.Exec(`UPDATE docker_tags SET updated_at=? WHERE artifact_id=?`, at, a.ID)
	}
	return a
}

func TestLifecycleAPI(t *testing.T) {
	e := newEnv(t)
	e.teamProjects()
	e.expect(anon, "GET", "/api/v1/projects/team/lifecycle", nil, 401)
	e.expect(bob, "GET", "/api/v1/projects/team/lifecycle", nil, 403) // developer
	e.expect(alice, "GET", "/api/v1/projects/secret/lifecycle", nil, 404)
	var lv lifecycleView
	e.do(alice, "GET", "/api/v1/projects/team/lifecycle", nil, &lv)
	if lv.Mode != "inherit" || lv.Effective.Enabled || lv.KeepDays != 90 || lv.Global.KeepMin != 10 {
		t.Fatalf("default: %+v", lv)
	}
	old := time.Now().UTC().Add(-200 * 24 * time.Hour)
	o1 := e.pushImage("team", "app", "sha256:o1", old, "1.0")
	e.pushImage("team", "app", "sha256:o2", old.Add(time.Hour), "latest")
	e.pushImage("team", "app", "sha256:n1", time.Now().UTC())

	code := e.do(alice, "PUT", "/api/v1/projects/team/lifecycle", map[string]any{"mode": "custom", "keep_days": 30, "keep_min": 1}, &lv)
	if code != 200 || lv.Mode != "custom" || !lv.Effective.Enabled || lv.Effective.KeepDays != 30 || lv.Effective.ExcludeTags[0] != "latest" {
		t.Fatalf("put: %d %+v", code, lv)
	}
	e.expect(alice, "PUT", "/api/v1/projects/team/lifecycle", map[string]any{"mode": "sometimes"}, 400)
	e.expect(alice, "PUT", "/api/v1/projects/team/lifecycle", map[string]any{"keep_days": -1}, 400)
	e.expect(alice, "PUT", "/api/v1/projects/team/lifecycle", map[string]any{"bogus": 1}, 400)
	e.expect(bob, "PUT", "/api/v1/projects/team/lifecycle", map[string]any{"mode": "disabled"}, 403)

	type preview struct {
		Enabled    bool   `json:"enabled"`
		Keep       int    `json:"keep"`
		FreedBytes int64  `json:"freed_bytes"`
		Delete     []Item `json:"delete"`
	}
	var pv preview
	e.do(alice, "POST", "/api/v1/projects/team/lifecycle/preview", nil, &pv)
	if !pv.Enabled || len(pv.Delete) != 1 || pv.Delete[0].Digest != "sha256:o1" || pv.Delete[0].Tags[0] != "1.0" || pv.Keep != 2 || pv.FreedBytes != 1010 {
		t.Fatalf("preview: %+v", pv)
	}
	// Unsaved form values: excluding nothing deletes the "latest" one too.
	e.do(alice, "POST", "/api/v1/projects/team/lifecycle/preview", map[string]any{"exclude_tags": []string{}}, &pv)
	if len(pv.Delete) != 2 {
		t.Fatalf("preview override: %+v", pv)
	}
	// include_tags scopes the rule: only the "1.*" image is a candidate, so the
	// "latest" one and the untagged one are kept even with no exclusions.
	e.do(alice, "POST", "/api/v1/projects/team/lifecycle/preview",
		map[string]any{"include_tags": []string{"1.*"}, "exclude_tags": []string{}, "keep_min": 0}, &pv)
	if len(pv.Delete) != 1 || pv.Delete[0].Digest != "sha256:o1" || pv.Keep != 2 {
		t.Fatalf("preview include scope: %+v", pv)
	}
	e.expect(alice, "PUT", "/api/v1/projects/team/lifecycle", map[string]any{"include_tags": []string{"bad tag"}}, 400)
	e.expect(bob, "POST", "/api/v1/projects/team/lifecycle/preview", nil, 403)

	// Admin run: dry run changes nothing, then a real run deletes.
	e.expect(alice, "POST", "/api/v1/admin/lifecycle/run", map[string]any{"dry_run": true}, 403)
	var run struct {
		DryRun   bool `json:"dry_run"`
		Deleted  int  `json:"deleted"`
		Projects []struct {
			Project string `json:"project"`
			Deleted int    `json:"deleted"`
			Items   []Item `json:"items"`
		} `json:"projects"`
	}
	e.do(admin, "POST", "/api/v1/admin/lifecycle/run", map[string]any{"dry_run": true}, &run)
	if !run.DryRun || run.Deleted != 1 || len(run.Projects) != 1 || run.Projects[0].Project != "team" || len(run.Projects[0].Items) != 1 {
		t.Fatalf("dry run: %+v", run)
	}
	if _, err := e.d.Store.GetArtifact(context.Background(), o1.ID); err != nil {
		t.Fatal("dry run deleted")
	}
	e.do(admin, "POST", "/api/v1/admin/lifecycle/run", map[string]any{"dry_run": false}, &run)
	if run.DryRun || run.Deleted != 1 {
		t.Fatalf("run: %+v", run)
	}
	if _, err := e.d.Store.GetArtifact(context.Background(), o1.ID); err == nil {
		t.Fatal("manifest not deleted")
	}
	var page struct {
		Items []store.AuditEntry `json:"items"`
	}
	e.do(alice, "GET", "/api/v1/audit?project=team&action=lifecycle_delete", nil, &page)
	if len(page.Items) != 1 || page.Items[0].Username != "admin" {
		t.Fatalf("audit: %+v", page.Items)
	}
}

// Item mirrors lifecycle.Item for decoding.
type Item struct {
	Repository string   `json:"repository"`
	Digest     string   `json:"digest"`
	Tags       []string `json:"tags"`
	Size       int64    `json:"size"`
}

type chanResp struct {
	ID       int64          `json:"id"`
	Project  *string        `json:"project"`
	Type     string         `json:"type"`
	Name     string         `json:"name"`
	Enabled  bool           `json:"enabled"`
	MinScore float64        `json:"min_score"`
	Events   []string       `json:"events"`
	Config   map[string]any `json:"config"`
}

type hookRec struct {
	mu   sync.Mutex
	hits []*http.Request
	body [][]byte
}

func (h *hookRec) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	h.mu.Lock()
	h.hits = append(h.hits, r)
	h.body = append(h.body, b)
	h.mu.Unlock()
	_, _ = io.WriteString(w, `{"ok":true}`)
}

func (h *hookRec) n() int { h.mu.Lock(); defer h.mu.Unlock(); return len(h.hits) }

const tgToken = "123456:ABCDEFGHIJKLMNOPQRSTUVWXYZ_abc"

func notifyEnv(t *testing.T, hook http.Handler) (*env, *httptest.Server) {
	srv := httptest.NewServer(hook)
	t.Cleanup(srv.Close)
	e := newEnvWith(t, func(c *config.Config) {
		c.Notifications.AllowPrivateWebhooks = true
		c.Notifications.TelegramAPIURL = srv.URL
	})
	box, _ := secrets.New("k")
	e.d.Secrets = box
	return e, srv
}

func TestNotificationChannelsAPI(t *testing.T) {
	hook := &hookRec{}
	e, srv := notifyEnv(t, hook)
	e.teamProjects()
	base := "/api/v1/admin/notifications/channels"
	e.expect(anon, "GET", base, nil, 401)
	e.expect(alice, "GET", base, nil, 403)
	e.expect(alice, "POST", base, map[string]any{"type": "webhook", "name": "x", "config": map[string]any{"url": srv.URL}}, 403)

	var c chanResp
	raw := e.expect(admin, "POST", base, map[string]any{"type": "telegram", "name": "ИБ", "min_score": 8.5,
		"events": []string{"scan_vulnerable", "policy_block"}, "config": map[string]any{"bot_token": tgToken, "chat_id": -1001}}, 201)
	_ = json.Unmarshal([]byte(raw), &c)
	if strings.Contains(raw, tgToken) || c.Project != nil || c.MinScore != 8.5 || len(c.Events) != 2 || !c.Enabled ||
		c.Config["chat_id"] != "-1001" || c.Config["bot_token"].(map[string]any)["set"] != true {
		t.Fatalf("create: %s", raw)
	}
	// Update without the secret keeps it; the placeholder is accepted.
	raw = e.expect(admin, "PUT", fmt.Sprintf("%s/%d", base, c.ID), map[string]any{"name": "ИБ-2", "config": map[string]any{"bot_token": map[string]bool{"set": true}, "chat_id": "-1002"}}, 200)
	if strings.Contains(raw, tgToken) || !strings.Contains(raw, `"ИБ-2"`) {
		t.Fatalf("update: %s", raw)
	}
	stored, _ := e.d.Store.GetNotifyChannel(context.Background(), c.ID)
	if strings.Contains(string(stored.Config), tgToken) {
		t.Fatal("token stored unencrypted")
	}
	cfg, _ := notify.Open(e.d.Secrets, "telegram", stored.Config)
	if cfg.BotToken != tgToken || cfg.ChatID != "-1002" {
		t.Fatalf("secret lost on update: %+v", cfg)
	}
	e.expect(admin, "PUT", fmt.Sprintf("%s/%d", base, c.ID), map[string]any{"type": "slack"}, 400)
	e.expect(admin, "PUT", fmt.Sprintf("%s/%d", base, c.ID), map[string]any{"min_score": 11}, 400)
	e.expect(admin, "PUT", fmt.Sprintf("%s/%d", base, c.ID), map[string]any{"events": []string{"nope"}}, 400)
	e.expect(admin, "POST", base, map[string]any{"type": "sms", "name": "x"}, 400)
	e.expect(admin, "POST", base, map[string]any{"type": "telegram", "name": "x", "config": map[string]any{"chat_id": "1"}}, 400) // token required
	e.expect(admin, "POST", base, map[string]any{"type": "slack", "name": "x", "config": map[string]any{"webhook_url": "http://hooks.slack.com/x"}}, 400)

	// Test message goes to the (fake) Telegram API.
	var res notify.TestResult
	e.do(admin, "POST", fmt.Sprintf("%s/%d/test", base, c.ID), nil, &res)
	if res.Status != "sent" || hook.n() != 1 || hook.hits[0].URL.Path != "/bot"+tgToken+"/sendMessage" {
		t.Fatalf("test: %+v hits %d", res, hook.n())
	}

	// Project channels: managers only, scoped to the project.
	pbase := "/api/v1/projects/team/notifications/channels"
	e.expect(bob, "GET", pbase, nil, 403)
	e.expect(bob, "POST", pbase, map[string]any{"type": "webhook", "name": "x", "config": map[string]any{"url": srv.URL}}, 403)
	raw = e.expect(alice, "POST", pbase, map[string]any{"type": "webhook", "name": "hook", "config": map[string]any{"url": srv.URL + "/h", "secret": "abc", "headers": map[string]string{"X-A": "1"}}}, 201)
	var pc chanResp
	_ = json.Unmarshal([]byte(raw), &pc)
	if pc.Project == nil || *pc.Project != "team" || strings.Contains(raw, `"abc"`) || pc.MinScore != 7 || pc.Events[0] != "scan_vulnerable" {
		t.Fatalf("project channel: %s", raw)
	}
	// A global channel is not reachable through the project path and vice versa.
	e.expect(alice, "PUT", fmt.Sprintf("%s/%d", pbase, c.ID), map[string]any{"name": "steal"}, 404)
	e.expect(admin, "DELETE", fmt.Sprintf("%s/%d", base, pc.ID), nil, 404)
	e.expect(bob, "DELETE", fmt.Sprintf("/api/v1/projects/secret/notifications/channels/%d", pc.ID), nil, 404)
	var list []chanResp
	e.do(alice, "GET", pbase, nil, &list)
	if len(list) != 1 || list[0].ID != pc.ID {
		t.Fatalf("project list: %+v", list)
	}
	e.do(admin, "GET", base, nil, &list)
	if len(list) != 1 || list[0].ID != c.ID {
		t.Fatalf("global list: %+v", list)
	}
	e.do(alice, "POST", fmt.Sprintf("%s/%d/test", pbase, pc.ID), nil, &res)
	if res.Status != "sent" || hook.n() != 2 || notify.Verify("abc", hook.hits[1].Header.Get("X-Anchorage-Signature"), hook.body[1], time.Now(), 0) != nil {
		t.Fatalf("project test: %+v", res)
	}

	// inherit_global flag.
	var inh map[string]bool
	e.do(alice, "GET", "/api/v1/projects/team/notifications", nil, &inh)
	if !inh["inherit_global"] {
		t.Fatal("default inherit_global")
	}
	e.expect(alice, "PUT", "/api/v1/projects/team/notifications", map[string]any{}, 400)
	e.do(alice, "PUT", "/api/v1/projects/team/notifications", map[string]any{"inherit_global": false}, &inh)
	if inh["inherit_global"] {
		t.Fatal("inherit_global not saved")
	}
	e.expect(bob, "PUT", "/api/v1/projects/team/notifications", map[string]any{"inherit_global": true}, 403)

	// Logs.
	var logs []map[string]any
	e.do(admin, "GET", "/api/v1/admin/notifications/log?limit=10", nil, &logs)
	if len(logs) != 2 || logs[0]["event"] != "test" || logs[0]["status"] != "sent" {
		t.Fatalf("admin log: %+v", logs)
	}
	e.do(alice, "GET", "/api/v1/projects/team/notifications/log", nil, &logs)
	if len(logs) != 1 || logs[0]["channel_name"] != "hook" {
		t.Fatalf("project log: %+v", logs)
	}
	e.expect(alice, "GET", "/api/v1/admin/notifications/log", nil, 403)
	e.expect(bob, "GET", "/api/v1/projects/team/notifications/log", nil, 403)

	e.expect(alice, "DELETE", fmt.Sprintf("%s/%d", pbase, pc.ID), nil, 204)
	e.expect(admin, "DELETE", fmt.Sprintf("%s/%d", base, c.ID), nil, 204)
	e.expect(admin, "DELETE", fmt.Sprintf("%s/%d", base, c.ID), nil, 404)
}

func TestNotificationSSRFRefusedWithoutAllowPrivate(t *testing.T) {
	e := newEnv(t)
	box, _ := secrets.New("k")
	e.d.Secrets = box
	e.teamProjects()
	for _, u := range []string{"http://127.0.0.1:9/x", "http://localhost/x", "http://169.254.169.254/latest"} {
		e.expect(alice, "POST", "/api/v1/projects/team/notifications/channels", map[string]any{"type": "webhook", "name": "x", "config": map[string]any{"url": u}}, 400)
	}
}

// scanned stores a successful report with findings for an artifact.
func (e *env) scanned(a *store.Artifact, vulns ...store.Vulnerability) {
	e.t.Helper()
	ctx := context.Background()
	fin := time.Date(2026, 10, 1, 8, 30, 0, 0, time.UTC)
	r := &store.ScanReport{ArtifactID: a.ID, Status: store.ScanSuccess, Scanner: "test", FinishedAt: &fin, Summary: map[string]int{}}
	var max *float64
	for _, v := range vulns {
		r.Summary[v.Severity]++
		if v.Score != nil && (max == nil || *v.Score > *max) {
			max = v.Score
		}
	}
	r.MaxScore = max
	if err := e.d.Store.CreateScanReport(ctx, r); err != nil {
		e.t.Fatal(err)
	}
	if err := e.d.Store.UpdateScanReport(ctx, r); err != nil {
		e.t.Fatal(err)
	}
	if err := e.d.Store.ReplaceVulnerabilities(ctx, r.ID, vulns); err != nil {
		e.t.Fatal(err)
	}
}

func fp(v float64) *float64 { return &v }

func TestVulnReportExport(t *testing.T) {
	e := newEnv(t)
	e.teamProjects()
	img := e.addArtifact("team", store.FormatDocker, "web", "sha256:aaa", false)
	e.scanned(img,
		store.Vulnerability{VulnID: "CVE-1", Package: "openssl", InstalledVersion: "1.1", FixedVersion: "1.2", Severity: "CRITICAL", Score: fp(9.8), ScoreSource: "nvd",
			Title: "Overflow; \"quoted\"\nsecond line", URL: "https://nvd.example/CVE-1"},
		store.Vulnerability{VulnID: "=HYPERLINK(\"http://evil\")", Package: "+cmd", InstalledVersion: "-1", Severity: "LOW", Score: fp(2.5), ScoreSource: "severity", Title: "@SUM(A1)"},
	)
	pkg := e.addArtifact("team", store.FormatPyPI, "requests", "2.0", false)
	e.scanned(pkg, store.Vulnerability{VulnID: "GHSA-1", Package: "requests", Severity: "HIGH", Score: fp(7.5)})
	hidden := e.addArtifact("secret", store.FormatDocker, "hidden", "sha256:bbb", false)
	e.scanned(hidden, store.Vulnerability{VulnID: "CVE-SECRET", Severity: "CRITICAL", Score: fp(10)})

	if code, _, _ := e.get(anon, "/api/v1/reports/vulnerabilities"); code != 401 {
		t.Fatalf("anonymous: %d", code)
	}
	code, h, body := e.get(alice, "/api/v1/reports/vulnerabilities?type=images&format=csv")
	if code != 200 {
		t.Fatalf("csv: %d %s", code, body)
	}
	date := time.Now().UTC().Format("2006-01-02")
	if h.Get("Content-Type") != "text/csv; charset=utf-8" || h.Get("Content-Disposition") != `attachment; filename="vulnerabilities-images-`+date+`.csv"` {
		t.Fatalf("headers: %v", h)
	}
	if !bytes.HasPrefix(body, []byte("\xEF\xBB\xBF")) {
		t.Fatal("no BOM")
	}
	if strings.Contains(string(body), "CVE-SECRET") || strings.Contains(string(body), "GHSA-1") {
		t.Fatal("csv leaks another project or the other type")
	}
	r := csv.NewReader(bytes.NewReader(body[3:]))
	r.Comma = ';'
	recs, err := r.ReadAll()
	if err != nil {
		t.Fatalf("csv parse: %v\n%s", err, body)
	}
	if len(recs) != 3 || recs[0][0] != "Проект" || len(recs[0]) != 17 {
		t.Fatalf("records: %q", recs)
	}
	row := recs[1]
	if row[0] != "team" || row[1] != "образ" || row[2] != "docker" || row[3] != "web" || row[5] != "latest, v1" || row[7] != "CVE-1" ||
		row[9] != "9,8" || row[14] != "Overflow; \"quoted\"\nsecond line" || row[16] != "2026-10-01 08:30:00" {
		t.Fatalf("row 1: %q", row)
	}
	row = recs[2]
	if row[7] != "'=HYPERLINK(\"http://evil\")" || row[11] != "'+cmd" || row[12] != "'-1" || row[14] != "'@SUM(A1)" || row[9] != "2,5" {
		t.Fatalf("formula guard: %q", row)
	}
	if !strings.Contains(string(body), "\r\n") || !strings.Contains(string(body), `"Overflow; ""quoted""`) {
		t.Fatalf("csv quoting: %s", body)
	}

	var rows []reportRow
	code, h, body = e.get(alice, "/api/v1/reports/vulnerabilities?type=packages&format=json")
	_ = json.Unmarshal(body, &rows)
	if code != 200 || len(rows) != 1 || rows[0].Kind != "package" || rows[0].Ecosystem != "python" || rows[0].VulnID != "GHSA-1" ||
		*rows[0].Score != 7.5 || h.Get("Content-Type") != "application/json" {
		t.Fatalf("json: %d %s", code, body)
	}
	_, _, body = e.get(alice, "/api/v1/reports/vulnerabilities?type=images&format=json&min_score=5")
	_ = json.Unmarshal(body, &rows)
	if len(rows) != 1 || rows[0].VulnID != "CVE-1" {
		t.Fatalf("min_score: %s", body)
	}
	_, _, body = e.get(alice, "/api/v1/reports/vulnerabilities?type=images&format=json&severity=low")
	_ = json.Unmarshal(body, &rows)
	if len(rows) != 1 || rows[0].Severity != "LOW" {
		t.Fatalf("severity: %s", body)
	}
	// Admin sees every project; a project filter narrows.
	_, _, body = e.get(admin, "/api/v1/reports/vulnerabilities?format=json&project=secret")
	_ = json.Unmarshal(body, &rows)
	if len(rows) != 1 || rows[0].VulnID != "CVE-SECRET" {
		t.Fatalf("admin project filter: %s", body)
	}
	for path, want := range map[string]int{
		"/api/v1/reports/vulnerabilities?project=secret":   404,
		"/api/v1/reports/vulnerabilities?type=charts":      400,
		"/api/v1/reports/vulnerabilities?format=xlsx":      400,
		"/api/v1/reports/vulnerabilities?min_score=11":     400,
		"/api/v1/reports/vulnerabilities?severity=awful":   400,
		"/api/v1/reports/vulnerabilities/summary?type=bad": 400,
	} {
		if code, _, b := e.get(alice, path); code != want {
			t.Errorf("%s: %d want %d (%s)", path, code, want, b)
		}
	}

	var sum struct {
		Items []struct {
			Project  string         `json:"project"`
			Name     string         `json:"name"`
			Tags     []string       `json:"tags"`
			Counts   map[string]int `json:"counts"`
			Total    int            `json:"total"`
			MaxScore *float64       `json:"max_score"`
		} `json:"items"`
		Artifacts       int `json:"artifacts"`
		Vulnerabilities int `json:"vulnerabilities"`
	}
	e.do(alice, "GET", "/api/v1/reports/vulnerabilities/summary?type=images", nil, &sum)
	if sum.Artifacts != 1 || sum.Vulnerabilities != 2 || sum.Items[0].Name != "web" || sum.Items[0].Counts["CRITICAL"] != 1 ||
		*sum.Items[0].MaxScore != 9.8 || len(sum.Items[0].Tags) != 2 {
		t.Fatalf("summary: %+v", sum)
	}

	// Artifact lists carry max_score.
	var list struct {
		Items []struct {
			Scan *struct {
				MaxScore *float64 `json:"max_score"`
			} `json:"scan"`
		} `json:"items"`
	}
	e.do(alice, "GET", "/api/v1/projects/team/artifacts?category=images", nil, &list)
	if len(list.Items) != 1 || list.Items[0].Scan == nil || list.Items[0].Scan.MaxScore == nil || *list.Items[0].Scan.MaxScore != 9.8 {
		t.Fatalf("artifact max_score: %+v", list)
	}
}

func TestAuditFiltersAPI(t *testing.T) {
	e := newEnv(t)
	e.teamProjects()
	ctx := context.Background()
	at := time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)
	for i, a := range []store.AuditEntry{
		{Username: "alice", Action: "login", Resource: "user:alice"},
		{Username: "mallory", Action: "login_failed", Resource: "user:mallory", Detail: "ip 203.0.113.9"},
		{Username: "carol", Action: "sso_login", Resource: "user:carol"},
		{Username: "alice", Action: "logout", Resource: "user:alice"},
	} {
		a.At = at.Add(time.Duration(i) * time.Hour)
		e.d.Store.Audit(ctx, a)
	}
	type page struct {
		Items    []store.AuditEntry `json:"items"`
		Total    int                `json:"total"`
		Page     int                `json:"page"`
		PageSize int                `json:"page_size"`
	}
	var p page
	e.do(admin, "GET", "/api/v1/audit?category=logins", nil, &p)
	if p.Total != 4 || p.Page != 1 || p.PageSize != 50 {
		t.Fatalf("logins: %+v", p)
	}
	e.do(admin, "GET", "/api/v1/audit?category=actions", nil, &p)
	for _, it := range p.Items {
		if it.Action == "login" || it.Action == "logout" || it.Action == "sso_login" {
			t.Fatalf("login in actions: %+v", it)
		}
	}
	if p.Total != 3 { // create_project x2 + add_member
		t.Fatalf("actions total %d", p.Total)
	}
	e.do(admin, "GET", "/api/v1/audit?user=mallo&q=203.0.113", nil, &p)
	if p.Total != 1 || p.Items[0].Action != "login_failed" {
		t.Fatalf("user+q: %+v", p)
	}
	e.do(admin, "GET", "/api/v1/audit?action=login,logout", nil, &p)
	if p.Total != 2 {
		t.Fatalf("actions list: %+v", p)
	}
	e.do(admin, "GET", "/api/v1/audit?category=logins&from=2026-05-01T11:00:00Z&to=2026-05-01T12:00:00Z", nil, &p)
	if p.Total != 2 {
		t.Fatalf("from/to: %+v", p)
	}
	e.do(admin, "GET", "/api/v1/audit?category=logins&to=2026-05-01", nil, &p)
	if p.Total != 4 {
		t.Fatalf("date to (end of day): %+v", p)
	}
	e.do(admin, "GET", "/api/v1/audit?category=logins&page=2&page_size=3", nil, &p)
	if p.Total != 4 || len(p.Items) != 1 || p.Items[0].Action != "login" || p.Page != 2 || p.PageSize != 3 {
		t.Fatalf("paging: %+v", p)
	}
	e.do(admin, "GET", "/api/v1/audit?q=%25", nil, &p)
	if p.Total != 0 {
		t.Fatalf("%% must be literal: %+v", p)
	}
	e.expect(admin, "GET", "/api/v1/audit?from=yesterday", nil, 400)
	e.expect(admin, "GET", "/api/v1/audit?category=everything", nil, 400)
	e.expect(bob, "GET", "/api/v1/audit?project=team&category=logins", nil, 403)
	e.do(alice, "GET", "/api/v1/audit?project=team", nil, &p)
	if p.Total != 2 {
		t.Fatalf("project audit: %+v", p)
	}
	var legacy []store.AuditEntry
	e.do(admin, "GET", "/api/v1/audit?legacy=1&limit=2", nil, &legacy)
	if len(legacy) != 2 {
		t.Fatalf("legacy: %+v", legacy)
	}
}
