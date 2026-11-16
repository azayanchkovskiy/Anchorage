package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"anchorage/internal/notify"
	"anchorage/internal/store"
)

// Round 14 (I1, I2): webhook header values are secret in the API and kept
// on update; changing the receiver's origin requires re-entering secrets.
func TestWebhookHeadersSecretAndOriginChange(t *testing.T) {
	e, srv := notifyEnv(t, &hookRec{})
	e.teamProjects()
	pbase := "/api/v1/projects/team/notifications/channels"
	raw := e.expect(alice, "POST", pbase, map[string]any{"type": "webhook", "name": "hook", "config": map[string]any{
		"url": srv.URL + "/h", "secret": "abc", "headers": map[string]string{"Authorization": "Bearer very-secret-token"}}}, 201)
	if strings.Contains(raw, "very-secret-token") || !strings.Contains(raw, `"Authorization":{"set":true}`) {
		t.Fatalf("create returned the header value: %s", raw)
	}
	var c chanResp
	_ = json.Unmarshal([]byte(raw), &c)
	var list []json.RawMessage
	e.do(alice, "GET", pbase, nil, &list)
	if len(list) != 1 || strings.Contains(string(list[0]), "very-secret-token") {
		t.Fatalf("list: %s", list)
	}
	item := fmt.Sprintf("%s/%d", pbase, c.ID)
	// The response sent back as is (placeholders) and an update without
	// headers both keep the value.
	var back map[string]any
	_ = json.Unmarshal(list[0], &back)
	e.expect(alice, "PUT", item, back, 200)
	e.expect(alice, "PUT", item, map[string]any{"name": "hook-2", "config": map[string]any{"url": srv.URL + "/other"}}, 200)
	stored, _ := e.d.Store.GetNotifyChannel(context.Background(), c.ID)
	if strings.Contains(string(stored.Config), "very-secret-token") {
		t.Fatal("header value stored in plain text")
	}
	cfg, err := notify.Open(e.d.Secrets, "webhook", stored.Config)
	if err != nil || cfg.Headers["Authorization"] != "Bearer very-secret-token" || cfg.Secret != "abc" {
		t.Fatalf("lost on update: %+v %v", cfg, err)
	}
	// New origin: the secret and header values must be entered again.
	other := strings.Replace(srv.URL, "127.0.0.1", "localhost", 1) + "/h"
	e.expect(alice, "PUT", item, map[string]any{"config": map[string]any{"url": other}}, 400)
	e.expect(alice, "PUT", item, map[string]any{"config": map[string]any{"url": other, "secret": "new"}}, 400) // headers kept
	e.expect(alice, "PUT", item, map[string]any{"config": map[string]any{"url": other, "secret": "new",
		"headers": map[string]string{"Authorization": "Bearer other"}}}, 200)
}

// Round 14 (L1): a project manager does not see deliveries (and errors) of
// global channels in the project log; administrators do.
func TestProjectLogHidesGlobalChannels(t *testing.T) {
	e, srv := notifyEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte("receiver internals"))
	}))
	e.teamProjects()
	var g chanResp
	raw := e.expect(admin, "POST", "/api/v1/admin/notifications/channels", map[string]any{"type": "webhook", "name": "siem",
		"min_score": 0, "config": map[string]any{"url": srv.URL + "/global"}}, 201)
	_ = json.Unmarshal([]byte(raw), &g)
	ctx := context.Background()
	p, _ := e.d.Store.GetProjectByName(ctx, "team")
	a := &store.Artifact{ProjectID: p.ID, Format: store.FormatPyPI, Name: "lib", Version: "1"}
	_ = e.d.Store.UpsertArtifact(ctx, a)
	r := &store.ScanReport{ArtifactID: a.ID, Status: store.ScanSuccess, Summary: map[string]int{"HIGH": 1}}
	_ = e.d.Store.CreateScanReport(ctx, r)
	f := 8.0
	_ = e.d.Store.ReplaceVulnerabilities(ctx, r.ID, []store.Vulnerability{{VulnID: "CVE-9", Package: "x", Severity: "HIGH", Score: &f}})
	svc := notify.For(e.d)
	svc.Retries = 0
	if err := svc.HandleScanFinished(ctx, r.ID); err != nil {
		t.Fatal(err)
	}
	var logs []map[string]any
	e.do(alice, "GET", "/api/v1/projects/team/notifications/log", nil, &logs)
	if len(logs) != 0 {
		t.Fatalf("project log shows a global channel: %+v", logs)
	}
	e.do(admin, "GET", "/api/v1/admin/notifications/log", nil, &logs)
	if len(logs) != 1 || logs[0]["error"] != "HTTP 401 Unauthorized" || logs[0]["channel_id"] != float64(g.ID) {
		t.Fatalf("admin log: %+v", logs)
	}
}

type intResp struct {
	WindowHours  int64 `json:"window_hours"`
	Integrations []struct {
		ChannelID int64   `json:"channel_id"`
		Scope     string  `json:"scope"`
		Project   *string `json:"project"`
		Type      string  `json:"type"`
		Name      string  `json:"name"`
		Enabled   bool    `json:"enabled"`
		Failures  int64   `json:"failures"`
		LastError string  `json:"last_error"`
	} `json:"integrations"`
}

// The overview integrations endpoint lists global channels only to admins and
// project channels for the projects the caller may read, flagging those with a
// delivery failure in the last 8 hours.
func TestOverviewIntegrations(t *testing.T) {
	e, srv := notifyEnv(t, &hookRec{})
	e.teamProjects() // alice owns "team" (bob developer); bob owns "secret"
	var g, team, secret chanResp
	_ = json.Unmarshal([]byte(e.expect(admin, "POST", "/api/v1/admin/notifications/channels",
		map[string]any{"type": "webhook", "name": "siem", "config": map[string]any{"url": srv.URL + "/g"}}, 201)), &g)
	_ = json.Unmarshal([]byte(e.expect(alice, "POST", "/api/v1/projects/team/notifications/channels",
		map[string]any{"type": "slack", "name": "team-slack", "config": map[string]any{"webhook_url": "https://hooks.slack.com/services/T/B/x"}}, 201)), &team)
	_ = json.Unmarshal([]byte(e.expect(bob, "POST", "/api/v1/projects/secret/notifications/channels",
		map[string]any{"type": "webhook", "name": "secret-hook", "config": map[string]any{"url": srv.URL + "/s"}}, 201)), &secret)

	ctx := context.Background()
	recent := time.Now().UTC().Add(-time.Hour)
	old := time.Now().UTC().Add(-9 * time.Hour)
	_ = e.d.Store.AddNotifyLog(ctx, &store.NotifyLogEntry{At: recent, ChannelID: g.ID, Event: "x", Status: store.NotifyFailed, Error: "boom-global"})
	_ = e.d.Store.AddNotifyLog(ctx, &store.NotifyLogEntry{At: recent, ChannelID: team.ID, Event: "x", Status: store.NotifyFailed, Error: "boom-team"})
	_ = e.d.Store.AddNotifyLog(ctx, &store.NotifyLogEntry{At: old, ChannelID: secret.ID, Event: "x", Status: store.NotifyFailed, Error: "stale"})

	e.expect(anon, "GET", "/api/v1/stats/integrations", nil, 401)

	// alice: her project's channel only (not the global one, not bob's secret).
	var a intResp
	if code := e.do(alice, "GET", "/api/v1/stats/integrations", nil, &a); code != 200 || a.WindowHours != 8 {
		t.Fatalf("alice: code %d window %d", code, a.WindowHours)
	}
	if len(a.Integrations) != 1 {
		t.Fatalf("alice should see only the team channel: %+v", a.Integrations)
	}
	ai := a.Integrations[0]
	if ai.Scope != "project" || ai.Project == nil || *ai.Project != "team" || ai.ChannelID != team.ID ||
		ai.Failures != 1 || ai.LastError != "boom-team" {
		t.Fatalf("alice team integration: %+v", ai)
	}

	// admin: the global channel (failing) plus every project channel.
	var ad intResp
	e.do(admin, "GET", "/api/v1/stats/integrations", nil, &ad)
	byName := map[string]int64{}
	var globalFail int64 = -1
	for _, it := range ad.Integrations {
		byName[it.Name]++
		if it.Name == "siem" {
			if it.Scope != "global" || it.Project != nil {
				t.Fatalf("global scope wrong: %+v", it)
			}
			globalFail = it.Failures
			if it.LastError != "boom-global" {
				t.Fatalf("global last error: %q", it.LastError)
			}
		}
		// The stale failure (older than 8h) does not flag bob's secret channel.
		if it.Name == "secret-hook" && it.Failures != 0 {
			t.Fatalf("stale failure should not flag: %+v", it)
		}
	}
	if globalFail != 1 || byName["siem"] != 1 || byName["team-slack"] != 1 || byName["secret-hook"] != 1 {
		t.Fatalf("admin integrations: %+v", ad.Integrations)
	}
}
