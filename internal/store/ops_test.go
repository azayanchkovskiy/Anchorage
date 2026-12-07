package store

import (
	"context"
	"strings"
	"testing"
	"time"
)

func opsStore(t *testing.T) *Store {
	t.Helper()
	s, err := openTestStore(t)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestOpsSettingsDefaultsMergeValidate(t *testing.T) {
	ctx := context.Background()
	s := opsStore(t)
	got, err := s.OpsSettings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	def := DefaultOpsSettings()
	if got.AuditRetentionDays != 365 || got.ScanReportRetentionDays != 180 || got.NotificationLogRetentionDays != 90 ||
		got.LifecycleIntervalHours != 24 || got.LifecycleDefault.Enabled || got.LifecycleDefault.KeepDays != 90 ||
		got.LifecycleDefault.KeepMin != 10 || strings.Join(got.LifecycleDefault.ExcludeTags, ",") != "latest" {
		t.Fatalf("defaults: %+v (want %+v)", got, def)
	}
	got.AuditRetentionDays = 0
	got.LifecycleDefault = LifecyclePolicy{Enabled: true, KeepDays: 30, KeepMin: 3, ExcludeTags: []string{" release-* ", "latest", "latest", ""}}
	if err := s.SaveOpsSettings(ctx, got); err != nil {
		t.Fatal(err)
	}
	again, _ := s.OpsSettings(ctx)
	if again.AuditRetentionDays != 0 || !again.LifecycleDefault.Enabled || strings.Join(again.LifecycleDefault.ExcludeTags, ",") != "release-*,latest" {
		t.Fatalf("saved: %+v", again)
	}
	for _, bad := range []func(*OpsSettings){
		func(o *OpsSettings) { o.AuditRetentionDays = -1 },
		func(o *OpsSettings) { o.ScanReportRetentionDays = MaxRetentionDays + 1 },
		func(o *OpsSettings) { o.LifecycleIntervalHours = 0 },
		func(o *OpsSettings) { o.LifecycleDefault.KeepMin = -1 },
		func(o *OpsSettings) { o.LifecycleDefault.KeepDays = 99999 },
		func(o *OpsSettings) { o.LifecycleDefault.ExcludeTags = []string{"a b"} },
		func(o *OpsSettings) { o.LifecycleDefault.ExcludeTags = []string{"x/y"} },
	} {
		o := DefaultOpsSettings()
		bad(&o)
		if err := s.SaveOpsSettings(ctx, o); err == nil {
			t.Fatalf("invalid settings accepted: %+v", o)
		}
	}
}

func TestMatchTagPattern(t *testing.T) {
	for _, c := range []struct {
		p, tag string
		want   bool
	}{
		{"latest", "latest", true},
		{"latest", "latest2", false},
		{"release-*", "release-1.2", true},
		{"release-*", "release-", true},
		{"release-*", "pre-release-1", false},
		{"*-stable", "1.0-stable", true},
		{"v*.*", "v1.2", true},
		{"v*.*", "v12", false},
		{"*", "anything", true},
		{"a*b*c", "abc", true},
		{"a*b*c", "aXbYc", true},
		{"a*b*c", "acb", false},
		{"Latest", "latest", false},
	} {
		if got := MatchTagPattern(c.p, c.tag); got != c.want {
			t.Errorf("MatchTagPattern(%q, %q) = %v, want %v", c.p, c.tag, got, c.want)
		}
	}
}

func TestProjectLifecycleInheritAndEffective(t *testing.T) {
	ctx := context.Background()
	s := opsStore(t)
	p := &Project{Name: "p"}
	if err := s.CreateProject(ctx, p); err != nil {
		t.Fatal(err)
	}
	global := LifecyclePolicy{Enabled: true, KeepDays: 7, KeepMin: 2, ExcludeTags: []string{"latest"}, IncludeTags: []string{"*dev*"}}
	pl, err := s.ProjectLifecycle(ctx, p.ID, global)
	if err != nil || pl.Mode != LifecycleInherit || pl.KeepDays != 7 {
		t.Fatalf("default: %+v %v", pl, err)
	}
	if eff := pl.Effective(global); !eff.Enabled || eff.KeepDays != 7 || len(eff.IncludeTags) != 1 || eff.IncludeTags[0] != "*dev*" {
		t.Fatalf("inherit effective: %+v", eff)
	}
	pl.Mode, pl.KeepDays, pl.KeepMin = LifecycleCustom, 30, 5
	pl.ExcludeTags, pl.IncludeTags = []string{"prod-*"}, []string{"team-dev*", "*dev*"}
	if err := s.SetProjectLifecycle(ctx, pl); err != nil {
		t.Fatal(err)
	}
	pl, _ = s.ProjectLifecycle(ctx, p.ID, global)
	if eff := pl.Effective(global); !eff.Enabled || eff.KeepDays != 30 || eff.KeepMin != 5 || eff.ExcludeTags[0] != "prod-*" ||
		strings.Join(eff.IncludeTags, ",") != "team-dev*,*dev*" {
		t.Fatalf("custom effective: %+v", eff)
	}
	pl.Mode = LifecycleDisabled
	_ = s.SetProjectLifecycle(ctx, pl)
	pl, _ = s.ProjectLifecycle(ctx, p.ID, global)
	if eff := pl.Effective(global); eff.Enabled || pl.KeepDays != 30 {
		t.Fatalf("disabled: %+v %+v", pl, eff)
	}
	pl.Mode = "bogus"
	if err := s.SetProjectLifecycle(ctx, pl); err == nil {
		t.Fatal("bogus mode accepted")
	}
}

func TestRetentionDeletes(t *testing.T) {
	ctx := context.Background()
	s := opsStore(t)
	old := time.Now().UTC().Add(-400 * 24 * time.Hour)
	recent := time.Now().UTC().Add(-time.Hour)
	s.Audit(ctx, AuditEntry{At: old, Username: "u", Action: "push", Resource: "r1"})
	s.Audit(ctx, AuditEntry{At: recent, Username: "u", Action: "push", Resource: "r2"})
	n, err := s.DeleteAuditBefore(ctx, time.Now().Add(-365*24*time.Hour))
	if err != nil || n != 1 {
		t.Fatalf("audit deleted %d %v", n, err)
	}
	left, _ := s.ListAudit(ctx, nil, 10)
	if len(left) != 1 || left[0].Resource != "r2" {
		t.Fatalf("audit left: %+v", left)
	}

	p := &Project{Name: "p"}
	_ = s.CreateProject(ctx, p)
	a := &Artifact{ProjectID: p.ID, Format: FormatPyPI, Name: "x", Version: "1"}
	_ = s.UpsertArtifact(ctx, a)
	mk := func(status string, fin time.Time) int64 {
		r := &ScanReport{ArtifactID: a.ID, Status: status, FinishedAt: &fin}
		if err := s.CreateScanReport(ctx, r); err != nil {
			t.Fatal(err)
		}
		return r.ID
	}
	r1 := mk(ScanSuccess, old) // older success: deleted
	r2 := mk(ScanSuccess, old) // newest success (old): kept for the pull policy
	r3 := mk(ScanError, old)   // old error, neither newest nor newest success: deleted
	pend := &ScanReport{ArtifactID: a.ID}
	_ = s.CreateScanReport(ctx, pend) // pending: never deleted
	// Second artifact: its newest report is an old error -> kept.
	b := &Artifact{ProjectID: p.ID, Format: FormatPyPI, Name: "y", Version: "1"}
	_ = s.UpsertArtifact(ctx, b)
	fin := old
	rb := &ScanReport{ArtifactID: b.ID, Status: ScanError, FinishedAt: &fin}
	_ = s.CreateScanReport(ctx, rb)
	n, err = s.DeleteScanReportsBefore(ctx, time.Now().Add(-180*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("scan reports deleted %d, want 2", n)
	}
	for id, want := range map[int64]bool{r1: false, r2: true, r3: false, pend.ID: true, rb.ID: true} {
		if _, err := s.GetScanReport(ctx, id); (err == nil) != want {
			t.Fatalf("report %d kept=%v, want %v", id, err == nil, want)
		}
	}

	_ = s.AddNotifyLog(ctx, &NotifyLogEntry{At: old, ChannelID: 1, Event: "x", Status: NotifySent})
	_ = s.AddNotifyLog(ctx, &NotifyLogEntry{At: recent, ChannelID: 1, Event: "x", Status: NotifySent})
	n, _ = s.DeleteNotifyLogBefore(ctx, time.Now().Add(-90*24*time.Hour))
	if l, _ := s.ListNotifyLog(ctx, nil, 10); n != 1 || len(l) != 1 {
		t.Fatalf("notify log: deleted %d, left %d", n, len(l))
	}
}

func TestListAuditFiltered(t *testing.T) {
	ctx := context.Background()
	s := opsStore(t)
	base := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	pid := int64(7)
	entries := []AuditEntry{
		{At: base, Username: "alice", Action: "login", Resource: "user:alice"},
		{At: base.Add(time.Hour), Username: "bob", Action: "login_failed", Resource: "user:bob", Detail: "ip 10.0.0.1"},
		{At: base.Add(2 * time.Hour), Username: "alice", ProjectID: &pid, Action: "push", Resource: "docker:p/app@sha256:1"},
		{At: base.Add(3 * time.Hour), Username: "robot$p+ci", ProjectID: &pid, Action: "delete", Resource: "pypi:p/x_y@1.0", Detail: "100% done"},
		{At: base.Add(4 * time.Hour), Username: "admin", Action: "sso_login", Resource: "user:admin"},
	}
	for _, e := range entries {
		s.Audit(ctx, e)
	}
	check := func(name string, f AuditFilter, wantTotal int64, wantFirst string) {
		t.Helper()
		items, total, err := s.ListAuditFiltered(ctx, f)
		if err != nil {
			t.Fatal(err)
		}
		if total != wantTotal {
			t.Fatalf("%s: total %d want %d (%+v)", name, total, wantTotal, items)
		}
		if wantFirst != "" && (len(items) == 0 || items[0].Resource != wantFirst) {
			t.Fatalf("%s: first %+v want %s", name, items, wantFirst)
		}
	}
	check("all", AuditFilter{}, 5, "user:admin")
	check("logins", AuditFilter{Category: AuditCategoryLogins}, 3, "user:admin")
	check("actions", AuditFilter{Category: AuditCategoryActions}, 2, "pypi:p/x_y@1.0")
	check("user substring", AuditFilter{User: "ali"}, 2, "docker:p/app@sha256:1")
	check("robot user with $", AuditFilter{User: "robot$p"}, 1, "")
	check("action list", AuditFilter{Actions: []string{"push", "delete"}}, 2, "")
	check("q resource", AuditFilter{Query: "sha256"}, 1, "docker:p/app@sha256:1")
	check("q detail", AuditFilter{Query: "10.0.0"}, 1, "user:bob")
	check("q underscore is literal", AuditFilter{Query: "x_y"}, 1, "")
	check("q percent is literal", AuditFilter{Query: "100%"}, 1, "")
	check("q wildcard not expanded", AuditFilter{Query: "x%y"}, 0, "")
	check("from", AuditFilter{From: base.Add(150 * time.Minute)}, 2, "")
	check("to", AuditFilter{To: base.Add(time.Hour)}, 2, "")
	check("project", AuditFilter{ProjectID: &pid}, 2, "")
	items, total, _ := s.ListAuditFiltered(ctx, AuditFilter{Limit: 2, Offset: 2})
	if total != 5 || len(items) != 2 || items[0].Resource != "docker:p/app@sha256:1" {
		t.Fatalf("page 2: %d %+v", total, items)
	}
}

func TestVulnScoresAndReport(t *testing.T) {
	ctx := context.Background()
	s := opsStore(t)
	p := &Project{Name: "p"}
	_ = s.CreateProject(ctx, p)
	q := &Project{Name: "q"}
	_ = s.CreateProject(ctx, q)
	img := &Artifact{ProjectID: p.ID, Format: FormatDocker, Name: "app", Version: "sha256:aa", Digest: "sha256:aa"}
	_ = s.UpsertArtifact(ctx, img)
	if _, err := s.SetDockerTag(ctx, p.ID, "app", "v1", img.ID); err != nil {
		t.Fatal(err)
	}
	pkg := &Artifact{ProjectID: q.ID, Format: FormatPyPI, Name: "lib", Version: "1.0"}
	_ = s.UpsertArtifact(ctx, pkg)
	f := func(v float64) *float64 { return &v }
	report := func(a *Artifact, vulns []Vulnerability, status string) *ScanReport {
		t.Helper()
		r := &ScanReport{ArtifactID: a.ID, Status: status}
		if err := s.CreateScanReport(ctx, r); err != nil {
			t.Fatal(err)
		}
		if err := s.ReplaceVulnerabilities(ctx, r.ID, vulns); err != nil {
			t.Fatal(err)
		}
		fin := time.Now().UTC()
		r.FinishedAt, r.MaxScore = &fin, f(9.8)
		if err := s.UpdateScanReport(ctx, r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	// An older successful report must not be exported.
	report(img, []Vulnerability{{VulnID: "OLD-1", Severity: "LOW", Score: f(1)}}, ScanSuccess)
	r := report(img, []Vulnerability{
		{VulnID: "CVE-1", Package: "openssl", Severity: "CRITICAL", Score: f(9.8), ScoreSource: "nvd"},
		{VulnID: "CVE-2", Package: "zlib", Severity: "MEDIUM", Score: f(5), ScoreSource: "severity"},
		{VulnID: "CVE-3", Package: "x", Severity: "UNKNOWN"},
	}, ScanSuccess)
	report(pkg, []Vulnerability{{VulnID: "GHSA-1", Severity: "HIGH", Score: f(7.5)}}, ScanSuccess)
	// A later failed scan does not hide the latest successful one.
	report(pkg, nil, ScanError)

	got, err := s.GetScanReport(ctx, r.ID)
	if err != nil || got.MaxScore == nil || *got.MaxScore != 9.8 {
		t.Fatalf("max_score: %+v %v", got, err)
	}
	vs, _ := s.ListVulnerabilities(ctx, r.ID)
	if len(vs) != 3 || vs[0].Score == nil || *vs[0].Score != 9.8 || vs[0].ScoreSource != "nvd" || vs[2].Score != nil {
		t.Fatalf("vulns: %+v", vs)
	}

	rows, trunc, err := s.VulnReport(ctx, VulnReportFilter{ProjectIDs: []int64{p.ID, q.ID}, Formats: []string{FormatDocker}})
	if err != nil || trunc {
		t.Fatal(err, trunc)
	}
	if len(rows) != 3 || rows[0].VulnID != "CVE-1" || rows[2].VulnID != "CVE-3" {
		t.Fatalf("images report: %+v", rows)
	}
	rows, _, _ = s.VulnReport(ctx, VulnReportFilter{ProjectIDs: []int64{p.ID, q.ID}, Formats: PackageFormats})
	if len(rows) != 1 || rows[0].VulnID != "GHSA-1" || rows[0].Project != "q" {
		t.Fatalf("packages report: %+v", rows)
	}
	rows, _, _ = s.VulnReport(ctx, VulnReportFilter{ProjectIDs: []int64{p.ID}, Formats: []string{FormatDocker}, MinScore: 7})
	if len(rows) != 1 {
		t.Fatalf("min_score: %+v", rows)
	}
	rows, _, _ = s.VulnReport(ctx, VulnReportFilter{ProjectIDs: []int64{p.ID}, Formats: []string{FormatDocker}, Severities: []string{"MEDIUM", "UNKNOWN"}})
	if len(rows) != 2 {
		t.Fatalf("severity: %+v", rows)
	}
	rows, _, _ = s.VulnReport(ctx, VulnReportFilter{ProjectIDs: []int64{q.ID}, Formats: []string{FormatDocker}})
	if len(rows) != 0 {
		t.Fatalf("project filter: %+v", rows)
	}
	rows, trunc, _ = s.VulnReport(ctx, VulnReportFilter{ProjectIDs: []int64{p.ID}, Formats: []string{FormatDocker}, Limit: 2})
	if len(rows) != 2 || !trunc {
		t.Fatalf("limit: %d %v", len(rows), trunc)
	}
	sum, err := s.VulnSummary(ctx, VulnReportFilter{ProjectIDs: []int64{p.ID, q.ID}, Formats: []string{FormatDocker, FormatPyPI}})
	if err != nil || len(sum) != 2 {
		t.Fatalf("summary: %+v %v", sum, err)
	}
	if sum[0].Name != "app" || sum[0].Total != 3 || sum[0].Counts["CRITICAL"] != 1 || sum[0].Counts["UNKNOWN"] != 1 ||
		sum[0].MaxScore == nil || *sum[0].MaxScore != 9.8 || sum[0].ScannedAt == nil {
		t.Fatalf("summary row: %+v", sum[0])
	}
	tags, _ := s.DockerTagsOf(ctx, []int64{img.ID})
	if len(tags[img.ID]) != 1 || tags[img.ID][0] != "v1" {
		t.Fatalf("tags: %v", tags)
	}
}

func TestNotifyChannelsStore(t *testing.T) {
	ctx := context.Background()
	s := opsStore(t)
	p := &Project{Name: "p"}
	_ = s.CreateProject(ctx, p)
	g := &NotifyChannel{Type: "webhook", Name: "g", Enabled: true, MinScore: 7, Events: []string{"scan_vulnerable"}}
	c := &NotifyChannel{ProjectID: &p.ID, Type: "slack", Name: "c", Enabled: true, Events: []string{"policy_block"}}
	for _, x := range []*NotifyChannel{g, c} {
		if err := s.CreateNotifyChannel(ctx, x); err != nil {
			t.Fatal(err)
		}
	}
	gl, _ := s.ListNotifyChannels(ctx, nil)
	pl, _ := s.ListNotifyChannels(ctx, &p.ID)
	if len(gl) != 1 || gl[0].Name != "g" || len(pl) != 1 || pl[0].Events[0] != "policy_block" || string(pl[0].Config) != "{}" {
		t.Fatalf("lists: %+v %+v", gl, pl)
	}
	if inh, _ := s.ProjectNotifyInherit(ctx, p.ID); !inh {
		t.Fatal("default inherit must be true")
	}
	_ = s.SetProjectNotifyInherit(ctx, p.ID, false)
	if inh, _ := s.ProjectNotifyInherit(ctx, p.ID); inh {
		t.Fatal("inherit not stored")
	}
	rid := int64(5)
	_ = s.AddNotifyLog(ctx, &NotifyLogEntry{ChannelID: g.ID, ProjectID: &p.ID, Event: "scan_vulnerable", ReportID: &rid, Status: NotifyFailed})
	if sent, _ := s.NotifyAlreadySent(ctx, g.ID, rid, "scan_vulnerable"); sent {
		t.Fatal("failed delivery counted as sent")
	}
	_ = s.AddNotifyLog(ctx, &NotifyLogEntry{ChannelID: g.ID, ProjectID: &p.ID, Event: "scan_vulnerable", ReportID: &rid, Status: NotifySent})
	if sent, _ := s.NotifyAlreadySent(ctx, g.ID, rid, "scan_vulnerable"); !sent {
		t.Fatal("sent delivery not found")
	}
	// Deleting the project removes its channels and flag (cascade).
	if err := s.DeleteProject(ctx, p.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetNotifyChannel(ctx, c.ID); err != ErrNotFound {
		t.Fatalf("project channel survived project deletion: %v", err)
	}
}

// IntegrationHealth lists channels in scope with their delivery failures in
// the window: counts only failures after `since`, keeps the newest error, and
// honours the global / project scope selection.
func TestIntegrationHealthStore(t *testing.T) {
	ctx := context.Background()
	s := opsStore(t)
	p := &Project{Name: "p"}
	_ = s.CreateProject(ctx, p)
	g := &NotifyChannel{Type: "webhook", Name: "sec-siem", Enabled: true, MinScore: 7, Events: []string{"scan_vulnerable"}}
	c := &NotifyChannel{ProjectID: &p.ID, Type: "slack", Name: "team-slack", Enabled: true, Events: []string{"policy_block"}}
	for _, x := range []*NotifyChannel{g, c} {
		if err := s.CreateNotifyChannel(ctx, x); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC()
	since := now.Add(-8 * time.Hour)
	// Global channel: one failure before the window (ignored), two inside; the
	// last error is the newest; a later success does not clear the failures.
	_ = s.AddNotifyLog(ctx, &NotifyLogEntry{At: now.Add(-9 * time.Hour), ChannelID: g.ID, Event: "x", Status: NotifyFailed, Error: "too old"})
	_ = s.AddNotifyLog(ctx, &NotifyLogEntry{At: now.Add(-2 * time.Hour), ChannelID: g.ID, Event: "x", Status: NotifyFailed, Error: "boom-1"})
	_ = s.AddNotifyLog(ctx, &NotifyLogEntry{At: now.Add(-1 * time.Hour), ChannelID: g.ID, Event: "x", Status: NotifyFailed, Error: "boom-2"})
	_ = s.AddNotifyLog(ctx, &NotifyLogEntry{At: now.Add(-30 * time.Minute), ChannelID: g.ID, Event: "x", Status: NotifySent})
	// Project channel: a success only (healthy).
	_ = s.AddNotifyLog(ctx, &NotifyLogEntry{At: now.Add(-1 * time.Hour), ChannelID: c.ID, Event: "x", Status: NotifySent})

	sts, err := s.IntegrationHealth(ctx, []int64{p.ID}, true, since)
	if err != nil {
		t.Fatal(err)
	}
	if len(sts) != 2 {
		t.Fatalf("want 2 channels, got %d: %+v", len(sts), sts)
	}
	byName := map[string]*IntegrationStatus{}
	for _, st := range sts {
		byName[st.Name] = st
	}
	gst := byName["sec-siem"]
	if gst == nil || gst.ProjectID != nil || gst.Failures != 2 || gst.LastError != "boom-2" || gst.LastErrorAt == nil {
		t.Fatalf("global status wrong: %+v", gst)
	}
	pst := byName["team-slack"]
	if pst == nil || pst.ProjectID == nil || *pst.ProjectID != p.ID || pst.Failures != 0 || pst.LastError != "" || pst.LastErrorAt != nil {
		t.Fatalf("project status should be healthy: %+v", pst)
	}

	// No scope selected → nothing.
	if only, _ := s.IntegrationHealth(ctx, nil, false, since); len(only) != 0 {
		t.Fatalf("empty scope should return nothing, got %d", len(only))
	}
	// Project scope only excludes the global channel.
	pr, _ := s.IntegrationHealth(ctx, []int64{p.ID}, false, since)
	if len(pr) != 1 || pr[0].Name != "team-slack" {
		t.Fatalf("project-only scope: %+v", pr)
	}
}

// LatestOnly counts only the freshest version of each package and the
// freshest (tagged) image of each repository.
func TestVulnReportLatestOnly(t *testing.T) {
	ctx := context.Background()
	s := opsStore(t)
	p := &Project{Name: "p"}
	_ = s.CreateProject(ctx, p)
	sc := func(a *Artifact, id string) {
		t.Helper()
		r := &ScanReport{ArtifactID: a.ID, Status: ScanSuccess}
		if err := s.CreateScanReport(ctx, r); err != nil {
			t.Fatal(err)
		}
		if err := s.ReplaceVulnerabilities(ctx, r.ID, []Vulnerability{{VulnID: id, Severity: "HIGH"}}); err != nil {
			t.Fatal(err)
		}
		fin := time.Now().UTC()
		r.FinishedAt = &fin
		if err := s.UpdateScanReport(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	add := func(a *Artifact, created time.Time) *Artifact {
		t.Helper()
		if err := s.UpsertArtifact(ctx, a); err != nil {
			t.Fatal(err)
		}
		if _, err := s.DB.ExecContext(ctx, `UPDATE artifacts SET created_at=? WHERE id=?`, created, a.ID); err != nil {
			t.Fatal(err)
		}
		return a
	}
	old := time.Now().Add(-48 * time.Hour)
	newer := time.Now().Add(-time.Hour)
	// Package: 1.0 (old) and 2.0 (fresh) — only 2.0 counts.
	sc(add(&Artifact{ProjectID: p.ID, Format: FormatPyPI, Name: "lib", Version: "1.0"}, old), "OLD-PKG")
	sc(add(&Artifact{ProjectID: p.ID, Format: FormatPyPI, Name: "lib", Version: "2.0"}, newer), "NEW-PKG")
	// Image repository: an old tagged image and a newer UNTAGGED manifest (e.g. a
	// platform child) — the freshest tagged image wins.
	tagged := add(&Artifact{ProjectID: p.ID, Format: FormatDocker, Name: "app", Version: "sha256:a1", Digest: "sha256:a1"}, old)
	if _, err := s.SetDockerTag(ctx, p.ID, "app", "v1", tagged.ID); err != nil {
		t.Fatal(err)
	}
	sc(tagged, "TAGGED-IMG")
	sc(add(&Artifact{ProjectID: p.ID, Format: FormatDocker, Name: "app", Version: "sha256:b2", Digest: "sha256:b2"}, newer), "UNTAGGED-IMG")

	ids := func(rows []*VulnReportRow) []string {
		var out []string
		for _, r := range rows {
			out = append(out, r.VulnID)
		}
		return out
	}
	all, _, _ := s.VulnReport(ctx, VulnReportFilter{ProjectIDs: []int64{p.ID}, Formats: PackageFormats})
	latest, _, _ := s.VulnReport(ctx, VulnReportFilter{ProjectIDs: []int64{p.ID}, Formats: PackageFormats, LatestOnly: true})
	if len(all) != 2 || len(latest) != 1 || latest[0].VulnID != "NEW-PKG" {
		t.Fatalf("packages: all=%v latest=%v", ids(all), ids(latest))
	}
	img, _, _ := s.VulnReport(ctx, VulnReportFilter{ProjectIDs: []int64{p.ID}, Formats: []string{FormatDocker}, LatestOnly: true})
	if len(img) != 1 || img[0].VulnID != "TAGGED-IMG" {
		t.Fatalf("images latest: %v", ids(img))
	}
	sum, _ := s.VulnSummary(ctx, VulnReportFilter{ProjectIDs: []int64{p.ID}, Formats: PackageFormats, LatestOnly: true})
	if len(sum) != 1 || sum[0].Version != "2.0" {
		t.Fatalf("summary latest: %+v", sum)
	}
}
