package lifecycle

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"anchorage/internal/app"
	"anchorage/internal/store"
	"anchorage/internal/store/storetest"
)

var now = time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)

func days(n int) time.Time { return now.Add(-time.Duration(n) * 24 * time.Hour) }

type mf struct {
	id       int64
	repo     string
	digest   string
	pushed   time.Time
	tags     []string
	children []string
	subject  string
	layers   map[string]int64
}

func manifests(ms ...mf) []*store.LifecycleManifest {
	var out []*store.LifecycleManifest
	for _, m := range ms {
		meta := map[string]any{"manifest_size": 100}
		if len(m.children) > 0 {
			var c []map[string]string
			for _, d := range m.children {
				c = append(c, map[string]string{"digest": d})
			}
			meta["manifests"] = c
		}
		if m.subject != "" {
			meta["subject"] = m.subject
		}
		var layers []map[string]any
		keys := make([]string, 0, len(m.layers))
		for k := range m.layers {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			layers = append(layers, map[string]any{"digest": k, "size": m.layers[k]})
		}
		if layers != nil {
			meta["layers"] = layers
		}
		b, _ := json.Marshal(meta)
		tags := m.tags
		if tags == nil {
			tags = []string{}
		}
		repo := m.repo
		if repo == "" {
			repo = "app"
		}
		out = append(out, &store.LifecycleManifest{ID: m.id, Repository: repo, Digest: m.digest, Metadata: b, Tags: tags, PushedAt: m.pushed})
	}
	return out
}

func deleted(p *Plan) string {
	var ds []string
	for _, it := range p.Delete {
		ds = append(ds, it.Digest)
	}
	sort.Strings(ds)
	return strings.Join(ds, ",")
}

func TestKeepMinWinsOverKeepDays(t *testing.T) {
	// All five manifests are older than keep_days, keep_min=3 keeps the
	// three newest.
	ms := manifests(
		mf{id: 1, digest: "d1", pushed: days(100)},
		mf{id: 2, digest: "d2", pushed: days(90)},
		mf{id: 3, digest: "d3", pushed: days(80)},
		mf{id: 4, digest: "d4", pushed: days(70)},
		mf{id: 5, digest: "d5", pushed: days(60)},
	)
	p := Compute(ms, store.LifecyclePolicy{KeepDays: 30, KeepMin: 3}, now)
	if got := deleted(p); got != "d1,d2" || p.Keep != 3 {
		t.Fatalf("deleted %q keep %d", got, p.Keep)
	}
	// keep_min larger than the repository: nothing is deleted.
	if p := Compute(ms, store.LifecyclePolicy{KeepDays: 1, KeepMin: 10}, now); len(p.Delete) != 0 {
		t.Fatalf("keep_min 10: %q", deleted(p))
	}
	// keep_min 0: all old ones go.
	if p := Compute(ms, store.LifecyclePolicy{KeepDays: 30, KeepMin: 0}, now); deleted(p) != "d1,d2,d3,d4,d5" {
		t.Fatalf("keep_min 0: %q", deleted(p))
	}
	// keep_days 0 = no age limit.
	if p := Compute(ms, store.LifecyclePolicy{KeepDays: 0, KeepMin: 0}, now); len(p.Delete) != 0 {
		t.Fatalf("keep_days 0: %q", deleted(p))
	}
}

func TestKeepDaysAndPerRepository(t *testing.T) {
	ms := manifests(
		mf{id: 1, repo: "a", digest: "a-old", pushed: days(40)},
		mf{id: 2, repo: "a", digest: "a-new", pushed: days(5)},
		mf{id: 3, repo: "a", digest: "a-edge", pushed: days(30)}, // exactly at the cutoff: kept
		mf{id: 4, repo: "b", digest: "b-old", pushed: days(50)},
	)
	// keep_min applies per repository: repo b keeps its only manifest.
	p := Compute(ms, store.LifecyclePolicy{KeepDays: 30, KeepMin: 1}, now)
	if got := deleted(p); got != "a-old" {
		t.Fatalf("deleted %q", got)
	}
}

func TestExcludeTags(t *testing.T) {
	ms := manifests(
		mf{id: 1, digest: "d1", pushed: days(100), tags: []string{"latest"}},
		mf{id: 2, digest: "d2", pushed: days(90), tags: []string{"release-1.0", "build-7"}},
		mf{id: 3, digest: "d3", pushed: days(80), tags: []string{"build-8"}},
		mf{id: 4, digest: "d4", pushed: days(70)},
	)
	p := Compute(ms, store.LifecyclePolicy{KeepDays: 30, ExcludeTags: []string{"latest", "release-*"}}, now)
	if got := deleted(p); got != "d3,d4" {
		t.Fatalf("deleted %q", got)
	}
	if !Excluded([]string{"a", "release-x"}, []string{"release-*"}) || Excluded([]string{"x"}, nil) {
		t.Fatal("Excluded")
	}
}

func TestIncludeTagsScope(t *testing.T) {
	ms := manifests(
		mf{id: 1, digest: "dev-old", pushed: days(100), tags: []string{"dev-1"}},
		mf{id: 2, digest: "dev-mid", pushed: days(90), tags: []string{"feature-dev-2"}},
		mf{id: 3, digest: "dev-new", pushed: days(5), tags: []string{"dev-3"}},
		mf{id: 4, digest: "bdev", pushed: days(100), tags: []string{"team-dev-7"}},
		mf{id: 5, digest: "rel", pushed: days(100), tags: []string{"release-1.0"}}, // out of scope
		mf{id: 6, digest: "v2", pushed: days(80), tags: []string{"v2"}},            // out of scope
		mf{id: 7, digest: "bare", pushed: days(70)},                                // untagged: out of scope
	)
	// Rotate only *dev* and team-dev* images; keep the newest one of them
	// and anything newer than keep_days. Everything else is untouched.
	p := Compute(ms, store.LifecyclePolicy{KeepDays: 30, KeepMin: 1, IncludeTags: []string{"*dev*", "team-dev*"}}, now)
	if got := deleted(p); got != "bdev,dev-mid,dev-old" {
		t.Fatalf("deleted %q", got)
	}
	// keep_min is counted within the scoped subset (dev-new), not spent on the
	// out-of-scope release/v2/untagged manifests, which are all kept.
	if p.Keep != 4 {
		t.Fatalf("keep %d, want 4", p.Keep)
	}
	// Empty include_tags means the whole project (age rule applies to all).
	all := Compute(ms, store.LifecyclePolicy{KeepDays: 30, KeepMin: 0}, now)
	if got := deleted(all); got != "bare,bdev,dev-mid,dev-old,rel,v2" {
		t.Fatalf("no include: deleted %q", got)
	}
	// exclude_tags still protects inside the scope: dev-old (tag dev-1) is kept
	// though it is old and in scope; the other old in-scope images still go.
	keepNew := Compute(ms, store.LifecyclePolicy{KeepDays: 30, KeepMin: 0,
		IncludeTags: []string{"*dev*"}, ExcludeTags: []string{"dev-1"}}, now)
	if got := deleted(keepNew); got != "bdev,dev-mid" {
		t.Fatalf("exclude within scope: deleted %q", got)
	}
}

func TestIndexChildrenAndReferrers(t *testing.T) {
	ms := manifests(
		// old multi-arch index with two platform children
		mf{id: 1, digest: "idx-old", pushed: days(100), children: []string{"amd64-old", "arm64-old"}},
		mf{id: 2, digest: "amd64-old", pushed: days(100), layers: map[string]int64{"L-shared": 1000, "L-old": 50}},
		mf{id: 3, digest: "arm64-old", pushed: days(100), tags: []string{"arm-pinned"}},
		// new index (kept) shares a child with the old one
		mf{id: 4, digest: "idx-new", pushed: days(1), children: []string{"amd64-new", "shared-child"}},
		mf{id: 5, digest: "amd64-new", pushed: days(1), layers: map[string]int64{"L-shared": 1000}},
		mf{id: 6, digest: "shared-child", pushed: days(100)},
		// old index also referencing the shared child
		mf{id: 7, digest: "idx-old2", pushed: days(90), children: []string{"shared-child"}},
		// signature of the old index and of the new one
		mf{id: 8, digest: "sig-old", pushed: days(100), subject: "idx-old"},
		mf{id: 9, digest: "sig-new", pushed: days(100), subject: "idx-new"},
		// orphan referrer (subject not in the repo): ranked like any manifest
		mf{id: 10, digest: "orphan-ref", pushed: days(100), subject: "gone"},
	)
	p := Compute(ms, store.LifecyclePolicy{KeepDays: 30, KeepMin: 1}, now)
	// idx-old, idx-old2, orphan-ref: old top-level manifests beyond keep_min.
	// amd64-old: untagged child of a deleted index -> goes with it.
	// arm64-old: tagged child -> kept (the trigger keeps tagged children).
	// shared-child: also used by the kept idx-new -> kept.
	// sig-old follows its subject; sig-new stays with idx-new although old.
	if got := deleted(p); got != "amd64-old,idx-old,idx-old2,orphan-ref,sig-old" {
		t.Fatalf("deleted %q", got)
	}
	for _, it := range p.Delete {
		switch it.Digest {
		case "amd64-old":
			if !it.Child {
				t.Fatal("amd64-old must be marked child")
			}
		case "sig-old":
			if !it.Referrer {
				t.Fatal("sig-old must be marked referrer")
			}
		}
	}
	if p.Keep != 5 {
		t.Fatalf("keep %d", p.Keep)
	}
	// Freed: 5 manifest bodies (100 each) + L-old (L-shared is still used).
	if p.FreedBytes != 5*100+50 {
		t.Fatalf("freed %d", p.FreedBytes)
	}
}

// ---------- against the database ----------

type fixture struct {
	t    *testing.T
	d    *app.Deps
	proj *store.Project
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	st, err := storetest.Open(t)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	p := &store.Project{Name: "svc"}
	if err := st.CreateProject(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	return &fixture{t: t, d: &app.Deps{Store: st}, proj: p}
}

// push stores a manifest artifact pushed at `at` with tags.
func (f *fixture) push(repo, digest string, at time.Time, meta map[string]any, tags ...string) *store.Artifact {
	f.t.Helper()
	ctx := context.Background()
	if meta == nil {
		meta = map[string]any{}
	}
	meta["manifest_size"] = 10
	b, _ := json.Marshal(meta)
	a := &store.Artifact{ProjectID: f.proj.ID, Format: store.FormatDocker, Name: repo, Version: digest, Digest: digest, Size: 10, Metadata: b}
	if err := f.d.Store.UpsertArtifact(ctx, a); err != nil {
		f.t.Fatal(err)
	}
	if _, err := f.d.Store.DB.Exec(`UPDATE artifacts SET created_at=?, updated_at=? WHERE id=?`, at, at, a.ID); err != nil {
		f.t.Fatal(err)
	}
	for _, tg := range tags {
		if _, err := f.d.Store.SetDockerTag(ctx, f.proj.ID, repo, tg, a.ID); err != nil {
			f.t.Fatal(err)
		}
		if _, err := f.d.Store.DB.Exec(`UPDATE docker_tags SET updated_at=? WHERE artifact_id=? AND tag=?`, at, a.ID, tg); err != nil {
			f.t.Fatal(err)
		}
	}
	return a
}

func (f *fixture) exists(id int64) bool {
	_, err := f.d.Store.GetArtifact(context.Background(), id)
	return err == nil
}

func TestApplyDeletesThroughStoreAndAudits(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	n := time.Now().UTC()
	old := n.Add(-100 * 24 * time.Hour)
	child := f.push("app", "sha256:c1", old, nil)
	idx := f.push("app", "sha256:i1", old, map[string]any{"manifests": []map[string]string{{"digest": "sha256:c1"}}}, "1.0")
	keepLatest := f.push("app", "sha256:k1", old, nil, "latest")
	recent := f.push("app", "sha256:r1", n.Add(-time.Hour), nil, "2.0")
	// Re-tagging an old manifest counts as a push: kept.
	retagged := f.push("app", "sha256:t1", old, nil)
	if _, err := f.d.Store.SetDockerTag(ctx, f.proj.ID, "app", "hotfix", retagged.ID); err != nil {
		t.Fatal(err)
	}
	pol := store.LifecyclePolicy{Enabled: true, KeepDays: 30, KeepMin: 1, ExcludeTags: []string{"latest"}}

	prev, err := Preview(ctx, f.d.Store, f.proj.ID, pol)
	if err != nil {
		t.Fatal(err)
	}
	if got := deleted(prev); got != "sha256:c1,sha256:i1" {
		t.Fatalf("preview %q", got)
	}
	if !f.exists(idx.ID) {
		t.Fatal("preview deleted something")
	}
	plan, err := Apply(ctx, f.d, f.proj, pol, "system")
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Delete) != 2 {
		t.Fatalf("applied %+v", plan.Delete)
	}
	if f.exists(idx.ID) || f.exists(child.ID) {
		t.Fatal("index or its child survived")
	}
	for _, a := range []*store.Artifact{keepLatest, recent, retagged} {
		if !f.exists(a.ID) {
			t.Fatalf("%s deleted", a.Digest)
		}
	}
	if _, err := f.d.Store.ResolveDockerTag(ctx, f.proj.ID, "app", "1.0"); err == nil {
		t.Fatal("tag of deleted manifest survived")
	}
	items, total, _ := f.d.Store.ListAuditFiltered(ctx, store.AuditFilter{Actions: []string{"lifecycle_delete"}})
	if total != 1 || items[0].Username != "system" || items[0].Resource != "docker:svc/app@sha256:i1" || !strings.Contains(items[0].Detail, "теги: 1.0") {
		t.Fatalf("audit: %+v", items)
	}
	if _, total, _ := f.d.Store.ListAuditFiltered(ctx, store.AuditFilter{Actions: []string{"lifecycle_run"}}); total != 1 {
		t.Fatal("no lifecycle_run audit")
	}
}

func TestRunAllUsesEffectivePolicyAndSkipsPackages(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	old := time.Now().UTC().Add(-400 * 24 * time.Hour)
	a1 := f.push("app", "sha256:a1", old, nil)
	f.push("app", "sha256:a2", time.Now().UTC(), nil)
	pkg := &store.Artifact{ProjectID: f.proj.ID, Format: store.FormatPyPI, Name: "lib", Version: "0.1"}
	_ = f.d.Store.UpsertArtifact(ctx, pkg)
	_, _ = f.d.Store.DB.Exec(`UPDATE artifacts SET updated_at=? WHERE id=?`, old, pkg.ID)

	// Global default disabled: nothing happens.
	res, err := RunAll(ctx, f.d, false, "admin")
	if err != nil || len(res) != 0 || !f.exists(a1.ID) {
		t.Fatalf("disabled run: %+v %v", res, err)
	}
	set, _ := f.d.Store.OpsSettings(ctx)
	set.LifecycleDefault = store.LifecyclePolicy{Enabled: true, KeepDays: 30, KeepMin: 1}
	if err := f.d.Store.SaveOpsSettings(ctx, set); err != nil {
		t.Fatal(err)
	}
	res, _ = RunAll(ctx, f.d, true, "admin")
	if len(res) != 1 || res[0].Deleted != 1 || len(res[0].Items) != 1 || !f.exists(a1.ID) {
		t.Fatalf("dry run: %+v", res)
	}
	// Project opts out.
	pl, _ := f.d.Store.ProjectLifecycle(ctx, f.proj.ID, set.LifecycleDefault)
	pl.Mode = store.LifecycleDisabled
	_ = f.d.Store.SetProjectLifecycle(ctx, pl)
	if res, _ = RunAll(ctx, f.d, false, "admin"); len(res) != 0 || !f.exists(a1.ID) {
		t.Fatalf("opted-out project processed: %+v", res)
	}
	pl.Mode = store.LifecycleInherit
	_ = f.d.Store.SetProjectLifecycle(ctx, pl)
	res, _ = RunAll(ctx, f.d, false, "admin")
	if len(res) != 1 || f.exists(a1.ID) {
		t.Fatalf("run: %+v", res)
	}
	if !f.exists(pkg.ID) {
		t.Fatal("package version deleted by image lifecycle")
	}
}

func TestWorkersTickInterval(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	clock := time.Now().UTC()
	w := &Workers{D: f.d, Now: func() time.Time { return clock }}
	if !w.Tick(ctx) {
		t.Fatal("first tick must run")
	}
	clock = clock.Add(23 * time.Hour)
	if w.Tick(ctx) {
		t.Fatal("ran before lifecycle_interval_hours")
	}
	clock = clock.Add(2 * time.Hour)
	if !w.Tick(ctx) {
		t.Fatal("did not run after the interval")
	}
}

func TestRetentionJob(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	st := f.d.Store
	n := time.Now().UTC()
	for i := 0; i < 3; i++ {
		st.Audit(ctx, store.AuditEntry{At: n.Add(-time.Duration(400+i) * 24 * time.Hour), Username: "u", Action: "push", Resource: fmt.Sprint(i)})
	}
	st.Audit(ctx, store.AuditEntry{At: n, Username: "u", Action: "push", Resource: "fresh"})
	_ = st.AddNotifyLog(ctx, &store.NotifyLogEntry{At: n.Add(-100 * 24 * time.Hour), ChannelID: 1, Event: "x", Status: "sent"})
	res, err := Retention(ctx, st, n)
	if err != nil {
		t.Fatal(err)
	}
	if res.Audit != 3 || res.NotificationLog != 1 || res.ScanReports != 0 {
		t.Fatalf("retention: %+v", res)
	}
	items, _, _ := st.ListAuditFiltered(ctx, store.AuditFilter{Actions: []string{"retention"}})
	if len(items) != 1 || !strings.Contains(items[0].Detail, "аудита 3") {
		t.Fatalf("retention audit: %+v", items)
	}
	// 0 = keep forever.
	set, _ := st.OpsSettings(ctx)
	set.AuditRetentionDays = 0
	_ = st.SaveOpsSettings(ctx, set)
	st.Audit(ctx, store.AuditEntry{At: n.Add(-5000 * 24 * time.Hour), Username: "u", Action: "push", Resource: "ancient"})
	if res, _ := Retention(ctx, st, n); res.Audit != 0 {
		t.Fatalf("keep forever deleted %d", res.Audit)
	}
}

// Round 14 (L3): legacy cosign tag-scheme attachments are referrers of the
// digest named in the tag: not ranked (keep_min counts images only), kept
// with a kept subject, deleted with a deleted one.
func TestLegacyCosignTagsFollowSubject(t *testing.T) {
	hex := func(c string) string { return strings.Repeat(c, 64) }
	ms := manifests(
		mf{id: 1, digest: "sha256:" + hex("a"), pushed: days(100), tags: []string{"1.0"}}, // kept by keep_min
		mf{id: 2, digest: "sha256:" + hex("b"), pushed: days(200)},                        // deleted
		// attachments pushed later than the images: before the fix they
		// took the keep_min slots and the signature of the kept image was
		// ranked (and deleted) on its own.
		mf{id: 3, digest: "sig-a", pushed: days(150), tags: []string{"sha256-" + hex("a") + ".sig"}},
		mf{id: 4, digest: "att-a", pushed: days(150), tags: []string{"sha256-" + hex("a") + ".att"}},
		mf{id: 5, digest: "sig-b", pushed: days(50), tags: []string{"sha256-" + hex("b") + ".sig"}},
		mf{id: 6, digest: "sbom-b", pushed: days(50), tags: []string{"sha256-" + hex("b") + ".sbom", "audit-keep"}},
	)
	p := Compute(ms, store.LifecyclePolicy{KeepDays: 30, KeepMin: 1, ExcludeTags: []string{"audit-*"}}, now)
	if got := deleted(p); got != "sha256:"+hex("b")+",sig-b" {
		t.Fatalf("deleted %q", got)
	}
	for _, it := range p.Delete {
		if it.Digest == "sig-b" && !it.Referrer {
			t.Fatal("sig-b must be marked referrer")
		}
	}
	if p.Keep != 4 {
		t.Fatalf("keep %d", p.Keep)
	}
	// A malformed cosign-like tag is an ordinary tag (ranked).
	if _, ok := CosignSubject("sha256-abc.sig"); ok {
		t.Fatal("short digest accepted")
	}
}

// Round 14 (L4): a nested index (index -> child index -> platform
// manifest) is removed completely, and the plan matches what is deleted.
func TestApplyDeletesNestedIndexChildren(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	n := time.Now().UTC()
	old := n.Add(-100 * 24 * time.Hour)
	leaf := f.push("app", "sha256:leaf", old, nil)
	inner := f.push("app", "sha256:inner", old, map[string]any{"manifests": []map[string]string{{"digest": "sha256:leaf"}}})
	outer := f.push("app", "sha256:outer", old, map[string]any{"manifests": []map[string]string{{"digest": "sha256:inner"}}}, "1.0")
	keep := f.push("app", "sha256:new", n, nil, "2.0")
	pol := store.LifecyclePolicy{Enabled: true, KeepDays: 30, KeepMin: 1}
	prev, err := Preview(ctx, f.d.Store, f.proj.ID, pol)
	if err != nil {
		t.Fatal(err)
	}
	if got := deleted(prev); got != "sha256:inner,sha256:leaf,sha256:outer" {
		t.Fatalf("preview %q", got)
	}
	for _, it := range prev.Delete {
		want := map[string]int{"sha256:outer": 0, "sha256:inner": 1, "sha256:leaf": 2}[it.Digest]
		if it.Depth != want {
			t.Fatalf("%s depth %d, want %d", it.Digest, it.Depth, want)
		}
	}
	if _, err := Apply(ctx, f.d, f.proj, pol, "system"); err != nil {
		t.Fatal(err)
	}
	for _, a := range []*store.Artifact{outer, inner, leaf} {
		if f.exists(a.ID) {
			t.Fatalf("%s survived (orphaned grandchild)", a.Digest)
		}
	}
	if !f.exists(keep.ID) {
		t.Fatal("kept image deleted")
	}
	items, _, _ := f.d.Store.ListAuditFiltered(ctx, store.AuditFilter{Actions: []string{"lifecycle_run"}})
	if len(items) != 1 || !strings.Contains(items[0].Detail, "удалено манифестов: 1 (с дочерними: 3)") {
		t.Fatalf("run audit: %+v", items)
	}
	// Nothing left to delete: the plan no longer over-reports.
	after, _ := Preview(ctx, f.d.Store, f.proj.ID, pol)
	if len(after.Delete) != 0 || after.Keep != 1 {
		t.Fatalf("after: %+v", after)
	}
}
