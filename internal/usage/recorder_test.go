package usage

import (
	"context"
	"testing"
	"time"

	"anchorage/internal/auth"
	"anchorage/internal/store"
	"anchorage/internal/store/storetest"
)

func setup(t *testing.T) (*store.Store, *store.Project, *store.Artifact) {
	t.Helper()
	st, err := storetest.Open(t)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	ctx := context.Background()
	p := &store.Project{Name: "svc"}
	if err := st.CreateProject(ctx, p); err != nil {
		t.Fatal(err)
	}
	a := &store.Artifact{ProjectID: p.ID, Format: store.FormatPyPI, Name: "x", Version: "1.0"}
	if err := st.UpsertArtifact(ctx, a); err != nil {
		t.Fatal(err)
	}
	return st, p, a
}

func TestAttribute(t *testing.T) {
	pid := int64(7)
	cases := []struct {
		p        *auth.Principal
		consumer int64
		kind     string
		name     string
	}{
		{&auth.Principal{Kind: auth.KindRobot, Name: "robot$svc+ci", Robot: &store.Robot{ProjectID: &pid}}, 7, "robot", "robot$svc+ci"},
		{&auth.Principal{Kind: auth.KindRobot, Name: "robot$sys", Robot: &store.Robot{}}, 0, "robot", "robot$sys"},
		{&auth.Principal{Kind: auth.KindUser, Name: "carol"}, 0, "user", "carol"},
		{&auth.Principal{Kind: auth.KindUser, Name: "anonymous"}, 0, "user", "anonymous"},
		{auth.Anonymous, 0, "anonymous", "anonymous"},
		{nil, 0, "anonymous", "anonymous"},
	}
	for _, c := range cases {
		if consumer, kind, name := Attribute(c.p); consumer != c.consumer || kind != c.kind || name != c.name {
			t.Errorf("Attribute(%v) = %d %q %q", c.p, consumer, kind, name)
		}
	}
}

func TestRecorderAggregatesAndSkipsDeleted(t *testing.T) {
	st, p, a := setup(t)
	ctx := context.Background()
	r := New(st, nil, 16)
	rb := &auth.Principal{Kind: auth.KindRobot, Name: "robot$svc+ci", Robot: &store.Robot{ProjectID: &p.ID}}
	user := &auth.Principal{Kind: auth.KindUser, Name: "carol"}
	r.RecordDownload(a.ID, rb)
	r.RecordDownload(a.ID, rb)
	r.RecordDownload(a.ID, user)
	r.RecordDownload(a.ID+100, user) // unknown artifact: skipped, no error
	if err := r.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	rows, err := st.ListPackageUsage(ctx, store.FormatPyPI, nil, nil)
	if err != nil || len(rows) != 2 {
		t.Fatalf("rows: %v %+v", err, rows)
	}
	got := map[string]int64{}
	for _, row := range rows {
		got[row.Principal] = row.Downloads
		if row.Principal == "robot$svc+ci" && row.ConsumerProjectID != p.ID {
			t.Fatalf("robot consumer: %+v", row)
		}
		if row.Principal == "carol" && row.ConsumerProjectID != 0 {
			t.Fatalf("user consumer: %+v", row)
		}
	}
	if got["robot$svc+ci"] != 2 || got["carol"] != 1 {
		t.Fatalf("downloads: %v", got)
	}
	// Second batch updates the same rows (NULL consumer included).
	r.RecordDownload(a.ID, user)
	_ = r.Flush(ctx)
	rows, _ = st.ListPackageUsage(ctx, store.FormatPyPI, []string{"x"}, nil)
	if len(rows) != 2 {
		t.Fatalf("duplicate rows: %+v", rows)
	}
	// Deleting the consumer project removes its rows.
	if err := st.DeleteProject(ctx, p.ID); err != nil {
		t.Fatal(err)
	}
	if rows, _ = st.ListPackageUsage(ctx, store.FormatPyPI, nil, nil); len(rows) != 0 {
		t.Fatalf("rows after project delete: %+v", rows)
	}
	if err := r.Close(ctx); err != nil {
		t.Fatal(err)
	}
}

// A blocked writer never blocks callers: overflowing events are dropped and counted.
func TestRecorderDropsOnOverflow(t *testing.T) {
	st, _, a := setup(t)
	ctx := context.Background()
	// The store has a single connection: holding it blocks the writer.
	tx, err := st.DB.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	r := New(st, nil, 2)
	user := &auth.Principal{Kind: auth.KindUser, Name: "carol"}
	const n = 50
	start := time.Now()
	for i := 0; i < n; i++ {
		r.RecordDownload(a.ID, user)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("RecordDownload blocked")
	}
	if d := r.Dropped(); d == 0 || d > n-2 { // the writer may take a few before blocking
		t.Fatalf("dropped = %d", d)
	}
	_ = tx.Rollback()
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := r.Close(cctx); err != nil {
		t.Fatal(err)
	}
	if r.Written()+r.Dropped() != n {
		t.Fatalf("written %d + dropped %d != %d", r.Written(), r.Dropped(), n)
	}
}

// R11-8: a user who happens to be named "anonymous" (created before the name
// was reserved) never merges with anonymous downloads.
func TestAnonymousKindKeptApart(t *testing.T) {
	st, _, a := setup(t)
	ctx := context.Background()
	r := New(st, nil, 16)
	r.RecordDownload(a.ID, auth.Anonymous)
	r.RecordDownload(a.ID, &auth.Principal{Kind: auth.KindUser, Name: "anonymous"})
	r.RecordDownload(a.ID, auth.Anonymous)
	if err := r.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	rows, err := st.ListPackageUsage(ctx, store.FormatPyPI, nil, nil)
	if err != nil || len(rows) != 2 {
		t.Fatalf("rows: %v %+v", err, rows)
	}
	got := map[string]int64{}
	for _, row := range rows {
		got[row.PrincipalKind+":"+row.Principal] = row.Downloads
	}
	if got["anonymous:anonymous"] != 2 || got["user:anonymous"] != 1 {
		t.Fatalf("rows by kind: %v", got)
	}
	_ = r.Close(ctx)
}
