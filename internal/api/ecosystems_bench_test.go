package api

import (
	"fmt"
	"net/http/httptest"
	"testing"

	"anchorage/internal/app"
	"anchorage/internal/auth"
	"anchorage/internal/store"
)

func BenchmarkOverviewEcosystems(b *testing.B) {
	benchmarkOverviewEcosystems(b, false, false)
}

func BenchmarkOverviewUnique(b *testing.B) {
	benchmarkOverviewEcosystems(b, true, false)
}

func BenchmarkOverviewWarm(b *testing.B) { benchmarkOverviewEcosystems(b, false, true) }

func benchmarkOverviewEcosystems(b *testing.B, unique, warm bool) {
	db, err := store.Open(":memory:")
	if err != nil {
		b.Fatal(err)
	}
	defer db.Close()
	ctx := auth.WithPrincipal(b.Context(), &auth.Principal{Kind: auth.KindUser, IsAdmin: true})
	for i := 0; i < 100; i++ {
		if err := db.CreateProject(ctx, &store.Project{Name: fmt.Sprintf("perf-%04d", i)}); err != nil {
			b.Fatal(err)
		}
	}
	stride := 0
	if unique {
		stride = 1000
	}
	result, err := db.DB.ExecContext(ctx, `WITH RECURSIVE seq(j) AS (SELECT 0 UNION ALL SELECT j + 1 FROM seq WHERE j < 999)
 INSERT INTO artifacts(project_id,format,name,version,digest,pushed_by,created_at,updated_at)
 SELECT projects.id, CASE WHEN j=0 THEN ? ELSE ? END,
 CASE WHEN j=0 THEN 'image' ELSE printf('pkg-%03d',j%100) END,
 printf('1.0.%d',j+projects.id*?), 'sha256:' || printf('%064d',j), 'admin',
 '2026-01-01 01:02:03.123456789 +0000 UTC', '2026-01-01 01:02:03.123456789 +0000 UTC'
 FROM projects CROSS JOIN seq`, store.FormatDocker, store.FormatPyPI, stride)
	if err != nil {
		b.Fatal(err)
	}
	if n, err := result.RowsAffected(); err != nil || n != 100000 {
		b.Fatalf("fixture: %d rows, %v", n, err)
	}
	m := New(&app.Deps{Store: db})
	req := httptest.NewRequestWithContext(ctx, "GET", "/api/v1/ecosystems", nil)
	if warm {
		w := httptest.NewRecorder()
		m.listEcosystems(w, req)
		if w.Code != 200 {
			b.Fatal(w.Code)
		}
	}
	b.ReportAllocs()
	for b.Loop() {
		if !warm {
			m = New(&app.Deps{Store: db})
		}
		w := httptest.NewRecorder()
		m.listEcosystems(w, req)
		if w.Code != 200 {
			b.Fatalf("%d: %s", w.Code, w.Body.String())
		}
	}
}
