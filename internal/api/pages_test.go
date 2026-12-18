package api

import (
	"reflect"
	"testing"
	"time"

	"anchorage/internal/store"
)

func TestPackageListSummary(t *testing.T) {
	e, _ := ecoFixture(t)
	for _, v := range []string{"1.0rc1", "1.0", "2.0rc1", "1.1", "1.2rc1"} {
		e.addArtifact("pubpkg", store.FormatPyPI, "different", v, false)
	}
	for _, c := range []cred{alice, bob, anon} {
		for _, path := range []string{"php/packages?sort=updated", "python/packages?sort=name", "php/packages?sort=usage&q=log", "php/packages?vulnerable=1", "python/packages?page_size=1&page=2"} {
			get := func(extra string) map[string]any {
				var page map[string]any
				if code := e.do(c, "GET", "/api/v1/ecosystems/"+path+extra, nil, &page); code != 200 {
					t.Fatal(path, code)
				}
				return page
			}
			full := get("")
			for _, v := range full["items"].([]any) {
				v.(map[string]any)["older"] = []any{}
			}
			if got := get("&summary=1"); !reflect.DeepEqual(got, full) {
				t.Fatalf("summary mismatch %s", path)
			}
		}
	}
}

func TestSearchLimitTies(t *testing.T) {
	e, _ := ecoFixture(t)
	e.addArtifact("shared", store.FormatPyPI, "xx-b", "1.0", false)
	e.addArtifact("shared", store.FormatPyPI, "xx-a", "1.0", false)
	e.addArtifact("privpkg", store.FormatPyPI, "xx-a", "2.0", false)
	e.addArtifact("pubpkg", store.FormatPyPI, "xx-c", "1.0", false)
	for _, tc := range []struct {
		c    cred
		name string
	}{{alice, "privpkg"}, {bob, "shared"}, {anon, "pubpkg"}} {
		var res struct{ Items []artifactView }
		if code := e.do(tc.c, "GET", "/api/v1/search?q=xx-&limit=1", nil, &res); code != 200 || len(res.Items) != 1 || res.Items[0].Project != tc.name || res.Items[0].Tags == nil {
			t.Fatalf("limit %v %+v", code, res.Items)
		}
	}
}

func TestSearchEqualNameAcrossCutoff(t *testing.T) {
	e, _ := ecoFixture(t)
	a := e.addArtifact("privpkg", store.FormatPyPI, "edge", "2", false)
	b := e.addArtifact("shared", store.FormatPyPI, "edge", "1", false)
	ctx := t.Context()
	for i, art := range []*store.Artifact{a, b} {
		if _, err := e.d.Store.DB.ExecContext(ctx, "UPDATE artifacts SET updated_at=? WHERE id=?", time.Date(2026, 1, i+1, 0, 0, 0, 0, time.UTC), art.ID); err != nil {
			t.Fatal(err)
		}
	}
	var page struct{ Items []artifactView }
	if code := e.do(alice, "GET", "/api/v1/search?q=edge&format=pypi&limit=1", nil, &page); code != 200 || len(page.Items) != 1 || page.Items[0].ID != b.ID {
		t.Fatalf("newer match lost at cutoff: %d %+v", code, page.Items)
	}
}
