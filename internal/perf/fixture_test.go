package perf

import (
	"context"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"anchorage/internal/storage"
	"anchorage/internal/store"
)

func TestSeedDeterministic(t *testing.T) {
	for _, d := range []Dataset{{10, 100, "uniform", 1729}, {100, 0, "uniform", 1729}, {1000, 100000, "concentrated", 1729}} {
		a, err := fixtureManifest(d)
		if err != nil {
			t.Fatal(err)
		}
		b, err := fixtureManifest(d)
		if err != nil || !reflect.DeepEqual(a, b) {
			t.Fatalf("not deterministic: %v", err)
		}
		n := 0
		for _, count := range a.Counts {
			n += count
		}
		if n != d.Versions || len(a.Counts) != d.Projects || len(a.Visible) != d.Projects/10 {
			t.Fatal("incorrect distribution")
		}
		if d.Distribution == "concentrated" && a.Counts["perf-0000"] != 80000 {
			t.Fatal("concentration mismatch")
		}
		d.Seed++
		other, _ := fixtureManifest(d)
		if a.Checksum == other.Checksum {
			t.Fatal("seed ignored")
		}
	}
	if _, err := fixtureManifest(Dataset{Projects: -1}); err == nil {
		t.Fatal("negative size accepted")
	}
}

func TestFixtureVisibility(t *testing.T) {
	m, _ := fixtureManifest(Dataset{10, 100, "uniform", 1729})
	rows := []fixtureRow{{Name: "perf-0000", Count: 10}}
	if err := verifyRows(rows, m, "restricted"); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range [][]fixtureRow{nil, {{Name: "perf-0001", Count: 10}}, {{Name: "perf-0000", Count: 9}}, append(rows, rows...)} {
		if verifyRows(invalid, m, "restricted") == nil {
			t.Fatal("accepted incorrect visibility or counts")
		}
	}
	if verifyRows(rows, m, "admin") == nil {
		t.Fatal("incomplete admin response")
	}
}

func TestFixtureRestore(t *testing.T) {
	if os.Getenv("ANCHORAGE_PERF_INTEGRATION") != "1" {
		t.Skip("requires local Docker")
	}
	dataset := Dataset{10, 100, "uniform", 1729}
	want, err := fixtureManifest(dataset)
	if err != nil {
		t.Fatal(err)
	}
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
			defer cancel()
			s, err := Start(ctx, Config{DB: driver})
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := s.Close(context.Background()); err != nil {
					t.Error(err)
				}
			}()
			m, err := Seed(ctx, s, dataset)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(want, m) {
				t.Fatal("manifest depends on database")
			}
			if err = Verify(ctx, s, m); err != nil {
				t.Fatal(err)
			}
			if err = s.StopApp(ctx); err != nil {
				t.Fatal(err)
			}
			db, err := store.OpenDriver(driver, s.DBSource())
			if err != nil {
				t.Fatal(err)
			}
			if err = db.CreateProject(ctx, &store.Project{Name: "post-snapshot"}); err != nil {
				t.Fatal(err)
			}
			if err = db.Close(); err != nil {
				t.Fatal(err)
			}
			b, err := storage.NewS3(ctx, s.BlobConfig())
			if err != nil {
				t.Fatal(err)
			}
			if err = b.Put(ctx, "extra", strings.NewReader("extra"), 5); err != nil {
				t.Fatal(err)
			}
			if err = Restore(ctx, s, m); err != nil {
				t.Fatal(err)
			}
			if err = Verify(ctx, s, m); err != nil {
				t.Fatal(err)
			}
			if _, err = b.Stat(ctx, "extra"); err == nil {
				t.Fatal("stale object")
			}
		})
	}
}
