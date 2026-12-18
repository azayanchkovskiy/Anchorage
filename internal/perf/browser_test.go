package perf

import (
	"context"
	"os"
	"testing"
	"time"
)

func TestBrowserIsolation(t *testing.T) {
	for _, addr := range []string{"http://example.org", "http://127.0.0.1:1234/?password=token"} {
		if err := RunBrowser(t.Context(), &Stack{URL: addr}, Scenario{Role: "admin"}, func(Sample) { t.Fatal("unexpected output") }); err == nil {
			t.Fatal("accepted non-stack address")
		}
	}
}

func TestBrowserLocal(t *testing.T) {
	if os.Getenv("ANCHORAGE_PERF_INTEGRATION") != "1" {
		t.Skip("requires Docker and Chromium")
	}
	for _, versions := range []int{100, 0} {
		t.Run(map[bool]string{true: "empty", false: "populated"}[versions == 0], func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
			defer cancel()
			s, err := Start(ctx, Config{Seed: 1729, Ref: "v0.7.2"})
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := s.Close(context.Background()); err != nil {
					t.Error(err)
				}
			}()
			m, err := Seed(ctx, s, Dataset{10, versions, "uniform", 1729})
			if err != nil {
				t.Fatal(err)
			}
			for _, role := range []string{"admin", "restricted"} {
				samples := map[string]Sample{}
				sc := Scenario{Role: role, Clients: 1, Manifest: m, Series: "a"}
				if versions == 0 && role == "admin" {
					sc.Clients = 2
					sc.Write = true
				}
				err = RunBrowser(ctx, s, sc, func(v Sample) { samples[v.Scenario] = v })
				if err != nil {
					t.Fatal(role, err, samples)
				}
				for _, step := range []string{"ui.login", "ui.overview", "ui.project", "ui.tab", "ui.images", "ui.return", "ui.reopen"} {
					v := samples[step]
					if v.Status != 200 || v.Error != "" || v.DurationNS <= 0 || v.StartNS == 0 || v.Role != role || v.Series != "a" {
						t.Errorf("%s: %+v", step, v)
					}
				}
				if sc.Write {
					if samples["background.write.visible"].Status != 200 || samples["background.me"].Status != 200 {
						t.Fatal("missing background samples")
					}
					if err := Restore(ctx, s, m); err != nil {
						t.Fatal(err)
					}
				}
				for _, v := range samples {
					checkOverviewRequests(t, v, false)
				}
			}
		})
	}
}
