package perf

import (
	"context"
	"os"
	"testing"
	"time"
)

func TestCounterDelta(t *testing.T) {
	a := workload{HandlerCount: 1, SQLCount: 5, SQLNS: 9, S3Count: 4, WaitNS: 8}
	b := workload{HandlerCount: 2, SQLCount: 8, SQLNS: 17, S3Count: 6, WaitNS: 12}
	var c Counters
	if err := c.diff(a, b); err != nil || c.SQLCount != 3 || c.SQLNS != 8 || c.S3Count != 2 || c.WaitNS != 4 {
		t.Fatal(c, err)
	}
	b.SQLCount = 1
	if c.diff(a, b) == nil {
		t.Fatal("counter reset not detected")
	}
}

func TestDiagnosticLocal(t *testing.T) {
	if os.Getenv("ANCHORAGE_PERF_INTEGRATION") != "1" {
		t.Skip("requires local Docker")
	}
	for _, db := range []string{"sqlite", "postgres"} {
		t.Run(db, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
			defer cancel()
			cfg := Config{DB: db, Seed: 1729, Diagnostic: true}
			s, err := Start(ctx, cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := s.Close(context.Background()); err != nil {
					t.Error(err)
				}
			}()
			m, err := Seed(ctx, s, Dataset{10, 100, "uniform", 1729})
			if err != nil {
				t.Fatal(err)
			}
			sc := Scenario{Role: "admin", Manifest: m, Clients: 1, Repeats: 2, Series: "a"}
			c, err := Capture(ctx, s, sc)
			if err != nil || c.PeakRSSBytes <= 0 || len(c.Process) < 2 || c.Diagnostic != cfg.Diagnostic || cfg.Diagnostic && (c.SQLCount == 0 || c.SQLNS == 0 || c.HandlerCount == 0 || c.HandlerNS == 0 || c.ClientNS == 0) {
				t.Fatalf("capture %+v %v", c, err)
			}
			sc.Route = "docker"
			sc.SizeMiB = 1
			sc.Repeats = 1
			c, err = CaptureAround(ctx, s, func() error { return RunTransfer(ctx, s, sc, func(Sample) {}) })
			if err != nil || c.S3Count == 0 || c.S3NS == 0 || c.S3ReadBytes == 0 || c.SQLCount == 0 {
				t.Fatalf("transfer %+v %v", c, err)
			}
		})
	}
}
