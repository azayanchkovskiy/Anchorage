package store

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestOverviewReaderIsolation(t *testing.T) {
	s, err := openWithOverviewReaders(filepath.Join(t.TempDir(), "overview.db"), true)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	p := &Project{Name: "allowed"}
	if err := s.CreateProject(ctx, p); err != nil {
		t.Fatal(err)
	}
	a := Artifact{ProjectID: p.ID, Format: FormatPyPI, Name: "test", Version: "1.2.3", Digest: "sha256:test", PushedBy: "admin"}
	if err := s.UpsertArtifact(ctx, &a); err != nil {
		t.Fatal(err)
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "UPDATE artifacts SET version=? WHERE id=?", "2.0.0", a.ID); err != nil {
		t.Fatal(err)
	}
	check := func(want string) {
		t.Helper()
		rows, err := s.ListFormatVersions(ctx, FormatPyPI, []int64{p.ID})
		if err != nil || len(rows) != 1 || len(rows[0]) != 1 || rows[0][0].Version != want {
			t.Fatalf("expected %s, got %v, %v", want, rows, err)
		}
	}
	check("1.2.3")
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	check("2.0.0")
}

func TestOverviewReaderPool(t *testing.T) {
	path := filepath.Join(t.TempDir(), "overview.db")
	s, err := openWithOverviewReaders(path, true)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if s.versionReaders == nil || s.versionReaders.Stats().MaxOpenConnections != 4 || s.DB.Stats().MaxOpenConnections != 1 {
		t.Fatal("wrong pool size")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	var conns []*sql.Conn
	defer func() {
		for _, c := range conns {
			c.Close()
		}
	}()
	for range 4 {
		c, err := s.versionReaders.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, c)
		var journal string
		if err := c.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&journal); err != nil || journal != "wal" {
			t.Fatal(journal, err)
		}
		if _, err := c.ExecContext(ctx, "CREATE TABLE accidental_write (id INTEGER)"); err == nil {
			t.Fatal("reader accepted a write")
		}
	}
	if err := s.CreateProject(ctx, &Project{Name: "free-writer"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.ExecContext(ctx, "SELECT 1"); err != nil {
		t.Fatal(err)
	}
	short, stop := context.WithTimeout(ctx, 25*time.Millisecond)
	defer stop()
	if _, err := s.ListFormatVersions(short, FormatPyPI, []int64{1}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	if s.versionReaders.Stats().WaitCount != 1 || s.DB.Stats().WaitCount != 0 {
		t.Fatal("unexpected contention")
	}
	for _, c := range conns {
		c.Close()
	}
	conns = nil
	for _, suffix := range []string{"", "-wal", "-shm"} {
		info, err := os.Stat(path + suffix)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0600 {
			t.Fatalf("%s: %v", suffix, info.Mode())
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if s.versionReaders.Ping() == nil || s.DB.Ping() == nil {
		t.Fatal("pool still open")
	}
}

func TestOverviewReaderOptIn(t *testing.T) {
	for _, path := range []string{":memory:", filepath.Join(t.TempDir(), "db.sqlite")} {
		s, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		if (s.versionReaders != nil) != (overviewReaders == "4" && path != ":memory:") {
			t.Fatalf("unexpected pool for %s", path)
		}
	}
}

func BenchmarkOverviewPoolWait(b *testing.B) {
	for _, tc := range []struct {
		name  string
		split bool
	}{{"single", false}, {"readers", true}} {
		b.Run(tc.name, func(b *testing.B) {
			s, err := openWithOverviewReaders(filepath.Join(b.TempDir(), "bench.db"), tc.split)
			if err != nil {
				b.Fatal(err)
			}
			defer s.Close()
			ctx := b.Context()
			p := &Project{Name: "demo"}
			if err := s.CreateProject(ctx, p); err != nil {
				b.Fatal(err)
			}
			_, err = s.DB.ExecContext(ctx, `WITH RECURSIVE seq(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM seq WHERE i<10000)
 INSERT INTO artifacts(project_id,format,name,version,digest,pushed_by,created_at,updated_at)
 SELECT ?, ?, 'pkg', printf('1.0.%d',i), printf('sha256:%064d',i),'admin',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP FROM seq`, p.ID, FormatPyPI)
			if err != nil {
				b.Fatal(err)
			}
			before := s.DB.Stats()
			for b.Loop() {
				start := make(chan struct{})
				done := make(chan error, 10)
				for range 10 {
					go func() {
						<-start
						_, err := s.ListFormatVersions(ctx, FormatPyPI, []int64{p.ID})
						if err == nil {
							var n int
							err = s.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM projects").Scan(&n)
						}
						done <- err
					}()
				}
				close(start)
				for range 10 {
					if err := <-done; err != nil {
						b.Error(err)
					}
				}
			}
			b.ReportMetric(float64(s.DB.Stats().WaitDuration-before.WaitDuration)/1e6/float64(b.N), "writer-wait-ms/op")
			if s.versionReaders != nil {
				b.ReportMetric(float64(s.versionReaders.Stats().WaitDuration)/1e6/float64(b.N), "reader-wait-ms/op")
			}
		})
	}
}
