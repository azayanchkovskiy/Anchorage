package perf

import (
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sync/errgroup"
)

type transferWave struct {
	App     poolCounters
	Storage poolCounters
	Samples []Sample
	Elapsed time.Duration
}

func measureTransfers(t *testing.T, b *bench, arm, route string, n, size, round int) transferWave {
	t.Helper()
	ctx, s := t.Context(), b.stack
	if err := Restore(ctx, s, b.fixture); err != nil {
		t.Fatal(err)
	}
	sc := Scenario{Role: "admin", Clients: n, Phase: "transfer", Series: arm, Route: route, SizeMiB: size, Manifest: b.fixture}
	var w transferWave
	emit := serialEmitter(func(v Sample) { w.Samples = append(w.Samples, v) })
	clients := make([]*perfClient, n)
	for id := range clients {
		c, err := newClient(s, sc, id, emit)
		if err != nil {
			t.Fatal(err)
		}
		defer c.http.CloseIdleConnections()
		clients[id] = c
	}
	if route == "npm" {
		c := clients[0]
		if err := c.login(ctx); err != nil {
			t.Fatal(err)
		}
		if err := c.do(ctx, exchange{method: "POST", path: "/api/v1/projects", media: "application/json", body: strings.NewReader(`{"name":"perf-npm","kind":"packages"}`), status: 201}); err != nil {
			t.Fatal(err)
		}
		w.Samples = nil
	}
	run := func() error {
		group, gctx := errgroup.WithContext(ctx)
		start := make(chan struct{})
		for id, c := range clients {
			group.Go(func() error {
				<-start
				if route == "npm" {
					return c.npmPackage(gctx, round, fmt.Sprintf("perf-package-%02d", id))
				}
				return c.dockerTransfer(gctx, s.Config.Seed+int64(round*100+id), int64(size)<<20, fmt.Sprintf("bench-%02d", id))
			})
		}
		begin := time.Now()
		close(start)
		err := group.Wait()
		w.Elapsed = time.Since(begin)
		return err
	}
	err := w.Storage.captureService(ctx, s, "seaweedfs", func() error { return w.App.capture(ctx, s, run) })
	if err != nil {
		t.Fatal(route, n, err)
	}
	for _, v := range w.Samples {
		if v.Error != "" || v.Status >= 400 {
			t.Fatalf("invalid sample %+v", v)
		}
	}
	if len(w.Samples) == 0 || w.App.CPUUsec <= 0 || w.Storage.CPUUsec <= 0 {
		t.Fatal("missing counters")
	}
	return w
}

func TestTransferWaves(t *testing.T) {
	mode := os.Getenv("ANCHORAGE_PERF_TRANSFER")
	arms, rounds := "IAJ", 3
	switch mode {
	case "push":
		arms = "JKL"
	case "short":
	case "history":
		arms, rounds = "BCDEFGH", 1
	case "smoke":
		arms, rounds = "I", 1
	default:
		t.Skip("requires local Docker, SeaweedFS and npm")
	}
	dir, err := os.MkdirTemp(filepath.Join("..", "..", "dist", "perf"), "transfer-waves-")
	if err != nil {
		t.Fatal(err)
	}
	dir, err = filepath.Abs(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Log("results:", dir)
	for _, arm := range strings.Split(arms, "") {
		t.Run(arm, func(t *testing.T) {
			b := overviewBench(t, Dataset{10, 100, "uniform", 1729}, arm)
			h := b.images
			if arm == "J" || arm == "K" || arm == "L" {
				for _, file := range transferFiles {
					actual, err := digestFile(filepath.Join(b.stack.dir, "src", file))
					if err != nil {
						t.Fatal(err)
					}
					expected, err := digestFile(filepath.Join("..", "..", file))
					if _, want := transferSnapshot(arm, file); want != "" {
						expected = want
					}
					if err != nil || expected != actual {
						t.Fatalf("source mismatch %s", file)
					}
					h[file] = actual
				}
			}
			h["fixture"] = b.fixture.Checksum
			h["revision"] = b.stack.Revision
			if err := saveJSON(filepath.Join(dir, arm+"-manifest.json"), h); err != nil {
				t.Fatal(err)
			}
			for i := 1; i <= rounds; i++ {
				for _, size := range []int{1, 0, 50} {
					if mode == "push" && size == 0 {
						continue
					}
					if size == 50 && mode != "short" && mode != "push" {
						continue
					}
					route := "docker"
					if size == 0 {
						route = "npm"
						size = 1
					}
					for _, n := range []int{1, 10} {
						name := fmt.Sprintf("%s-%s-%d-%d-%d", arm, route, size, n, i)
						t.Log(name)
						w := measureTransfers(t, b, arm, route, n, size, i)
						if arm == "J" && route == "npm" && i == rounds && n == 10 {
							verifyPackageReads(t, b.stack, i)
						}
						if err := saveJSON(filepath.Join(dir, name+".json"), w); err != nil {
							t.Fatal(err)
						}
					}
				}
			}
			if arm == "J" || arm == "K" || arm == "L" {
				verifyTransferReads(t, b.stack, rounds)
				cfg := b.stack.BlobConfig()
				cmd := exec.CommandContext(t.Context(), "go", "test", "-count=1", "-v", "-run", "^TestS3Conformance$", "../storage")
				cmd.Env = append(os.Environ(), "ANCHORAGE_TEST_S3_ENDPOINT="+cfg.Endpoint, "ANCHORAGE_TEST_S3_BUCKET="+cfg.Bucket, "ANCHORAGE_TEST_S3_ACCESS_KEY="+cfg.AccessKey, "ANCHORAGE_TEST_S3_SECRET_KEY="+cfg.SecretKey, "ANCHORAGE_TEST_S3_REGION="+cfg.Region, "ANCHORAGE_TEST_S3_USE_SSL=false", "ANCHORAGE_TEST_S3_PATH_STYLE=true")
				out, err := cmd.CombinedOutput()
				if err != nil || !strings.Contains(string(out), "--- PASS: TestS3Conformance (") {
					t.Fatalf("conformance %v %s", err, out)
				}
				t.Log("S3 conformance passed")
			}
		})
	}
}

func verifyTransferReads(t *testing.T, s *Stack, round int) {
	t.Helper()
	h := sha256.New()
	if _, err := io.Copy(h, layerReader(s.Config.Seed+int64(round*100), 50<<20)); err != nil {
		t.Fatal(err)
	}
	dg := fmt.Sprintf("sha256:%x", h.Sum(nil))
	for _, test := range []struct {
		header, value string
		status        int
	}{
		{"Range", "bytes=5-12", 206}, {"If-None-Match", `"` + dg + `"`, 304}, {"If-Match", `"wrong"`, 412},
	} {
		req, err := http.NewRequestWithContext(t.Context(), "GET", s.URL+transferBase+"blobs/"+dg, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.SetBasicAuth(fixtureCredentials(s, "admin"))
		req.Header.Set(test.header, test.value)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(io.LimitReader(res.Body, 1024))
		res.Body.Close()
		if err != nil || res.StatusCode != test.status || (test.status == 206 && len(data) != 8) {
			t.Fatalf("%s %d %v", test.header, res.StatusCode, err)
		}
	}
}

func verifyPackageReads(t *testing.T, s *Stack, round int) {
	t.Helper()
	url := fmt.Sprintf("%s/repository/npm/perf-npm/perf-package-00/-/perf-package-00-1.0.%d.tgz", s.URL, round)
	var etag string
	for _, status := range []int{200, 206, 304} {
		req, err := http.NewRequestWithContext(t.Context(), "GET", url, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.SetBasicAuth(fixtureCredentials(s, "admin"))
		if status == 206 {
			req.Header.Set("Range", "bytes=0-1")
		}
		if status == 304 {
			req.Header.Set("If-None-Match", etag)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(io.LimitReader(res.Body, 2<<20))
		res.Body.Close()
		if err != nil || res.StatusCode != status {
			t.Fatalf("npm status %d, want %d, err=%v", res.StatusCode, status, err)
		}
		if status == 200 {
			etag = res.Header.Get("ETag")
			if etag == "" || res.Header.Get("Accept-Ranges") != "bytes" || res.Header.Get("Last-Modified") == "" || int64(len(data)) != res.ContentLength {
				t.Fatal("npm response headers")
			}
		}
		if status == 206 && string(data) != "\x1f\x8b" {
			t.Fatal("npm gzip range")
		}
	}
}
