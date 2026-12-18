package perf

import (
	"archive/tar"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestTransferDigest(t *testing.T) {
	want := "sha256:" + fixtureHash([]byte("abcd"))
	if verifyDigest(strings.NewReader("abcd"), want, 4) != nil {
		t.Fatal("correct digest rejected")
	}
	if verifyDigest(strings.NewReader("abce"), want, 4) == nil || verifyDigest(strings.NewReader("abcd"), want, 5) == nil {
		t.Fatal("corrupt payload accepted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := RunTransfer(ctx, &Stack{URL: "http://127.0.0.1:1"}, Scenario{Role: "admin", SizeMiB: 1, Route: "docker"}, func(Sample) {}); err == nil {
		t.Fatal("cancelled upload reported success")
	}
	if n, err := io.Copy(io.Discard, layerReader(1, 1<<20)); err != nil || n != 1<<20 {
		t.Fatal(n, err)
	}
}

func TestTransferLocal(t *testing.T) {
	if os.Getenv("ANCHORAGE_PERF_INTEGRATION") != "1" {
		t.Skip("requires local Docker")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	s, err := Start(ctx, Config{Seed: 1729, Limits: true})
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
	seen := map[string]Sample{}
	emit := func(v Sample) {
		seen[v.Scenario] = v
		if v.Error != "" {
			t.Errorf("%+v", v)
		}
	}
	for _, role := range []string{"admin", "restricted"} {
		sc := Scenario{Role: role, Clients: 1, Manifest: m, Series: "a"}
		if err = RunHTTP(ctx, s, sc, emit); err != nil {
			t.Fatal(err)
		}
	}
	if err = RunHTTP(ctx, s, Scenario{Role: "admin", Clients: 1, Manifest: m, Series: "a", Write: true, Repeats: 2, Route: "stats"}, emit); err != nil {
		t.Fatal(err)
	}
	if err = RunTransfer(ctx, s, Scenario{Role: "admin", SizeMiB: 1, Series: "a"}, emit); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"login", "write.first_read", "write.visible", "docker.new.patch", "docker.new.download", "docker.repeat.head", "npm.publish", "npm.install"} {
		v, ok := seen[name]
		if !ok || v.DurationNS == 0 {
			t.Errorf("missing %s", name)
		}
		if (name == "docker.new.patch" || name == "docker.new.download") && v.Bytes != 1<<20 {
			t.Errorf("wrong size %+v", v)
		}
	}
}

func TestTransferPartialUpload(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case "POST":
			w.Header().Set("Location", transferBase+"blobs/uploads/tx")
			w.WriteHeader(202)
		case "PATCH":
			if _, err := io.CopyN(io.Discard, r.Body, 8192); err != nil {
				t.Error(err)
			}
			cancel()
		default:
			t.Errorf("unexpected follow-up %s", r.Method)
		}
	}))
	defer srv.Close()
	var last Sample
	err := RunTransfer(ctx, &Stack{URL: srv.URL}, Scenario{Role: "admin", SizeMiB: 1, Route: "docker"}, func(v Sample) { last = v })
	if err == nil || last.Scenario != "docker.new.patch" || last.Error == "" || last.Bytes < 8192 {
		t.Fatalf("err=%v last=%+v", err, last)
	}
}

func TestTransferLayerArchive(t *testing.T) {
	r := tar.NewReader(layerReader(8, 1<<20))
	h, err := r.Next()
	if err != nil || h.Size != 1<<20-1536 {
		t.Fatalf("%v %v", h, err)
	}
	if _, err = r.Next(); err != io.EOF {
		t.Fatalf("invalid layer: %v", err)
	}
}

func TestTransferDelayedVisibility(t *testing.T) {
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case "POST", "PUT":
			w.WriteHeader(201)
		case "GET":
			if n.Add(1) == 1 {
				w.WriteHeader(404)
				return
			}
			_, mf := imageManifest(0, "sha256:"+fixtureHash(make([]byte, 1024)), 1024)
			w.Write(mf)
		}
	}))
	defer srv.Close()
	stop := make(chan struct{})
	close(stop)
	var samples []Sample
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	err := writeVersions(ctx, &Stack{URL: srv.URL}, Scenario{}, stop, func(v Sample) { samples = append(samples, v) })
	if err != nil || n.Load() != 2 || len(samples) != 6 || samples[3].Status != 404 || samples[3].Scenario != "write.first_read" || samples[4].Status != 200 || samples[5].Scenario != "write.visible" || samples[5].DurationNS < 1e8 {
		t.Fatalf("err=%v samples=%+v", err, samples)
	}
}

func TestVisibilityReport(t *testing.T) {
	for _, prefix := range []string{"", "background."} {
		o, err := openOutput(t.TempDir()+"/out", runMeta{Fixture: "fixture", Tool: "tool", Revision: "v1", Resources: "2/2", Images: map[string]string{"app": "image"}})
		if err != nil {
			t.Fatal(err)
		}
		defer o.close()
		for _, id := range []string{"1", "2", "3"} {
			emit := func(name string, status int) {
				o.emit(Sample{Series: id, Scenario: prefix + "write." + name, Status: status, DurationNS: 1})
			}
			if id == "2" {
				emit("first_read", 404)
				emit("poll", 404)
				emit("poll", 200)
			} else {
				emit("first_read", 200)
			}
			emit("visible", 200)
			if err = o.record(Counters{ClientNS: 1, PeakRSSBytes: 1, Process: []ProcessSample{{}, {}}}); err != nil {
				t.Fatal(err)
			}
		}
		r, err := o.finish()
		if err != nil {
			t.Fatal(err)
		}
		if r.Groups[prefix+"write.first_read"].Series[1].Pending != 1 || len(r.Groups) != 2 || len(r.Groups[prefix+"write.first_read"].Series) != 3 || len(r.Groups[prefix+"write.visible"].Series) != 3 {
			t.Fatal(r.Groups)
		}
		raw, err := os.ReadFile(o.path + "/samples.jsonl")
		if err != nil || strings.Count(string(raw), "write.poll") != 2 || strings.Count(string(raw), `"status":404`) != 2 {
			t.Fatal(string(raw), err)
		}
	}
}
