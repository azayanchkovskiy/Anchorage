package docker

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"anchorage/internal/config"
	"anchorage/internal/storage"
)

func TestLayerLimit(t *testing.T) {
	e := newEnv(t)
	if New(e.d).downloads != nil {
		t.Fatal("enabled by default")
	}
	cfg := &e.d.Config.Storage.S3
	cfg.DownloadLimit = 1
	cfg.DownloadQueue = 1
	cfg.DownloadWait = 30 * time.Millisecond
	l := New(e.d).downloads
	ctx := t.Context()
	if err := l.take(ctx); err != nil {
		t.Fatal(err)
	}
	if err := l.take(ctx); !errors.Is(err, errLayerBusy) || len(l.queue) != 0 {
		t.Fatal("timeout", err)
	}
	cancelCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	l.wait = 2 * time.Second
	done := make(chan error, 1)
	go func() { done <- l.take(cancelCtx) }()
	until := time.Now().Add(time.Second)
	for len(l.queue) == 0 && time.Now().Before(until) {
		time.Sleep(time.Millisecond)
	}
	if len(l.queue) != 1 || !errors.Is(l.take(ctx), errLayerBusy) {
		t.Fatal("queue overflow")
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) || len(l.queue) != 0 {
		t.Fatal("queue leak", err)
	}
	l.release()
	if err := l.take(cancelCtx); !errors.Is(err, context.Canceled) || len(l.slots) != 0 {
		t.Fatal("canceled", err)
	}
	if l.rejected.Load() != 2 || l.waited.Load() != 2 {
		t.Fatal("counters")
	}
}

func TestLayerRelease(t *testing.T) {
	e := newEnv(t)
	dg := e.pushBlob("proj/app", "dev", make([]byte, 1<<20))
	path := "/v2/proj/app/blobs/" + dg
	small := "/v2/proj/app/blobs/" + e.pushBlob("proj/app", "dev", []byte("small"))
	var stream atomic.Bool
	started := make(chan struct{}, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "HEAD" {
			w.WriteHeader(200)
			return
		}
		if !stream.Load() {
			w.Header().Set("Content-Type", "application/xml")
			w.WriteHeader(404)
			w.Write([]byte("<Error><Code>NoSuchKey</Code></Error>"))
			return
		}
		w.Header().Set("Content-Length", "1048576")
		w.Header().Set("Last-Modified", "Tue, 02 Jan 2024 12:00:00 GMT")
		w.Write(make([]byte, 32768))
		w.(http.Flusher).Flush()
		started <- struct{}{}
		select {
		case <-r.Context().Done():
		case <-time.After(4 * time.Second):
		}
	}))
	defer upstream.Close()
	driver, err := storage.NewS3(t.Context(), config.S3Config{Endpoint: strings.TrimPrefix(upstream.URL, "http://"), Bucket: "test-bucket", AccessKey: "fake", SecretKey: "fake", Region: "us-east-1", PathStyle: true})
	if err != nil {
		t.Fatal(err)
	}
	e.d.Blobs = driver
	e.d.Config.Storage.S3.DownloadLimit = 1
	e.d.Config.Storage.S3.DownloadQueue = 0
	m := New(e.d)
	mux := http.NewServeMux()
	m.Register(mux)
	e.srv = httptest.NewServer(e.d.Auth.Middleware(mux))
	defer e.srv.Close()
	layerSlots := m.downloads.slots
	expect(t, e.do("GET", path, "dev", nil, nil), 404)
	if len(layerSlots) != 0 {
		t.Fatal("missing blob retained slot")
	}
	for range cap(layerSlots) {
		layerSlots <- struct{}{}
	}
	expect(t, e.do("HEAD", path, "dev", nil, nil), 200)
	expect(t, e.do("GET", small, "dev", nil, nil), 404)
	if got := e.do("GET", path, "dev", nil, map[string]string{"Range": "bytes=0-1"}); got.StatusCode == 429 {
		t.Fatal("range limited")
	}
	expect(t, e.do("GET", path, "outsider", nil, nil), 403)
	res := e.do("GET", path, "dev", nil, nil)
	<-layerSlots
	expect(t, res, 429)
	if res.Header.Get("Retry-After") != "1" || res.errCode() != codeTooManyRequests {
		t.Fatal("missing retry")
	}
	stream.Store(true)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", e.srv.URL+path, nil)
	req.SetBasicAuth("dev", testPassword)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 || len(layerSlots) != 1 {
		t.Fatal(resp.StatusCode, len(layerSlots))
	}
	<-started
	cancel()
	resp.Body.Close()
	until := time.Now().Add(2 * time.Second)
	for len(layerSlots) != 0 && time.Now().Before(until) {
		time.Sleep(10 * time.Millisecond)
	}
	if len(layerSlots) != 0 {
		t.Fatal("aborted transfer retained slot")
	}
}

type stalledWriter struct {
	*httptest.ResponseRecorder
	started chan struct{}
	resume  chan struct{}
}

func (w *stalledWriter) Write(b []byte) (int, error) {
	if w.Body.Len() == 0 {
		close(w.started)
		<-w.resume
	}
	return w.ResponseRecorder.Write(b)
}

func TestDownloadSharedAcrossProjects(t *testing.T) {
	e := newEnv(t)
	data := make([]byte, 1<<20)
	first := "/v2/proj/app/blobs/" + e.pushBlob("proj/app", "dev", data)
	second := "/v2/pub/app/blobs/" + e.pushBlob("pub/app", "dev", data)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "1048576")
		w.Header().Set("Last-Modified", "Tue, 02 Jan 2024 12:00:00 GMT")
		if r.Method == "GET" {
			w.Write(data)
		}
	}))
	defer upstream.Close()
	driver, err := storage.NewS3(t.Context(), config.S3Config{Endpoint: strings.TrimPrefix(upstream.URL, "http://"), Bucket: "test-bucket", AccessKey: "fake", SecretKey: "fake", Region: "us-east-1", PathStyle: true})
	if err != nil {
		t.Fatal(err)
	}
	fs := e.d.Blobs
	sw := storage.NewSwitchable(driver)
	e.d.Blobs = sw
	cfg := &e.d.Config.Storage.S3
	cfg.DownloadLimit = 1
	cfg.DownloadQueue = 1
	m := New(e.d)
	mux := http.NewServeMux()
	m.Register(mux)
	handler := e.d.Auth.Middleware(mux)
	run := func(path string, w http.ResponseWriter) <-chan struct{} {
		done := make(chan struct{})
		req := httptest.NewRequestWithContext(t.Context(), "GET", path, nil)
		req.SetBasicAuth("dev", testPassword)
		go func() { defer close(done); handler.ServeHTTP(w, req) }()
		return done
	}
	slow := &stalledWriter{httptest.NewRecorder(), make(chan struct{}), make(chan struct{})}
	a := run(first, slow)
	defer func() {
		select {
		case <-slow.resume:
		default:
			close(slow.resume)
		}
		<-a
	}()
	select {
	case <-slow.started:
	case <-time.After(3 * time.Second):
		t.Fatal("first client never received data")
	}
	fast := httptest.NewRecorder()
	b := run(second, fast)
	until := time.Now().Add(2 * time.Second)
	for len(m.downloads.queue) == 0 && time.Now().Before(until) {
		time.Sleep(time.Millisecond)
	}
	queued := len(m.downloads.queue)
	if err := sw.Replace(fs); err != nil {
		t.Fatal(err)
	}
	close(slow.resume)
	<-a
	<-b
	if fast.Header().Get("Last-Modified") == "Tue, 02 Jan 2024 12:00:00 GMT" {
		t.Fatal("queued request used retired S3 driver")
	}
	if queued != 1 || fast.Code != 200 || slow.Code != 200 || fast.Body.Len() != len(data) || slow.Body.Len() != len(data) || len(m.downloads.slots) != 0 || len(m.downloads.queue) != 0 {
		t.Fatal("shared limit", queued, slow.Code, fast.Code)
	}
}
