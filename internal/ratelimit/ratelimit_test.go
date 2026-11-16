package ratelimit

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestBucketRefill(t *testing.T) {
	b := newBuckets()
	r := Rate{Per: 2, Burst: 3}
	now := time.Unix(1000, 0)
	for i := 0; i < 3; i++ {
		if d := b.take("k", r, now); d != 0 {
			t.Fatalf("take %d: wait %v", i, d)
		}
	}
	d := b.take("k", r, now)
	if d <= 0 || d > 500*time.Millisecond {
		t.Fatalf("empty bucket wait %v", d)
	}
	if d := b.take("other", r, now); d != 0 {
		t.Fatal("keys must not share a bucket")
	}
	if d := b.take("k", r, now.Add(600*time.Millisecond)); d != 0 {
		t.Fatalf("after refill: %v", d)
	}
}

func TestBucketPruneBounded(t *testing.T) {
	b := newBuckets()
	r := Rate{Per: 1000, Burst: 1}
	now := time.Unix(1000, 0)
	for i := 0; i < shards*maxKeys+5000; i++ {
		b.take(fmt.Sprint("k", i), r, now)
		now = now.Add(time.Microsecond)
	}
	n := 0
	for i := range b.s {
		n += len(b.s[i].m)
	}
	if n > shards*maxKeys {
		t.Fatalf("%d keys kept", n)
	}
}

func TestClassify(t *testing.T) {
	for _, c := range []struct {
		method, path string
		want         Class
	}{
		{"GET", "/healthz", ClassNone},
		{"GET", "/", ClassNone},
		{"GET", "/ui/static/app.js", ClassNone},
		{"GET", "/v2/", ClassRegistry},
		{"GET", "/v2/team/app/blobs/sha256:00", ClassRegistry},
		{"PUT", "/repository/go/team/x/@v/v1.0.0.zip", ClassRegistry},
		{"GET", "/api/v1/projects", ClassAPI},
		{"GET", "/ui/docs/guide", ClassAPI},
		{"GET", "/api/v1/search", ClassExpensive},
		{"GET", "/api/v1/stats/overview", ClassExpensive},
		{"GET", "/api/v1/reports/vulnerabilities", ClassExpensive},
		{"POST", "/api/v1/auth/login", ClassExpensive},
		{"POST", "/api/v1/me/password", ClassExpensive},
		{"POST", "/api/v1/artifacts/1/scan", ClassExpensive},
		{"POST", "/api/v1/projects/p/scan", ClassExpensive},
		{"POST", "/api/v1/projects/p/imports", ClassExpensive},
		{"POST", "/api/v1/projects/p/imports/inspect", ClassExpensive},
		{"POST", "/api/v1/watches/3/check", ClassExpensive},
		{"POST", "/api/v1/admin/storage/test", ClassExpensive},
		{"POST", "/api/v1/admin/auth/providers/1/test", ClassExpensive},
		{"POST", "/api/v1/system/gc", ClassExpensive},
		{"GET", "/repository/npm/p/-/v1/search", ClassExpensive},
		{"POST", "/repository/npm/p/-/npm/v1/security/advisories/bulk", ClassExpensive},
		{"PUT", "/repository/npm/p/-/user/org.couchdb.user:x", ClassExpensive},
		{"GET", "/api/v1/projects/p/imports", ClassAPI},
	} {
		r := httptest.NewRequest(c.method, c.path, nil)
		if got := Classify(r); got != c.want {
			t.Errorf("%s %s: %v, want %v", c.method, c.path, got, c.want)
		}
	}
}

func newTestLimiter(cfg Config, principal func(*http.Request) (string, string)) *Limiter {
	l := New(cfg)
	l.ClientIP = func(r *http.Request) string { return r.Header.Get("X-Test-IP") }
	l.Principal = principal
	return l
}

func status(h http.Handler, method, path, ip string, hdr ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, nil)
	r.Header.Set("X-Test-IP", ip)
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Header.Set(hdr[i], hdr[i+1])
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

var ok = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })

func TestOuterIPBudget(t *testing.T) {
	l := newTestLimiter(Config{IP: Rate{Per: 0.001, Burst: 3}}, nil)
	h := l.Outer(ok)
	for i := 0; i < 3; i++ {
		if c := status(h, "GET", "/api/v1/projects", "198.51.100.1").Code; c != 204 {
			t.Fatalf("request %d: %d", i, c)
		}
	}
	w := status(h, "GET", "/api/v1/projects", "198.51.100.1")
	if w.Code != 429 || w.Header().Get("Retry-After") == "" || !strings.Contains(w.Body.String(), "TOOMANYREQUESTS") {
		t.Fatalf("over budget: %d %v %s", w.Code, w.Header(), w.Body)
	}
	if c := status(h, "GET", "/api/v1/projects", "198.51.100.2").Code; c != 204 {
		t.Fatalf("other IP: %d", c)
	}
	if c := status(h, "GET", "/healthz", "198.51.100.1").Code; c != 204 {
		t.Fatalf("health check throttled: %d", c)
	}
	if l.Throttled()["ip_rate"] != 1 {
		t.Fatalf("throttled counters: %v", l.Throttled())
	}
}

func TestInnerSeparateBudgetsAndFactors(t *testing.T) {
	prin := func(r *http.Request) (string, string) {
		switch r.Header.Get("X-Test-User") {
		case "":
			return "", ""
		case "ci":
			return "robot", "ci"
		default:
			return "user", r.Header.Get("X-Test-User")
		}
	}
	l := newTestLimiter(Config{API: Rate{Per: 0.001, Burst: 2}, Registry: Rate{Per: 0.001, Burst: 4},
		Expensive: Rate{Per: 0.001, Burst: 1}, RobotFactor: 3, UserFactor: 1}, prin)
	h := l.Inner(ok)
	ip := "203.0.113.5"
	// anonymous API budget exhausted ...
	for i := 0; i < 2; i++ {
		if c := status(h, "GET", "/api/v1/projects", ip).Code; c != 204 {
			t.Fatalf("api %d: %d", i, c)
		}
	}
	if c := status(h, "GET", "/api/v1/projects", ip).Code; c != 429 {
		t.Fatalf("api over budget: %d", c)
	}
	// ... does not touch the registry budget (CI pulls are not throttled by UI use)
	for i := 0; i < 4; i++ {
		if c := status(h, "GET", "/v2/p/a/manifests/latest", ip).Code; c != 204 {
			t.Fatalf("registry %d: %d", i, c)
		}
	}
	if c := status(h, "GET", "/v2/p/a/manifests/latest", ip).Code; c != 429 {
		t.Fatal("registry over budget")
	}
	// a robot on the same IP has its own, larger budget
	for i := 0; i < 12; i++ {
		if c := status(h, "GET", "/v2/p/a/manifests/latest", ip, "X-Test-User", "ci").Code; c != 204 {
			t.Fatalf("robot %d: %d", i, c)
		}
	}
	if c := status(h, "GET", "/v2/p/a/manifests/latest", ip, "X-Test-User", "ci").Code; c != 429 {
		t.Fatal("robot over budget")
	}
	// expensive endpoints have a separate small budget
	if c := status(h, "GET", "/api/v1/search?q=x", ip, "X-Test-User", "alice").Code; c != 204 {
		t.Fatal("search 1")
	}
	if c := status(h, "GET", "/api/v1/search?q=x", ip, "X-Test-User", "alice").Code; c != 429 {
		t.Fatal("search 2 should be throttled")
	}
	if c := status(h, "GET", "/api/v1/projects", ip, "X-Test-User", "alice").Code; c != 204 {
		t.Fatal("alice API budget is separate from search")
	}
	// user keys are case-insensitive
	if c := status(h, "GET", "/api/v1/search?q=x", ip, "X-Test-User", "ALICE").Code; c != 429 {
		t.Fatal("case variant must share the budget")
	}
}

func TestOuterConcurrencyPerIP(t *testing.T) {
	release := make(chan struct{})
	started := make(chan struct{}, 10)
	slow := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started <- struct{}{}
		<-release
		w.WriteHeader(204)
	})
	l := newTestLimiter(Config{MaxConcurrentPerIP: 2, MaxUploadsPerIP: 1}, nil)
	h := l.Outer(slow)
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); status(h, "GET", "/v2/", "192.0.2.1") }()
	}
	<-started
	<-started
	if c := status(h, "GET", "/v2/", "192.0.2.1").Code; c != 429 {
		t.Fatalf("third concurrent request: %d", c)
	}
	close(release)
	wg.Wait()
	if c := status(h, "GET", "/v2/", "192.0.2.1").Code; c != 204 {
		t.Fatalf("after release: %d", c)
	}
}

func TestOuterUploadsPerIP(t *testing.T) {
	release := make(chan struct{})
	started := make(chan struct{}, 4)
	slow := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started <- struct{}{}
		<-release
		w.WriteHeader(202)
	})
	l := newTestLimiter(Config{MaxUploadsPerIP: 1}, nil)
	h := l.Outer(slow)
	var body string
	up := func() int {
		r := httptest.NewRequest("PATCH", "/v2/p/a/blobs/uploads/x", strings.NewReader("data"))
		r.Header.Set("X-Test-IP", "192.0.2.9")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		body = w.Body.String()
		return w.Code
	}
	done := make(chan int)
	go func() { done <- up() }()
	<-started
	if c := up(); c != 429 {
		t.Fatalf("second concurrent upload: %d", c)
	}
	// the message names the limit, so a refused docker push can be told
	// apart from the registry's upload session caps
	if !strings.Contains(body, "too many concurrent uploads from this IP address (anchorage limits.ip_uploads)") {
		t.Fatalf("429 body: %s", body)
	}
	// a pull is not an upload
	go func() { status(h, "GET", "/v2/", "192.0.2.9") }()
	<-started
	close(release)
	if c := <-done; c != 202 {
		t.Fatalf("first upload: %d", c)
	}
}

// A stalled request body is cut after the body idle timeout, while a
// slow but steady one and long server-side work after the body are not.
func TestDeadlinesSlowBody(t *testing.T) {
	var mu sync.Mutex
	var results []string
	h := Deadlines(300*time.Millisecond, 0, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		mu.Lock()
		results = append(results, fmt.Sprintf("%d %v", len(b), err != nil))
		mu.Unlock()
		if err != nil {
			w.WriteHeader(408)
			return
		}
		// work after the body was consumed must not be cut off
		select {
		case <-time.After(600 * time.Millisecond):
		case <-r.Context().Done():
			w.WriteHeader(500)
			return
		}
		w.WriteHeader(201)
	}))
	ts := httptest.NewServer(h)
	defer ts.Close()

	// steady slow body: 6 chunks 100ms apart (600ms total > idle timeout)
	conn, err := net.Dial("tcp", ts.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "POST /x HTTP/1.1\r\nHost: x\r\nContent-Length: 6\r\n\r\n")
	for i := 0; i < 6; i++ {
		time.Sleep(100 * time.Millisecond)
		conn.Write([]byte("a"))
	}
	res, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil || res.StatusCode != 201 {
		t.Fatalf("steady body: %v %v (%v)", res, err, results)
	}

	// stalled body: headers, one byte, then nothing
	c2, err := net.Dial("tcp", ts.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	fmt.Fprintf(c2, "POST /x HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\na")
	start := time.Now()
	c2.SetReadDeadline(time.Now().Add(5 * time.Second))
	res2, err := http.ReadResponse(bufio.NewReader(c2), nil)
	if err == nil && res2.StatusCode != 408 {
		t.Fatalf("stalled body answered %d", res2.StatusCode)
	}
	if el := time.Since(start); el > 3*time.Second {
		t.Fatalf("stalled body held the connection for %v", el)
	}
}

func TestProjectOf(t *testing.T) {
	for p, want := range map[string]string{
		"/v2/":                                 "",
		"/v2/_catalog":                         "",
		"/v2/Team/app/blobs/uploads/":          "team",
		"/v2/team/app/manifests/latest":        "team",
		"/repository/pypi/libs/simple/x/":      "libs",
		"/repository/npm/web/-/v1/search":      "web",
		"/repository/go/mods/example.com/@v/x": "mods",
		"/repository/pypi":                     "",
		"/api/v1/projects/x":                   "",
	} {
		if got := ProjectOf(p); got != want {
			t.Errorf("ProjectOf(%q) = %q, want %q", p, got, want)
		}
	}
}

// A project with its own registry budget charges a separate bucket without
// the principal factors; config changes apply to the next request.
func TestProjectRateAndSetConfig(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	l := newTestLimiter(Config{Registry: Rate{Per: 0.001, Burst: 1}, RobotFactor: 4}, nil)
	l.Principal = func(*http.Request) (string, string) { return "robot", "ci" }
	l.ProjectRate = func(r *http.Request) (string, Rate, bool) {
		if p := ProjectOf(r.URL.Path); p == "big" {
			return p, Rate{Per: 0.001, Burst: 10}, true
		}
		return "", Rate{}, false
	}
	h := l.Inner(ok)
	get := func(path string) int {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		return w.Code
	}
	// global: burst 1 x robot factor 4
	for i := 0; i < 4; i++ {
		if c := get("/v2/small/app/tags/list"); c != 200 {
			t.Fatalf("global request %d: %d", i, c)
		}
	}
	if c := get("/v2/small/app/tags/list"); c != 429 {
		t.Fatalf("global budget not enforced: %d", c)
	}
	for i := 0; i < 10; i++ {
		if c := get("/v2/big/app/tags/list"); c != 200 {
			t.Fatalf("project request %d: %d", i, c)
		}
	}
	if c := get("/v2/big/app/tags/list"); c != 429 {
		t.Fatalf("project budget not enforced: %d", c)
	}
	l.SetConfig(Config{Disabled: true})
	if c := get("/v2/small/app/tags/list"); c != 200 {
		t.Fatalf("disabled limiter refused: %d", c)
	}
}
