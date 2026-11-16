package server

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"anchorage/internal/stats"
)

// The logging middleware counts every request by route family and outcome:
// 5xx are errors, 4xx except 401 rejections; a handler that writes no
// status answers 200; health checks are not counted.
func TestLoggingCountsRequests(t *testing.T) {
	col := stats.New(nil, nil)
	h := logging(slog.New(slog.NewTextHandler(io.Discard, nil)), col, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s := r.URL.Query().Get("s"); s != "" {
			n, _ := strconv.Atoi(s)
			w.WriteHeader(n)
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	for _, u := range []string{
		"/v2/", "/v2/?s=401", "/v2/p/r/manifests/x?s=404", "/v2/p/r/blobs/uploads/?s=500",
		"/repository/pypi/p/simple/", "/repository/npm/p/x?s=403", "/api/v1/me?s=401",
		"/api/v1/projects?s=502", "/ui/static/app.js", "/", "/healthz", "/healthz?s=500",
	} {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", u, nil))
	}
	got := col.Snapshot()
	if got[stats.Requests] != 10 || got[stats.Errors] != 2 || got[stats.Rejected] != 2 {
		t.Fatalf("snapshot = %v", got)
	}
}
