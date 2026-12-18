package perf

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestHTTPStatusAccounting(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
		bad    bool
	}{
		{"ok", 200, `{"name":"admin"}`, false}, {"limited", 429, "", true}, {"redirect", 302, "", true}, {"empty", 200, "{}", true}, {"timeout", 0, "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if tc.status == 0 {
					<-r.Context().Done()
					return
				}
				if tc.status == 302 {
					w.Header().Set("Location", "/login")
				}
				w.WriteHeader(tc.status)
				w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
			defer cancel()
			var got []Sample
			err := RunHTTP(ctx, &Stack{URL: srv.URL}, Scenario{Role: "admin", Token: "fake", Route: "me", Clients: 1}, func(v Sample) { got = append(got, v) })
			if calls.Load() != 1 || len(got) != 1 || got[0].Status != tc.status || (got[0].Error != "") != tc.bad || (err != nil) != tc.bad || got[0].DurationNS <= 0 || got[0].StartNS == 0 {
				t.Fatalf("calls=%d got=%+v err=%v", calls.Load(), got, err)
			}
			if tc.status != 0 && got[0].FirstByteNS <= 0 {
				t.Fatal("no time to first byte")
			}
		})
	}
}

func TestWorkerLimit(t *testing.T) {
	for _, n := range []int{1, 10, 50} {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		var hit atomic.Int32
		ready := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/v1/auth/login" {
				w.Write([]byte(`{"token":"abc"}`))
				return
			}
			if hit.Add(1) == int32(n) {
				close(ready)
			}
			select {
			case <-ready:
			case <-ctx.Done():
			}
			w.Write([]byte(`{"name":"admin"}`))
		}))
		count := 0
		err := RunHTTP(ctx, &Stack{URL: srv.URL}, Scenario{Role: "admin", Route: "me", Clients: n}, func(s Sample) {
			if s.Scenario == "me" {
				count++
			}
		})
		srv.Close()
		cancel()
		if err != nil || count != n || int(hit.Load()) != n {
			t.Fatalf("n=%d got %d err %v", n, count, err)
		}
	}
}

func TestHTTPExcludesValidation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }))
	defer srv.Close()
	var got Sample
	c, err := newClient(&Stack{URL: srv.URL}, Scenario{Role: "admin"}, 0, func(v Sample) { got = v })
	if err != nil {
		t.Fatal(err)
	}
	defer c.http.CloseIdleConnections()
	start := time.Now()
	err = c.do(t.Context(), exchange{name: "test", method: "GET", path: "/", status: 200, consume: func(r *http.Response) error {
		_, err := io.ReadAll(r.Body)
		time.Sleep(100 * time.Millisecond)
		return err
	}})
	if err != nil || time.Since(start)-time.Duration(got.DurationNS) < 95*time.Millisecond || got.DurationNS < got.FirstByteNS {
		t.Fatalf("%v %+v", err, got)
	}
}

func TestHTTPStatsScope(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{"scope":"global"}`)) }))
	defer srv.Close()
	for _, role := range []string{"admin", "restricted"} {
		err := RunHTTP(t.Context(), &Stack{URL: srv.URL}, Scenario{Role: role, Route: "stats", Token: "fake"}, func(Sample) {})
		if (err == nil) != (role == "admin") {
			t.Fatalf("role=%s err=%v", role, err)
		}
	}
}

func TestWarmHTTPExcludesPreparation(t *testing.T) {
	var count atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		if r.URL.Path == "/api/v1/auth/login" {
			io.WriteString(w, `{"token":"abc"}`)
			return
		}
		io.WriteString(w, `{"name":"admin"}`)
	}))
	defer srv.Close()
	sc := Scenario{Role: "admin", Route: "me", Warmup: 10, Repeats: 2}
	var samples []Sample
	if err := withHTTPClients(t.Context(), &Stack{URL: srv.URL}, sc, func(s Sample) { samples = append(samples, s) }, func(run func() error) error {
		if count.Load() != 11 || len(samples) != 0 {
			t.Fatal("preparation leaked into measurement")
		}
		return run()
	}); err != nil {
		t.Fatal(err)
	}
	if count.Load() != 13 || len(samples) != 2 || samples[0].Scenario != "me" {
		t.Fatalf("calls=%d samples=%+v", count.Load(), samples)
	}
}
