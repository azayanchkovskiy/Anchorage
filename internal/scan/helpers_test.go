package scan

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"anchorage/internal/app"
	"anchorage/internal/auth"
	"anchorage/internal/config"
	"anchorage/internal/storage"
	"anchorage/internal/store"
	"anchorage/internal/store/storetest"
)

type env struct {
	t     *testing.T
	d     *app.Deps
	svc   *Service
	osv   *fakeOSV
	mux   http.Handler
	ctx   context.Context
	proj  *store.Project
	blobs *storage.FS
}

func newEnv(t *testing.T) *env {
	t.Helper()
	st, err := storetest.Open(t)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	blobs, err := storage.NewFS(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	fo := newFakeOSV()
	srv := httptest.NewServer(fo)
	t.Cleanup(srv.Close)
	cfg := config.Default()
	cfg.Scanner.OSVURL = srv.URL
	cfg.Scanner.Workers = 2
	cfg.Scanner.TrivyPath = "/nonexistent/anchorage-test/trivy"
	d := &app.Deps{Config: cfg, Store: st, Blobs: blobs, Auth: auth.New(st), Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	svc := NewService(d)
	svc.SweepInterval = 50 * time.Millisecond
	d.Scans, d.Policy = svc, svc
	mux := http.NewServeMux()
	svc.Register(mux)
	ctx := context.Background()
	p := &store.Project{Name: "proj"}
	if err := st.CreateProject(ctx, p); err != nil {
		t.Fatal(err)
	}
	return &env{t: t, d: d, svc: svc, osv: fo, mux: d.Auth.Middleware(mux), ctx: ctx, proj: p, blobs: blobs}
}

// start runs the service until the test ends.
func (e *env) start() {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.svc.Start(ctx); close(done) }()
	e.t.Cleanup(func() { cancel(); <-done })
}

func (e *env) artifact(format, name, version, meta string) *store.Artifact {
	e.t.Helper()
	a := &store.Artifact{ProjectID: e.proj.ID, Format: format, Name: name, Version: version, Metadata: json.RawMessage(meta)}
	if err := e.d.Store.UpsertArtifact(e.ctx, a); err != nil {
		e.t.Fatal(err)
	}
	return a
}

func (e *env) addFile(a *store.Artifact, filename, key string, content []byte) {
	e.t.Helper()
	if err := e.blobs.Put(e.ctx, key, bytes.NewReader(content), int64(len(content))); err != nil {
		e.t.Fatal(err)
	}
	if err := e.d.Store.AddArtifactFile(e.ctx, &store.ArtifactFile{ArtifactID: a.ID, Filename: filename, BlobKey: key, SHA256: "x", Size: int64(len(content))}); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) user(name string, admin bool, role store.Role) {
	e.t.Helper()
	h, _ := bcrypt.GenerateFromPassword([]byte("pw-"+name), bcrypt.MinCost) // fast under -race
	u := &store.User{Username: name, PasswordHash: string(h), IsAdmin: admin}
	if err := e.d.Store.CreateUser(e.ctx, u); err != nil {
		e.t.Fatal(err)
	}
	if role != "" {
		if err := e.d.Store.SetMember(e.ctx, e.proj.ID, u.ID, role); err != nil {
			e.t.Fatal(err)
		}
	}
}

func (e *env) do(method, path, user string) (*http.Response, []byte) {
	req := httptest.NewRequest(method, path, nil)
	if user != "" {
		req.SetBasicAuth(user, "pw-"+user)
	}
	rec := httptest.NewRecorder()
	e.mux.ServeHTTP(rec, req)
	return rec.Result(), rec.Body.Bytes()
}

// waitReport polls until the artifact's latest report is finished.
func (e *env) waitReport(artifactID int64) *store.ScanReport {
	e.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		r, err := e.d.Store.LatestScanReport(e.ctx, artifactID)
		if err == nil && (r.Status == store.ScanSuccess || r.Status == store.ScanError) {
			return r
		}
		time.Sleep(20 * time.Millisecond)
	}
	e.t.Fatalf("scan of artifact %d did not finish", artifactID)
	return nil
}

// ---------- fake OSV API ----------

type fakeOSV struct {
	mu          sync.Mutex
	vulns       map[string]map[string]any // id -> record
	affects     map[string][]string       // "eco|name|version" -> ids
	pageSize    int                       // vulns per page (0 = all)
	detailCalls atomic.Int64
	queries     []string
}

func newFakeOSV() *fakeOSV {
	f := &fakeOSV{vulns: map[string]map[string]any{}, affects: map[string][]string{}, pageSize: 1}
	f.add("GHSA-jinja-1", "PyPI", "jinja2", "2.4.1", map[string]any{
		"summary":           "Jinja2 sandbox escape",
		"database_specific": map[string]any{"severity": "MODERATE"},
		"affected": []any{map[string]any{
			"package": map[string]any{"name": "jinja2", "ecosystem": "PyPI"},
			"ranges":  []any{map[string]any{"type": "ECOSYSTEM", "events": []any{map[string]any{"introduced": "0"}, map[string]any{"fixed": "2.10.1"}}}},
		}},
	})
	f.add("PYSEC-jinja-2", "PyPI", "jinja2", "2.4.1", map[string]any{
		"details":  "Remote code execution in jinja2.\nMore text.",
		"severity": []any{map[string]any{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}},
		"affected": []any{map[string]any{
			"package": map[string]any{"name": "Jinja2", "ecosystem": "PyPI"},
			"ranges":  []any{map[string]any{"type": "ECOSYSTEM", "events": []any{map[string]any{"introduced": "0"}, map[string]any{"fixed": "2.11.3"}}}},
		}},
	})
	f.add("PYSEC-markupsafe", "PyPI", "markupsafe", "0.23", map[string]any{
		"summary":  "MarkupSafe issue",
		"severity": []any{map[string]any{"type": "CVSS_V2", "score": "AV:N/AC:M/Au:N/C:N/I:P/A:N"}},
	})
	f.add("GO-2020-0015", "Go", "golang.org/x/text", "v0.3.0", map[string]any{
		"summary":  "Infinite loop in x/text",
		"severity": []any{map[string]any{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}},
		"affected": []any{map[string]any{
			"package": map[string]any{"name": "golang.org/x/text", "ecosystem": "Go"},
			"ranges":  []any{map[string]any{"type": "SEMVER", "events": []any{map[string]any{"introduced": "0"}, map[string]any{"fixed": "0.3.3"}}}},
		}},
	})
	f.add("GO-net-a", "Go", "golang.org/x/net", "v0.0.1", map[string]any{"summary": "net a"})
	f.add("GO-net-b", "Go", "golang.org/x/net", "v0.0.1", map[string]any{"summary": "net b",
		"affected": []any{map[string]any{"ecosystem_specific": map[string]any{"severity": "LOW"}}}})
	f.add("GHSA-composer", "Packagist", "monolog/monolog", "1.0.0", map[string]any{
		"summary": "monolog", "database_specific": map[string]any{"severity": "CRITICAL"}})
	return f
}

func (f *fakeOSV) add(id, eco, name, version string, rec map[string]any) {
	rec["id"] = id
	rec["modified"] = "2024-01-01T00:00:00Z"
	f.vulns[id] = rec
	k := eco + "|" + name + "|" + version
	f.affects[k] = append(f.affects[k], id)
}

type fq struct {
	Package   osvPackage `json:"package"`
	Version   string     `json:"version"`
	PageToken string     `json:"page_token"`
}

// page returns ids for query q honoring page tokens ("<offset>").
func (f *fakeOSV) page(q fq) ([]string, string) {
	ids := f.affects[q.Package.Ecosystem+"|"+q.Package.Name+"|"+q.Version]
	off := 0
	if q.PageToken != "" {
		off = int(q.PageToken[0] - '0')
	}
	if off > len(ids) {
		off = len(ids)
	}
	ids = ids[off:]
	if f.pageSize > 0 && len(ids) > f.pageSize {
		return ids[:f.pageSize], string(rune('0' + off + f.pageSize))
	}
	return ids, ""
}

func (f *fakeOSV) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/v1/query":
		var q fq
		if err := json.NewDecoder(r.Body).Decode(&q); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		f.queries = append(f.queries, q.Package.Ecosystem+"|"+q.Package.Name+"|"+q.Version)
		ids, next := f.page(q)
		vs := []any{}
		for _, id := range ids {
			vs = append(vs, f.vulns[id])
		}
		resp := map[string]any{"vulns": vs}
		if next != "" {
			resp["next_page_token"] = next
		}
		json.NewEncoder(w).Encode(resp)
	case r.Method == http.MethodPost && r.URL.Path == "/v1/querybatch":
		var body struct{ Queries []fq }
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		var results []any
		for _, q := range body.Queries {
			f.queries = append(f.queries, "batch:"+q.Package.Ecosystem+"|"+q.Package.Name+"|"+q.Version)
			ids, next := f.page(q)
			vs := []any{}
			for _, id := range ids {
				vs = append(vs, map[string]any{"id": id, "modified": f.vulns[id]["modified"]})
			}
			res := map[string]any{"vulns": vs}
			if next != "" {
				res["next_page_token"] = next
			}
			results = append(results, res)
		}
		json.NewEncoder(w).Encode(map[string]any{"results": results})
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/vulns/"):
		f.detailCalls.Add(1)
		v, ok := f.vulns[strings.TrimPrefix(r.URL.Path, "/v1/vulns/")]
		if !ok {
			http.Error(w, `{"message":"not found"}`, 404)
			return
		}
		json.NewEncoder(w).Encode(v)
	default:
		http.NotFound(w, r)
	}
}
