package scan

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"anchorage/internal/app"
	"anchorage/internal/store"
)

func zipBytes(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		w.Write([]byte(body))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestServiceEndToEnd(t *testing.T) {
	e := newEnv(t)
	a := e.artifact(store.FormatPyPI, "jinja2", "2.4.1", `{"requires_dist":["markupsafe==0.23"]}`)

	// Enqueue before Start: report is visible as pending, and deduplicated.
	e.svc.Enqueue(a.ID)
	e.svc.Enqueue(a.ID)
	r, err := e.d.Store.LatestScanReport(e.ctx, a.ID)
	if err != nil || r.Status != store.ScanPending || r.Scanner != "osv" {
		t.Fatalf("pending report: %+v %v", r, err)
	}
	reps, _ := e.d.Store.ListPendingScans(e.ctx)
	if len(reps) != 1 {
		t.Fatalf("dedupe: %d pending reports", len(reps))
	}

	e.start()
	r = e.waitReport(a.ID)
	if r.Status != store.ScanSuccess || r.StartedAt == nil || r.FinishedAt == nil {
		t.Fatalf("report: %+v", r)
	}
	if r.Summary[SevCritical] != 1 || r.Summary[SevMedium] != 2 || r.Summary[SevHigh] != 0 {
		t.Errorf("summary: %v", r.Summary)
	}
	vs, err := e.d.Store.ListVulnerabilities(e.ctx, r.ID)
	if err != nil || len(vs) != 3 {
		t.Fatalf("vulns: %v %v", len(vs), err)
	}
	m, err := e.d.Store.LatestScanReports(e.ctx, []int64{a.ID, 9999})
	if err != nil || len(m) != 1 || m[a.ID].ID != r.ID {
		t.Errorf("LatestScanReports: %v %v", m, err)
	}

	// Rescan creates a new report.
	e.svc.Enqueue(a.ID)
	deadline := time.Now().Add(5 * time.Second)
	for {
		r2, _ := e.d.Store.LatestScanReport(e.ctx, a.ID)
		if r2.ID != r.ID && r2.Status == store.ScanSuccess {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("rescan did not finish")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestServiceRecoversStuckReports(t *testing.T) {
	e := newEnv(t)
	a := e.artifact(store.FormatGo, "golang.org/x/text", "v0.3.0", `{}`)
	b := e.artifact(store.FormatGo, "golang.org/x/net", "v0.0.1", `{}`)
	now := time.Now().UTC()
	// Simulate a crash: one report left running, one pending but never queued.
	if err := e.d.Store.CreateScanReport(e.ctx, &store.ScanReport{ArtifactID: a.ID, Scanner: "osv", Status: store.ScanRunning, StartedAt: &now}); err != nil {
		t.Fatal(err)
	}
	if err := e.d.Store.CreateScanReport(e.ctx, &store.ScanReport{ArtifactID: b.ID, Scanner: "osv", Status: store.ScanPending}); err != nil {
		t.Fatal(err)
	}
	e.start()
	if r := e.waitReport(a.ID); r.Status != store.ScanSuccess || r.Summary[SevHigh] != 1 {
		t.Errorf("recovered running: %+v", r)
	}
	if r := e.waitReport(b.ID); r.Status != store.ScanSuccess || r.Summary[SevUnknown]+r.Summary[SevLow] != 2 {
		t.Errorf("recovered pending: %+v", r)
	}
}

func TestQueueOverflowIsSwept(t *testing.T) {
	e := newEnv(t)
	var ids []int64
	for i := 0; i < queueSize+20; i++ {
		a := e.artifact(store.FormatPyPI, "pkg", "1.0."+strconv.Itoa(i), `{}`)
		ids = append(ids, a.ID)
		e.svc.Enqueue(a.ID) // must not block even though nobody consumes yet
	}
	e.start()
	for _, id := range ids {
		if r := e.waitReport(id); r.Status != store.ScanSuccess {
			t.Fatalf("report %d: %+v", id, r)
		}
	}
}

func TestUnsupportedFormat(t *testing.T) {
	e := newEnv(t)
	a := e.artifact("helm", "chart", "1.0.0", `{}`)
	r, err := e.svc.Schedule(e.ctx, a.ID)
	if err != nil || r.Status != store.ScanError || !strings.Contains(r.Error, "no scanner") {
		t.Fatalf("%+v %v", r, err)
	}
}

func TestScanningDisabled(t *testing.T) {
	e := newEnv(t)
	e.d.Config.Scanner.Enabled = false
	a := e.artifact(store.FormatPyPI, "x", "1", `{}`)
	if _, err := e.svc.Schedule(e.ctx, a.ID); !errors.Is(err, ErrDisabled) {
		t.Fatalf("err = %v", err)
	}
	e.svc.Enqueue(a.ID)
	if _, err := e.d.Store.LatestScanReport(e.ctx, a.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("report created while disabled")
	}
}

func TestCheckPull(t *testing.T) {
	e := newEnv(t)
	a := e.artifact(store.FormatPyPI, "x", "1", `{}`)
	p := *e.proj
	p.PreventVulnerable = true
	p.SeverityThreshold = "HIGH"

	if err := e.svc.CheckPull(e.ctx, &p, a.ID); err != nil {
		t.Fatalf("unscanned artifact must be allowed: %v", err)
	}
	t0 := time.Now().UTC()
	// An error report does not count; a successful one does.
	e.d.Store.CreateScanReport(e.ctx, &store.ScanReport{ArtifactID: a.ID, Status: store.ScanSuccess, FinishedAt: &t0,
		Summary: map[string]int{SevCritical: 0, SevHigh: 2, SevMedium: 5}})
	e.d.Store.CreateScanReport(e.ctx, &store.ScanReport{ArtifactID: a.ID, Status: store.ScanError, Error: "boom"})

	err := e.svc.CheckPull(e.ctx, &p, a.ID)
	if !errors.Is(err, app.ErrBlockedByPolicy) || !strings.Contains(err.Error(), "2 vulnerabilities >= HIGH") {
		t.Fatalf("expected block, got %v", err)
	}
	p.SeverityThreshold = "MEDIUM"
	if err := e.svc.CheckPull(e.ctx, &p, a.ID); err == nil || !strings.Contains(err.Error(), "7 vulnerabilities >= MEDIUM") {
		t.Fatalf("medium: %v", err)
	}
	p.SeverityThreshold = "CRITICAL"
	if err := e.svc.CheckPull(e.ctx, &p, a.ID); err != nil {
		t.Fatalf("critical threshold should allow: %v", err)
	}
	p.SeverityThreshold = "HIGH"
	p.PreventVulnerable = false
	if err := e.svc.CheckPull(e.ctx, &p, a.ID); err != nil {
		t.Fatalf("policy off should allow: %v", err)
	}
	var _ app.PullPolicy = e.svc
	var _ app.ScanQueue = e.svc
}

// ---------- HTTP ----------

func TestHTTPPermissions(t *testing.T) {
	e := newEnv(t)
	e.user("admin", true, "")
	e.user("maint", false, store.RoleMaintainer)
	e.user("dev", false, store.RoleDeveloper)
	e.user("outsider", false, "")
	a := e.artifact(store.FormatPyPI, "jinja2", "2.4.1", `{}`)
	e.start()
	path := "/api/v1/artifacts/" + strconv.FormatInt(a.ID, 10)

	for _, c := range []struct {
		method, path, user string
		want               int
	}{
		{"POST", path + "/scan", "", http.StatusUnauthorized},
		{"POST", path + "/scan", "outsider", http.StatusNotFound},
		{"POST", path + "/scan", "dev", http.StatusForbidden},
		{"POST", "/api/v1/artifacts/99999/scan", "maint", http.StatusNotFound},
		{"POST", "/api/v1/artifacts/abc/scan", "maint", http.StatusBadRequest},
		{"GET", path + "/vulnerabilities", "", http.StatusUnauthorized},
		{"GET", path + "/vulnerabilities", "outsider", http.StatusNotFound},
		{"POST", "/api/v1/projects/proj/scan", "dev", http.StatusForbidden},
		{"POST", "/api/v1/projects/proj/scan", "", http.StatusUnauthorized},
		{"POST", "/api/v1/projects/nope/scan", "admin", http.StatusNotFound},
		{"GET", "/api/v1/scanners", "", http.StatusUnauthorized},
	} {
		resp, body := e.do(c.method, c.path, c.user)
		if resp.StatusCode != c.want {
			t.Errorf("%s %s as %q: %d %s, want %d", c.method, c.path, c.user, resp.StatusCode, body, c.want)
		}
		if resp.StatusCode == http.StatusUnauthorized && resp.Header.Get("WWW-Authenticate") == "" {
			t.Errorf("%s %s: missing challenge", c.method, c.path)
		}
	}

	// dev can read (empty) results before any scan
	resp, body := e.do("GET", path+"/vulnerabilities", "dev")
	if resp.StatusCode != 200 || !strings.Contains(string(body), `"report":null`) {
		t.Fatalf("empty vulns: %d %s", resp.StatusCode, body)
	}

	resp, body = e.do("POST", path+"/scan", "maint")
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("scan: %d %s", resp.StatusCode, body)
	}
	var rep store.ScanReport
	json.Unmarshal(body, &rep)
	if rep.ID == 0 || rep.Status != store.ScanPending {
		t.Errorf("report: %s", body)
	}
	e.waitReport(a.ID)

	resp, body = e.do("GET", path+"/vulnerabilities", "dev")
	var vr struct {
		Report          store.ScanReport
		Vulnerabilities []store.Vulnerability
	}
	json.Unmarshal(body, &vr)
	if resp.StatusCode != 200 || vr.Report.Status != store.ScanSuccess || len(vr.Vulnerabilities) != 2 || vr.Vulnerabilities[0].Severity != SevCritical {
		t.Fatalf("vulns: %d %s", resp.StatusCode, body)
	}
	_, body = e.do("GET", path+"/vulnerabilities?severity=medium", "dev")
	json.Unmarshal(body, &vr)
	if len(vr.Vulnerabilities) != 1 || vr.Vulnerabilities[0].VulnID != "GHSA-jinja-1" {
		t.Errorf("severity filter: %s", body)
	}
	_, body = e.do("GET", path+"/vulnerabilities?min_severity=HIGH", "dev")
	json.Unmarshal(body, &vr)
	if len(vr.Vulnerabilities) != 1 || vr.Vulnerabilities[0].VulnID != "PYSEC-jinja-2" {
		t.Errorf("min_severity filter: %s", body)
	}

	e.artifact(store.FormatGo, "golang.org/x/text", "v0.3.0", `{}`)
	resp, body = e.do("POST", "/api/v1/projects/proj/scan", "maint")
	if resp.StatusCode != http.StatusAccepted || !strings.Contains(string(body), `"queued":2`) {
		t.Errorf("project scan: %d %s", resp.StatusCode, body)
	}

	resp, body = e.do("GET", "/api/v1/scanners", "dev")
	if resp.StatusCode != 200 || !strings.Contains(string(body), `"name":"osv"`) || !strings.Contains(string(body), "trivy not installed") {
		t.Errorf("scanners: %d %s", resp.StatusCode, body)
	}

	audit, _ := e.d.Store.ListAudit(e.ctx, &e.proj.ID, 10)
	n := 0
	for _, en := range audit {
		if en.Action == "scan" && en.Username == "maint" {
			n++
		}
	}
	if n != 2 {
		t.Errorf("audit scan entries = %d, want 2", n)
	}
}

func TestPublicProjectReadable(t *testing.T) {
	e := newEnv(t)
	e.proj.Public = true
	if err := e.d.Store.UpdateProject(e.ctx, e.proj); err != nil {
		t.Fatal(err)
	}
	e.user("outsider", false, "")
	a := e.artifact(store.FormatPyPI, "x", "1", `{}`)
	path := "/api/v1/artifacts/" + strconv.FormatInt(a.ID, 10)
	if resp, _ := e.do("GET", path+"/vulnerabilities", ""); resp.StatusCode != 200 {
		t.Errorf("anonymous read of public project: %d", resp.StatusCode)
	}
	if resp, _ := e.do("POST", path+"/scan", "outsider"); resp.StatusCode != http.StatusForbidden {
		t.Errorf("outsider scan of public project: %d", resp.StatusCode)
	}
}

// ---------- Trivy ----------

func putDockerBlob(t *testing.T, e *env, content []byte) (string, int64) {
	t.Helper()
	sum := sha256.Sum256(content)
	h := hex.EncodeToString(sum[:])
	key := "docker/blobs/sha256/" + h[:2] + "/" + h
	if err := e.blobs.Put(e.ctx, key, bytes.NewReader(content), int64(len(content))); err != nil {
		t.Fatal(err)
	}
	return "sha256:" + h, int64(len(content))
}

// dockerImage stores config + layer + manifest + index and returns the index digest.
func dockerImage(t *testing.T, e *env) (indexDigest, manifestDigest string) {
	cfgD, cfgN := putDockerBlob(t, e, []byte(`{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]}}`))
	layD, layN := putDockerBlob(t, e, []byte("fake layer"))
	man, _ := json.Marshal(map[string]any{
		"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
		"config": map[string]any{"mediaType": "application/vnd.oci.image.config.v1+json", "digest": cfgD, "size": cfgN},
		"layers": []any{map[string]any{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": layD, "size": layN}},
	})
	manD, manN := putDockerBlob(t, e, man)
	idx, _ := json.Marshal(map[string]any{
		"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json",
		"manifests": []any{
			map[string]any{"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": "sha256:" + strings.Repeat("0", 64), "size": 10, "platform": map[string]any{"os": "linux", "architecture": "arm64"}},
			map[string]any{"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": manD, "size": manN, "platform": map[string]any{"os": "linux", "architecture": "amd64"}},
		},
	})
	idxD, _ := putDockerBlob(t, e, idx)
	return idxD, manD
}

func TestTrivyMissing(t *testing.T) {
	e := newEnv(t)
	idx, _ := dockerImage(t, e)
	a := &store.Artifact{ProjectID: e.proj.ID, Format: store.FormatDocker, Name: "proj/app", Version: idx, Digest: idx}
	if err := e.d.Store.UpsertArtifact(e.ctx, a); err != nil {
		t.Fatal(err)
	}
	e.start()
	e.svc.Enqueue(a.ID)
	r := e.waitReport(a.ID)
	if r.Status != store.ScanError || !strings.Contains(r.Error, "trivy not installed") || r.Scanner != "trivy" {
		t.Fatalf("report: %+v", r)
	}
}

func TestTrivyFakeBinary(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script")
	}
	e := newEnv(t)
	idx, manD := dockerImage(t, e)
	a := &store.Artifact{ProjectID: e.proj.ID, Format: store.FormatDocker, Name: "proj/app", Version: idx, Digest: idx}
	if err := e.d.Store.UpsertArtifact(e.ctx, a); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	out := `{"Results":[{"Target":"img (alpine 3.10)","Vulnerabilities":[
	 {"VulnerabilityID":"CVE-2019-1","PkgName":"musl","InstalledVersion":"1.1.22","FixedVersion":"1.1.23","Severity":"CRITICAL","Title":"musl bug","PrimaryURL":"https://avd.aquasec.com/nvd/cve-2019-1"},
	 {"VulnerabilityID":"CVE-2019-2","PkgName":"openssl","InstalledVersion":"1.1.1","Severity":"MEDIUM"}]}]}`
	if err := os.WriteFile(filepath.Join(dir, "out.json"), []byte(out), 0o644); err != nil {
		t.Fatal(err)
	}
	// The fake trivy validates the OCI layout it was given, then prints the report.
	script := `#!/bin/sh
set -e
while [ $# -gt 0 ]; do
  if [ "$1" = "--input" ]; then dir="$2"; fi
  if [ "$1" = "--output" ]; then out="$2"; fi
  shift
done
test -f "$dir/oci-layout"
grep -q '` + manD + `' "$dir/index.json"
test -f "$dir/blobs/sha256/` + strings.TrimPrefix(manD, "sha256:") + `"
test $(ls "$dir/blobs/sha256" | wc -l) -eq 3
cat "` + filepath.Join(dir, "out.json") + `" > "$out"
`
	bin := filepath.Join(dir, "trivy")
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	tr := NewTrivyScanner(bin, e.d.Store, e.d.Blobs)
	if err := tr.Health(context.Background()); err != nil {
		t.Fatal(err)
	}
	vs, err := tr.Scan(context.Background(), a)
	if err != nil {
		t.Fatal(err)
	}
	if len(vs) != 2 || vs[0].Severity != SevCritical || vs[0].FixedVersion != "1.1.23" || vs[1].URL == "" {
		t.Fatalf("vulns: %+v", vs)
	}

	// End-to-end through the service with the fake binary.
	e.svc.Scanners[1] = tr
	e.start()
	e.svc.Enqueue(a.ID)
	r := e.waitReport(a.ID)
	if r.Status != store.ScanSuccess || r.Summary[SevCritical] != 1 || r.Summary[SevMedium] != 1 {
		t.Fatalf("report: %+v", r)
	}
}

func TestTrivyBadManifest(t *testing.T) {
	e := newEnv(t)
	tr := NewTrivyScanner("", e.d.Store, e.d.Blobs)
	a := &store.Artifact{Format: store.FormatDocker, Digest: "sha256:" + strings.Repeat("a", 64)}
	if _, err := tr.BuildLayout(context.Background(), a, t.TempDir()); err == nil {
		t.Fatal("expected missing manifest error")
	}
	// Digest mismatch is detected.
	d, _ := putDockerBlob(t, e, []byte(`{"schemaVersion":2}`))
	key, _ := dockerBlobKey(d)
	e.blobs.Put(e.ctx, key, strings.NewReader(`{"schemaVersion":2,"tampered":true}`), -1)
	a.Digest = d
	if _, err := tr.BuildLayout(context.Background(), a, t.TempDir()); err == nil || !strings.Contains(err.Error(), "mismatch") {
		t.Fatalf("err = %v", err)
	}
}
