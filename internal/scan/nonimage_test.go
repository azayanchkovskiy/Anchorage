package scan

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"anchorage/internal/store"
)

// A BuildKit attestation manifest (in-toto layer, pushed before its index)
// and other OCI artifacts are not container images: Schedule / ScanNow /
// the scan API refuse them, the project scan skips them, a queued legacy
// report is dropped, and BuildLayout refuses them with ErrNotImage before
// trivy runs.
func TestNonImageManifestsNotScanned(t *testing.T) {
	e := newEnv(t)
	cfgD, cfgN := putDockerBlob(t, e, []byte(`{"architecture":"unknown","os":"unknown","rootfs":{"type":"layers","diff_ids":[]}}`))
	layD, layN := putDockerBlob(t, e, []byte(`{"predicateType":"https://slsa.dev/provenance/v0.2"}`))
	man, _ := json.Marshal(map[string]any{
		"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
		"config": map[string]any{"mediaType": "application/vnd.oci.image.config.v1+json", "digest": cfgD, "size": cfgN},
		"layers": []any{map[string]any{"mediaType": "application/vnd.in-toto+json", "digest": layD, "size": layN,
			"annotations": map[string]string{"in-toto.io/predicate-type": "https://slsa.dev/provenance/v0.2"}}},
	})
	manD, _ := putDockerBlob(t, e, man)
	// Metadata as the docker module stores it; the platform is left out on
	// purpose: the in-toto layer alone must classify the manifest.
	attMeta := fmt.Sprintf(`{"config":%q,"config_media_type":"application/vnd.oci.image.config.v1+json","layers":[{"mediaType":"application/vnd.in-toto+json","digest":%q,"size":%d}]}`, cfgD, layD, layN)
	att := &store.Artifact{ProjectID: e.proj.ID, Format: store.FormatDocker, Name: "proj/app", Version: manD, Digest: manD, Metadata: json.RawMessage(attMeta)}
	if err := e.d.Store.UpsertArtifact(e.ctx, att); err != nil {
		t.Fatal(err)
	}
	helm := e.artifact(store.FormatDocker, "proj/chart", "sha256:"+strings.Repeat("1", 64),
		`{"config":"sha256:`+strings.Repeat("2", 64)+`","config_media_type":"application/vnd.cncf.helm.config.v1+json","layers":[{"mediaType":"application/vnd.cncf.helm.chart.content.v1.tar+gzip"}]}`)
	sig := e.artifact(store.FormatDocker, "proj/app", "sha256:"+strings.Repeat("3", 64),
		`{"config":"sha256:`+strings.Repeat("4", 64)+`","config_media_type":"application/vnd.oci.empty.v1+json","artifact_type":"application/vnd.dev.cosign.artifact.sig.v1+json","layers":[{"mediaType":"application/octet-stream"}]}`)
	img := e.artifact(store.FormatDocker, "proj/app", "sha256:"+strings.Repeat("5", 64),
		`{"config":"sha256:`+strings.Repeat("6", 64)+`","config_media_type":"application/vnd.docker.container.image.v1+json","layers":[{"mediaType":"application/vnd.docker.image.rootfs.diff.tar.gzip"},{"mediaType":"application/vnd.oci.image.layer.v1.tar+zstd"}]}`)
	index := e.artifact(store.FormatDocker, "proj/app", "sha256:"+strings.Repeat("7", 64), `{"manifests":[{"digest":"sha256:`+strings.Repeat("5", 64)+`"}]}`)

	for _, a := range []*store.Artifact{att, helm, sig} {
		if !store.IsDockerNonImage(a) {
			t.Fatalf("%s: not classified as non-image", a.Metadata)
		}
		if _, err := e.svc.Schedule(e.ctx, a.ID); !errors.Is(err, ErrNotScannable) {
			t.Fatalf("Schedule(%s) = %v", a.Name, err)
		}
		if err := e.svc.ScanNow(e.ctx, a.ID); !errors.Is(err, ErrNotScannable) {
			t.Fatalf("ScanNow(%s) = %v", a.Name, err)
		}
	}
	for _, a := range []*store.Artifact{img, index} {
		if store.IsDockerNonImage(a) {
			t.Fatalf("%s: image classified as non-image", a.Metadata)
		}
	}
	e.svc.Enqueue(att.ID) // on push: silently skipped
	if _, err := e.d.Store.LatestScanReport(e.ctx, att.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("attestation got a report: %v", err)
	}

	e.user("admin", true, "")
	res, body := e.do("POST", fmt.Sprintf("/api/v1/artifacts/%d/scan", att.ID), "admin")
	if res.StatusCode != http.StatusConflict || !strings.Contains(string(body), "not a container image") {
		t.Fatalf("scan API: %d %s", res.StatusCode, body)
	}
	res, body = e.do("POST", "/api/v1/projects/proj/scan", "admin")
	var q struct{ Queued int }
	_ = json.Unmarshal(body, &q)
	if res.StatusCode != http.StatusAccepted || q.Queued != 2 { // img + index
		t.Fatalf("project scan: %d %s", res.StatusCode, body)
	}

	// A report queued before the upgrade is dropped by the worker.
	legacy := &store.ScanReport{ArtifactID: att.ID, Status: store.ScanPending, Scanner: "trivy"}
	if err := e.d.Store.CreateScanReport(e.ctx, legacy); err != nil {
		t.Fatal(err)
	}
	e.svc.process(e.ctx, legacy.ID)
	if _, err := e.d.Store.GetScanReport(e.ctx, legacy.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("legacy report kept: %v", err)
	}

	// BuildLayout refuses the attestation before trivy would run.
	tr := NewTrivyScanner("", e.d.Store, e.d.Blobs)
	if _, err := tr.BuildLayout(e.ctx, att, t.TempDir()); !errors.Is(err, ErrNotImage) {
		t.Fatalf("BuildLayout = %v", err)
	}
}

// Trivy writes its report to --output; a report far over the old 64 MiB
// stdout cap is streamed from the file and parsed (vulnerabilities and the
// inventory of language packages), and the inventory limit still applies.
func TestTrivyLargeReportFromFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script")
	}
	if testing.Short() {
		t.Skip("writes a 70 MiB report")
	}
	e := newEnv(t)
	idx, _ := dockerImage(t, e)
	a := &store.Artifact{ProjectID: e.proj.ID, Format: store.FormatDocker, Name: "proj/app", Version: idx, Digest: idx}
	if err := e.d.Store.UpsertArtifact(e.ctx, a); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	report := filepath.Join(dir, "big.json")
	f, err := os.Create(report)
	if err != nil {
		t.Fatal(err)
	}
	w := bufio.NewWriter(f)
	pad := strings.Repeat("x", 1000)
	fmt.Fprintf(w, `{"SchemaVersion":2,"Metadata":{"ImageConfig":{"history":%q}},"Results":[`, pad)
	// OS packages with bulky fields (not part of the inventory).
	fmt.Fprint(w, `{"Target":"img (debian 12)","Class":"os-pkgs","Type":"debian","Packages":[`)
	for i := 0; i < 70000; i++ {
		if i > 0 {
			w.WriteString(",")
		}
		fmt.Fprintf(w, `{"ID":"pkg%d","Name":"pkg%d","Version":"1.%d","Licenses":["GPL"],"Layer":{"Digest":"sha256:%064d"},"Notes":%q}`, i, i, i, i, pad)
	}
	fmt.Fprint(w, `],"Vulnerabilities":[{"VulnerabilityID":"CVE-2024-1","PkgName":"pkg1","InstalledVersion":"1.1","Severity":"HIGH","Description":"`+pad+`"}]},`)
	// Language packages come before "Type" in this result.
	fmt.Fprint(w, `{"Target":"app/requirements.txt","Packages":[{"Name":"Requests","Version":"2.31.0","Extra":{"a":[1,2,{"b":null}]}},{"Name":"Django","Version":"4.2"}],"Class":"lang-pkgs","Type":"pip",`+
		`"Vulnerabilities":[{"VulnerabilityID":"CVE-2024-2","PkgName":"django","InstalledVersion":"4.2","FixedVersion":"4.2.1","Severity":"critical","CVSS":{"nvd":{"V3Score":9.8}}}]}`)
	fmt.Fprint(w, `]}`)
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if info, _ := os.Stat(report); info.Size() <= 64<<20 {
		t.Fatalf("report is only %d bytes", info.Size())
	}
	script := `#!/bin/sh
prev=
for a in "$@"; do
  if [ "$prev" = "--output" ]; then out="$a"; fi
  prev="$a"
done
test -n "$out" || { echo "no --output" >&2; exit 3; }
cp "` + report + `" "$out"
`
	bin := filepath.Join(dir, "trivy")
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	tr := NewTrivyScanner(bin, e.d.Store, e.d.Blobs)
	vulns, inv, err := tr.ScanInventory(context.Background(), a)
	if err != nil {
		t.Fatal(err)
	}
	if len(vulns) != 2 || vulns[0].VulnID != "CVE-2024-1" || vulns[1].VulnID != "CVE-2024-2" || vulns[1].Severity != SevCritical ||
		vulns[1].Score == nil || *vulns[1].Score != 9.8 || vulns[1].FixedVersion != "4.2.1" {
		t.Fatalf("vulns = %+v", vulns)
	}
	if inv.Truncated || len(inv.Packages) != 2 || inv.Packages[0].Name != "requests" || inv.Packages[1].Name != "django" {
		t.Fatalf("inventory = %+v", inv)
	}
	// The sanity cap still applies (configurable): both runs over it fail.
	tr.MaxOutput = 1 << 20
	if _, _, err := tr.ScanInventory(context.Background(), a); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("want size error, got %v", err)
	}
}

// The streaming parser accepts nulls and nested unknown values and rejects
// a truncated document.
func TestParseTrivyStreamEdgeCases(t *testing.T) {
	v, inv, err := parseTrivyReport([]byte(`{"Results":null}`))
	if err != nil || len(v) != 0 || len(inv.Packages) != 0 {
		t.Fatalf("null results: %v %v %v", v, inv, err)
	}
	v, _, err = parseTrivyReport([]byte(`{"X":[{"a":[[]]},"s",1,null],"Results":[{"Type":"pip","Packages":null,"Vulnerabilities":[{"VulnerabilityID":"CVE-1","PkgName":"a","Severity":"LOW","Junk":{"k":[1]}}]}]}`))
	if err != nil || len(v) != 1 || v[0].URL != "https://avd.aquasec.com/nvd/cve-1" {
		t.Fatalf("nested: %+v %v", v, err)
	}
	if _, _, err := parseTrivyReport([]byte(`{"Results":[{"Type":"pip","Vulnerabilities":[{"VulnerabilityID":"CVE-1"`)); err == nil {
		t.Fatal("truncated report parsed")
	}
}
