package terraform

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"net/http"
	"testing"

	"anchorage/internal/app"
	"anchorage/internal/packages/pkgutil/pkgtest"
	"anchorage/internal/store"
)

func newEnv(t *testing.T) *pkgtest.Env {
	return pkgtest.New(t, func(d *app.Deps, mux *http.ServeMux) { New(d).Register(mux) })
}

// tgz builds a gzip-compressed tar from name->content.
func tgz(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, content := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(content)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

func modPath(proj, name, system, version string) string {
	return "/repository/terraform/v1/modules/" + proj + "/" + name + "/" + system + "/" + version
}

var sample = map[string]string{"main.tf": "resource \"null_resource\" \"x\" {}\n", "variables.tf": "variable \"region\" {}\n"}

func TestDiscovery(t *testing.T) {
	e := newEnv(t)
	r := e.Do("GET", "/.well-known/terraform.json", pkgtest.Anonymous, nil)
	e.Expect(r, http.StatusOK, "discovery")
	var doc map[string]string
	if err := json.Unmarshal(r.Body, &doc); err != nil {
		t.Fatal(err)
	}
	if doc["modules.v1"] != "/repository/terraform/v1/modules/" {
		t.Fatalf("modules.v1 = %q", doc["modules.v1"])
	}
}

func TestUploadVersionsDownloadRoundtrip(t *testing.T) {
	e := newEnv(t)
	arc := tgz(t, sample)
	// Developer may push to the private project.
	e.Expect(e.Do("PUT", modPath("proj", "vpc", "aws", "1.0.0"), pkgtest.Developer, bytes.NewReader(arc)), http.StatusCreated, "upload 1.0.0")
	e.Expect(e.Do("PUT", modPath("proj", "vpc", "aws", "1.2.0"), pkgtest.Robot, bytes.NewReader(arc)), http.StatusCreated, "upload 1.2.0")
	// A different target system is a distinct module.
	e.Expect(e.Do("PUT", modPath("proj", "vpc", "gcp", "0.1.0"), pkgtest.Developer, bytes.NewReader(arc)), http.StatusCreated, "upload gcp")

	// List versions: only the aws variant, sorted ascending.
	r := e.Do("GET", "/repository/terraform/v1/modules/proj/vpc/aws/versions", pkgtest.Developer, nil)
	e.Expect(r, http.StatusOK, "versions")
	var vr versionsResp
	if err := json.Unmarshal(r.Body, &vr); err != nil {
		t.Fatal(err)
	}
	if len(vr.Modules) != 1 || len(vr.Modules[0].Versions) != 2 {
		t.Fatalf("versions = %s", r.Body)
	}
	if vr.Modules[0].Versions[0].Version != "1.0.0" || vr.Modules[0].Versions[1].Version != "1.2.0" {
		t.Fatalf("version order = %s", r.Body)
	}

	// Download: 204 + X-Terraform-Get.
	r = e.Do("GET", modPath("proj", "vpc", "aws", "1.2.0")+"/download", pkgtest.Developer, nil)
	e.Expect(r, http.StatusNoContent, "download")
	get := r.Header.Get("X-Terraform-Get")
	if get == "" || !bytes.Contains([]byte(get), []byte("/proj/vpc/aws/1.2.0/archive.tar.gz?archive=tar.gz")) {
		t.Fatalf("X-Terraform-Get = %q", get)
	}

	// Fetch the archive it points to and compare bytes.
	r = e.Do("GET", get, pkgtest.Developer, nil)
	e.Expect(r, http.StatusOK, "archive")
	if !bytes.Equal(r.Body, arc) {
		t.Fatalf("archive bytes differ (%d vs %d)", len(r.Body), len(arc))
	}
}

func TestImmutable(t *testing.T) {
	e := newEnv(t)
	arc := tgz(t, sample)
	e.Expect(e.Do("PUT", modPath("proj", "db", "aws", "1.0.0"), pkgtest.Developer, bytes.NewReader(arc)), http.StatusCreated, "first")
	e.Expect(e.Do("PUT", modPath("proj", "db", "aws", "1.0.0"), pkgtest.Developer, bytes.NewReader(arc)), http.StatusConflict, "duplicate")
}

func TestInvalidArchive(t *testing.T) {
	e := newEnv(t)
	e.Expect(e.Do("PUT", modPath("proj", "x", "aws", "1.0.0"), pkgtest.Developer, bytes.NewReader([]byte("not a gzip"))), http.StatusBadRequest, "not gzip")
	// A valid gzip of an empty tar has no files.
	empty := tgz(t, map[string]string{})
	e.Expect(e.Do("PUT", modPath("proj", "x", "aws", "1.0.0"), pkgtest.Developer, bytes.NewReader(empty)), http.StatusBadRequest, "no files")
}

func TestInvalidName(t *testing.T) {
	e := newEnv(t)
	arc := tgz(t, sample)
	// Bad version.
	e.Expect(e.Do("PUT", modPath("proj", "vpc", "aws", "nope"), pkgtest.Developer, bytes.NewReader(arc)), http.StatusBadRequest, "bad version")
	// Unknown module versions -> 404.
	e.Expect(e.Do("GET", "/repository/terraform/v1/modules/proj/ghost/aws/versions", pkgtest.Developer, nil), http.StatusNotFound, "unknown module")
}

func TestAuth(t *testing.T) {
	e := newEnv(t)
	arc := tgz(t, sample)
	// Anonymous cannot push.
	r := e.Do("PUT", modPath("proj", "net", "aws", "1.0.0"), pkgtest.Anonymous, bytes.NewReader(arc))
	e.Expect(r, http.StatusUnauthorized, "anon push")
	// RobotPull (pull only) cannot push.
	e.Expect(e.Do("PUT", modPath("proj", "net", "aws", "1.0.0"), pkgtest.RobotPull, bytes.NewReader(arc)), http.StatusForbidden, "pull-only push")
	// Publish for the pull tests.
	e.Expect(e.Do("PUT", modPath("proj", "net", "aws", "1.0.0"), pkgtest.Developer, bytes.NewReader(arc)), http.StatusCreated, "publish")
	// Anonymous pull of a private module is challenged.
	e.Expect(e.Do("GET", "/repository/terraform/v1/modules/proj/net/aws/versions", pkgtest.Anonymous, nil), http.StatusUnauthorized, "anon private versions")

	// Public project: anonymous pull works.
	e.Expect(e.Do("PUT", modPath("pub", "net", "aws", "1.0.0"), pkgtest.Developer, bytes.NewReader(arc)), http.StatusCreated, "publish public")
	e.Expect(e.Do("GET", "/repository/terraform/v1/modules/pub/net/aws/versions", pkgtest.Anonymous, nil), http.StatusOK, "anon public versions")
	r = e.Do("GET", modPath("pub", "net", "aws", "1.0.0")+"/download", pkgtest.Anonymous, nil)
	e.Expect(r, http.StatusNoContent, "anon public download")
}

func TestDelete(t *testing.T) {
	e := newEnv(t)
	arc := tgz(t, sample)
	e.Expect(e.Do("PUT", modPath("proj", "gone", "aws", "1.0.0"), pkgtest.Developer, bytes.NewReader(arc)), http.StatusCreated, "publish")
	// Developer lacks delete; Maintainer has it.
	e.Expect(e.Do("DELETE", modPath("proj", "gone", "aws", "1.0.0"), pkgtest.Developer, nil), http.StatusForbidden, "dev delete")
	e.Expect(e.Do("DELETE", modPath("proj", "gone", "aws", "1.0.0"), pkgtest.Maintainer, nil), http.StatusNoContent, "maint delete")
	e.Expect(e.Do("GET", "/repository/terraform/v1/modules/proj/gone/aws/versions", pkgtest.Developer, nil), http.StatusNotFound, "gone")
}

func TestBlockedByPolicy(t *testing.T) {
	e := newEnv(t)
	arc := tgz(t, sample)
	e.Expect(e.Do("PUT", modPath("proj", "blk", "aws", "1.0.0"), pkgtest.Developer, bytes.NewReader(arc)), http.StatusCreated, "publish")
	// Block the artifact; the archive download is refused with 412.
	arts, err := e.Store.ListArtifacts(t.Context(), store.ArtifactFilter{ProjectID: e.Private.ID, Format: store.FormatTerraform})
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range arts {
		e.Policy.Block(a.ID)
	}
	r := e.Do("GET", modPath("proj", "blk", "aws", "1.0.0")+"/archive.tar.gz", pkgtest.Developer, nil)
	e.Expect(r, http.StatusPreconditionFailed, "blocked archive")
}
