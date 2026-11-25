package server_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"net/http"
	"strings"
	"testing"

	"anchorage/internal/config"
)

func terraformModule(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, body := range map[string]string{"main.tf": "resource \"null_resource\" \"x\" {}\n", "outputs.tf": "output \"id\" { value = 1 }\n"} {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		tw.Write([]byte(body))
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

// The Terraform module registry through the fully assembled server: service
// discovery, publish, list versions, the download hand-off (X-Terraform-Get)
// and fetching the archive it names.
func TestE2ETerraform(t *testing.T) {
	e := startAccessServer(t, nil)
	e.expect(e.json("POST", "/api/v1/projects", accessAdmin, map[string]any{"name": "infra", "public": false}), http.StatusCreated, "create project")

	// Service discovery is anonymous and host-level.
	r := e.expect(e.do("GET", "/.well-known/terraform.json", "", nil), http.StatusOK, "discovery")
	var doc map[string]string
	r.JSON(t, &doc)
	if doc["modules.v1"] != "/repository/terraform/v1/modules/" {
		t.Fatalf("modules.v1 = %q", doc["modules.v1"])
	}

	arc := terraformModule(t)
	const mod = "/repository/terraform/v1/modules/infra/vpc/aws"
	e.expect(e.do("PUT", mod+"/1.0.0", accessAdmin, bytes.NewReader(arc)), http.StatusCreated, "publish 1.0.0")
	e.expect(e.do("PUT", mod+"/1.1.0", accessAdmin, bytes.NewReader(arc)), http.StatusCreated, "publish 1.1.0")

	// List available versions.
	r = e.expect(e.do("GET", mod+"/versions", accessAdmin, nil), http.StatusOK, "versions")
	var vr struct {
		Modules []struct {
			Versions []struct {
				Version string `json:"version"`
			} `json:"versions"`
		} `json:"modules"`
	}
	r.JSON(t, &vr)
	if len(vr.Modules) != 1 || len(vr.Modules[0].Versions) != 2 {
		t.Fatalf("versions = %s", r.Body)
	}

	// Download hand-off: 204 + X-Terraform-Get pointing at the archive.
	r = e.expect(e.do("GET", mod+"/1.1.0/download", accessAdmin, nil), http.StatusNoContent, "download")
	get := r.Header.Get("X-Terraform-Get")
	if !strings.Contains(get, "/repository/terraform/v1/modules/infra/vpc/aws/1.1.0/archive.tar.gz?archive=tar.gz") {
		t.Fatalf("X-Terraform-Get = %q", get)
	}

	// Fetch the archive and compare bytes.
	r = e.expect(e.do("GET", mod+"/1.1.0/archive.tar.gz", accessAdmin, nil), http.StatusOK, "archive")
	if !bytes.Equal(r.Body, arc) {
		t.Fatalf("archive mismatch: %d vs %d bytes", len(r.Body), len(arc))
	}

	// Anonymous pull of a private module is refused.
	if s := e.do("GET", mod+"/versions", "", nil).Status; s != http.StatusUnauthorized {
		t.Fatalf("anonymous private versions: %d, want 401", s)
	}
}

// A trusted-pull network may fetch a private module's archive without creds.
func TestE2ETerraformTrustedPull(t *testing.T) {
	e := startAccessServer(t, func(c *config.Config) {
		c.Access.TrustedPullNetworks = []string{"127.0.0.0/8", "::1/128"}
	})
	e.expect(e.json("POST", "/api/v1/projects", accessAdmin, map[string]any{"name": "infra", "public": false}), http.StatusCreated, "create project")
	arc := terraformModule(t)
	const mod = "/repository/terraform/v1/modules/infra/vpc/aws"
	e.expect(e.do("PUT", mod+"/1.0.0", accessAdmin, bytes.NewReader(arc)), http.StatusCreated, "publish")
	// Anonymous, but from a trusted network: versions, download and archive all work.
	e.expect(e.do("GET", mod+"/versions", "", nil), http.StatusOK, "trusted versions")
	e.expect(e.do("GET", mod+"/1.0.0/download", "", nil), http.StatusNoContent, "trusted download")
	e.expect(e.do("GET", mod+"/1.0.0/archive.tar.gz", "", nil), http.StatusOK, "trusted archive")
	// But push stays denied without credentials.
	if s := e.do("PUT", mod+"/2.0.0", "", bytes.NewReader(arc)).Status; s == http.StatusCreated {
		t.Fatalf("trusted-pull must not allow anonymous push (got %d)", s)
	}
}
