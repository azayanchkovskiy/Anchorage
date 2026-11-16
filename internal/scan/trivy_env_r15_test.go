package scan

import (
	"slices"
	"testing"
)

// R15: the trivy subprocess gets only the variables it needs, never the
// server's secrets (database DSN, secret key, admin password, S3 keys).
func TestR15TrivyEnvFiltered(t *testing.T) {
	got := trivyEnv([]string{
		"PATH=/usr/bin", "HOME=/data", "TRIVY_CACHE_DIR=/data/trivy-cache", "HTTPS_PROXY=http://proxy:3128",
		"ANCHORAGE_SECRET_KEY=s3cr3t", "ANCHORAGE_DB_DSN=postgres://u:p@db/x", "ANCHORAGE_ADMIN_PASSWORD=pw",
		"ANCHORAGE_S3_SECRET_KEY=k", "AWS_SECRET_ACCESS_KEY=k", "GITLAB_TOKEN=t", "broken",
	})
	want := []string{"PATH=/usr/bin", "HOME=/data", "TRIVY_CACHE_DIR=/data/trivy-cache", "HTTPS_PROXY=http://proxy:3128"}
	if !slices.Equal(got, want) {
		t.Fatalf("trivy env = %q, want %q", got, want)
	}
}
