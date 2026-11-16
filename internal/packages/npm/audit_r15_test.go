package npm

import (
	"bytes"
	"compress/gzip"
	"strings"
	"testing"

	"anchorage/internal/packages/pkgutil/pkgtest"
)

// R15: a gzip audit body may not expand beyond the plain body limit.
func TestR15AuditGzipBombRejected(t *testing.T) {
	e := newEnv(t)
	e.Deps.Config.Scanner.Enabled = true
	e.Deps.Scans = &fakeLookup{}
	var buf bytes.Buffer
	gz, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	gz.Write([]byte(`{"a":["`))
	chunk := []byte(strings.Repeat("1", 1<<20))
	for i := 0; i < maxAuditBody>>20+1; i++ {
		gz.Write(chunk)
	}
	gz.Write([]byte(`"]}`))
	gz.Close()
	r := e.Do("POST", "/repository/npm/proj/-/npm/v1/security/advisories/bulk", pkgtest.Guest, &buf,
		"Content-Encoding", "gzip", "Content-Type", "application/json")
	e.Expect(r, 413, "gzip bomb")
}
