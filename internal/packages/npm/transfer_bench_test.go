package npm

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"testing"

	"anchorage/internal/store"
)

func BenchmarkPublishBody(b *testing.B) {
	payload := make([]byte, 1<<20)
	raw := publishBody("perf-package", "1.0.0", "", payload)
	for _, known := range []bool{false, true} {
		b.Run(map[bool]string{true: "known", false: "unknown"}[known], func(b *testing.B) {
			n := int64(-1)
			if known {
				n = int64(len(raw))
			}
			b.ReportAllocs()
			for b.Loop() {
				buf, err := readPublishBody(io.NopCloser(bytes.NewReader(raw)), n)
				if err != nil {
					b.Fatal(err)
				}
				var doc publishDoc
				if err = json.Unmarshal(buf, &doc); err != nil {
					b.Fatal(err)
				}
				data, err := base64.StdEncoding.DecodeString(doc.Attachments["perf-package-1.0.0.tgz"].Data)
				if err != nil || len(data) != len(payload) {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkTarballLookup(b *testing.B) {
	db, err := store.Open(":memory:")
	if err != nil {
		b.Fatal(err)
	}
	defer db.Close()
	p := &store.Project{Name: "proj"}
	ctx := context.Background()
	if err = db.CreateProject(ctx, p); err != nil {
		b.Fatal(err)
	}
	for i := range 100 {
		a := &store.Artifact{Format: store.FormatNpm, Name: "test", ProjectID: p.ID, Version: fmt.Sprintf("1.0.%d", i), Metadata: json.RawMessage(`{"manifest":{"name":"test","license":"ISC"},"readme":"` + string(bytes.Repeat([]byte{'a'}, 4096)) + `"}`)}
		if err = db.UpsertArtifact(ctx, a); err != nil {
			b.Fatal(err)
		}
	}
	for _, single := range []bool{false, true} {
		b.Run(map[bool]string{true: "one", false: "list"}[single], func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if single {
					a, err := db.FindArtifact(ctx, p.ID, store.FormatNpm, "test", "1.0.49")
					if err != nil || artifactMeta(a).Proxied {
						b.Fatal(err)
					}
				} else {
					arts, err := db.ListArtifacts(ctx, store.ArtifactFilter{ProjectID: p.ID, Format: store.FormatNpm, Name: "test"})
					if err != nil || len(arts) != 100 {
						b.Fatal(err)
					}
					if artifactMeta(arts[0]).Proxied {
						b.Fatal("bad hosted")
					}
					found := false
					for _, a := range arts {
						if a.Version == "1.0.49" && !artifactMeta(a).Proxied {
							found = true
							break
						}
					}
					if !found {
						b.Fatal("version missing")
					}
				}
			}
		})
	}
}
