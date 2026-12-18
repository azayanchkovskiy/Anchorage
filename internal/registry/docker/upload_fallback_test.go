package docker

import (
	"anchorage/internal/config"
	"anchorage/internal/secrets"
	"anchorage/internal/storage"
	"anchorage/internal/store"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"strings"
	"sync/atomic"
	"testing"
)

func TestCopy815Fallback(t *testing.T) {
	for _, mode := range []string{"denied", "noversion", "corrupt"} {
		t.Run(mode, func(t *testing.T) {
			e := newEnv(t)
			data := strings.Repeat("a", 10<<20)
			dg := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(data)))
			u := &store.DockerUpload{UUID: "test", Size: int64(len(data)), Chunks: 2}

			var copies, puts, aborts atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == "HEAD" && strings.Contains(r.URL.Path, "docker/blobs/") {
					w.WriteHeader(404)
					return
				}
				if r.Method == "POST" && r.URL.Query().Has("uploads") {
					fmt.Fprint(w, "<InitiateMultipartUploadResult><UploadId>upload</UploadId></InitiateMultipartUploadResult>")
					return
				}
				if r.Method == "DELETE" && r.URL.Query().Has("uploadId") {
					aborts.Add(1)
					w.WriteHeader(204)
					return
				}
				if r.Method == "PUT" {
					if r.Header.Get("X-Amz-Copy-Source") != "" {
						if !strings.HasSuffix(r.Header.Get("X-Amz-Copy-Source"), "?versionId=one") || r.Header.Get("X-Amz-Copy-Source-If-Match") != `"etag"` {
							t.Error("wrong version")
						}
						copies.Add(1)
						w.WriteHeader(403)
						fmt.Fprint(w, "<Error><Code>AccessDenied</Code></Error>")
						return
					}
					if mode == "denied" && aborts.Load() != 1 {
						t.Error("abort before fallback")
					}
					puts.Add(1)
					h := sha256.New()
					var reader io.Reader = r.Body
					if r.Header.Get("X-Amz-Decoded-Content-Length") != "" {
						reader = httputil.NewChunkedReader(reader)
					}
					n, err := io.Copy(h, reader)
					if err != nil || n != u.Size || fmt.Sprintf("sha256:%x", h.Sum(nil)) != dg {
						t.Error("incorrect streamed body", err, n)
					}
					w.Header().Set("ETag", `"etag"`)
					return
				}
				if mode == "denied" && r.Method == "GET" && r.URL.Query().Get("versionId") != "one" {
					t.Error("unpinned fallback")
				}
				if mode != "noversion" {
					w.Header().Set("X-Amz-Version-Id", "one")
				}
				w.Header().Set("ETag", `"etag"`)
				w.Header().Set("Last-Modified", "Tue, 02 Jan 2024 12:00:00 GMT")
				b := data[:len(data)/2]

				if mode == "corrupt" {
					b = "b" + b[1:]
				}
				w.Header().Set("Content-Length", fmt.Sprint(len(b)))
				if r.Method == "GET" {
					io.WriteString(w, b)
				}
			}))
			defer server.Close()
			s, err := storage.NewS3(t.Context(), config.S3Config{Endpoint: server.Listener.Addr().String(), Bucket: "bucket", AccessKey: "key", SecretKey: "secret", Region: "us-east-1", PathStyle: true})
			if err != nil {
				t.Fatal(err)
			}
			e.d.Blobs = storage.NewSwitchable(s)
			e.d.Secrets, _ = secrets.New("test-only-key")
			if mode != "noversion" {
				receipt := storage.ChunkReceipt{Backend: fmt.Sprintf("%x", sha256.Sum256([]byte(server.URL+"\x00bucket\x00"))), Version: "one", ETag: "etag", Size: 5 << 20}
				u.CopyProof, err = New(e.d).sealReceipts(u, []storage.ChunkReceipt{receipt, receipt})
				if err != nil {
					t.Fatal(err)
				}
				if mode == "corrupt" {
					u.HashState = []byte("changed")
				}
			}
			err = New(e.d).commitBlob(t.Context(), u, dg)
			if mode == "corrupt" {
				if err == nil || copies.Load() != 0 || puts.Load() != 0 {
					t.Fatal("corrupt source published", err)
				}
				return
			}
			if err != nil || puts.Load() != 1 || (copies.Load() > 0) != (mode == "denied") {
				t.Fatal(err, puts.Load(), copies.Load())
			}
		})
	}
}
