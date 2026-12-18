package storage

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
)

func TestStreamS3(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path != "/bucket/prefix/file" {
			w.WriteHeader(404)
			io.WriteString(w, "<Error><Code>NoSuchKey</Code></Error>")
			return
		}
		w.Header().Set("Last-Modified", "Wed, 21 Oct 2015 07:28:00 GMT")
		w.Header().Set("Content-Length", "4")
		io.WriteString(w, "data")
	}))
	defer srv.Close()
	c, err := minio.New(srv.Listener.Addr().String(), &minio.Options{Region: "us-east-1", BucketLookup: minio.BucketLookupPath, Creds: credentials.NewStaticV4("access", "secret", "")})
	if err != nil {
		t.Fatal(err)
	}
	d := NewSwitchable(&S3{client: c, bucket: "bucket", prefix: "prefix/"})
	rc, info, err := DirectS3(d).OpenStream(t.Context(), "file")
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	data, err := io.ReadAll(rc)
	if err != nil || string(data) != "data" || info.Size != 4 || info.ModTime.IsZero() || calls.Load() != 1 {
		t.Fatalf("%s %+v %v calls=%d", data, info, err, calls.Load())
	}
	if _, _, err := DirectS3(d).OpenStream(t.Context(), "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if err := d.BeginMigration(t.Context(), &S3{}); err != nil {
		t.Fatal(err)
	}
	if DirectS3(d) != nil {
		t.Fatal("migration bypassed")
	}
	for _, key := range strings.Fields("Range If-Range If-None-Match If-Match If-Modified-Since If-Unmodified-Since") {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set(key, "value")
		if FullDownload(r) {
			t.Fatal(key)
		}
	}
	if FullDownload(httptest.NewRequest("HEAD", "/", nil)) || !FullDownload(httptest.NewRequest("GET", "/", nil)) {
		t.Fatal("method")
	}
}
