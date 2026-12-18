package storage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
)

func TestSignedParts(t *testing.T) {
	var parts, aborted, completed atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/bucket/no-id" && r.Method == "POST":
			io.WriteString(w, "<InitiateMultipartUploadResult/>")

		case r.Method == "POST" && r.URL.Query().Has("uploads"):
			io.WriteString(w, "<InitiateMultipartUploadResult><UploadId>id</UploadId></InitiateMultipartUploadResult>")
		case r.Method == "PUT":
			parts.Add(1)
			hash := sha256.New()
			n, err := io.Copy(hash, r.Body)
			if err != nil || n != r.ContentLength || r.Header.Get("X-Amz-Content-Sha256") != fmt.Sprintf("%x", hash.Sum(nil)) || r.Header.Get("Authorization") == "" {
				t.Error("expected signed, unframed part with payload digest")
			}
			if r.URL.Path == "/bucket/no-etag" {
				return
			}
			w.Header().Set("ETag", `"etag"`)
		case r.Method == "DELETE":
			aborted.Add(1)
			w.WriteHeader(204)
		case r.Method == "POST":
			completed.Add(1)
			io.WriteString(w, "<CompleteMultipartUploadResult><Bucket>bucket</Bucket><Key>file</Key><ETag>etag</ETag></CompleteMultipartUploadResult>")
		default:
			t.Error(r.Method)
			w.WriteHeader(400)
		}
	}))
	defer server.Close()
	client, err := minio.New(server.Listener.Addr().String(), &minio.Options{Region: "us-east-1", BucketLookup: minio.BucketLookupPath, Creds: credentials.NewStaticV4("access", "secret", "")})
	if err != nil {
		t.Fatal(err)
	}
	s := &S3{client: client, bucket: "bucket"}
	data := make([]byte, s3PartSize+1)
	if err = s.Put(t.Context(), "file", bytes.NewBuffer(data), int64(len(data))); err != nil {
		t.Fatal(err)
	}
	if err = s.Put(t.Context(), "short", bytes.NewBuffer(data[:10]), int64(len(data))); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("short input: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	if err = s.Put(ctx, "cancel", cancelInput{cancel}, int64(len(data))); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel: %v", err)
	}
	for _, key := range []string{"no-id", "no-etag"} {
		if err = s.Put(t.Context(), key, bytes.NewBuffer(data), int64(len(data))); err == nil {
			t.Fatalf("accepted %s", key)
		}
	}
	if parts.Load() != 3 || completed.Load() != 1 || aborted.Load() != 3 {
		t.Fatal(parts.Load(), completed.Load(), aborted.Load())
	}
}

type cancelInput struct{ cancel context.CancelFunc }

func (r cancelInput) Read([]byte) (int, error) { r.cancel(); return 0, context.Canceled }

func TestHTTPSStreamingPut(t *testing.T) {
	var puts, multipart atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Query().Has("uploads") {
			multipart.Add(1)
			w.WriteHeader(http.StatusBadRequest)
			io.WriteString(w, "<Error><Code>InvalidRequest</Code></Error>")
			return
		}
		if r.Method != http.MethodPut || r.TLS == nil || r.Header.Get("Authorization") == "" {
			t.Error("expected authenticated TLS PUT")
		}
		n, err := io.Copy(io.Discard, r.Body)
		if r.URL.Path == "/bucket/short" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if err != nil || n != r.ContentLength || n != s3PartSize+1 {
			t.Errorf("size %d: %v", n, err)
		}
		puts.Add(1)
		w.Header().Set("ETag", `"etag"`)
	}))
	defer server.Close()
	c, err := minio.New(server.Listener.Addr().String(), &minio.Options{Secure: true, Transport: server.Client().Transport, Region: "us-east-1", BucketLookup: minio.BucketLookupPath, Creds: credentials.NewStaticV4("access", "secret", "")})
	if err != nil {
		t.Fatal(err)
	}
	s := &S3{client: c, bucket: "bucket"}
	data := make([]byte, s3PartSize+1)
	if err = s.Put(t.Context(), "file", io.MultiReader(bytes.NewReader(data)), int64(len(data))); err != nil {
		t.Fatal(err)
	}
	if err = s.Put(t.Context(), "short", io.MultiReader(bytes.NewReader(data[:1])), int64(len(data))); err == nil {
		t.Fatal("short body accepted")
	}
	for _, size := range []int64{-1, 64<<20 + 1} {
		if err = s.Put(t.Context(), "multipart", bytes.NewBuffer(nil), size); err == nil {
			t.Fatal("multipart initiation expected")
		}
	}
	if puts.Load() != 1 || multipart.Load() != 2 {
		t.Fatal(puts.Load(), multipart.Load())
	}
}

type rejectTransport struct{ body io.ReadCloser }

func (t *rejectTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	t.body = req.Body
	return &http.Response{StatusCode: 403, Status: "403 Forbidden", Request: req, Header: make(http.Header), Body: io.NopCloser(bytes.NewBufferString("<Error><Code>AccessDenied</Code></Error>"))}, nil
}

func TestHTTPSRejectionStopsSource(t *testing.T) {
	tr := new(rejectTransport)
	client, err := minio.New("storage.test", &minio.Options{Secure: true, Transport: tr, Region: "us-east-1", BucketLookup: minio.BucketLookupPath, Creds: credentials.NewStaticV4("access", "secret", "")})
	if err != nil {
		t.Fatal(err)
	}
	s := &S3{client: client, bucket: "bucket"}
	source := bytes.NewBufferString("not read by server")
	if err := s.Put(t.Context(), "file", source, s3PartSize+1); minio.ToErrorResponse(err).Code != "AccessDenied" {
		t.Fatal(err)
	}
	if tr.body == nil {
		t.Fatal("request not made")
	}
	defer tr.body.Close()
	if n, _ := tr.body.Read(make([]byte, 1)); n != 0 {
		t.Fatal("transport retained access to source after Put returned")
	}
}

func TestUploadSourceWaitsForActiveRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, w := io.Pipe()
		defer r.Close()
		input := &uploadSource{reader: io.LimitedReader{R: r, N: 8}}
		read := make(chan error, 1)
		go func() { _, err := input.Read(make([]byte, 8)); read <- err }()
		synctest.Wait()
		if input.mu.TryLock() {
			input.mu.Unlock()
			t.Fatal("read did not hold source lock")
		}
		go w.CloseWithError(context.Canceled)
		if !errors.Is(input.finish(context.Canceled), context.Canceled) || !errors.Is(<-read, context.Canceled) {
			t.Fatal("cancellation lost")
		}
		if _, err := input.Read(make([]byte, 1)); !errors.Is(err, io.ErrClosedPipe) {
			t.Fatal(err)
		}
	})
}
