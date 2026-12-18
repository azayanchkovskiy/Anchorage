package storage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"golang.org/x/sync/errgroup"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"

	"syscall"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"

	"anchorage/internal/config"
)

// s3PartSize is the multipart chunk size used for streaming uploads of unknown size.
const s3PartSize = 16 << 20

// S3 stores blobs in an S3-compatible bucket (AWS S3, MinIO, Yandex Object Storage, ...).
type S3 struct {
	client *minio.Client
	bucket string
	prefix string // "" or "some/prefix/" (always with trailing slash)
}

// S3Options restrict how NewS3With connects (backends added at runtime by
// an administrator).
type S3Options struct {
	// NoAmbientCredentials refuses to fall back to AWS_* environment
	// variables, the shared credentials file or the instance IAM role when
	// no static keys are configured.
	NoAmbientCredentials bool
	// DialControl, if set, is called before every TCP connection to the
	// endpoint (see net.Dialer.Control); an error aborts the connection.
	DialControl func(network, address string, c syscall.RawConn) error
}

// ErrAmbientCredentials: static keys are required (S3Options.NoAmbientCredentials).
var ErrAmbientCredentials = errors.New("s3: access key and secret key are required (ambient AWS credentials are disabled)")

// NewS3 connects to the bucket described by c. If c.CreateBucket is set the bucket
// is created when missing; otherwise a missing bucket is an error.
func NewS3(ctx context.Context, c config.S3Config) (Driver, error) {
	return NewS3With(ctx, c, S3Options{})
}

// NewS3With is NewS3 with connection restrictions.
func NewS3With(ctx context.Context, c config.S3Config, o S3Options) (Driver, error) {
	if c.Endpoint == "" || c.Bucket == "" {
		return nil, fmt.Errorf("s3: endpoint and bucket are required")
	}
	opts := &minio.Options{
		Secure: c.UseSSL,
		Region: c.Region,
	}
	if o.DialControl != nil {
		tr, err := minio.DefaultTransport(c.UseSSL)
		if err != nil {
			return nil, fmt.Errorf("s3: %w", err)
		}
		tr.DialContext = (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second, Control: o.DialControl}).DialContext
		opts.Transport = tr
	}
	if c.AccessKey != "" || c.SecretKey != "" {
		opts.Creds = credentials.NewStaticV4(c.AccessKey, c.SecretKey, "")
	} else if o.NoAmbientCredentials {
		return nil, ErrAmbientCredentials
	} else {
		// No static keys: fall back to env / shared file / IAM role.
		opts.Creds = credentials.NewChainCredentials([]credentials.Provider{
			&credentials.EnvAWS{},
			&credentials.FileAWSCredentials{},
			&credentials.IAM{Client: &http.Client{Transport: http.DefaultTransport}},
		})
	}
	if c.PathStyle {
		opts.BucketLookup = minio.BucketLookupPath
	}
	client, err := minio.New(c.Endpoint, opts)
	if err != nil {
		return nil, fmt.Errorf("s3: %w", err)
	}

	exists, err := client.BucketExists(ctx, c.Bucket)
	if err != nil {
		return nil, fmt.Errorf("s3: check bucket %q: %w", c.Bucket, err)
	}
	if !exists {
		if !c.CreateBucket {
			return nil, fmt.Errorf("s3: bucket %q does not exist (set create_bucket to create it)", c.Bucket)
		}
		if err := client.MakeBucket(ctx, c.Bucket, minio.MakeBucketOptions{Region: c.Region}); err != nil {
			// Another instance may have created it concurrently.
			if ok, e := client.BucketExists(ctx, c.Bucket); e != nil || !ok {
				return nil, fmt.Errorf("s3: create bucket %q: %w", c.Bucket, err)
			}
		}
	}

	prefix := strings.Trim(c.Prefix, "/")
	if prefix != "" {
		prefix += "/"
	}
	return &S3{client: client, bucket: c.Bucket, prefix: prefix}, nil
}

func (s *S3) Name() string { return "s3" }

// object maps a storage key to the bucket object name.
func (s *S3) object(key string) (string, error) {
	k := strings.TrimLeft(key, "/")
	if k == "" || strings.Contains(key, "..") {
		return "", fmt.Errorf("storage: invalid key %q", key)
	}
	return s.prefix + k, nil
}

func isNoSuchKey(err error) bool {
	resp := minio.ToErrorResponse(err)
	return resp.Code == "NoSuchKey" || resp.StatusCode == http.StatusNotFound
}

func (s *S3) Put(ctx context.Context, key string, r io.Reader, size int64) error {
	obj, err := s.object(key)
	if err != nil {
		return err
	}
	if size > s3PartSize && size <= int64(s3PartSize)*10000 && s.client.EndpointURL().Scheme == "http" {
		return s.putSignedParts(ctx, obj, r, size)
	}
	opts := minio.PutObjectOptions{ContentType: "application/octet-stream", PartSize: s3PartSize}
	if size > s3PartSize && size <= 64<<20 && s.client.EndpointURL().Scheme == "https" {
		opts.DisableMultipart = true
		input := &uploadSource{reader: io.LimitedReader{R: r, N: size}}
		_, err = s.client.PutObject(ctx, s.bucket, obj, input, size, opts)
		return input.finish(err)
	}
	_, err = s.client.PutObject(ctx, s.bucket, obj, r, size, opts)
	return err
}

type uploadSource struct {
	mu     sync.Mutex
	reader io.LimitedReader
}

func (s *uploadSource) Read(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.reader.R == nil {
		return 0, io.ErrClosedPipe
	}
	return s.reader.Read(p)
}

func (s *uploadSource) finish(err error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reader.R = nil
	if err == nil && s.reader.N != 0 {
		return io.ErrUnexpectedEOF
	}
	return err
}

func (s *S3) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	name, err := s.object(key)
	if err != nil {
		return nil, err
	}
	obj, err := s.client.GetObject(ctx, s.bucket, name, minio.GetObjectOptions{})
	if err != nil {
		return nil, err
	}
	// GetObject is lazy; Stat performs the request and surfaces NoSuchKey.
	if _, err := obj.Stat(); err != nil {
		obj.Close()
		if isNoSuchKey(err) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return obj, nil
}

func (s *S3) Stat(ctx context.Context, key string) (Info, error) {
	name, err := s.object(key)
	if err != nil {
		return Info{}, err
	}
	st, err := s.client.StatObject(ctx, s.bucket, name, minio.StatObjectOptions{})
	if err != nil {
		if isNoSuchKey(err) {
			return Info{}, ErrNotFound
		}
		return Info{}, err
	}
	return Info{Key: key, Size: st.Size, ModTime: st.LastModified}, nil
}

func (s *S3) Delete(ctx context.Context, key string) error {
	name, err := s.object(key)
	if err != nil {
		return err
	}
	err = s.client.RemoveObject(ctx, s.bucket, name, minio.RemoveObjectOptions{})
	if err != nil && isNoSuchKey(err) {
		return nil
	}
	return err
}

func (s *S3) List(ctx context.Context, prefix string) ([]string, error) {
	var keys []string
	for o := range s.client.ListObjects(ctx, s.bucket, minio.ListObjectsOptions{
		Prefix:    s.prefix + strings.TrimLeft(prefix, "/"),
		Recursive: true,
	}) {
		if o.Err != nil {
			return nil, o.Err
		}
		keys = append(keys, strings.TrimPrefix(o.Key, s.prefix))
	}
	return keys, nil
}

func FullDownload(r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	for _, name := range [...]string{"Range", "If-Range", "If-None-Match", "If-Match", "If-Modified-Since", "If-Unmodified-Since"} {
		if r.Header.Get(name) != "" {
			return false
		}
	}
	return true
}

func DirectS3(d Driver) *S3 {
	if sw, ok := d.(*Switchable); ok {
		if primary, target := sw.Current(); target == nil {
			d = primary
		}
	}
	s, _ := d.(*S3)
	return s
}

func (s *S3) OpenStream(ctx context.Context, key string) (io.ReadCloser, Info, error) {
	name, err := s.object(key)
	if err != nil {
		return nil, Info{}, err
	}
	core := minio.Core{Client: s.client}
	rc, st, _, err := core.GetObject(ctx, s.bucket, name, minio.GetObjectOptions{})
	if err != nil {
		if isNoSuchKey(err) {
			err = ErrNotFound
		}
		return nil, Info{}, err
	}
	return rc, Info{Key: key, Size: st.Size, ModTime: st.LastModified}, nil
}

func (s *S3) putSignedParts(ctx context.Context, obj string, r io.Reader, size int64) (err error) {
	core := minio.Core{Client: s.client}
	opts := minio.PutObjectOptions{ContentType: "application/octet-stream"}
	id, err := core.NewMultipartUpload(ctx, s.bucket, obj, opts)
	if err != nil {
		return err
	}
	if id == "" {
		return errors.New("s3: missing multipart upload ID")
	}
	defer func() {
		if err != nil {
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
			defer cancel()
			if abortErr := core.AbortMultipartUpload(cleanup, s.bucket, obj, id); abortErr != nil {
				err = errors.Join(err, fmt.Errorf("abort multipart upload: %w", abortErr))
			}
		}
	}()
	buf := make([]byte, s3PartSize)
	parts := make([]minio.CompletePart, 0, (size+s3PartSize-1)/s3PartSize)
	for size > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		part := buf[:min(size, s3PartSize)]
		if _, err := io.ReadFull(r, part); err != nil {
			if err == io.EOF {
				return io.ErrUnexpectedEOF
			}
			return err
		}
		sum := sha256.Sum256(part)
		number := len(parts) + 1
		uploaded, err := core.PutObjectPart(ctx, s.bucket, obj, id, number, bytes.NewReader(part), int64(len(part)), minio.PutObjectPartOptions{Sha256Hex: hex.EncodeToString(sum[:]), DisableContentSha256: true})
		if err != nil {
			return err
		}
		if uploaded.ETag == "" {
			return errors.New("s3: missing part ETag")
		}
		parts = append(parts, minio.CompletePart{PartNumber: number, ETag: uploaded.ETag})
		size -= int64(len(part))
	}
	_, err = core.CompleteMultipartUpload(ctx, s.bucket, obj, id, parts, opts)
	return err
}

var copySlots = make(chan struct{}, 24)

func copyWidth(size int64) int {
	if size <= 100<<20 {
		return 1
	}
	return 4
}
func takeCopy(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case copySlots <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func releaseCopy() { <-copySlots }

type ChunkReceipt struct {
	Backend string
	Version string
	ETag    string
	Size    int64
}

func (s *S3) receiptSource() string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(s.client.EndpointURL().String()+"\x00"+s.bucket+"\x00"+s.prefix)))
}
func PutWithReceipt(ctx context.Context, d Driver, key string, body io.Reader, size int64) (ChunkReceipt, error) {
	var empty ChunkReceipt
	if size <= 0 || size > 64<<20 {
		return empty, d.Put(ctx, key, body, size)
	}
	if sw, ok := d.(*Switchable); ok {
		st := sw.enterWrite()
		if st.target != nil {
			st.writes.Done()
			return empty, d.Put(ctx, key, body, size)
		}
		defer st.writes.Done()
		d = st.primary
	}
	s, ok := d.(*S3)
	if !ok || s.client.EndpointURL().Scheme != "https" {
		return empty, d.Put(ctx, key, body, size)
	}
	obj, err := s.object(key)
	if err != nil {
		return empty, err
	}
	input := &uploadSource{reader: io.LimitedReader{R: body, N: size}}
	info, err := s.client.PutObject(ctx, s.bucket, obj, input, size, minio.PutObjectOptions{ContentType: "application/octet-stream", PartSize: s3PartSize, DisableMultipart: true})
	if err = input.finish(err); err != nil {
		return empty, err
	}
	if info.Size != size || info.VersionID == "" || strings.EqualFold(info.VersionID, "null") || url.QueryEscape(info.VersionID) != info.VersionID || info.ETag == "" || len(info.VersionID) > 1024 || len(info.ETag) > 256 {
		return empty, nil
	}
	return ChunkReceipt{s.receiptSource(), info.VersionID, info.ETag, size}, nil
}
func OpenVersion(ctx context.Context, d Driver, key string, r ChunkReceipt) (io.ReadCloser, error) {
	s := DirectS3(d)
	if s == nil || s.receiptSource() != r.Backend {
		return d.Get(ctx, key)
	}
	obj, err := s.object(key)
	if err != nil {
		return nil, err
	}
	opts := minio.GetObjectOptions{VersionID: r.Version}
	if err = opts.SetMatchETag(r.ETag); err != nil {
		return nil, err
	}
	rc, info, _, err := (minio.Core{Client: s.client}).GetObject(ctx, s.bucket, obj, opts)
	if err != nil {
		return nil, err
	}
	if info.VersionID != r.Version || info.ETag != r.ETag || info.Size != r.Size {
		rc.Close()
		return nil, errors.New("changed upload source")
	}
	return rc, nil
}

func CopyVersionedParts(ctx context.Context, d Driver, keys []string, dst string, size int64, receipts []ChunkReceipt) (copied bool, err error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if len(keys) < 2 || len(keys) > 10000 || size <= 0 || size > 5<<40 {
		return false, nil
	}
	sw, _ := d.(*Switchable)
	var before *swState
	if sw != nil {
		before = sw.cur.Load()
		if before.target != nil {
			return false, nil
		}
		d = before.primary
	}
	s, ok := d.(*S3)
	if !ok {
		return false, nil
	}
	dest, err := s.object(dst)
	if err != nil {
		return false, err
	}
	core := minio.Core{Client: s.client}
	src := make([]minio.CopySrcOptions, len(keys))
	if len(receipts) != len(keys) {
		return false, nil
	}
	var total int64
	backend := s.receiptSource()
	for i, key := range keys {
		source, e := s.object(key)
		if e != nil {
			return false, e
		}
		r := receipts[i]
		if r.Backend != backend || r.Version == "" || strings.EqualFold(r.Version, "null") || url.QueryEscape(r.Version) != r.Version || r.ETag == "" || r.Size <= 0 || r.Size > 5<<30 || i < len(keys)-1 && r.Size < 5<<20 {
			return false, nil
		}
		total += r.Size
		src[i] = minio.CopySrcOptions{Bucket: s.bucket, Object: source, VersionID: r.Version, MatchETag: `"` + r.ETag + `"`}
	}
	if total != size {
		return false, errors.New("source size mismatch")
	}
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	opts := minio.PutObjectOptions{ContentType: "application/octet-stream"}
	upload, e := core.NewMultipartUpload(ctx, s.bucket, dest, opts)
	if e != nil || upload == "" {
		return false, ctx.Err()
	}
	defer func() {
		if copied {
			return
		}
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
		defer cancel()
		if abortErr := core.AbortMultipartUpload(cleanup, s.bucket, dest, upload); abortErr != nil && minio.ToErrorResponse(abortErr).Code != "NoSuchUpload" {
			err = errors.Join(err, fmt.Errorf("abort multipart copy: %w", abortErr))
		}
	}()
	parts := make([]minio.CompletePart, len(src))
	group, gctx := errgroup.WithContext(ctx)
	group.SetLimit(copyWidth(size))
	for i, v := range src {
		if gctx.Err() != nil {
			break
		}
		group.Go(func() error {
			if gctx.Err() != nil {
				return gctx.Err()
			}
			headers := make(http.Header)
			v.Marshal(headers)
			meta := map[string]string{"X-Amz-Copy-Source": headers.Get("X-Amz-Copy-Source"), "X-Amz-Copy-Source-If-Match": headers.Get("X-Amz-Copy-Source-If-Match")}
			partCtx, cancelPart := context.WithTimeout(gctx, 2*time.Minute)
			defer cancelPart()
			if e := takeCopy(partCtx); e != nil {
				return e
			}
			defer releaseCopy()
			part, e := core.CopyObjectPart(partCtx, s.bucket, v.Object, s.bucket, dest, upload, i+1, 0, -1, meta)
			if e != nil {
				return e
			}
			if part.ETag == "" {
				return errors.New("empty copy part ETag")
			}
			parts[i] = part
			return nil
		})
	}
	if e = group.Wait(); e != nil || ctx.Err() != nil {
		return false, ctx.Err()
	}
	if sw != nil {
		sw.gate.RLock()
		defer sw.gate.RUnlock()
		if sw.cur.Load() != before {
			return false, nil
		}
	}
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	done, e := core.CompleteMultipartUpload(ctx, s.bucket, dest, upload, parts, opts)
	if e != nil || done.ETag == "" {
		return false, ctx.Err()
	}

	return true, nil
}
