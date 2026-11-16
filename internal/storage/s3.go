package storage

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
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
	_, err = s.client.PutObject(ctx, s.bucket, obj, r, size, minio.PutObjectOptions{
		ContentType: "application/octet-stream",
		PartSize:    s3PartSize,
	})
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
