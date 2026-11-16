package storage

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"os"
	"strconv"
	"testing"
	"time"

	"anchorage/internal/config"
)

// TestS3Conformance runs against a real S3-compatible endpoint, configured by
// ANCHORAGE_TEST_S3_ENDPOINT, _ACCESS_KEY, _SECRET_KEY, _BUCKET
// (optional: _REGION, _USE_SSL, _PATH_STYLE; path style defaults to true).
func TestS3Conformance(t *testing.T) {
	env := func(k string) string { return os.Getenv("ANCHORAGE_TEST_S3_" + k) }
	if env("ENDPOINT") == "" || env("ACCESS_KEY") == "" || env("SECRET_KEY") == "" || env("BUCKET") == "" {
		t.Skip("ANCHORAGE_TEST_S3_ENDPOINT/_ACCESS_KEY/_SECRET_KEY/_BUCKET not set")
	}
	boolEnv := func(k string, def bool) bool {
		if v, err := strconv.ParseBool(env(k)); err == nil {
			return v
		}
		return def
	}
	cfg := config.S3Config{
		Endpoint:     env("ENDPOINT"),
		Region:       env("REGION"),
		Bucket:       env("BUCKET"),
		AccessKey:    env("ACCESS_KEY"),
		SecretKey:    env("SECRET_KEY"),
		UseSSL:       boolEnv("USE_SSL", false),
		PathStyle:    boolEnv("PATH_STYLE", true),
		CreateBucket: true,
		// Isolate each run under a unique prefix.
		Prefix: fmt.Sprintf("anchorage-test/%d/", time.Now().UnixNano()),
	}
	if cfg.Region == "" {
		cfg.Region = "us-east-1"
	}
	ctx := context.Background()
	d, err := NewS3(ctx, cfg)
	if err != nil {
		t.Fatalf("NewS3: %v", err)
	}
	t.Cleanup(func() {
		keys, _ := d.List(ctx, "")
		for _, k := range keys {
			_ = d.Delete(ctx, k)
		}
	})
	testDriver(t, d)

	t.Run("MultipartUnknownSize", func(t *testing.T) {
		data := make([]byte, 2*s3PartSize+777)
		if _, err := rand.Read(data); err != nil {
			t.Fatal(err)
		}
		if err := d.Put(ctx, "big/blob", io.MultiReader(bytes.NewReader(data)), -1); err != nil {
			t.Fatalf("Put: %v", err)
		}
		mustRead(t, d, "big/blob", data)
	})

	t.Run("EmptyPrefix", func(t *testing.T) {
		c := cfg
		c.Prefix = ""
		raw, err := NewS3(ctx, c)
		if err != nil {
			t.Fatal(err)
		}
		// The prefixed driver's keys are visible under the full object name.
		keys, err := raw.List(ctx, cfg.Prefix+"packages/pypi/p1/")
		if err != nil || len(keys) != 2 {
			t.Fatalf("List via empty prefix: %v %v", keys, err)
		}
		mustRead(t, raw, keys[0], []byte(keys[0][len(cfg.Prefix):]))
	})

	t.Run("MissingBucketFailsFast", func(t *testing.T) {
		c := cfg
		c.Bucket = fmt.Sprintf("anchorage-missing-%d", time.Now().UnixNano())
		c.CreateBucket = false
		if _, err := NewS3(ctx, c); err == nil {
			t.Fatal("expected error for missing bucket")
		}
	})
}
