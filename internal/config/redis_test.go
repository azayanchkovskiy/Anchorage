package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRedisConfig(t *testing.T) {
	for _, k := range []string{"ANCHORAGE_REDIS_URL", "ANCHORAGE_REDIS_KEY_PREFIX", "ANCHORAGE_CACHE_TTL", "ANCHORAGE_CACHE_ENABLED"} {
		t.Setenv(k, "")
		os.Unsetenv(k)
	}
	c, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if c.RedisEnabled() || c.CacheEnabled() || c.Redis.KeyPrefix != "anchorage:" || c.CacheTTL() != 5*time.Minute {
		t.Fatalf("defaults: %+v %+v", c.Redis, c.Cache)
	}

	t.Setenv("ANCHORAGE_REDIS_URL", "redis://:p%40ss@redis:6379/0")
	if c, err = Load(""); err != nil || !c.RedisEnabled() || !c.CacheEnabled() {
		t.Fatalf("env url: %v %+v", err, c.Redis)
	}
	t.Setenv("ANCHORAGE_CACHE_ENABLED", "false")
	t.Setenv("ANCHORAGE_CACHE_TTL", "30s")
	t.Setenv("ANCHORAGE_REDIS_KEY_PREFIX", "reg1:")
	if c, err = Load(""); err != nil || !c.RedisEnabled() || c.CacheEnabled() || c.CacheTTL() != 30*time.Second || c.Redis.KeyPrefix != "reg1:" {
		t.Fatalf("env cache: %v %+v %+v", err, c.Redis, c.Cache)
	}

	for _, bad := range []string{"http://redis:6379", "redis://", "redis:6379", "::"} {
		t.Setenv("ANCHORAGE_REDIS_URL", bad)
		if _, err := Load(""); err == nil {
			t.Errorf("redis.url %q accepted", bad)
		}
	}
	t.Setenv("ANCHORAGE_REDIS_URL", "rediss://redis.example.com:6380/1")
	for _, bad := range []string{"0", "500ms", "soon"} {
		t.Setenv("ANCHORAGE_CACHE_TTL", bad)
		if _, err := Load(""); err == nil {
			t.Errorf("cache.ttl %q accepted", bad)
		}
	}

	// YAML: enabled defaults to true when redis.url is set.
	for _, k := range []string{"ANCHORAGE_REDIS_URL", "ANCHORAGE_REDIS_KEY_PREFIX", "ANCHORAGE_CACHE_TTL", "ANCHORAGE_CACHE_ENABLED"} {
		os.Unsetenv(k)
	}
	p := filepath.Join(t.TempDir(), "c.yaml")
	os.WriteFile(p, []byte("redis:\n  url: redis://r:6379/0\ncache:\n  ttl: 2m\n"), 0o600)
	if c, err = Load(p); err != nil || !c.CacheEnabled() || c.CacheTTL() != 2*time.Minute {
		t.Fatalf("yaml: %v %+v", err, c.Cache)
	}
	os.WriteFile(p, []byte("redis:\n  url: redis://r:6379/0\ncache:\n  enabled: false\n"), 0o600)
	if c, err = Load(p); err != nil || !c.RedisEnabled() || c.CacheEnabled() {
		t.Fatalf("yaml disabled: %v %+v", err, c.Cache)
	}
}
