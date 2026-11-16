package cache

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
)

func newTest(t *testing.T) (*Cache, *miniredis.Miniredis) {
	t.Helper()
	mr := miniredis.RunT(t)
	c, err := New(context.Background(), Options{URL: "redis://" + mr.Addr() + "/0", Prefix: "t:", RetryAfter: 20 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c, mr
}

type rec struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

func counting(n *int, v rec) func() (rec, error) {
	return func() (rec, error) { *n++; return v, nil }
}

func TestBadURL(t *testing.T) {
	if _, err := New(context.Background(), Options{URL: "http://x"}); err == nil {
		t.Fatal("want error for a non-redis URL")
	}
}

func TestNilCacheCallsLoader(t *testing.T) {
	var c *Cache
	n := 0
	for range 3 {
		v, err := Load(context.Background(), c, "ns", "k", 0, counting(&n, rec{1, "a"}))
		if err != nil || v.Name != "a" {
			t.Fatal(v, err)
		}
	}
	if n != 3 {
		t.Fatalf("loader calls = %d, want 3", n)
	}
	c.Invalidate(context.Background(), "ns")
	c.Flush(context.Background())
	c.Delete(context.Background(), "ns", "k")
	if c.Close() != nil || c.Stats() != (Stats{}) {
		t.Fatal("nil cache must be inert")
	}
}

func TestHitMiss(t *testing.T) {
	c, _ := newTest(t)
	ctx := context.Background()
	n := 0
	for range 3 {
		v, err := Load(ctx, c, "projects", "id:1", 0, counting(&n, rec{1, "p"}))
		if err != nil || v != (rec{1, "p"}) {
			t.Fatal(v, err)
		}
	}
	if n != 1 {
		t.Fatalf("loader calls = %d, want 1 (then hits)", n)
	}
	if st := c.Stats(); st.Hits != 2 || st.Misses != 1 {
		t.Fatalf("stats %+v", st)
	}
}

func TestErrorsNotCached(t *testing.T) {
	c, _ := newTest(t)
	ctx := context.Background()
	n := 0
	boom := errors.New("boom")
	for range 2 {
		_, err := Load(ctx, c, "ns", "k", 0, func() (rec, error) { n++; return rec{}, boom })
		if !errors.Is(err, boom) {
			t.Fatal(err)
		}
	}
	if n != 2 {
		t.Fatalf("errors must not be cached (calls %d)", n)
	}
}

func TestTTL(t *testing.T) {
	c, mr := newTest(t)
	ctx := context.Background()
	n := 0
	Load(ctx, c, "ns", "k", time.Minute, counting(&n, rec{1, "a"}))
	mr.FastForward(2 * time.Minute)
	Load(ctx, c, "ns", "k", time.Minute, counting(&n, rec{1, "a"}))
	if n != 2 {
		t.Fatalf("expired entry was served (calls %d)", n)
	}
	// Negative TTL from LoadTTL: not cached.
	m := 0
	for range 2 {
		LoadTTL(ctx, c, "ns", "neg", func() (rec, time.Duration, error) { m++; return rec{}, -1, nil })
	}
	if m != 2 {
		t.Fatalf("negative ttl cached (calls %d)", m)
	}
}

func TestInvalidateNamespace(t *testing.T) {
	c, _ := newTest(t)
	ctx := context.Background()
	a, b := 0, 0
	Load(ctx, c, "users", "id:1", 0, counting(&a, rec{1, "u"}))
	Load(ctx, c, "groups", "list", 0, counting(&b, rec{2, "g"}))
	c.Invalidate(ctx, "users")
	Load(ctx, c, "users", "id:1", 0, counting(&a, rec{1, "u2"}))
	Load(ctx, c, "groups", "list", 0, counting(&b, rec{2, "g"}))
	if a != 2 || b != 1 {
		t.Fatalf("users loads %d (want 2), groups loads %d (want 1)", a, b)
	}
	v, _ := Load(ctx, c, "users", "id:1", 0, counting(&a, rec{}))
	if v.Name != "u2" || a != 2 {
		t.Fatalf("after reload: %+v, calls %d", v, a)
	}
}

// A reader that missed before a write and stores what it read afterwards
// must not make the old value visible: it is stored under the old version.
func TestStaleSetAfterInvalidateIsInvisible(t *testing.T) {
	c, _ := newTest(t)
	ctx := context.Background()
	_, snap, hit := c.Get(ctx, "projects", "id:1")
	if hit {
		t.Fatal("unexpected hit")
	}
	c.Invalidate(ctx, "projects") // the write commits meanwhile
	SetJSON(ctx, c, snap, "id:1", rec{1, "old"}, 0)
	if _, _, hit := GetJSON[rec](ctx, c, "projects", "id:1"); hit {
		t.Fatal("value loaded before the write is visible after it")
	}
}

func TestFlush(t *testing.T) {
	c, _ := newTest(t)
	ctx := context.Background()
	n := 0
	Load(ctx, c, "a", "k", 0, counting(&n, rec{}))
	Load(ctx, c, "b", "k", 0, counting(&n, rec{}))
	c.Flush(ctx)
	Load(ctx, c, "a", "k", 0, counting(&n, rec{}))
	Load(ctx, c, "b", "k", 0, counting(&n, rec{}))
	if n != 4 {
		t.Fatalf("flush kept entries (calls %d)", n)
	}
}

func TestDeleteAndPrefix(t *testing.T) {
	c, _ := newTest(t)
	ctx := context.Background()
	n := 0
	for _, k := range []string{"role:1:1", "role:1:2", "role:2:1", "list:1"} {
		Load(ctx, c, "members", k, 0, counting(&n, rec{}))
	}
	c.Delete(ctx, "members", "list:1")
	c.DeletePrefix(ctx, "members", "role:1:")
	n = 0
	for _, k := range []string{"role:1:1", "role:1:2", "role:2:1", "list:1"} {
		Load(ctx, c, "members", k, 0, counting(&n, rec{}))
	}
	if n != 3 {
		t.Fatalf("reloaded %d keys, want 3 (role:2:1 kept)", n)
	}
}

// An evicted version key is re-seeded with a larger value, so entries of
// the old version never come back.
func TestEvictedVersionKey(t *testing.T) {
	c, mr := newTest(t)
	ctx := context.Background()
	n := 0
	Load(ctx, c, "ns", "k", 0, counting(&n, rec{}))
	old, _ := mr.Get("t:ns:ns")
	mr.Del("t:ns:ns")
	time.Sleep(time.Millisecond)
	Load(ctx, c, "ns", "k", 0, counting(&n, rec{}))
	if n != 2 {
		t.Fatalf("entry of an evicted version served (calls %d)", n)
	}
	cur, _ := mr.Get("t:ns:ns")
	if cur <= old && len(cur) <= len(old) {
		t.Fatalf("version %s not above %s", cur, old)
	}
}

func TestRedisDownFallsBackAndRecovers(t *testing.T) {
	c, mr := newTest(t)
	ctx := context.Background()
	n := 0
	Load(ctx, c, "users", "id:1", 0, counting(&n, rec{1, "old"}))
	addr := mr.Addr()
	mr.Close()
	// Down: every lookup reads the loader, without errors.
	for range 3 {
		v, err := Load(ctx, c, "users", "id:1", 0, counting(&n, rec{1, "new"}))
		if err != nil || v.Name != "new" {
			t.Fatal(v, err)
		}
	}
	if n != 4 {
		t.Fatalf("loader calls while down = %d, want 4", n)
	}
	// A write while Redis is down: its invalidation is lost.
	c.Invalidate(ctx, "users")
	if err := mr.StartAddr(addr); err != nil {
		t.Fatal(err)
	}
	time.Sleep(30 * time.Millisecond) // > RetryAfter
	// Redis is back with the pre-write entry: it must not be served.
	v, err := Load(ctx, c, "users", "id:1", 0, counting(&n, rec{1, "new"}))
	if err != nil || v.Name != "new" {
		t.Fatalf("stale entry after recovery: %+v %v", v, err)
	}
	if c.Stats().Errors == 0 {
		t.Fatal("errors not counted")
	}
	// And caching works again.
	m := 0
	Load(ctx, c, "users", "id:1", 0, counting(&m, rec{}))
	if m != 0 {
		t.Fatal("cache not used after recovery")
	}
}

func TestUnreachableAtStartup(t *testing.T) {
	c, err := New(context.Background(), Options{URL: "redis://127.0.0.1:1/0", RetryAfter: time.Hour, OpTimeout: 50 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	n := 0
	start := time.Now()
	for range 5 {
		if _, err := Load(context.Background(), c, "ns", "k", 0, counting(&n, rec{})); err != nil {
			t.Fatal(err)
		}
	}
	if n != 5 {
		t.Fatalf("calls %d", n)
	}
	if time.Since(start) > time.Second {
		t.Fatal("an unavailable cache must not slow requests down")
	}
}

func TestKeysUsePrefix(t *testing.T) {
	c, mr := newTest(t)
	Load(context.Background(), c, "ns", "k", 0, func() (rec, error) { return rec{}, nil })
	for _, k := range mr.Keys() {
		if !strings.HasPrefix(k, "t:") {
			t.Fatalf("key %q without prefix", k)
		}
	}
}
