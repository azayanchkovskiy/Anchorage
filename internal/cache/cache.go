// Package cache is the optional Redis cache of Anchorage: web sessions and
// read-mostly records (users, projects, groups, members, robots, settings)
// kept in Redis in front of the metadata database (cache-aside).
//
// A nil *Cache is valid and caches nothing: every Get misses and every
// write is a no-op, so callers need no "is Redis configured" checks.
//
// # Keys and invalidation
//
// Entries live in versioned namespaces:
//
//	<prefix>epoch                              global epoch (Flush)
//	<prefix>ns:<namespace>                     namespace version
//	<prefix>c1:<epoch>:<namespace>:<version>:<key>   entry (with TTL)
//
// A lookup reads the epoch, the namespace version and the entry in one
// round trip (a Lua script) and returns them as a Snap. A value loaded from
// the database after a miss is stored under that Snap, i.e. under the
// versions read BEFORE the database read. A write bumps the namespace
// version after its transaction committed (Invalidate), so every later
// lookup on any instance uses new keys; a value a concurrent reader loaded
// before the write lands under the old version and is never read again.
// This closes the classic cache-aside race (read old row → write+delete →
// store old row) without locks. Old entries simply expire (TTL).
//
// Version keys have no TTL. If Redis evicts one anyway, the next lookup
// seeds it with the current time in microseconds, which is larger than any
// version handed out before, so evicted versions never come back.
//
// # Failures
//
// Redis is never required for a request to succeed. Any Redis error makes
// the cache unavailable for RetryAfter (lookups miss, the caller reads the
// database) and logs a warning at most once a minute. An invalidation that
// could not be delivered marks the cache dirty: this instance stops using
// it until it has bumped the global epoch (dropping every entry), so no
// instance reads entries written before the lost invalidation once Redis is
// reachable again; until then the TTL bounds how long another instance that
// still reaches Redis may see the old value.
package cache

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/redis/go-redis/v9/maintnotifications"
)

// DefaultPrefix is the default key prefix (redis.key_prefix).
const DefaultPrefix = "anchorage:"

// DefaultTTL is the default lifetime of cached records (cache.ttl).
const DefaultTTL = 5 * time.Minute

// keyLayout versions the entry key format and the encoding of cached
// values; change it when a cached type changes incompatibly.
const keyLayout = "c1"

// Options configure New.
type Options struct {
	// URL is redis://[:password@]host:6379/0 or rediss://… (TLS).
	URL string
	// Prefix starts every key (DefaultPrefix when empty).
	Prefix string
	// TTL is the default entry lifetime (DefaultTTL when 0).
	TTL time.Duration
	// RetryAfter is how long Redis is left alone after an error (5s when 0).
	RetryAfter time.Duration
	// OpTimeout bounds one Redis operation (500ms when 0).
	OpTimeout time.Duration
	Log       *slog.Logger
}

// Cache is a Redis cache client. Its methods are safe for concurrent use
// and on a nil receiver.
type Cache struct {
	rdb        *redis.Client
	prefix     string
	ttl        time.Duration
	retryAfter time.Duration
	opTimeout  time.Duration
	log        *slog.Logger
	addr       string

	mu        sync.Mutex
	downUntil time.Time
	lastWarn  time.Time
	// dirty counts lost invalidations; clean is the count the last
	// successful flush covered (dirty > clean: flush before use).
	dirty, clean uint64

	hits, misses, errs atomic.Int64
}

// New connects to Redis. Only a malformed URL is an error: an unreachable
// server is logged and the cache starts unavailable (see Failures).
func New(ctx context.Context, o Options) (*Cache, error) {
	// go-redis logs every failed dial on its own; failures are reported
	// here, rate-limited (see fail).
	quietOnce.Do(func() { redis.SetLogger(quietLogger{}) })
	opt, err := redis.ParseURL(o.URL)
	if err != nil {
		return nil, fmt.Errorf("redis.url: %w", err)
	}
	opt.Protocol = 2
	opt.DisableIdentity = true
	opt.MaintNotificationsConfig = &maintnotifications.Config{Mode: maintnotifications.ModeDisabled}
	opt.DialTimeout = 2 * time.Second
	opt.MaxRetries = 1
	opt.PoolTimeout = time.Second
	c := &Cache{prefix: o.Prefix, ttl: o.TTL, retryAfter: o.RetryAfter, opTimeout: o.OpTimeout, log: o.Log, addr: opt.Addr}
	if c.prefix == "" {
		c.prefix = DefaultPrefix
	}
	if c.ttl <= 0 {
		c.ttl = DefaultTTL
	}
	if c.retryAfter <= 0 {
		c.retryAfter = 5 * time.Second
	}
	if c.opTimeout <= 0 {
		c.opTimeout = 500 * time.Millisecond
	}
	opt.ReadTimeout, opt.WriteTimeout = c.opTimeout, c.opTimeout
	if c.log == nil {
		c.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	c.rdb = redis.NewClient(opt)
	pctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if err := c.rdb.Ping(pctx).Err(); err != nil {
		c.log.Warn("redis unreachable at startup; sessions and records are read from the database until it answers",
			"addr", c.addr, "err", err)
		c.mu.Lock()
		c.downUntil = time.Now().Add(c.retryAfter)
		c.lastWarn = time.Now()
		c.mu.Unlock()
	} else {
		c.log.Info("redis connected", "addr", c.addr, "prefix", c.prefix, "ttl", c.ttl.String())
	}
	return c, nil
}

var quietOnce sync.Once

type quietLogger struct{}

func (quietLogger) Printf(context.Context, string, ...any) {}

// Close closes the connection pool.
func (c *Cache) Close() error {
	if c == nil {
		return nil
	}
	return c.rdb.Close()
}

// TTL is the default entry lifetime.
func (c *Cache) TTL() time.Duration {
	if c == nil {
		return 0
	}
	return c.ttl
}

// Prefix is the key prefix.
func (c *Cache) Prefix() string {
	if c == nil {
		return ""
	}
	return c.prefix
}

// Client returns the Redis client (tests, diagnostics).
func (c *Cache) Client() *redis.Client {
	if c == nil {
		return nil
	}
	return c.rdb
}

// Stats are lookup counters since start.
type Stats struct{ Hits, Misses, Errors int64 }

func (c *Cache) Stats() Stats {
	if c == nil {
		return Stats{}
	}
	return Stats{c.hits.Load(), c.misses.Load(), c.errs.Load()}
}

// Snap is the epoch and namespace version a lookup saw. Values loaded after
// a miss are stored under it (Set). The zero Snap stores nothing.
type Snap struct {
	ns, epoch, ver string
}

func (s Snap) ok() bool { return s.ns != "" && s.epoch != "" && s.ver != "" }

func (c *Cache) epochKey() string       { return c.prefix + "epoch" }
func (c *Cache) nsKey(ns string) string { return c.prefix + "ns:" + ns }
func (c *Cache) entryBase(s Snap) string {
	return c.prefix + keyLayout + ":" + s.epoch + ":" + s.ns + ":" + s.ver + ":"
}

func seed() string { return strconv.FormatInt(time.Now().UnixMicro(), 10) }

// getScript returns {epoch, version, value-or-nil}; missing version keys
// are seeded (see package comment). An empty key only takes the snapshot.
var getScript = redis.NewScript(`
local e = redis.call('GET', KEYS[1])
if not e then redis.call('SET', KEYS[1], ARGV[4], 'NX'); e = redis.call('GET', KEYS[1]) end
local v = redis.call('GET', KEYS[2])
if not v then redis.call('SET', KEYS[2], ARGV[4], 'NX'); v = redis.call('GET', KEYS[2]) end
if ARGV[3] == '' then return {e, v, false} end
return {e, v, redis.call('GET', ARGV[1] .. e .. ':' .. ARGV[2] .. ':' .. v .. ':' .. ARGV[3])}
`)

// bumpScript increments every version key in KEYS (seeding missing ones).
var bumpScript = redis.NewScript(`
for _, k in ipairs(KEYS) do
  if redis.call('EXISTS', k) == 1 then redis.call('INCR', k) else redis.call('SET', k, ARGV[1]) end
end
return #KEYS
`)

// begin reports whether Redis may be used now. A dirty cache first drops
// every entry (epoch bump); until that succeeds it stays unused.
func (c *Cache) begin(ctx context.Context) bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	if time.Now().Before(c.downUntil) {
		c.mu.Unlock()
		return false
	}
	seen := c.dirty
	dirty := seen > c.clean
	c.mu.Unlock()
	if !dirty {
		return true
	}
	octx, cancel := context.WithTimeout(context.WithoutCancel(ctx), c.opTimeout)
	defer cancel()
	if err := bumpScript.Run(octx, c.rdb, []string{c.epochKey()}, seed()).Err(); err != nil {
		c.fail(ctx, err)
		return false
	}
	c.mu.Lock()
	// Invalidations lost while the flush ran are not covered by it: the
	// next operation flushes again.
	c.clean = max(c.clean, seen)
	ok := c.dirty == c.clean
	c.mu.Unlock()
	c.log.Info("redis reachable again; cache flushed after a lost invalidation", "addr", c.addr)
	return ok
}

// fail records a Redis error: the cache is unused for retryAfter and a
// warning is logged at most once a minute. A caller's cancelled context is
// not Redis' fault.
func (c *Cache) fail(ctx context.Context, err error) {
	if err == nil || errors.Is(err, redis.Nil) {
		return
	}
	if ctx.Err() != nil && (errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)) {
		return
	}
	c.errs.Add(1)
	now := time.Now()
	c.mu.Lock()
	c.downUntil = now.Add(c.retryAfter)
	warn := now.Sub(c.lastWarn) >= time.Minute
	if warn {
		c.lastWarn = now
	}
	c.mu.Unlock()
	if warn {
		c.log.Warn("redis unavailable; reading from the database", "addr", c.addr, "err", err, "retry_in", c.retryAfter.String())
	}
}

func (c *Cache) opCtx(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, c.opTimeout)
}

// Get looks key up in namespace ns. It returns the value (if hit) and the
// snapshot to store a freshly loaded value under.
func (c *Cache) Get(ctx context.Context, ns, key string) ([]byte, Snap, bool) {
	if !c.begin(ctx) {
		return nil, Snap{}, false
	}
	octx, cancel := c.opCtx(ctx)
	defer cancel()
	res, err := getScript.Run(octx, c.rdb, []string{c.epochKey(), c.nsKey(ns)}, c.prefix+keyLayout+":", ns, key, seed()).Slice()
	if err != nil || len(res) != 3 {
		c.fail(ctx, err)
		return nil, Snap{}, false
	}
	e, _ := res[0].(string)
	v, _ := res[1].(string)
	snap := Snap{ns: ns, epoch: e, ver: v}
	if key == "" {
		return nil, snap, false
	}
	val, ok := res[2].(string)
	if !ok {
		c.misses.Add(1)
		return nil, snap, false
	}
	c.hits.Add(1)
	return []byte(val), snap, true
}

// Snapshot returns the current snapshot of ns (to write a value through
// after a database write: take it before the write).
func (c *Cache) Snapshot(ctx context.Context, ns string) Snap {
	_, s, _ := c.Get(ctx, ns, "")
	return s
}

// Set stores val under key in the snapshot's namespace version for ttl
// (the default TTL when ttl <= 0).
func (c *Cache) Set(ctx context.Context, snap Snap, key string, val []byte, ttl time.Duration) {
	if !snap.ok() || key == "" || !c.begin(ctx) {
		return
	}
	if ttl <= 0 {
		ttl = c.ttl
	}
	octx, cancel := c.opCtx(ctx)
	defer cancel()
	if err := c.rdb.Set(octx, c.entryBase(snap)+key, val, ttl).Err(); err != nil {
		c.fail(ctx, err)
	}
}

// Delete removes key from the current version of ns. Writes normally use
// Invalidate, which is free of the read/delete race (see package comment).
func (c *Cache) Delete(ctx context.Context, ns, key string) {
	s := c.Snapshot(ctx, ns)
	if !s.ok() {
		return
	}
	octx, cancel := c.opCtx(context.WithoutCancel(ctx))
	defer cancel()
	if err := c.rdb.Del(octx, c.entryBase(s)+key).Err(); err != nil {
		c.fail(ctx, err)
		c.markDirty()
	}
}

// DeletePrefix removes every key of the current version of ns starting
// with prefix (SCAN; use for rare bulk removals).
func (c *Cache) DeletePrefix(ctx context.Context, ns, prefix string) {
	s := c.Snapshot(ctx, ns)
	if !s.ok() {
		return
	}
	pattern := globEscape(c.entryBase(s)+prefix) + "*"
	octx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*c.opTimeout)
	defer cancel()
	it := c.rdb.Scan(octx, 0, pattern, 500).Iterator()
	var batch []string
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		err := c.rdb.Del(octx, batch...).Err()
		batch = batch[:0]
		return err
	}
	for it.Next(octx) {
		if batch = append(batch, it.Val()); len(batch) >= 500 {
			if err := flush(); err != nil {
				c.fail(ctx, err)
				c.markDirty()
				return
			}
		}
	}
	if err := it.Err(); err != nil {
		c.fail(ctx, err)
		c.markDirty()
		return
	}
	if err := flush(); err != nil {
		c.fail(ctx, err)
		c.markDirty()
	}
}

// Invalidate bumps the versions of the namespaces: every entry stored in
// them before is unreachable for all instances. Call it after the write
// committed (never inside a database transaction). It ignores ctx
// cancellation: a committed write must be announced.
func (c *Cache) Invalidate(ctx context.Context, ns ...string) {
	if c == nil || len(ns) == 0 {
		return
	}
	keys := make([]string, len(ns))
	for i, n := range ns {
		keys[i] = c.nsKey(n)
	}
	c.bump(ctx, keys)
}

// Flush drops every entry of every namespace (global epoch bump).
func (c *Cache) Flush(ctx context.Context) {
	if c == nil {
		return
	}
	c.bump(ctx, []string{c.epochKey()})
}

func (c *Cache) bump(ctx context.Context, keys []string) {
	if !c.begin(ctx) {
		c.markDirty()
		return
	}
	octx, cancel := context.WithTimeout(context.WithoutCancel(ctx), c.opTimeout)
	defer cancel()
	if err := bumpScript.Run(octx, c.rdb, keys, seed()).Err(); err != nil {
		c.fail(context.WithoutCancel(ctx), err)
		c.markDirty()
	}
}

func (c *Cache) markDirty() {
	c.mu.Lock()
	c.dirty++
	c.mu.Unlock()
}

// globEscape escapes the Redis glob metacharacters of s.
func globEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `*`, `\*`, `?`, `\?`, `[`, `\[`, `]`, `\]`).Replace(s)
}

// ---------- typed helpers ----------

// GetJSON looks key up and decodes it into a T. A value that does not
// decode counts as a miss.
func GetJSON[T any](ctx context.Context, c *Cache, ns, key string) (T, Snap, bool) {
	var v T
	b, snap, ok := c.Get(ctx, ns, key)
	if !ok {
		return v, snap, false
	}
	if err := json.Unmarshal(b, &v); err != nil {
		var zero T
		return zero, snap, false
	}
	return v, snap, true
}

// SetJSON stores v encoded as JSON (see Set).
func SetJSON(ctx context.Context, c *Cache, snap Snap, key string, v any, ttl time.Duration) {
	if c == nil || !snap.ok() {
		return
	}
	b, err := json.Marshal(v)
	if err != nil {
		return
	}
	c.Set(ctx, snap, key, b, ttl)
}

// Load is cache-aside: the cached value of key, or fn's result, which is
// then cached for ttl (the default TTL when 0). Errors are not cached.
// With a nil cache it just calls fn.
func Load[T any](ctx context.Context, c *Cache, ns, key string, ttl time.Duration, fn func() (T, error)) (T, error) {
	return LoadTTL(ctx, c, ns, key, func() (T, time.Duration, error) {
		v, err := fn()
		return v, ttl, err
	})
}

// LoadTTL is Load with the lifetime chosen by fn from the loaded value;
// a negative lifetime does not cache it.
func LoadTTL[T any](ctx context.Context, c *Cache, ns, key string, fn func() (T, time.Duration, error)) (T, error) {
	if c == nil {
		v, _, err := fn()
		return v, err
	}
	v, snap, ok := GetJSON[T](ctx, c, ns, key)
	if ok {
		return v, nil
	}
	v, ttl, err := fn()
	if err == nil && ttl >= 0 {
		SetJSON(ctx, c, snap, key, v, ttl)
	}
	return v, err
}
