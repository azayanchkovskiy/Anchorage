// Package ratelimit protects the server from request floods: token buckets
// per client IP and per principal with separate budgets for the REST API,
// the registry / package protocols and expensive endpoints, concurrency
// caps per client IP and globally, and idle deadlines for request bodies
// and responses (slow clients). See Limiter and Deadlines.
package ratelimit

import (
	"hash/maphash"
	"sync"
	"time"
)

// Rate is a token bucket budget: Per tokens per second, at most Burst.
// A zero Per disables the budget.
type Rate struct {
	Per   float64
	Burst int
}

// Enabled reports whether the budget limits anything.
func (r Rate) Enabled() bool { return r.Per > 0 && r.Burst > 0 }

// Scale multiplies rate and burst by f (f <= 0 or 1 keeps r).
func (r Rate) Scale(f float64) Rate {
	if f <= 0 || f == 1 {
		return r
	}
	return Rate{Per: r.Per * f, Burst: int(float64(r.Burst)*f + 0.5)}
}

type bucket struct {
	tokens float64
	last   time.Time
}

// maxKeys bounds each shard; full buckets are pruned first, then the shard
// is reset (a reset only forgives clients, it never blocks one).
const maxKeys = 20000

const shards = 32

type shard struct {
	mu sync.Mutex
	m  map[string]*bucket
}

// buckets is a sharded set of token buckets keyed by string.
type buckets struct {
	seed maphash.Seed
	s    [shards]shard
}

func newBuckets() *buckets {
	b := &buckets{seed: maphash.MakeSeed()}
	for i := range b.s {
		b.s[i].m = map[string]*bucket{}
	}
	return b
}

// take removes one token from key's bucket of rate r. It returns 0 when a
// token was available, otherwise how long until the next one.
func (b *buckets) take(key string, r Rate, now time.Time) time.Duration {
	sh := &b.s[maphash.String(b.seed, key)%shards]
	sh.mu.Lock()
	defer sh.mu.Unlock()
	bk := sh.m[key]
	if bk == nil {
		if len(sh.m) >= maxKeys {
			sh.prune(r, now)
		}
		bk = &bucket{tokens: float64(r.Burst), last: now}
		sh.m[key] = bk
	} else if el := now.Sub(bk.last); el > 0 {
		bk.tokens += el.Seconds() * r.Per
		if bk.tokens > float64(r.Burst) {
			bk.tokens = float64(r.Burst)
		}
		bk.last = now
	}
	if bk.tokens >= 1 {
		bk.tokens--
		return 0
	}
	need := (1 - bk.tokens) / r.Per
	return time.Duration(need * float64(time.Second))
}

// prune drops buckets that have refilled completely (callers hold mu).
func (sh *shard) prune(r Rate, now time.Time) {
	full := time.Duration(float64(r.Burst) / r.Per * float64(time.Second))
	for k, bk := range sh.m {
		if now.Sub(bk.last) >= full {
			delete(sh.m, k)
		}
	}
	if len(sh.m) >= maxKeys {
		sh.m = map[string]*bucket{}
	}
}

// counter counts in-flight requests per key.
type counter struct {
	mu sync.Mutex
	m  map[string]int
}

func newCounter() *counter { return &counter{m: map[string]int{}} }

// acquire increments key unless it already reached max (max <= 0: no limit).
func (c *counter) acquire(key string, max int) bool {
	if max <= 0 {
		return true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m[key] >= max {
		return false
	}
	c.m[key]++
	return true
}

func (c *counter) release(key string, max int) {
	if max <= 0 {
		return
	}
	c.mu.Lock()
	if n := c.m[key] - 1; n > 0 {
		c.m[key] = n
	} else {
		delete(c.m, key)
	}
	c.mu.Unlock()
}
