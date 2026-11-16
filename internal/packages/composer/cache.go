package composer

import (
	"container/list"
	"sync"
	"time"
)

const (
	// memCacheBytes bounds the in-memory metadata cache (raw upstream p2
	// documents and rendered, gzipped p2 responses) of one Module.
	memCacheBytes = 64 << 20
	// negCacheTTL / negCacheMax bound the in-memory cache of package names
	// the upstream does not know (never persisted to blob storage).
	negCacheTTL = 5 * time.Minute
	negCacheMax = 4096
	// renderConcurrency bounds how many p2 responses are built at once.
	renderConcurrency = 4
)

// lru is a byte-bounded LRU cache. Values larger than half the budget are
// not cached at all.
type lru struct {
	mu    sync.Mutex
	max   int64
	size  int64
	ll    *list.List
	items map[string]*list.Element
}

type lruEntry struct {
	key  string
	val  any
	size int64
}

func newLRU(max int64) *lru {
	return &lru{max: max, ll: list.New(), items: map[string]*list.Element{}}
}

func (c *lru) get(key string) (any, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.items[key]; ok {
		c.ll.MoveToFront(el)
		return el.Value.(*lruEntry).val, true
	}
	return nil, false
}

func (c *lru) put(key string, val any, size int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.items[key]; ok {
		c.removeElement(el)
	}
	if size > c.max/2 {
		return
	}
	c.items[key] = c.ll.PushFront(&lruEntry{key: key, val: val, size: size})
	c.size += size
	for c.size > c.max {
		c.removeElement(c.ll.Back())
	}
}

func (c *lru) remove(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.items[key]; ok {
		c.removeElement(el)
	}
}

func (c *lru) removeElement(el *list.Element) {
	e := el.Value.(*lruEntry)
	c.ll.Remove(el)
	delete(c.items, e.key)
	c.size -= e.size
}

// bytes returns the accounted size and the number of entries.
func (c *lru) bytes() (int64, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.size, len(c.items)
}

func (c *lru) clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ll.Init()
	c.items = map[string]*list.Element{}
	c.size = 0
}

// negCache remembers upstream 404s for a short time (bounded).
type negCache struct {
	mu sync.Mutex
	m  map[string]time.Time // key -> expiry
}

func (n *negCache) has(key string, now time.Time) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	exp, ok := n.m[key]
	if ok && now.After(exp) {
		delete(n.m, key)
		return false
	}
	return ok
}

func (n *negCache) add(key string, now time.Time) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.m == nil {
		n.m = map[string]time.Time{}
	}
	if len(n.m) >= negCacheMax {
		for k, exp := range n.m {
			if now.After(exp) {
				delete(n.m, k)
			}
		}
		for k := range n.m { // still full: drop arbitrary entries
			if len(n.m) < negCacheMax {
				break
			}
			delete(n.m, k)
		}
	}
	n.m[key] = now.Add(negCacheTTL)
}

func (n *negCache) len() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.m)
}

// flightGroup coalesces concurrent calls with the same key (singleflight).
type flightGroup struct {
	mu sync.Mutex
	m  map[string]*flightCall
}

type flightCall struct {
	wg  sync.WaitGroup
	val any
	err error
}

func (g *flightGroup) do(key string, fn func() (any, error)) (any, error) {
	g.mu.Lock()
	if g.m == nil {
		g.m = map[string]*flightCall{}
	}
	if c, ok := g.m[key]; ok {
		g.mu.Unlock()
		c.wg.Wait()
		return c.val, c.err
	}
	c := &flightCall{}
	c.wg.Add(1)
	g.m[key] = c
	g.mu.Unlock()
	defer func() {
		c.wg.Done()
		g.mu.Lock()
		delete(g.m, key)
		g.mu.Unlock()
	}()
	c.val, c.err = fn()
	return c.val, c.err
}
