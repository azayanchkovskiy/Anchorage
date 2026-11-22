// Package ipban blocks client IP addresses that flood the server with
// requests. It sits in front of authentication: a banned IP is refused with
// 429 before any credential check or rate bucket, which cheaply sheds a
// flood. A ban trips when a client exceeds any configured rule (more than
// Max requests within Window); whitelisted networks and trusted proxies are
// never counted or banned.
package ipban

import (
	"context"
	"log/slog"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// Rule trips a ban when a client makes more than Max requests within Window.
type Rule struct {
	Window time.Duration
	Max    int
}

// Options configures a Banner.
type Options struct {
	// Duration is how long a banned IP stays blocked.
	Duration time.Duration
	// Rules are the trip conditions (any one exceeded bans the IP).
	Rules []Rule
	// Whitelist lists networks that are never counted or banned.
	Whitelist []netip.Prefix
	// ClientIP returns the client address of a request (trusted proxies
	// applied). Required.
	ClientIP func(*http.Request) string
	// Log receives a line when an IP is banned (optional).
	Log *slog.Logger
	// now overrides the clock (tests); nil = time.Now.
	now func() time.Time
}

// Banner refuses requests from IPs that have tripped a rule.
type Banner struct {
	duration  time.Duration
	rules     []Rule
	whitelist []netip.Prefix
	clientIP  func(*http.Request) string
	log       *slog.Logger
	now       func() time.Time

	step     time.Duration // counter bucket width
	slots    int           // buckets covering the widest rule window
	ruleback []int         // per rule: number of buckets its window spans

	mu      sync.Mutex
	entries map[string]*entry

	banned atomic.Uint64
}

type entry struct {
	counts   []uint32
	steps    []int64
	banUntil time.Time
	seen     time.Time
}

// New builds a Banner from o. The janitor that evicts idle entries and
// expired bans runs until ctx is cancelled. New returns nil when there are
// no usable rules or ClientIP is unset (the caller then skips the middleware).
func New(ctx context.Context, o Options) *Banner {
	if o.ClientIP == nil {
		return nil
	}
	var rules []Rule
	var maxWin time.Duration
	for _, r := range o.Rules {
		if r.Window <= 0 || r.Max <= 0 {
			continue
		}
		rules = append(rules, r)
		if r.Window > maxWin {
			maxWin = r.Window
		}
	}
	if len(rules) == 0 || maxWin <= 0 {
		return nil
	}
	now := o.now
	if now == nil {
		now = time.Now
	}
	dur := o.Duration
	if dur <= 0 {
		dur = 15 * time.Minute
	}
	// Bucket the widest window into about 60 steps (10s minimum), so summing
	// a window is cheap and the over-approximation is at most one step.
	step := maxWin / 60
	if step < 10*time.Second {
		step = 10 * time.Second
	}
	slots := int(maxWin/step) + 2
	b := &Banner{
		duration: dur, rules: rules, whitelist: o.Whitelist,
		clientIP: o.ClientIP, log: o.Log, now: now,
		step: step, slots: slots, entries: map[string]*entry{},
	}
	b.ruleback = make([]int, len(rules))
	for i, r := range rules {
		back := int((r.Window + step - 1) / step)
		if back < 1 {
			back = 1
		}
		b.ruleback[i] = back
	}
	go b.janitor(ctx, maxWin)
	return b
}

// Middleware refuses requests from banned IPs and records request counts.
func (b *Banner) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			next.ServeHTTP(w, r)
			return
		}
		ip := b.clientIP(r)
		if ip == "" || b.whitelisted(ip) {
			next.ServeHTTP(w, r)
			return
		}
		if retry, banned := b.check(ip); banned {
			b.refuse(w, r, ip, retry)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// check records a request from ip and returns the remaining ban when the IP
// is (or has just become) banned.
func (b *Banner) check(ip string) (time.Duration, bool) {
	now := b.now()
	b.mu.Lock()
	defer b.mu.Unlock()
	e := b.entries[ip]
	if e == nil {
		e = &entry{counts: make([]uint32, b.slots), steps: make([]int64, b.slots)}
		for i := range e.steps {
			e.steps[i] = -1
		}
		b.entries[ip] = e
	}
	e.seen = now
	if now.Before(e.banUntil) {
		return e.banUntil.Sub(now), true
	}
	// Count this request in the current bucket.
	cur := now.UnixNano() / int64(b.step)
	idx := int(cur % int64(b.slots))
	if e.steps[idx] != cur {
		e.steps[idx] = cur
		e.counts[idx] = 0
	}
	e.counts[idx]++
	// Evaluate every rule over its window.
	for i, r := range b.rules {
		from := cur - int64(b.ruleback[i]) + 1
		var total int
		for j := 0; j < b.slots; j++ {
			if e.steps[j] >= from && e.steps[j] <= cur {
				total += int(e.counts[j])
			}
		}
		if total > r.Max {
			e.banUntil = now.Add(b.duration)
			b.banned.Add(1)
			if b.log != nil {
				b.log.Warn("ip banned: request flood",
					"ip", ip, "window", r.Window.String(), "max", r.Max,
					"count", total, "ban", b.duration.String())
			}
			return b.duration, true
		}
	}
	return 0, false
}

// refuse answers 429 with Retry-After and closes the connection.
func (b *Banner) refuse(w http.ResponseWriter, _ *http.Request, _ string, retry time.Duration) {
	secs := int((retry + time.Second - 1) / time.Second)
	if secs < 1 {
		secs = 1
	}
	h := w.Header()
	h.Set("Retry-After", strconv.Itoa(secs))
	h.Set("Content-Type", "application/json")
	h.Set("Connection", "close")
	w.WriteHeader(http.StatusTooManyRequests)
	msg := "ip address temporarily banned for flooding (anchorage limits.ban), retry after " + strconv.Itoa(secs) + "s"
	_, _ = w.Write([]byte(`{"errors":[{"code":"TOOMANYREQUESTS","message":"` + msg + `"}],"error":"` + msg + `"}`))
}

// Banned reports whether ip is currently banned (test / metric helper).
func (b *Banner) Banned(ip string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	e := b.entries[ip]
	return e != nil && b.now().Before(e.banUntil)
}

// Bans returns the number of bans imposed since start.
func (b *Banner) Bans() uint64 { return b.banned.Load() }

func (b *Banner) whitelisted(ip string) bool {
	if len(b.whitelist) == 0 {
		return false
	}
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	a = a.Unmap().WithZone("")
	for _, p := range b.whitelist {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// janitor drops idle entries (not seen within the widest window and not
// banned) and expired bans. It runs until ctx is cancelled.
func (b *Banner) janitor(ctx context.Context, maxWin time.Duration) {
	interval := maxWin
	if interval < time.Minute {
		interval = time.Minute
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			now := b.now()
			b.mu.Lock()
			for ip, e := range b.entries {
				if now.Before(e.banUntil) {
					continue
				}
				if now.Sub(e.seen) > maxWin {
					delete(b.entries, ip)
				}
			}
			b.mu.Unlock()
		}
	}
}
