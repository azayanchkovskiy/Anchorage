package ratelimit

import (
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Class is the budget a request is charged to.
type Class int

const (
	// ClassNone: not limited per principal (health check, static UI files,
	// the index page); only the per-IP flood budget applies.
	ClassNone Class = iota
	// ClassAPI: the REST API (/api/...) and documentation.
	ClassAPI
	// ClassRegistry: OCI registry (/v2) and package protocols (/repository).
	ClassRegistry
	// ClassExpensive: endpoints that cost much more than a lookup (search,
	// statistics, scans, imports, reports, connection tests, sign-in).
	ClassExpensive
)

var classNames = [...]string{"none", "api", "registry", "expensive"}

func (c Class) String() string { return classNames[c] }

// Config holds the limits (zero values disable the respective limit).
type Config struct {
	// IP is charged for every request of a client IP before
	// authentication (flood guard).
	IP Rate
	// API, Registry and Expensive are charged after authentication per
	// principal: the user or robot name, or the client IP of anonymous
	// callers. Robots get RobotFactor and users UserFactor times the budget.
	API, Registry, Expensive Rate
	RobotFactor, UserFactor  float64
	// MaxConcurrentPerIP bounds the requests in flight per client IP and
	// MaxConcurrent those of the whole server.
	MaxConcurrentPerIP, MaxConcurrent int
	// MaxUploadsPerIP bounds the concurrent requests with a body (uploads)
	// to the registry and package endpoints per client IP.
	MaxUploadsPerIP int
	// Disabled turns all limits off (requests pass through).
	Disabled bool
}

// Limiter applies Config. Use Outer around authentication (it only needs
// the client IP) and Inner inside it (it charges the principal). The
// config can be replaced at any time (SetConfig, web UI settings).
type Limiter struct {
	cfg atomic.Pointer[Config]
	// ClientIP returns the client address of r (trusted proxies applied).
	ClientIP func(*http.Request) string
	// ProjectRate, if set, returns the registry budget of the project r
	// addresses when that project has its own (project limits): the
	// principal is then charged to a separate bucket of that rate, without
	// the robot / user factors.
	ProjectRate func(r *http.Request) (project string, rate Rate, ok bool)
	// Principal returns the kind ("user", "robot" or "" when anonymous)
	// and name of the authenticated caller of r.
	Principal func(*http.Request) (kind, name string)
	Log       *slog.Logger
	now       func() time.Time

	ip, api, reg, exp *buckets
	conn, uploads     *counter
	inflight          atomic.Int64

	throttled [5]atomic.Uint64 // per reason (see reason*)
	logMu     sync.Mutex
	lastLog   time.Time
	unlogged  uint64
}

// throttle reasons
const (
	reasonIP = iota
	reasonClass
	reasonConcurrentIP
	reasonConcurrent
	reasonUploads
)

var reasonNames = [...]string{"ip_rate", "rate", "ip_concurrency", "concurrency", "ip_uploads"}

// reasonMessages are the 429 messages (shown by docker / npm / pip), so a
// refusal can be told apart from the registry's own upload session caps.
var reasonMessages = [...]string{
	"too many requests from this IP address",
	"too many requests by this user or robot",
	"too many concurrent requests from this IP address",
	"server is busy: too many concurrent requests",
	"too many concurrent uploads from this IP address",
}

// New returns a limiter for cfg.
func New(cfg Config) *Limiter {
	l := &Limiter{now: time.Now,
		ip: newBuckets(), api: newBuckets(), reg: newBuckets(), exp: newBuckets(),
		conn: newCounter(), uploads: newCounter()}
	l.SetConfig(cfg)
	return l
}

// SetConfig replaces the limits; requests in flight keep the ones they
// started with.
func (l *Limiter) SetConfig(cfg Config) { l.cfg.Store(&cfg) }

// Config returns the limits in force.
func (l *Limiter) Config() Config { return *l.cfg.Load() }

// Throttled returns the number of requests refused per reason since start.
func (l *Limiter) Throttled() map[string]uint64 {
	out := map[string]uint64{}
	for i := range l.throttled {
		if v := l.throttled[i].Load(); v > 0 {
			out[reasonNames[i]] = v
		}
	}
	return out
}

// Classify returns the budget of r.
func Classify(r *http.Request) Class {
	p := r.URL.Path
	switch {
	case p == "/healthz", p == "/", strings.HasPrefix(p, "/ui/static/"):
		return ClassNone
	case expensive(r.Method, p):
		return ClassExpensive
	case p == "/v2" || strings.HasPrefix(p, "/v2/") || strings.HasPrefix(p, "/repository/"):
		return ClassRegistry
	case strings.HasPrefix(p, "/api/") || strings.HasPrefix(p, "/ui/docs"):
		return ClassAPI
	}
	return ClassNone
}

// expensive lists the endpoints charged to ClassExpensive.
func expensive(method, p string) bool {
	if strings.HasPrefix(p, "/repository/npm/") {
		// npm search and audit, legacy npm login (a password check)
		return strings.Contains(p, "/-/v1/search") || strings.Contains(p, "/-/npm/v1/security/") ||
			(method == http.MethodPut && strings.Contains(p, "/-/user/"))
	}
	if !strings.HasPrefix(p, "/api/v1/") {
		return false
	}
	rest := p[len("/api/v1/"):]
	switch method {
	case http.MethodGet:
		return rest == "search" || rest == "stats/overview" || strings.HasPrefix(rest, "reports/")
	case http.MethodPost:
		switch {
		case rest == "auth/login", rest == "auth/sso/exchange", rest == "system/gc",
			rest == "admin/lifecycle/run", rest == "admin/robots/rename", rest == "admin/storage/test",
			rest == "me/password":
			return true
		case strings.HasSuffix(rest, "/scan"), strings.HasSuffix(rest, "/imports"),
			strings.HasSuffix(rest, "/imports/inspect"), strings.HasSuffix(rest, "/check"),
			strings.HasSuffix(rest, "/test"), strings.HasSuffix(rest, "/lifecycle/preview"):
			return true
		}
	}
	return false
}

// uploadRequest reports whether r carries a body to the registry or a
// package endpoint.
func uploadRequest(r *http.Request) bool {
	switch r.Method {
	case http.MethodPut, http.MethodPatch, http.MethodPost:
	default:
		return false
	}
	p := r.URL.Path
	return (strings.HasPrefix(p, "/v2/") || strings.HasPrefix(p, "/repository/")) && (r.ContentLength != 0 || len(r.TransferEncoding) > 0)
}

// Outer is the pre-authentication stage: global and per-IP concurrency,
// concurrent uploads per IP and the per-IP flood budget.
func (l *Limiter) Outer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cfg := l.cfg.Load()
		if r.URL.Path == "/healthz" || cfg.Disabled {
			next.ServeHTTP(w, r)
			return
		}
		ip := l.ClientIP(r)
		if max := cfg.MaxConcurrent; max > 0 {
			if n := l.inflight.Add(1); n > int64(max) {
				l.inflight.Add(-1)
				l.refuse(w, r, reasonConcurrent, ip, time.Second)
				return
			}
			defer l.inflight.Add(-1)
		}
		// Counters are released only when they were taken: the caps may
		// change while the request runs.
		if max := cfg.MaxConcurrentPerIP; max > 0 {
			if !l.conn.acquire(ip, max) {
				l.refuse(w, r, reasonConcurrentIP, ip, time.Second)
				return
			}
			defer l.conn.release(ip, max)
		}
		if max := cfg.MaxUploadsPerIP; max > 0 && uploadRequest(r) {
			if !l.uploads.acquire(ip, max) {
				l.refuse(w, r, reasonUploads, ip, time.Second)
				return
			}
			defer l.uploads.release(ip, max)
		}
		if cfg.IP.Enabled() {
			if d := l.ip.take(ip, cfg.IP, l.now()); d > 0 {
				l.refuse(w, r, reasonIP, ip, d)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// Inner is the post-authentication stage: the class budget of the
// principal (or of the client IP for anonymous callers).
func (l *Limiter) Inner(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cfg := l.cfg.Load()
		if cfg.Disabled {
			next.ServeHTTP(w, r)
			return
		}
		cls := Classify(r)
		var rate Rate
		var bs *buckets
		switch cls {
		case ClassAPI:
			rate, bs = cfg.API, l.api
		case ClassRegistry:
			rate, bs = cfg.Registry, l.reg
		case ClassExpensive:
			rate, bs = cfg.Expensive, l.exp
		}
		// A project with its own registry budget: separate buckets per
		// principal in that project, no factors.
		project, prate, own := "", Rate{}, false
		if cls == ClassRegistry && l.ProjectRate != nil {
			project, prate, own = l.ProjectRate(r)
		}
		if own {
			rate = prate
		}
		if bs == nil || !rate.Enabled() {
			next.ServeHTTP(w, r)
			return
		}
		key := ""
		if l.Principal != nil {
			kind, name := l.Principal(r)
			switch kind {
			case "robot":
				key = "r:" + strings.ToLower(name)
				if !own {
					rate = rate.Scale(cfg.RobotFactor)
				}
			case "user":
				key = "u:" + strings.ToLower(name)
				if !own {
					rate = rate.Scale(cfg.UserFactor)
				}
			}
		}
		if key == "" {
			key = "ip:" + l.ClientIP(r)
		}
		if own {
			key = "p:" + project + "|" + key
		}
		if d := bs.take(key, rate, l.now()); d > 0 {
			l.refuse(w, r, reasonClass, key, d)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// refuse answers 429 with Retry-After and logs throttling at most every
// ten seconds (with the number of refusals since the previous line).
func (l *Limiter) refuse(w http.ResponseWriter, r *http.Request, reason int, key string, retry time.Duration) {
	l.throttled[reason].Add(1)
	secs := int((retry + time.Second - 1) / time.Second)
	if secs < 1 {
		secs = 1
	}
	h := w.Header()
	h.Set("Retry-After", strconv.Itoa(secs))
	h.Set("Content-Type", "application/json")
	// Close the connection of a client that floods it.
	if reason == reasonIP || reason == reasonConcurrentIP {
		h.Set("Connection", "close")
	}
	w.WriteHeader(http.StatusTooManyRequests)
	msg := reasonMessages[reason] + " (anchorage limits." + reasonNames[reason] + "), retry after " + strconv.Itoa(secs) + "s"
	_, _ = w.Write([]byte(`{"errors":[{"code":"TOOMANYREQUESTS","message":"` + msg + `"}],"error":"` + msg + `"}`))
	if l.Log == nil {
		return
	}
	l.logMu.Lock()
	now := l.now()
	l.unlogged++
	if now.Sub(l.lastLog) < 10*time.Second {
		l.logMu.Unlock()
		return
	}
	n := l.unlogged
	l.unlogged, l.lastLog = 0, now
	l.logMu.Unlock()
	l.Log.Warn("requests throttled", "reason", reasonNames[reason], "key", key, "class", Classify(r).String(),
		"method", r.Method, "path", r.URL.Path, "refused_since_last_log", n)
}

// ProjectOf returns the project a registry or package path addresses
// (/v2/<project>/..., /repository/<format>/<project>/...), lower-cased, or
// "" (/v2/, /v2/_catalog, other paths).
func ProjectOf(p string) string {
	var rest string
	switch {
	case strings.HasPrefix(p, "/v2/"):
		rest = p[len("/v2/"):]
	case strings.HasPrefix(p, "/repository/"):
		rest = p[len("/repository/"):]
		i := strings.IndexByte(rest, '/')
		if i < 0 {
			return ""
		}
		rest = rest[i+1:]
	default:
		return ""
	}
	i := strings.IndexByte(rest, '/')
	if i <= 0 {
		return ""
	}
	if name := rest[:i]; name[0] != '_' {
		return strings.ToLower(name)
	}
	return ""
}
