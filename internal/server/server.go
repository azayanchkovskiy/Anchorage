// Package server assembles dependencies and HTTP modules.
package server

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"anchorage/internal/api"
	"anchorage/internal/app"
	"anchorage/internal/auth"
	"anchorage/internal/cache"
	"anchorage/internal/config"
	"anchorage/internal/imports"
	"anchorage/internal/ipban"
	"anchorage/internal/limits"
	"anchorage/internal/notify"
	"anchorage/internal/packages/composer"
	"anchorage/internal/packages/goproxy"
	"anchorage/internal/packages/npm"
	"anchorage/internal/packages/pypi"
	"anchorage/internal/packages/terraform"
	"anchorage/internal/ratelimit"
	"anchorage/internal/registry/docker"
	"anchorage/internal/scan"
	"anchorage/internal/secrets"
	"anchorage/internal/sso"
	"anchorage/internal/stats"
	"anchorage/internal/storage"
	"anchorage/internal/storagecfg"
	"anchorage/internal/store"
	"anchorage/internal/ui"
	"anchorage/internal/usage"
	"anchorage/internal/watch"
)

type Server struct {
	Deps    *app.Deps
	Handler http.Handler
	Scanner *scan.Service
	// Usage records package downloads asynchronously; Close it after the
	// HTTP server has drained and before the database is closed.
	Usage *usage.Recorder
	// Storage owns the active blob backend (Deps.Blobs) and storage
	// migrations; Close it before the database is closed.
	Storage *storagecfg.Manager
	// Notify delivers vulnerability notifications; run Start in the
	// background (it stops with its context).
	Notify *notify.Service
	// Cache is the Redis cache (nil without redis.url); Close it last.
	Cache *cache.Cache
	// Stats counts requests, downloads and uploads and flushes them to the
	// database every stats.FlushInterval; Close it after the background
	// workers have stopped and before the database is closed.
	Stats *stats.Collector
	// Imports runs image imports from upstream registries; run Start in
	// the background (it stops with its context). Watch checks upstream
	// watches for new versions (run by the lifecycle workers).
	Imports *imports.Service
	Watch   *watch.Checker
	// Limiter applies the request rate limits (switched off, not nil, with
	// limits.enabled=false; the web UI settings can turn it on).
	Limiter *ratelimit.Limiter
	// Ban blocks client IPs that flood the server (nil when limits.ban is
	// off). Its janitor stops with the context passed to New.
	Ban *ipban.Banner
}

// NewBlobDriver builds the configured storage driver.
func NewBlobDriver(ctx context.Context, c config.StorageConfig) (storage.Driver, error) {
	switch c.Driver {
	case "s3":
		return storage.NewS3(ctx, c.S3)
	default:
		return storage.NewFS(c.Filesystem.Root)
	}
}

// New builds a server. blobs may be nil to use the active storage backend
// (see storagecfg.Start: the database backend, seeded from the config).
func New(ctx context.Context, cfg *config.Config, st *store.Store, blobs storage.Driver, log *slog.Logger) (srv *Server, err error) {
	authSvc := auth.New(st)
	authSvc.TrustedProxies = cfg.TrustedProxyPrefixes()
	authSvc.TrustedPullNetworks = cfg.TrustedPullPrefixes()
	authSvc.SessionTTL = cfg.SessionTTL()
	authSvc.ExternalURL = cfg.ExternalURL // https: Secure session cookie
	// Throwaway databases (tests) get an ephemeral key: their secrets die
	// with the database anyway, and no key file is left behind.
	// The key lives next to the database that is actually open (st.Path), not
	// the configured path: tests open ":memory:" with a default config and
	// must not leave a key file in the source tree. PostgreSQL has no
	// database directory: the key must be configured.
	dbPath := st.Path
	if dbPath == "" && st.Dialect() != store.DriverPostgres {
		dbPath = cfg.Database.Path
	}
	secret, keyFile := cfg.SecretKey, filepath.Join(filepath.Dir(dbPath), "secret.key")
	if secret == "" && (st.Ephemeral || dbPath == ":memory:") {
		secret = fmt.Sprintf("ephemeral-%d-%d", os.Getpid(), time.Now().UnixNano())
	}
	if secret == "" && st.Dialect() == store.DriverPostgres {
		return nil, errors.New("secrets: secret_key (ANCHORAGE_SECRET_KEY) is required with database.driver=postgres")
	}
	box, err := secrets.Load(secret, keyFile)
	if err != nil {
		return nil, fmt.Errorf("secrets: %w", err)
	}
	mgr, err := storagecfg.Start(ctx, storagecfg.Options{Config: cfg, Store: st, Secrets: box, Log: log, Blobs: blobs})
	if err != nil {
		return nil, fmt.Errorf("storage: %w", err)
	}
	defer func() {
		if err != nil {
			mgr.Close()
		}
	}()
	d := &app.Deps{Config: cfg, Store: st, Blobs: mgr.Blobs(), Auth: authSvc, Scans: app.NoopScans{}, Policy: app.AllowAll{}, Secrets: box, Log: log}
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
		d.Log = log
	}
	// Optional Redis: sessions, and records unless cache.enabled=false.
	var rc *cache.Cache
	if cfg.RedisEnabled() {
		if rc, err = cache.New(ctx, cache.Options{URL: cfg.Redis.URL, Prefix: cfg.Redis.KeyPrefix, TTL: cfg.CacheTTL(), Log: log}); err != nil {
			return nil, err
		}
		st.SetCache(ctx, rc, cfg.CacheEnabled())
		defer func() {
			if err != nil {
				st.SetCache(ctx, nil, false)
				rc.Close()
			}
		}()
	}
	if err := bootstrapAdmin(ctx, cfg, st, log); err != nil {
		return nil, err
	}
	// Bind legacy name-only robot permissions to project IDs and drop the ones
	// pointing at deleted projects.
	if err := st.NormalizeRobotPermissions(ctx); err != nil {
		return nil, fmt.Errorf("normalize robot permissions: %w", err)
	}

	api.GCFunc = docker.GC

	// Request limits: the configuration, overridden at run time by the web
	// UI settings (internal/limits).
	lim := newLimiter(authSvc, log)
	d.Limits = limits.New(cfg, st, lim, log)
	if err := d.Limits.Reload(ctx); err != nil {
		return nil, fmt.Errorf("limits: %w", err)
	}
	lim.ProjectRate = d.Limits.ProjectRate
	go d.Limits.Run(ctx)

	rec := usage.New(st, log, usage.DefaultBuffer)
	d.Usage = rec
	col := stats.New(st, log)
	d.Stats = col

	// Sign-in: sessions, OIDC / LDAP providers; LDAP users log in through
	// the normal password check (Basic and the login form).
	ssoMod := sso.New(d)
	authSvc.ExternalLogin = ssoMod.LDAPLogin

	sc := scan.NewService(d)
	sc.ShutdownCtx = ctx // a request waiting on a synchronous scan must not hold shutdown
	d.Scans = sc
	d.Policy = sc
	nt := notify.New(d)
	notify.Attach(d, nt)
	sc.Notify = nt
	dockerMod := docker.New(d)
	imp := imports.New(d, dockerMod)
	dockerMod.PullThrough = imp.PullThrough
	imports.Attach(d, imp)
	wc := watch.New(d, imp)
	wc.Notify = nt
	watch.Attach(d, wc)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })
	for _, m := range []app.Module{
		dockerMod,
		pypi.New(d),
		composer.New(d),
		goproxy.New(d),
		npm.New(d),
		terraform.New(d),
		sc,
		storagecfg.NewModule(d, mgr),
		ssoMod,
		api.New(d),
		ui.New(d),
	} {
		m.Register(mux)
	}
	applyLoginLimits(cfg)
	var root http.Handler = mux
	if !cfg.UI.AnonymousBrowse {
		root = loginGate(mux)
	}
	root = lim.Inner(root) // per principal: after authentication
	h := d.Auth.Middleware(root)
	h = api.CSRFGuard(cfg.ExternalURL, h)
	h = lim.Outer(h) // per client IP: before authentication
	// Abuse ban: refuse flooding IPs before the rate buckets and auth (off
	// unless limits.ban.enabled). Its janitor stops with ctx.
	var banner *ipban.Banner
	if cfg.BanEnabled() {
		rules := make([]ipban.Rule, 0, len(cfg.BanRulesEffective()))
		for _, r := range cfg.BanRulesEffective() {
			rules = append(rules, ipban.Rule{Window: r.Window, Max: r.Max})
		}
		banner = ipban.New(ctx, ipban.Options{
			Duration:  cfg.BanDuration(),
			Rules:     rules,
			Whitelist: cfg.BanWhitelistPrefixes(),
			ClientIP:  authSvc.ClientIP,
			Log:       log,
		})
		if banner != nil {
			h = banner.Middleware(h)
		}
	}
	h = ratelimit.Deadlines(cfg.BodyIdleTimeout(), cfg.WriteIdleTimeout(), h)
	h = securityHeaders(h)
	col.Start()
	return &Server{Deps: d, Handler: logging(log, col, h), Scanner: sc, Usage: rec, Storage: mgr, Notify: nt, Cache: rc, Stats: col,
		Imports: imp, Watch: wc, Limiter: lim, Ban: banner}, nil
}

// HTTPServer returns the http.Server for handler with the configured
// timeouts and header limit. There is deliberately no ReadTimeout /
// WriteTimeout: blob uploads and downloads may take hours; slow clients
// are handled by the idle deadlines (ratelimit.Deadlines).
func HTTPServer(cfg *config.Config, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              cfg.Listen,
		Handler:           handler,
		ReadHeaderTimeout: cfg.ReadHeaderTimeout(),
		IdleTimeout:       cfg.IdleTimeout(),
		MaxHeaderBytes:    cfg.MaxHeaderBytes(),
	}
}

// newLimiter builds the request limiter; its limits are set by
// limits.Manager (configuration and web UI settings).
func newLimiter(a *auth.Service, log *slog.Logger) *ratelimit.Limiter {
	lim := ratelimit.New(ratelimit.Config{Disabled: true})
	lim.ClientIP = a.ClientIP
	lim.Principal = func(r *http.Request) (string, string) {
		p := auth.FromContext(r.Context())
		switch p.Kind {
		case auth.KindRobot:
			return "robot", p.Name
		case auth.KindUser:
			return "user", p.Name
		}
		return "", ""
	}
	lim.Log = log
	return lim
}

// applyLoginLimits sets the failed-login limiter from limits.login (only
// the values that are configured; the rest keep the auth defaults).
func applyLoginLimits(cfg *config.Config) {
	ll := cfg.Limits.Login
	if ll.FreeFailures != 0 {
		auth.LoginFreeFailures = max(ll.FreeFailures, 0)
	}
	if d := config.LoginDuration(ll.BackoffBase); d > 0 {
		auth.LoginBackoffBase = d
	}
	if d := config.LoginDuration(ll.BackoffMax); d > 0 {
		auth.LoginBackoffMax = d
	}
	if d := config.LoginDuration(ll.FailureWindow); d > 0 {
		auth.LoginFailureWindow = d
	}
	if ll.IPMaxFailures > 0 {
		auth.LoginIPMaxFailures = ll.IPMaxFailures
	}
	if d := config.LoginDuration(ll.IPWindow); d > 0 {
		auth.LoginIPWindow = d
	}
	if ll.UserMaxFailures != 0 {
		auth.LoginUserMaxFailures = max(ll.UserMaxFailures, 0)
	}
	if d := config.LoginDuration(ll.UserLockout); d > 0 {
		auth.LoginUserLockout = d
	}
}

// securityHeaders sets defensive headers on every response (handlers may
// override them; the web UI sets its own CSP). Registry, package and API
// responses are data, never documents: they get a sandboxing CSP so that
// an uploaded file opened in a browser cannot run script on this origin
// even if a client sniffs its type.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "same-origin")
		p := r.URL.Path
		if p == "/v2" || strings.HasPrefix(p, "/v2/") || strings.HasPrefix(p, "/repository/") || strings.HasPrefix(p, "/api/") {
			h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; sandbox")
		}
		next.ServeHTTP(w, r)
	})
}

// bootstrapAdmin creates the configured admin user if it does not exist yet.
// With an empty configured password a random one is generated and logged
// once at WARN level; there is no built-in default password.
func bootstrapAdmin(ctx context.Context, cfg *config.Config, st *store.Store, log *slog.Logger) error {
	if cfg.Admin.Username == "" {
		return nil
	}
	if _, err := st.GetUserByName(ctx, cfg.Admin.Username); err == nil {
		return nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return err
	}
	pw := cfg.Admin.Password
	generated := pw == ""
	if generated {
		pw = randomPassword()
	}
	h, err := auth.HashPassword(pw)
	if err != nil {
		return err
	}
	if err := st.CreateUser(ctx, &store.User{Username: cfg.Admin.Username, PasswordHash: h, IsAdmin: true}); err != nil {
		return err
	}
	if generated {
		log.Warn("bootstrap admin created with a GENERATED password; it is shown only once. "+
			"Log in and change it (UI: profile, API: POST /api/v1/me/password), "+
			"or set ANCHORAGE_ADMIN_PASSWORD / admin.password before the first start",
			"username", cfg.Admin.Username, "password", pw)
	}
	return nil
}

// randomPassword returns a 24-char URL-safe password containing at least one
// letter and one digit (the API password policy).
func randomPassword() string {
	for {
		b := make([]byte, 18)
		if _, err := rand.Read(b); err != nil {
			panic(err)
		}
		pw := base64.RawURLEncoding.EncodeToString(b)
		if strings.ContainsAny(pw, "0123456789") && strings.IndexFunc(pw, unicode.IsLetter) >= 0 {
			return pw
		}
	}
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (s *statusWriter) WriteHeader(c int)           { s.status = c; s.ResponseWriter.WriteHeader(c) }
func (s *statusWriter) Unwrap() http.ResponseWriter { return s.ResponseWriter }

// logging logs every request and counts it in the statistics (route
// family and outcome, see stats.Collector.Request).
func logging(log *slog.Logger, col *stats.Collector, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w, status: 200}
		next.ServeHTTP(sw, r)
		col.Request(r.URL.Path, sw.status)
		log.Info("http", "method", r.Method, "path", r.URL.Path, "status", sw.status, "dur", time.Since(start).String())
	})
}
