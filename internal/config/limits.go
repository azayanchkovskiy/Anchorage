package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// TimeoutsConfig: HTTP server timeouts and header limits (server.*).
// Durations are Go durations; empty means the default, "0" disables the
// timeout (not recommended).
type TimeoutsConfig struct {
	// ReadHeaderTimeout bounds reading the request line and headers
	// (slowloris). Default 10s. ANCHORAGE_READ_HEADER_TIMEOUT
	ReadHeaderTimeout string `yaml:"read_header_timeout"`
	// IdleTimeout closes keep-alive connections idle for longer. Default
	// 120s. ANCHORAGE_IDLE_TIMEOUT
	IdleTimeout string `yaml:"idle_timeout"`
	// BodyIdleTimeout: a request body must deliver data at least this
	// often (slow uploads are fine, stalled ones are cut). Default 60s.
	// ANCHORAGE_BODY_IDLE_TIMEOUT
	BodyIdleTimeout string `yaml:"body_idle_timeout"`
	// WriteIdleTimeout: each write of a response must complete within it
	// (clients that stop reading). Default 120s. ANCHORAGE_WRITE_IDLE_TIMEOUT
	WriteIdleTimeout string `yaml:"write_idle_timeout"`
	// MaxHeaderBytes bounds the request headers. Default 65536 (64 KiB).
	// ANCHORAGE_MAX_HEADER_BYTES
	MaxHeaderBytes int `yaml:"max_header_bytes"`
}

// Timeout defaults.
const (
	DefaultReadHeaderTimeout = 10 * time.Second
	DefaultIdleTimeout       = 120 * time.Second
	DefaultBodyIdleTimeout   = 60 * time.Second
	DefaultWriteIdleTimeout  = 120 * time.Second
	DefaultMaxHeaderBytes    = 64 << 10
)

// LimitsConfig: request rate limits and concurrency caps (limits.*).
// For every number: 0 (unset) means the default, a negative value
// disables that limit.
type LimitsConfig struct {
	// Enabled switches all request limits (not the login limiter) on or
	// off. Default true. ANCHORAGE_LIMITS_ENABLED
	Enabled *bool `yaml:"enabled"`

	// Per client IP before authentication, every request (flood guard).
	IPRPS   float64 `yaml:"ip_rps"`   // default 1000; ANCHORAGE_LIMITS_IP_RPS
	IPBurst int     `yaml:"ip_burst"` // default 2000; ANCHORAGE_LIMITS_IP_BURST
	// Per principal (user / robot name, or client IP when anonymous).
	APIRPS         float64 `yaml:"api_rps"`         // REST API; default 50
	APIBurst       int     `yaml:"api_burst"`       // default 200
	RegistryRPS    float64 `yaml:"registry_rps"`    // /v2 and /repository; default 200
	RegistryBurst  int     `yaml:"registry_burst"`  // default 1000
	ExpensiveRPS   float64 `yaml:"expensive_rps"`   // search, stats, scans, imports, login...; default 1
	ExpensiveBurst int     `yaml:"expensive_burst"` // default 20
	// Multipliers of the per-principal budgets for authenticated robots
	// (CI) and users. Defaults 4 and 2.
	RobotFactor float64 `yaml:"robot_factor"`
	UserFactor  float64 `yaml:"user_factor"`
	// Concurrency caps: requests in flight per client IP (default 256) and
	// in total (default 4096); concurrent uploads per client IP (default 32).
	MaxConcurrentPerIP int `yaml:"max_concurrent_per_ip"`
	MaxConcurrent      int `yaml:"max_concurrent"`
	MaxUploadsPerIP    int `yaml:"max_uploads_per_ip"`

	// Login: the failed-login limiter (all password checks: web login,
	// Basic / Bearer on /v2 and /repository, npm login, LDAP, password
	// change). Always on.
	Login LoginLimitsConfig `yaml:"login"`

	// Ban: the per-IP abuse ban that blocks IPs flooding the server with
	// requests (access.go). Off by default.
	Ban BanConfig `yaml:"ban"`
}

// LoginLimitsConfig mirrors the auth package's limiter settings; zero
// keeps the built-in default (see internal/auth/limiter.go).
type LoginLimitsConfig struct {
	FreeFailures    int    `yaml:"free_failures"`     // per user+IP before backoff; default 5
	BackoffBase     string `yaml:"backoff_base"`      // default 1s, doubles per failure
	BackoffMax      string `yaml:"backoff_max"`       // default 5m
	FailureWindow   string `yaml:"failure_window"`    // counters decay after; default 15m
	IPMaxFailures   int    `yaml:"ip_max_failures"`   // per IP, all names; default 50
	IPWindow        string `yaml:"ip_window"`         // default 5m
	UserMaxFailures int    `yaml:"user_max_failures"` // per user name, all IPs; default 100
	UserLockout     string `yaml:"user_lockout"`      // default 15m
}

// Limit defaults.
const (
	DefaultIPRPS              = 1000
	DefaultIPBurst            = 2000
	DefaultAPIRPS             = 50
	DefaultAPIBurst           = 200
	DefaultRegistryRPS        = 200
	DefaultRegistryBurst      = 1000
	DefaultExpensiveRPS       = 1
	DefaultExpensiveBurst     = 20
	DefaultRobotFactor        = 4
	DefaultUserFactor         = 2
	DefaultMaxConcurrentPerIP = 1024
	DefaultMaxConcurrent      = 4096
	DefaultMaxUploadsPerIP    = 256
)

// LimitsEnabled reports whether request limits are on (default true).
func (c *Config) LimitsEnabled() bool { return c.Limits.Enabled == nil || *c.Limits.Enabled }

// Effective returns v, def when v is 0, and 0 (disabled) when v < 0.
func effInt(v, def int) int {
	switch {
	case v == 0:
		return def
	case v < 0:
		return 0
	}
	return v
}

func effFloat(v, def float64) float64 {
	switch {
	case v == 0:
		return def
	case v < 0:
		return 0
	}
	return v
}

// EffectiveLimits returns the limits with defaults applied (0 = disabled).
func (c *Config) EffectiveLimits() LimitsConfig {
	l := c.Limits
	l.IPRPS, l.IPBurst = effFloat(l.IPRPS, DefaultIPRPS), effInt(l.IPBurst, DefaultIPBurst)
	l.APIRPS, l.APIBurst = effFloat(l.APIRPS, DefaultAPIRPS), effInt(l.APIBurst, DefaultAPIBurst)
	l.RegistryRPS, l.RegistryBurst = effFloat(l.RegistryRPS, DefaultRegistryRPS), effInt(l.RegistryBurst, DefaultRegistryBurst)
	l.ExpensiveRPS, l.ExpensiveBurst = effFloat(l.ExpensiveRPS, DefaultExpensiveRPS), effInt(l.ExpensiveBurst, DefaultExpensiveBurst)
	l.RobotFactor, l.UserFactor = effFloat(l.RobotFactor, DefaultRobotFactor), effFloat(l.UserFactor, DefaultUserFactor)
	l.MaxConcurrentPerIP = effInt(l.MaxConcurrentPerIP, DefaultMaxConcurrentPerIP)
	l.MaxConcurrent = effInt(l.MaxConcurrent, DefaultMaxConcurrent)
	l.MaxUploadsPerIP = effInt(l.MaxUploadsPerIP, DefaultMaxUploadsPerIP)
	return l
}

// duration parses s (empty: def; "0": 0).
func duration(s string, def time.Duration) time.Duration {
	s = strings.TrimSpace(s)
	if s == "" {
		return def
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < 0 {
		return def
	}
	return d
}

// ReadHeaderTimeout etc. return the server timeouts with defaults applied.
func (c *Config) ReadHeaderTimeout() time.Duration {
	return duration(c.Server.ReadHeaderTimeout, DefaultReadHeaderTimeout)
}
func (c *Config) IdleTimeout() time.Duration {
	return duration(c.Server.IdleTimeout, DefaultIdleTimeout)
}
func (c *Config) BodyIdleTimeout() time.Duration {
	return duration(c.Server.BodyIdleTimeout, DefaultBodyIdleTimeout)
}
func (c *Config) WriteIdleTimeout() time.Duration {
	return duration(c.Server.WriteIdleTimeout, DefaultWriteIdleTimeout)
}
func (c *Config) MaxHeaderBytes() int {
	if c.Server.MaxHeaderBytes > 0 {
		return c.Server.MaxHeaderBytes
	}
	return DefaultMaxHeaderBytes
}

// LoginDuration parses a login limiter duration (0 when unset or invalid:
// keep the built-in default).
func LoginDuration(s string) time.Duration {
	d, err := time.ParseDuration(strings.TrimSpace(s))
	if err != nil || d <= 0 {
		return 0
	}
	return d
}

func (c *Config) validateLimits() error {
	for k, v := range map[string]string{
		"server.read_header_timeout": c.Server.ReadHeaderTimeout, "server.idle_timeout": c.Server.IdleTimeout,
		"server.body_idle_timeout": c.Server.BodyIdleTimeout, "server.write_idle_timeout": c.Server.WriteIdleTimeout,
		"limits.login.backoff_base": c.Limits.Login.BackoffBase, "limits.login.backoff_max": c.Limits.Login.BackoffMax,
		"limits.login.failure_window": c.Limits.Login.FailureWindow, "limits.login.ip_window": c.Limits.Login.IPWindow,
		"limits.login.user_lockout": c.Limits.Login.UserLockout,
	} {
		if v = strings.TrimSpace(v); v == "" {
			continue
		}
		if d, err := time.ParseDuration(v); err != nil || d < 0 {
			return fmt.Errorf("%s: a Go duration such as 30s or 5m", k)
		}
	}
	if c.Server.MaxHeaderBytes < 0 || (c.Server.MaxHeaderBytes > 0 && c.Server.MaxHeaderBytes < 4096) {
		return fmt.Errorf("server.max_header_bytes: at least 4096")
	}
	return nil
}

func applyLimitsEnv(c *Config) {
	str := func(key string, dst *string) {
		if v, ok := os.LookupEnv("ANCHORAGE_" + key); ok {
			*dst = v
		}
	}
	num := func(key string, dst *int) {
		if v, ok := os.LookupEnv("ANCHORAGE_" + key); ok {
			if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
				*dst = n
			}
		}
	}
	flt := func(key string, dst *float64) {
		if v, ok := os.LookupEnv("ANCHORAGE_" + key); ok {
			if n, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err == nil {
				*dst = n
			}
		}
	}
	str("READ_HEADER_TIMEOUT", &c.Server.ReadHeaderTimeout)
	str("IDLE_TIMEOUT", &c.Server.IdleTimeout)
	str("BODY_IDLE_TIMEOUT", &c.Server.BodyIdleTimeout)
	str("WRITE_IDLE_TIMEOUT", &c.Server.WriteIdleTimeout)
	num("MAX_HEADER_BYTES", &c.Server.MaxHeaderBytes)
	if v, ok := os.LookupEnv("ANCHORAGE_LIMITS_ENABLED"); ok && strings.TrimSpace(v) != "" {
		b, _ := strconv.ParseBool(strings.TrimSpace(v))
		c.Limits.Enabled = &b
	}
	l := &c.Limits
	flt("LIMITS_IP_RPS", &l.IPRPS)
	num("LIMITS_IP_BURST", &l.IPBurst)
	flt("LIMITS_API_RPS", &l.APIRPS)
	num("LIMITS_API_BURST", &l.APIBurst)
	flt("LIMITS_REGISTRY_RPS", &l.RegistryRPS)
	num("LIMITS_REGISTRY_BURST", &l.RegistryBurst)
	flt("LIMITS_EXPENSIVE_RPS", &l.ExpensiveRPS)
	num("LIMITS_EXPENSIVE_BURST", &l.ExpensiveBurst)
	flt("LIMITS_ROBOT_FACTOR", &l.RobotFactor)
	flt("LIMITS_USER_FACTOR", &l.UserFactor)
	num("LIMITS_MAX_CONCURRENT_PER_IP", &l.MaxConcurrentPerIP)
	num("LIMITS_MAX_CONCURRENT", &l.MaxConcurrent)
	num("LIMITS_MAX_UPLOADS_PER_IP", &l.MaxUploadsPerIP)
	num("LOGIN_FREE_FAILURES", &l.Login.FreeFailures)
	str("LOGIN_BACKOFF_BASE", &l.Login.BackoffBase)
	str("LOGIN_BACKOFF_MAX", &l.Login.BackoffMax)
	str("LOGIN_FAILURE_WINDOW", &l.Login.FailureWindow)
	num("LOGIN_IP_MAX_FAILURES", &l.Login.IPMaxFailures)
	str("LOGIN_IP_WINDOW", &l.Login.IPWindow)
	num("LOGIN_USER_MAX_FAILURES", &l.Login.UserMaxFailures)
	str("LOGIN_USER_LOCKOUT", &l.Login.UserLockout)
}
