// Package config loads Anchorage configuration from a YAML file and
// ANCHORAGE_* environment variables (env wins over file).
package config

import (
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type Config struct {
	Listen      string `yaml:"listen"`       // e.g. ":8080"
	ExternalURL string `yaml:"external_url"` // e.g. "http://localhost:8080", used in generated links
	// SecretKey encrypts secrets stored in the database (SSO client secrets,
	// LDAP/S3/SMB credentials). Empty: a random key is kept in
	// <db dir>/secret.key (SQLite only; required with PostgreSQL).
	// Changing it makes stored secrets unreadable.
	SecretKey string `yaml:"secret_key"`

	Server struct {
		// TrustedProxies lists reverse proxies (CIDRs or single IPs) whose
		// X-Forwarded-For / X-Real-IP headers name the real client for login
		// throttling. Empty: the TCP peer address is always used.
		TrustedProxies []string `yaml:"trusted_proxies"`
		// Timeouts and header limits (limits.go).
		TimeoutsConfig `yaml:",inline"`
	} `yaml:"server"`

	// Limits: request rate limits, concurrency caps and the failed-login
	// limiter (limits.go).
	Limits LimitsConfig `yaml:"limits"`

	// Access: network-based access shortcuts, e.g. trusted networks that may
	// pull private projects without credentials (access.go).
	Access AccessConfig `yaml:"access"`

	Database struct {
		// Driver is "sqlite" (default: a file at Path) or "postgres" (DSN;
		// nothing is written to the local disk, secret_key is required).
		Driver string `yaml:"driver"`
		Path   string `yaml:"path"` // SQLite file path
		// DSN is the PostgreSQL connection string, a URL
		// (postgres://user:pass@host:5432/db?sslmode=require) or key=value.
		DSN string `yaml:"dsn"`
	} `yaml:"database"`

	Storage StorageConfig `yaml:"storage"`

	// Bootstrap admin, created on first start if missing. An empty password
	// makes the server generate a random one and log it once (WARN).
	Admin struct {
		Username string `yaml:"username"`
		Password string `yaml:"password"`
	} `yaml:"admin"`

	UI struct {
		// AnonymousBrowse lets visitors without a login use the web panel
		// and its REST API (/api/v1, /ui/docs) read-only on public projects.
		// Default false: the panel opens with the login window and the
		// API answers 401 to anonymous callers (except sign-in endpoints).
		// Anonymous pulls of public images and packages (/v2/,
		// /repository/...) do not depend on it.
		AnonymousBrowse bool `yaml:"anonymous_browse"`
	} `yaml:"ui"`

	Projects struct {
		// CreationRestriction: "everyone" (any authenticated user, default)
		// or "admin_only" (system administrators only).
		CreationRestriction string `yaml:"creation_restriction"`
		// DefaultQuotaBytes is the storage quota of projects without an
		// explicit one: 0 (unset) = 100 GiB, negative = unlimited.
		// ANCHORAGE_PROJECT_DEFAULT_QUOTA_BYTES
		DefaultQuotaBytes int64 `yaml:"default_quota_bytes"`
	} `yaml:"projects"`

	Auth struct {
		// SessionTTL is the sliding lifetime of web UI sessions (Go
		// duration, default 12h); a session also ends 7 days after login.
		SessionTTL string `yaml:"session_ttl"`
	} `yaml:"auth"`

	// Redis is optional. When URL is set, web sessions are kept in Redis
	// (written through: the database stays their source of truth) and,
	// unless cache.enabled is false, read-mostly records are cached there.
	// Without it everything is read from the database.
	Redis struct {
		// URL: redis://[:password@]host:6379/0, rediss://… for TLS.
		// ANCHORAGE_REDIS_URL
		URL string `yaml:"url"`
		// KeyPrefix starts every key (default "anchorage:"), so several
		// installations can share one Redis. ANCHORAGE_REDIS_KEY_PREFIX
		KeyPrefix string `yaml:"key_prefix"`
	} `yaml:"redis"`

	Cache struct {
		// Enabled caches records (users, projects, groups, members, robots,
		// settings) in Redis; default true when redis.url is set.
		// ANCHORAGE_CACHE_ENABLED
		Enabled *bool `yaml:"enabled"`
		// TTL bounds the lifetime of a cached record (Go duration, default
		// 5m). ANCHORAGE_CACHE_TTL
		TTL string `yaml:"ttl"`
	} `yaml:"cache"`

	GC struct {
		Interval string `yaml:"interval"` // Go duration, e.g. "24h"; "0" or empty disables periodic GC
	} `yaml:"gc"`

	// Stats: usage statistics of the overview page.
	Stats struct {
		// Retention is how long hourly statistics are kept (Go duration,
		// default 720h = 30 days). ANCHORAGE_STATS_RETENTION
		Retention string `yaml:"retention"`
	} `yaml:"stats"`

	Scanner struct {
		Enabled   bool   `yaml:"enabled"`
		Workers   int    `yaml:"workers"`
		OSVURL    string `yaml:"osv_url"`    // https://api.osv.dev
		TrivyPath string `yaml:"trivy_path"` // optional path to trivy binary for image scans
		// TrivyMaxReportBytes caps the trivy JSON report parsed (streamed
		// from a file; 0 = 1 GiB).
		TrivyMaxReportBytes int64 `yaml:"trivy_max_report_bytes"`
	} `yaml:"scanner"`

	// Notifications configures delivery of vulnerability notifications
	// (channels themselves are managed in the UI / API).
	Notifications struct {
		// AllowPrivateWebhooks lets webhook channels reach private,
		// loopback and link-local addresses (internal services). Off by
		// default (SSRF protection). ANCHORAGE_NOTIFY_ALLOW_PRIVATE
		AllowPrivateWebhooks bool `yaml:"allow_private_webhooks"`
		// TelegramAPIURL is the Telegram Bot API base URL (a local Bot API
		// server or a proxy). Default https://api.telegram.org.
		// ANCHORAGE_NOTIFY_TELEGRAM_API_URL
		TelegramAPIURL string `yaml:"telegram_api_url"`
	} `yaml:"notifications"`

	ComposerProxy struct {
		// AllowedHosts lists the upstream hosts a project's
		// composer_proxy_url may point to (exact host names, compared
		// case-insensitively, port ignored). "*" allows any public host
		// (private and loopback addresses are always refused when the proxy
		// connects). Empty: DefaultComposerProxyHosts.
		AllowedHosts []string `yaml:"allowed_hosts"`
	} `yaml:"composer_proxy"`

	NpmProxy struct {
		// AllowedHosts lists the upstream hosts a project's npm_proxy_url
		// may point to (same rules as composer_proxy.allowed_hosts).
		// Empty: DefaultNpmProxyHosts. ANCHORAGE_NPM_PROXY_ALLOWED_HOSTS
		AllowedHosts []string `yaml:"allowed_hosts"`
	} `yaml:"npm_proxy"`

	GoProxy struct {
		// AllowedHosts lists the upstream hosts a project's go_proxy_url
		// may point to (same rules as composer_proxy.allowed_hosts).
		// Empty: DefaultGoProxyHosts. ANCHORAGE_GO_PROXY_ALLOWED_HOSTS
		AllowedHosts []string `yaml:"allowed_hosts"`
	} `yaml:"go_proxy"`

	// Imports: server-side image imports from upstream registries;
	// Watch: new-version checks of upstream watches (imports.go).
	Imports ImportsConfig `yaml:"imports"`
	Watch   WatchConfig   `yaml:"watch"`
}

// DefaultComposerProxyHosts is the default composer_proxy.allowed_hosts.
var DefaultComposerProxyHosts = []string{"repo.packagist.org", "packagist.org", "mirrors.tencent.com"}

// ComposerProxyHostAllowed reports whether host may be used as a Composer
// proxy upstream (composer_proxy.allowed_hosts).
func (c *Config) ComposerProxyHostAllowed(host string) bool {
	host = normHost(host)
	if host == "" {
		return false
	}
	for _, h := range c.ComposerProxyHosts() {
		if h == "*" || h == host {
			return true
		}
	}
	return false
}

// ComposerProxyHosts returns the normalized allow list (never empty).
func (c *Config) ComposerProxyHosts() []string {
	var out []string
	for _, h := range c.ComposerProxy.AllowedHosts {
		if h = normHost(h); h != "" {
			out = append(out, h)
		}
	}
	if len(out) == 0 {
		out = append(out, DefaultComposerProxyHosts...)
	}
	return out
}

func normHost(h string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
}

type StorageConfig struct {
	Driver string `yaml:"driver"` // "filesystem" | "s3"
	// Lock pins the storage to this section (ANCHORAGE_STORAGE_LOCK=1).
	// Without it the section only seeds the first backend in the database;
	// afterwards the backend chosen in Administration → Storage is used.
	Lock       bool `yaml:"lock"`
	Filesystem struct {
		Root string `yaml:"root"`
	} `yaml:"filesystem"`
	S3 S3Config `yaml:"s3"`

	// AllowedFSRoots, if set, limits the directories of filesystem backends
	// added in Administration → Storage to these directories and their
	// subdirectories (ANCHORAGE_STORAGE_FS_ROOTS, comma-separated).
	AllowedFSRoots []string `yaml:"allowed_fs_roots"`
	// AllowPrivateEndpoints lets S3 endpoints and SMB hosts of backends
	// added in the UI resolve to link-local / cloud metadata addresses
	// (169.254.0.0/16, fe80::/10, fd00:ec2::254, 100.100.100.200). Private
	// RFC 1918 networks are always allowed.
	// ANCHORAGE_STORAGE_ALLOW_PRIVATE_ENDPOINTS
	AllowPrivateEndpoints bool `yaml:"allow_private_endpoints"`
	// AllowAmbientCredentials lets S3 backends added in the UI without keys
	// use AWS_* environment variables, the shared credentials file or the
	// instance IAM role. ANCHORAGE_STORAGE_ALLOW_AMBIENT_CREDENTIALS
	AllowAmbientCredentials bool `yaml:"allow_ambient_credentials"`
}

type S3Config struct {
	DownloadLimit int           `yaml:"download_limit"`
	DownloadQueue int           `yaml:"download_queue"`
	DownloadWait  time.Duration `yaml:"download_wait"`
	Endpoint      string        `yaml:"endpoint"` // host[:port], e.g. "s3.amazonaws.com" or "minio:9000"
	Region        string        `yaml:"region"`
	Bucket        string        `yaml:"bucket"`
	AccessKey     string        `yaml:"access_key"`
	SecretKey     string        `yaml:"secret_key"`
	Prefix        string        `yaml:"prefix"` // optional key prefix inside the bucket
	UseSSL        bool          `yaml:"use_ssl"`
	PathStyle     bool          `yaml:"path_style"` // force path-style addressing (MinIO)
	CreateBucket  bool          `yaml:"create_bucket"`
}

func Default() *Config {
	c := &Config{Listen: ":8080", ExternalURL: "http://localhost:8080"}
	c.Database.Driver = DBSQLite
	c.Database.Path = "data/anchorage.db"
	c.Storage.Driver = "filesystem"
	c.Storage.Filesystem.Root = "data/blobs"
	c.Storage.S3.DownloadQueue = 64
	c.Storage.S3.DownloadWait = 15 * time.Second
	c.Storage.S3.Region = "us-east-1"
	c.Admin.Username = "admin"
	c.Admin.Password = ""
	c.Projects.CreationRestriction = CreationEveryone
	c.GC.Interval = "24h"
	c.Stats.Retention = "720h"
	c.Scanner.Enabled = true
	c.Scanner.Workers = 2
	c.Scanner.OSVURL = "https://api.osv.dev"
	return c
}

// Load reads path (if non-empty) and then applies environment overrides.
func Load(path string) (*Config, error) {
	c := Default()
	if path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read config: %w", err)
		}
		if err := yaml.Unmarshal(b, c); err != nil {
			return nil, fmt.Errorf("parse config: %w", err)
		}
	}
	applyEnv(c)
	for key, dst := range map[string]*int{"ANCHORAGE_S3_DOWNLOAD_LIMIT": &c.Storage.S3.DownloadLimit, "ANCHORAGE_S3_DOWNLOAD_QUEUE": &c.Storage.S3.DownloadQueue} {
		if v, ok := os.LookupEnv(key); ok {
			n, err := strconv.Atoi(strings.TrimSpace(v))
			if err != nil {
				return nil, fmt.Errorf("%s must be an integer", key)
			}
			*dst = n
		}
	}
	if v, ok := os.LookupEnv("ANCHORAGE_S3_DOWNLOAD_WAIT"); ok {
		d, err := time.ParseDuration(strings.TrimSpace(v))
		if err != nil {
			return nil, fmt.Errorf("ANCHORAGE_S3_DOWNLOAD_WAIT must be a duration")
		}
		c.Storage.S3.DownloadWait = d
	}
	c.ExternalURL = strings.TrimRight(c.ExternalURL, "/")
	return c, c.Validate()
}

// Database drivers (database.driver).
const (
	DBSQLite   = "sqlite"
	DBPostgres = "postgres"
)

// Project creation restrictions.
const (
	CreationEveryone  = "everyone"
	CreationAdminOnly = "admin_only"
)

func (c *Config) Validate() error {
	switch c.Projects.CreationRestriction {
	case "":
		c.Projects.CreationRestriction = CreationEveryone
	case CreationEveryone, CreationAdminOnly:
	default:
		return fmt.Errorf("projects.creation_restriction must be %q or %q", CreationEveryone, CreationAdminOnly)
	}
	switch c.Database.Driver {
	case "":
		c.Database.Driver = DBSQLite
		fallthrough
	case DBSQLite:
		if c.Database.Path == "" {
			return fmt.Errorf("database.path is required with database.driver=sqlite")
		}
	case DBPostgres:
		if strings.TrimSpace(c.Database.DSN) == "" {
			return fmt.Errorf("database.dsn (ANCHORAGE_DB_DSN) is required with database.driver=postgres")
		}
		// With SQLite the generated key file lives next to the database;
		// a PostgreSQL deployment has no such place (and several replicas
		// must share the key), so it has to be configured.
		if c.SecretKey == "" {
			return fmt.Errorf("secret_key (ANCHORAGE_SECRET_KEY) is required with database.driver=postgres: there is no database directory for secret.key; " +
				"generate one with `openssl rand -base64 32` and keep it with your database backups")
		}
	default:
		return fmt.Errorf("unknown database.driver %q (want %q or %q)", c.Database.Driver, DBSQLite, DBPostgres)
	}
	switch c.Storage.Driver {
	case "filesystem":
		if c.Storage.Filesystem.Root == "" {
			return fmt.Errorf("storage.filesystem.root is required")
		}
	case "s3":
		if c.Storage.S3.Endpoint == "" || c.Storage.S3.Bucket == "" {
			return fmt.Errorf("storage.s3.endpoint and storage.s3.bucket are required")
		}
	default:
		return fmt.Errorf("unknown storage driver %q", c.Storage.Driver)
	}
	if c.GC.Interval != "" && c.GC.Interval != "0" {
		if _, err := time.ParseDuration(c.GC.Interval); err != nil {
			return fmt.Errorf("gc.interval: %w", err)
		}
	}
	if r := strings.TrimSpace(c.Stats.Retention); r != "" {
		d, err := time.ParseDuration(r)
		if err != nil {
			return fmt.Errorf("stats.retention: %w", err)
		}
		if d < time.Hour {
			return fmt.Errorf("stats.retention: must be at least 1h")
		}
	}
	if u := strings.TrimSpace(c.Redis.URL); u != "" {
		pu, err := url.Parse(u)
		if err != nil || (pu.Scheme != "redis" && pu.Scheme != "rediss") || pu.Host == "" {
			return fmt.Errorf("redis.url: want redis://[:password@]host:6379/0 or rediss://… (TLS)")
		}
		c.Redis.URL = u
	}
	if c.Redis.KeyPrefix == "" {
		c.Redis.KeyPrefix = DefaultRedisKeyPrefix
	}
	if c.Cache.TTL != "" {
		if d, err := time.ParseDuration(c.Cache.TTL); err != nil || d < time.Second {
			return fmt.Errorf("cache.ttl: a Go duration of at least 1s, e.g. 5m")
		}
	}
	if c.Auth.SessionTTL != "" {
		if d, err := time.ParseDuration(c.Auth.SessionTTL); err != nil || d < time.Minute {
			return fmt.Errorf("auth.session_ttl: a Go duration of at least 1m, e.g. 12h")
		}
	}
	if c.Storage.S3.DownloadLimit < 0 || c.Storage.S3.DownloadQueue < 0 || c.Storage.S3.DownloadWait <= 0 {
		return fmt.Errorf("storage.s3: download_limit and download_queue must be nonnegative and download_wait must be positive")
	}
	if err := c.validateLimits(); err != nil {
		return err
	}
	if _, err := ParsePrefixes(c.Server.TrustedProxies); err != nil {
		return fmt.Errorf("server.trusted_proxies: %w", err)
	}
	if err := c.validateAccess(); err != nil {
		return err
	}
	for _, h := range c.ComposerProxy.AllowedHosts {
		if h = normHost(h); h != "" && h != "*" && strings.ContainsAny(h, "/:@?#* \t") {
			return fmt.Errorf("composer_proxy.allowed_hosts: %q must be a bare host name (no scheme, port or path) or \"*\"", h)
		}
	}
	c.ComposerProxy.AllowedHosts = c.ComposerProxyHosts()
	for _, h := range c.NpmProxy.AllowedHosts {
		if h = normHost(h); h != "" && h != "*" && strings.ContainsAny(h, "/:@?#* \t") {
			return fmt.Errorf("npm_proxy.allowed_hosts: %q must be a bare host name (no scheme, port or path) or \"*\"", h)
		}
	}
	c.NpmProxy.AllowedHosts = c.NpmProxyHosts()
	for _, h := range c.GoProxy.AllowedHosts {
		if h = normHost(h); h != "" && h != "*" && strings.ContainsAny(h, "/:@?#* \t") {
			return fmt.Errorf("go_proxy.allowed_hosts: %q must be a bare host name (no scheme, port or path) or \"*\"", h)
		}
	}
	c.GoProxy.AllowedHosts = c.GoProxyHosts()
	if c.Scanner.Workers < 1 {
		c.Scanner.Workers = 1
	}
	return c.validateUpstream()
}

// TrustedProxyPrefixes returns server.trusted_proxies parsed (Validate has
// already rejected malformed entries).
func (c *Config) TrustedProxyPrefixes() []netip.Prefix {
	p, _ := ParsePrefixes(c.Server.TrustedProxies)
	return p
}

// ParsePrefixes parses CIDRs; a bare IP means a single host. Empty entries
// are skipped.
func ParsePrefixes(list []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, s := range list {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, err
			}
			if p.Addr().Is4In6() {
				p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
			}
			out = append(out, p.Masked())
			continue
		}
		a, err := netip.ParseAddr(s)
		if err != nil {
			return nil, err
		}
		a = a.Unmap().WithZone("")
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	return out, nil
}

func applyEnv(c *Config) {
	str := func(key string, dst *string) {
		if v, ok := os.LookupEnv("ANCHORAGE_" + key); ok {
			*dst = v
		}
	}
	boolean := func(key string, dst *bool) {
		if v, ok := os.LookupEnv("ANCHORAGE_" + key); ok {
			*dst, _ = strconv.ParseBool(v)
		}
	}
	str("LISTEN", &c.Listen)
	boolean("UI_ANONYMOUS_BROWSE", &c.UI.AnonymousBrowse)
	str("EXTERNAL_URL", &c.ExternalURL)
	str("SECRET_KEY", &c.SecretKey)
	if v, ok := os.LookupEnv("ANCHORAGE_TRUSTED_PROXIES"); ok {
		c.Server.TrustedProxies = strings.Split(v, ",")
	}
	if v, ok := os.LookupEnv("ANCHORAGE_COMPOSER_PROXY_ALLOWED_HOSTS"); ok && strings.TrimSpace(v) != "" {
		c.ComposerProxy.AllowedHosts = strings.Split(v, ",")
	}
	if v, ok := os.LookupEnv("ANCHORAGE_NPM_PROXY_ALLOWED_HOSTS"); ok && strings.TrimSpace(v) != "" {
		c.NpmProxy.AllowedHosts = strings.Split(v, ",")
	}
	if v, ok := os.LookupEnv("ANCHORAGE_GO_PROXY_ALLOWED_HOSTS"); ok && strings.TrimSpace(v) != "" {
		c.GoProxy.AllowedHosts = strings.Split(v, ",")
	}
	applyUpstreamEnv(c)
	applyLimitsEnv(c)
	applyAccessEnv(c)
	str("DB_DRIVER", &c.Database.Driver)
	str("DB_PATH", &c.Database.Path)
	str("DB_DSN", &c.Database.DSN)
	str("STORAGE_DRIVER", &c.Storage.Driver)
	str("STORAGE_FS_ROOT", &c.Storage.Filesystem.Root)
	boolean("STORAGE_LOCK", &c.Storage.Lock)
	if v, ok := os.LookupEnv("ANCHORAGE_STORAGE_FS_ROOTS"); ok {
		c.Storage.AllowedFSRoots = nil
		for _, r := range strings.Split(v, ",") {
			if r = strings.TrimSpace(r); r != "" {
				c.Storage.AllowedFSRoots = append(c.Storage.AllowedFSRoots, r)
			}
		}
	}
	boolean("STORAGE_ALLOW_PRIVATE_ENDPOINTS", &c.Storage.AllowPrivateEndpoints)
	boolean("STORAGE_ALLOW_AMBIENT_CREDENTIALS", &c.Storage.AllowAmbientCredentials)
	str("S3_ENDPOINT", &c.Storage.S3.Endpoint)
	str("S3_REGION", &c.Storage.S3.Region)
	str("S3_BUCKET", &c.Storage.S3.Bucket)
	str("S3_ACCESS_KEY", &c.Storage.S3.AccessKey)
	str("S3_SECRET_KEY", &c.Storage.S3.SecretKey)
	str("S3_PREFIX", &c.Storage.S3.Prefix)
	boolean("S3_USE_SSL", &c.Storage.S3.UseSSL)
	boolean("S3_PATH_STYLE", &c.Storage.S3.PathStyle)
	boolean("S3_CREATE_BUCKET", &c.Storage.S3.CreateBucket)
	str("ADMIN_USERNAME", &c.Admin.Username)
	str("ADMIN_PASSWORD", &c.Admin.Password)
	str("PROJECT_CREATION", &c.Projects.CreationRestriction)
	if v, ok := os.LookupEnv("ANCHORAGE_PROJECT_DEFAULT_QUOTA_BYTES"); ok && strings.TrimSpace(v) != "" {
		c.Projects.DefaultQuotaBytes, _ = strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	}
	boolean("SCANNER_ENABLED", &c.Scanner.Enabled)
	str("SCANNER_OSV_URL", &c.Scanner.OSVURL)
	str("SCANNER_TRIVY_PATH", &c.Scanner.TrivyPath)
	str("GC_INTERVAL", &c.GC.Interval)
	str("STATS_RETENTION", &c.Stats.Retention)
	str("SESSION_TTL", &c.Auth.SessionTTL)
	str("REDIS_URL", &c.Redis.URL)
	str("REDIS_KEY_PREFIX", &c.Redis.KeyPrefix)
	str("CACHE_TTL", &c.Cache.TTL)
	if v, ok := os.LookupEnv("ANCHORAGE_CACHE_ENABLED"); ok && strings.TrimSpace(v) != "" {
		b, _ := strconv.ParseBool(v)
		c.Cache.Enabled = &b
	}
	boolean("NOTIFY_ALLOW_PRIVATE", &c.Notifications.AllowPrivateWebhooks)
	str("NOTIFY_TELEGRAM_API_URL", &c.Notifications.TelegramAPIURL)
	if v, ok := os.LookupEnv("ANCHORAGE_SCANNER_WORKERS"); ok {
		c.Scanner.Workers, _ = strconv.Atoi(v)
	}
	if v, ok := os.LookupEnv("ANCHORAGE_SCANNER_TRIVY_MAX_REPORT_BYTES"); ok {
		c.Scanner.TrivyMaxReportBytes, _ = strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	}
}

// DefaultRedisKeyPrefix is the default redis.key_prefix.
const DefaultRedisKeyPrefix = "anchorage:"

// DefaultCacheTTL is the default cache.ttl.
const DefaultCacheTTL = 5 * time.Minute

// RedisEnabled reports whether redis.url is set.
func (c *Config) RedisEnabled() bool { return strings.TrimSpace(c.Redis.URL) != "" }

// CacheEnabled reports whether records are cached in Redis: redis.url is
// set and cache.enabled is not false.
func (c *Config) CacheEnabled() bool {
	return c.RedisEnabled() && (c.Cache.Enabled == nil || *c.Cache.Enabled)
}

// CacheTTL returns cache.ttl (default DefaultCacheTTL).
func (c *Config) CacheTTL() time.Duration {
	if d, err := time.ParseDuration(c.Cache.TTL); err == nil && d > 0 {
		return d
	}
	return DefaultCacheTTL
}

// DefaultProjectQuotaBytes is the default projects.default_quota_bytes.
const DefaultProjectQuotaBytes int64 = 100 << 30

// ProjectDefaultQuota returns the quota of projects without an explicit
// one in bytes, 0 = unlimited (projects.default_quota_bytes).
func (c *Config) ProjectDefaultQuota() int64 {
	switch q := c.Projects.DefaultQuotaBytes; {
	case q > 0:
		return q
	case q < 0:
		return 0
	}
	return DefaultProjectQuotaBytes
}

// DefaultStatsRetention is the default stats.retention (30 days).
const DefaultStatsRetention = 720 * time.Hour

// StatsRetention returns stats.retention (default DefaultStatsRetention).
func (c *Config) StatsRetention() time.Duration {
	if d, err := time.ParseDuration(strings.TrimSpace(c.Stats.Retention)); err == nil && d >= time.Hour {
		return d
	}
	return DefaultStatsRetention
}

// SessionTTL returns auth.session_ttl (0 = the default, 12h).
func (c *Config) SessionTTL() time.Duration {
	d, err := time.ParseDuration(c.Auth.SessionTTL)
	if err != nil {
		return 0
	}
	return d
}
