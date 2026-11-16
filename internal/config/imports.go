package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// ImportsConfig configures server-side image imports from upstream
// registries (internal/imports).
type ImportsConfig struct {
	// MaxBytes caps the total size of one import (manifests, configs and
	// layers of every selected platform). Default 10 GiB.
	// ANCHORAGE_IMPORTS_MAX_BYTES
	MaxBytes int64 `yaml:"max_bytes"`
	// Workers is the number of imports run at the same time (default 2).
	// ANCHORAGE_IMPORTS_WORKERS
	Workers int `yaml:"workers"`
	// Timeout bounds one import (Go duration, default 2h).
	// ANCHORAGE_IMPORTS_TIMEOUT
	Timeout string `yaml:"timeout"`
	// AllowedRegistries lists the registry hosts images may be imported
	// from (exact host names; "*" = any public host). Connections to
	// private, loopback and link-local addresses are always refused.
	// Empty: DefaultImportRegistries. ANCHORAGE_IMPORTS_ALLOWED_REGISTRIES
	AllowedRegistries []string `yaml:"allowed_registries"`
}

// WatchConfig configures the new-version checks of upstream watches.
type WatchConfig struct {
	// Interval between two checks of a watch (Go duration, default 6h,
	// at least 5m; "0" disables the periodic check). ANCHORAGE_WATCH_INTERVAL
	Interval string `yaml:"interval"`
	// HostInterval is the minimum time between two requests to the same
	// upstream host (default 1s). ANCHORAGE_WATCH_HOST_INTERVAL
	HostInterval string `yaml:"host_interval"`
	// PackageHosts lists the package upstream hosts watches may query in
	// addition to the composer_proxy / npm_proxy allow lists ("*" = any
	// public host). Empty: DefaultWatchPackageHosts.
	// ANCHORAGE_WATCH_PACKAGE_HOSTS
	PackageHosts []string `yaml:"package_hosts"`
}

// DefaultImportRegistries is the default imports.allowed_registries.
var DefaultImportRegistries = []string{"docker.io", "registry-1.docker.io", "ghcr.io", "quay.io", "registry.k8s.io", "gcr.io", "mcr.microsoft.com", "public.ecr.aws"}

// DefaultWatchPackageHosts is the default watch.package_hosts.
var DefaultWatchPackageHosts = []string{"pypi.org", "proxy.golang.org", "repo.packagist.org", "packagist.org", "registry.npmjs.org"}

// Defaults of imports.* and watch.*.
const (
	DefaultImportMaxBytes    int64 = 10 << 30
	DefaultImportWorkers           = 2
	DefaultImportTimeout           = 2 * time.Hour
	DefaultWatchInterval           = 6 * time.Hour
	DefaultWatchHostInterval       = time.Second
	MinWatchInterval               = 5 * time.Minute
)

// ImportMaxBytes returns imports.max_bytes (default DefaultImportMaxBytes).
func (c *Config) ImportMaxBytes() int64 {
	if c.Imports.MaxBytes > 0 {
		return c.Imports.MaxBytes
	}
	return DefaultImportMaxBytes
}

// ImportWorkers returns imports.workers (default 2).
func (c *Config) ImportWorkers() int {
	if c.Imports.Workers > 0 {
		return c.Imports.Workers
	}
	return DefaultImportWorkers
}

// ImportTimeout returns imports.timeout (default 2h).
func (c *Config) ImportTimeout() time.Duration {
	if d, err := time.ParseDuration(strings.TrimSpace(c.Imports.Timeout)); err == nil && d > 0 {
		return d
	}
	return DefaultImportTimeout
}

// ImportRegistries returns the normalized allow list (never empty).
func (c *Config) ImportRegistries() []string {
	return hostList(c.Imports.AllowedRegistries, DefaultImportRegistries)
}

// WatchPackageHosts returns the normalized watch.package_hosts list.
func (c *Config) WatchPackageHosts() []string {
	return hostList(c.Watch.PackageHosts, DefaultWatchPackageHosts)
}

// WatchInterval returns watch.interval: 0 when disabled.
func (c *Config) WatchInterval() time.Duration {
	s := strings.TrimSpace(c.Watch.Interval)
	if s == "" {
		return DefaultWatchInterval
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return 0
	}
	if d < MinWatchInterval {
		return MinWatchInterval
	}
	return d
}

// WatchHostInterval returns watch.host_interval (default 1s).
func (c *Config) WatchHostInterval() time.Duration {
	if d, err := time.ParseDuration(strings.TrimSpace(c.Watch.HostInterval)); err == nil && d >= 0 {
		return d
	}
	return DefaultWatchHostInterval
}

func hostList(in, def []string) []string {
	var out []string
	for _, h := range in {
		if h = normHost(h); h != "" {
			out = append(out, h)
		}
	}
	if len(out) == 0 {
		out = append(out, def...)
	}
	return out
}

// validateUpstream checks imports.* and watch.*.
func (c *Config) validateUpstream() error {
	for _, l := range []struct {
		key  string
		list []string
	}{{"imports.allowed_registries", c.Imports.AllowedRegistries}, {"watch.package_hosts", c.Watch.PackageHosts}} {
		for _, h := range l.list {
			if h = normHost(h); h != "" && h != "*" && strings.ContainsAny(h, "/:@?#* \t") {
				return fmt.Errorf("%s: %q must be a bare host name (no scheme, port or path) or \"*\"", l.key, h)
			}
		}
	}
	if c.Imports.MaxBytes < 0 {
		return fmt.Errorf("imports.max_bytes must not be negative")
	}
	if c.Imports.Workers < 0 || c.Imports.Workers > 64 {
		return fmt.Errorf("imports.workers: 0–64")
	}
	if s := strings.TrimSpace(c.Imports.Timeout); s != "" {
		if d, err := time.ParseDuration(s); err != nil || d < time.Minute {
			return fmt.Errorf("imports.timeout: a Go duration of at least 1m, e.g. 2h")
		}
	}
	if s := strings.TrimSpace(c.Watch.Interval); s != "" && s != "0" {
		if d, err := time.ParseDuration(s); err != nil || d < 0 {
			return fmt.Errorf("watch.interval: a positive Go duration (e.g. 6h) or 0 to disable")
		}
	}
	if s := strings.TrimSpace(c.Watch.HostInterval); s != "" {
		if d, err := time.ParseDuration(s); err != nil || d < 0 {
			return fmt.Errorf("watch.host_interval: a non-negative Go duration, e.g. 1s")
		}
	}
	return nil
}

func applyUpstreamEnv(c *Config) {
	list := func(key string, dst *[]string) {
		if v, ok := os.LookupEnv("ANCHORAGE_" + key); ok && strings.TrimSpace(v) != "" {
			*dst = strings.Split(v, ",")
		}
	}
	str := func(key string, dst *string) {
		if v, ok := os.LookupEnv("ANCHORAGE_" + key); ok {
			*dst = v
		}
	}
	list("IMPORTS_ALLOWED_REGISTRIES", &c.Imports.AllowedRegistries)
	list("WATCH_PACKAGE_HOSTS", &c.Watch.PackageHosts)
	str("IMPORTS_TIMEOUT", &c.Imports.Timeout)
	str("WATCH_INTERVAL", &c.Watch.Interval)
	str("WATCH_HOST_INTERVAL", &c.Watch.HostInterval)
	if v, ok := os.LookupEnv("ANCHORAGE_IMPORTS_MAX_BYTES"); ok {
		c.Imports.MaxBytes, _ = strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	}
	if v, ok := os.LookupEnv("ANCHORAGE_IMPORTS_WORKERS"); ok {
		c.Imports.Workers, _ = strconv.Atoi(strings.TrimSpace(v))
	}
}
