package config

import (
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"
)

// AccessConfig configures network-based access shortcuts (access.*).
type AccessConfig struct {
	// TrustedPullNetworks lists CIDRs or single IPs that may read and pull
	// from ANY project — private ones included — without authentication.
	// It is meant for trusted internal networks that reach Anchorage
	// directly (CI runners, a Kubernetes pod/service CIDR, an office range):
	// a `docker pull` / `pip install` / `go get` from such an address
	// succeeds on a private repository with no credentials. Push, delete and
	// every management action still require a real login; the shortcut only
	// ever grants read and pull. Behind a reverse proxy the address compared
	// is the client address resolved through server.trusted_proxies
	// (X-Forwarded-For / X-Real-IP), so set trusted_proxies too. Empty: off.
	// ANCHORAGE_ACCESS_TRUSTED_PULL_NETWORKS (comma-separated).
	TrustedPullNetworks []string `yaml:"trusted_pull_networks"`
}

// Ban defaults.
const (
	// DefaultBanDuration is how long a tripped IP stays banned.
	DefaultBanDuration = 15 * time.Minute
)

// BanRule trips a ban when a client IP makes more than Max requests within
// Window. Several rules let short bursts and sustained floods be caught with
// different thresholds (e.g. a 5-minute and a 10-minute window).
type BanRule struct {
	Window string `yaml:"window"` // Go duration, e.g. "5m"
	Max    int    `yaml:"max"`    // request count that trips the ban
}

// BanConfig configures the per-IP abuse ban (limits.ban). It sits in front
// of authentication: a banned IP is refused with 429 before any credential
// check or rate bucket, which cheaply sheds a flood. It is OFF by default —
// automatic IP bans can lock out a whole office or CI fleet behind one NAT,
// so enable it deliberately and keep legitimate shared egress IPs in
// whitelist. Trusted proxies (server.trusted_proxies) are never banned.
type BanConfig struct {
	// Enabled turns the ban on. Default false. ANCHORAGE_LIMITS_BAN_ENABLED
	Enabled *bool `yaml:"enabled"`
	// Duration is how long a banned IP stays blocked (Go duration).
	// Default 15m. ANCHORAGE_LIMITS_BAN_DURATION
	Duration string `yaml:"duration"`
	// Whitelist lists CIDRs or IPs that are never counted or banned (shared
	// NAT egress, CI runners, monitoring). ANCHORAGE_LIMITS_BAN_WHITELIST
	// (comma-separated).
	Whitelist []string `yaml:"whitelist"`
	// Rules are the trip conditions; when any one is exceeded the IP is
	// banned. Empty (with Enabled): DefaultBanRules.
	// ANCHORAGE_LIMITS_BAN_RULES as "5m:6000,10m:10000".
	Rules []BanRule `yaml:"rules"`
}

// DefaultBanRules are used when the ban is enabled without explicit rules:
// 6000 requests in 5 minutes (20 rps sustained) or 10000 in 10 minutes.
// They are deliberately high so normal clients and busy CI never trip them.
func DefaultBanRules() []BanRule {
	return []BanRule{{Window: "5m", Max: 6000}, {Window: "10m", Max: 10000}}
}

// BanRuleParsed is a validated rule with its window as a duration.
type BanRuleParsed struct {
	Window time.Duration
	Max    int
}

// TrustedPullPrefixes returns access.trusted_pull_networks parsed (Validate
// has already rejected malformed entries).
func (c *Config) TrustedPullPrefixes() []netip.Prefix {
	p, _ := ParsePrefixes(c.Access.TrustedPullNetworks)
	return p
}

// BanEnabled reports whether the per-IP abuse ban is on (default false).
func (c *Config) BanEnabled() bool {
	return c.Limits.Ban.Enabled != nil && *c.Limits.Ban.Enabled
}

// BanDuration returns limits.ban.duration (default DefaultBanDuration).
func (c *Config) BanDuration() time.Duration {
	if d, err := time.ParseDuration(strings.TrimSpace(c.Limits.Ban.Duration)); err == nil && d > 0 {
		return d
	}
	return DefaultBanDuration
}

// BanWhitelistPrefixes returns limits.ban.whitelist parsed.
func (c *Config) BanWhitelistPrefixes() []netip.Prefix {
	p, _ := ParsePrefixes(c.Limits.Ban.Whitelist)
	return p
}

// BanRulesEffective returns the ban rules with defaults applied, skipping
// malformed entries (Validate has already rejected those).
func (c *Config) BanRulesEffective() []BanRuleParsed {
	rules := c.Limits.Ban.Rules
	if len(rules) == 0 {
		rules = DefaultBanRules()
	}
	var out []BanRuleParsed
	for _, r := range rules {
		d, err := time.ParseDuration(strings.TrimSpace(r.Window))
		if err != nil || d <= 0 || r.Max <= 0 {
			continue
		}
		out = append(out, BanRuleParsed{Window: d, Max: r.Max})
	}
	return out
}

func (c *Config) validateAccess() error {
	if _, err := ParsePrefixes(c.Access.TrustedPullNetworks); err != nil {
		return fmt.Errorf("access.trusted_pull_networks: %w", err)
	}
	b := c.Limits.Ban
	if s := strings.TrimSpace(b.Duration); s != "" {
		if d, err := time.ParseDuration(s); err != nil || d <= 0 {
			return fmt.Errorf("limits.ban.duration: a positive Go duration such as 15m")
		}
	}
	if _, err := ParsePrefixes(b.Whitelist); err != nil {
		return fmt.Errorf("limits.ban.whitelist: %w", err)
	}
	for i, r := range b.Rules {
		if d, err := time.ParseDuration(strings.TrimSpace(r.Window)); err != nil || d <= 0 {
			return fmt.Errorf("limits.ban.rules[%d].window: a positive Go duration such as 5m", i)
		}
		if r.Max <= 0 {
			return fmt.Errorf("limits.ban.rules[%d].max: must be a positive request count", i)
		}
	}
	return nil
}

func applyAccessEnv(c *Config) {
	if v, ok := os.LookupEnv("ANCHORAGE_ACCESS_TRUSTED_PULL_NETWORKS"); ok {
		c.Access.TrustedPullNetworks = splitList(v)
	}
	if v, ok := os.LookupEnv("ANCHORAGE_LIMITS_BAN_ENABLED"); ok && strings.TrimSpace(v) != "" {
		b, _ := strconv.ParseBool(strings.TrimSpace(v))
		c.Limits.Ban.Enabled = &b
	}
	if v, ok := os.LookupEnv("ANCHORAGE_LIMITS_BAN_DURATION"); ok {
		c.Limits.Ban.Duration = v
	}
	if v, ok := os.LookupEnv("ANCHORAGE_LIMITS_BAN_WHITELIST"); ok {
		c.Limits.Ban.Whitelist = splitList(v)
	}
	if v, ok := os.LookupEnv("ANCHORAGE_LIMITS_BAN_RULES"); ok && strings.TrimSpace(v) != "" {
		c.Limits.Ban.Rules = parseBanRules(v)
	}
}

// parseBanRules parses "5m:6000,10m:10000" into rules (malformed pairs are
// skipped; Validate checks the result).
func parseBanRules(v string) []BanRule {
	var out []BanRule
	for _, part := range strings.Split(v, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		win, maxStr, ok := strings.Cut(part, ":")
		if !ok {
			continue
		}
		n, err := strconv.Atoi(strings.TrimSpace(maxStr))
		if err != nil {
			continue
		}
		out = append(out, BanRule{Window: strings.TrimSpace(win), Max: n})
	}
	return out
}

// splitList splits a comma-separated env value, trimming blanks.
func splitList(v string) []string {
	var out []string
	for _, s := range strings.Split(v, ",") {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}
