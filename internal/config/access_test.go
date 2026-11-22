package config

import (
	"net/netip"
	"testing"
	"time"
)

func TestTrustedPullPrefixes(t *testing.T) {
	c := Default()
	c.Access.TrustedPullNetworks = []string{"10.0.0.0/8", "192.168.1.5"}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	p := c.TrustedPullPrefixes()
	if len(p) != 2 {
		t.Fatalf("got %d prefixes, want 2", len(p))
	}
	if !p[0].Contains(netip.MustParseAddr("10.1.2.3")) {
		t.Error("10.0.0.0/8 should contain 10.1.2.3")
	}
	if p[1].Bits() != 32 {
		t.Errorf("bare IP should be /32, got /%d", p[1].Bits())
	}
}

func TestTrustedPullInvalid(t *testing.T) {
	c := Default()
	c.Access.TrustedPullNetworks = []string{"not-an-ip"}
	if err := c.Validate(); err == nil {
		t.Fatal("expected validation error for a malformed network")
	}
}

func TestBanDefaults(t *testing.T) {
	c := Default()
	if c.BanEnabled() {
		t.Fatal("ban must be off by default")
	}
	if c.BanDuration() != DefaultBanDuration {
		t.Fatalf("default ban duration = %v", c.BanDuration())
	}
	on := true
	c.Limits.Ban.Enabled = &on
	if !c.BanEnabled() {
		t.Fatal("ban should be enabled")
	}
	rules := c.BanRulesEffective()
	if len(rules) != 2 {
		t.Fatalf("default rules = %d, want 2", len(rules))
	}
	if rules[0].Window != 5*time.Minute || rules[0].Max != 6000 {
		t.Errorf("unexpected first default rule: %+v", rules[0])
	}
}

func TestBanCustomRulesAndValidation(t *testing.T) {
	c := Default()
	on := true
	c.Limits.Ban.Enabled = &on
	c.Limits.Ban.Duration = "30m"
	c.Limits.Ban.Whitelist = []string{"203.0.113.0/24"}
	c.Limits.Ban.Rules = []BanRule{{Window: "1m", Max: 500}}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if c.BanDuration() != 30*time.Minute {
		t.Fatalf("duration = %v", c.BanDuration())
	}
	if wl := c.BanWhitelistPrefixes(); len(wl) != 1 || !wl[0].Contains(netip.MustParseAddr("203.0.113.7")) {
		t.Fatalf("whitelist = %v", wl)
	}
	rules := c.BanRulesEffective()
	if len(rules) != 1 || rules[0].Window != time.Minute || rules[0].Max != 500 {
		t.Fatalf("rules = %+v", rules)
	}

	// Invalid: bad window.
	c.Limits.Ban.Rules = []BanRule{{Window: "nope", Max: 1}}
	if err := c.Validate(); err == nil {
		t.Fatal("expected error for a malformed ban window")
	}
	// Invalid: non-positive max.
	c.Limits.Ban.Rules = []BanRule{{Window: "1m", Max: 0}}
	if err := c.Validate(); err == nil {
		t.Fatal("expected error for a non-positive ban max")
	}
}

func TestBanEnvOverrides(t *testing.T) {
	t.Setenv("ANCHORAGE_LIMITS_BAN_ENABLED", "true")
	t.Setenv("ANCHORAGE_LIMITS_BAN_DURATION", "20m")
	t.Setenv("ANCHORAGE_LIMITS_BAN_WHITELIST", "10.0.0.0/8, 127.0.0.1")
	t.Setenv("ANCHORAGE_LIMITS_BAN_RULES", "5m:6000,10m:10000")
	t.Setenv("ANCHORAGE_ACCESS_TRUSTED_PULL_NETWORKS", "172.16.0.0/12")
	c := Default()
	applyEnv(c)
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if !c.BanEnabled() || c.BanDuration() != 20*time.Minute {
		t.Fatalf("env ban not applied: enabled=%v dur=%v", c.BanEnabled(), c.BanDuration())
	}
	if len(c.BanWhitelistPrefixes()) != 2 {
		t.Fatalf("whitelist = %v", c.BanWhitelistPrefixes())
	}
	if len(c.BanRulesEffective()) != 2 {
		t.Fatalf("rules = %v", c.BanRulesEffective())
	}
	if len(c.TrustedPullPrefixes()) != 1 {
		t.Fatalf("trusted pull = %v", c.TrustedPullPrefixes())
	}
}

