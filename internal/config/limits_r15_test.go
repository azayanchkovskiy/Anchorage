package config

import (
	"os"
	"testing"
	"time"
)

// R15: config.example.yaml loads and documents the built-in defaults of
// the limits and timeouts; env variables override them.
func TestR15ExampleLimitsMatchDefaults(t *testing.T) {
	c, err := Load("../../config.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	d := Default()
	if c.ReadHeaderTimeout() != d.ReadHeaderTimeout() || c.IdleTimeout() != d.IdleTimeout() ||
		c.BodyIdleTimeout() != d.BodyIdleTimeout() || c.WriteIdleTimeout() != d.WriteIdleTimeout() ||
		c.MaxHeaderBytes() != d.MaxHeaderBytes() {
		t.Fatalf("example timeouts differ from defaults: %+v", c.Server)
	}
	if got, want := c.EffectiveLimits(), d.EffectiveLimits(); got.IPRPS != want.IPRPS || got.IPBurst != want.IPBurst ||
		got.APIRPS != want.APIRPS || got.APIBurst != want.APIBurst || got.RegistryRPS != want.RegistryRPS ||
		got.RegistryBurst != want.RegistryBurst || got.ExpensiveRPS != want.ExpensiveRPS || got.ExpensiveBurst != want.ExpensiveBurst ||
		got.RobotFactor != want.RobotFactor || got.UserFactor != want.UserFactor || got.MaxConcurrentPerIP != want.MaxConcurrentPerIP ||
		got.MaxConcurrent != want.MaxConcurrent || got.MaxUploadsPerIP != want.MaxUploadsPerIP {
		t.Fatalf("example limits %+v differ from defaults %+v", got, want)
	}
	if !c.LimitsEnabled() || !d.LimitsEnabled() {
		t.Fatal("limits must be on by default")
	}
	if l := c.Limits.Login; l.FreeFailures != 5 || LoginDuration(l.BackoffBase) != time.Second || LoginDuration(l.BackoffMax) != 5*time.Minute ||
		LoginDuration(l.FailureWindow) != 15*time.Minute || l.IPMaxFailures != 50 || LoginDuration(l.IPWindow) != 5*time.Minute ||
		l.UserMaxFailures != 100 || LoginDuration(l.UserLockout) != 15*time.Minute {
		t.Fatalf("example login limits: %+v", l)
	}
}

func TestR15LimitsEnvAndValidation(t *testing.T) {
	t.Setenv("ANCHORAGE_LIMITS_ENABLED", "false")
	t.Setenv("ANCHORAGE_LIMITS_REGISTRY_RPS", "-1")
	t.Setenv("ANCHORAGE_LIMITS_API_BURST", "7")
	t.Setenv("ANCHORAGE_BODY_IDLE_TIMEOUT", "5s")
	t.Setenv("ANCHORAGE_LOGIN_USER_MAX_FAILURES", "-1")
	c, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	l := c.EffectiveLimits()
	if c.LimitsEnabled() || l.RegistryRPS != 0 || l.APIBurst != 7 || l.APIRPS != DefaultAPIRPS || c.BodyIdleTimeout() != 5*time.Second ||
		c.Limits.Login.UserMaxFailures != -1 {
		t.Fatalf("env: %+v %+v", l, c.Server)
	}
	os.Unsetenv("ANCHORAGE_LIMITS_ENABLED")
	t.Setenv("ANCHORAGE_IDLE_TIMEOUT", "soon")
	if _, err := Load(""); err == nil {
		t.Fatal("invalid duration accepted")
	}
	t.Setenv("ANCHORAGE_IDLE_TIMEOUT", "")
	t.Setenv("ANCHORAGE_MAX_HEADER_BYTES", "100")
	if _, err := Load(""); err == nil {
		t.Fatal("tiny max_header_bytes accepted")
	}
}
