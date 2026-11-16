package config

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestNoDefaultAdminPassword(t *testing.T) {
	if p := Default().Admin.Password; p != "" {
		t.Fatalf("default admin password must be empty, got %q", p)
	}
}

func TestProjectCreationRestriction(t *testing.T) {
	c, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if c.Projects.CreationRestriction != CreationEveryone {
		t.Fatalf("default: %q", c.Projects.CreationRestriction)
	}

	path := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(path, []byte("projects:\n  creation_restriction: admin_only\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if c, err = Load(path); err != nil || c.Projects.CreationRestriction != CreationAdminOnly {
		t.Fatalf("yaml: %v %+v", err, c)
	}

	t.Setenv("ANCHORAGE_PROJECT_CREATION", "everyone")
	if c, err = Load(path); err != nil || c.Projects.CreationRestriction != CreationEveryone {
		t.Fatalf("env override: %v %+v", err, c)
	}
	t.Setenv("ANCHORAGE_PROJECT_CREATION", "nobody")
	if _, err = Load(""); err == nil {
		t.Fatal("invalid value accepted")
	}
}

func TestTrustedProxies(t *testing.T) {
	c, err := Load("")
	if err != nil || len(c.TrustedProxyPrefixes()) != 0 {
		t.Fatalf("default: %v %v", err, c.TrustedProxyPrefixes())
	}
	path := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(path, []byte("server:\n  trusted_proxies: [\"10.0.0.0/8\", \"192.168.1.5\", \"fd00::/8\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if c, err = Load(path); err != nil {
		t.Fatal(err)
	}
	got := fmt.Sprint(c.TrustedProxyPrefixes())
	if got != "[10.0.0.0/8 192.168.1.5/32 fd00::/8]" {
		t.Fatalf("yaml: %s", got)
	}
	t.Setenv("ANCHORAGE_TRUSTED_PROXIES", " 172.16.0.0/12 , ::1 ")
	if c, err = Load(path); err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(c.TrustedProxyPrefixes()); got != "[172.16.0.0/12 ::1/128]" {
		t.Fatalf("env: %s", got)
	}
	t.Setenv("ANCHORAGE_TRUSTED_PROXIES", "10.0.0.0/33")
	if _, err = Load(""); err == nil {
		t.Fatal("invalid CIDR accepted")
	}
	t.Setenv("ANCHORAGE_TRUSTED_PROXIES", "")
	if c, err = Load(""); err != nil || len(c.TrustedProxyPrefixes()) != 0 {
		t.Fatalf("empty env: %v", err)
	}
}

func TestComposerProxyAllowedHosts(t *testing.T) {
	c, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(c.ComposerProxy.AllowedHosts) != fmt.Sprint(DefaultComposerProxyHosts) {
		t.Fatalf("default: %v", c.ComposerProxy.AllowedHosts)
	}
	for host, want := range map[string]bool{"repo.packagist.org": true, "REPO.Packagist.org.": true, "mirrors.tencent.com": true,
		"evil.example.com": false, "": false, "packagist.org.evil.com": false} {
		if got := c.ComposerProxyHostAllowed(host); got != want {
			t.Errorf("default %q: %v", host, got)
		}
	}
	// Zero config (no Validate) falls back to the defaults too.
	if !(&Config{}).ComposerProxyHostAllowed("repo.packagist.org") {
		t.Error("zero config")
	}

	path := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(path, []byte("composer_proxy:\n  allowed_hosts: [Mirror.Corp.example]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if c, err = Load(path); err != nil || !c.ComposerProxyHostAllowed("mirror.corp.example") || c.ComposerProxyHostAllowed("repo.packagist.org") {
		t.Fatalf("yaml: %v %v", err, c.ComposerProxy.AllowedHosts)
	}

	t.Setenv("ANCHORAGE_COMPOSER_PROXY_ALLOWED_HOSTS", " a.example , ,b.example")
	if c, err = Load(path); err != nil || fmt.Sprint(c.ComposerProxy.AllowedHosts) != "[a.example b.example]" {
		t.Fatalf("env: %v %v", err, c.ComposerProxy.AllowedHosts)
	}
	t.Setenv("ANCHORAGE_COMPOSER_PROXY_ALLOWED_HOSTS", "*")
	if c, err = Load(""); err != nil || !c.ComposerProxyHostAllowed("anything.example") {
		t.Fatalf("wildcard: %v %v", err, c.ComposerProxy.AllowedHosts)
	}
	// Empty env (docker-compose pass-through of an unset variable) keeps the default.
	t.Setenv("ANCHORAGE_COMPOSER_PROXY_ALLOWED_HOSTS", "")
	if c, err = Load(""); err != nil || fmt.Sprint(c.ComposerProxy.AllowedHosts) != fmt.Sprint(DefaultComposerProxyHosts) {
		t.Fatalf("empty env: %v %v", err, c.ComposerProxy.AllowedHosts)
	}
	for _, bad := range []string{"https://repo.packagist.org", "host:443", "a/b", "*.example.com"} {
		t.Setenv("ANCHORAGE_COMPOSER_PROXY_ALLOWED_HOSTS", bad)
		if _, err := Load(""); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestGoProxyAllowedHosts(t *testing.T) {
	c, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(c.GoProxy.AllowedHosts) != "[proxy.golang.org]" || !c.GoProxyHostAllowed("Proxy.Golang.org.") || c.GoProxyHostAllowed("goproxy.io") {
		t.Fatalf("default: %v", c.GoProxy.AllowedHosts)
	}
	if !(&Config{}).GoProxyHostAllowed("proxy.golang.org") {
		t.Error("zero config")
	}
	path := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(path, []byte("go_proxy:\n  allowed_hosts: [goproxy.corp.example]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if c, err = Load(path); err != nil || !c.GoProxyHostAllowed("goproxy.corp.example") || c.GoProxyHostAllowed("proxy.golang.org") {
		t.Fatalf("yaml: %v %v", err, c.GoProxy.AllowedHosts)
	}
	t.Setenv("ANCHORAGE_GO_PROXY_ALLOWED_HOSTS", "a.example, goproxy.cn")
	if c, err = Load(path); err != nil || fmt.Sprint(c.GoProxy.AllowedHosts) != "[a.example goproxy.cn]" {
		t.Fatalf("env: %v %v", err, c.GoProxy.AllowedHosts)
	}
	t.Setenv("ANCHORAGE_GO_PROXY_ALLOWED_HOSTS", "https://proxy.golang.org")
	if _, err := Load(""); err == nil {
		t.Error("URL accepted as a host")
	}
}

func TestStatsRetentionConfig(t *testing.T) {
	c := Default()
	if c.StatsRetention() != 30*24*time.Hour || c.Validate() != nil {
		t.Fatalf("default %v %v", c.StatsRetention(), c.Validate())
	}
	t.Setenv("ANCHORAGE_STATS_RETENTION", "1440h")
	c, err := Load("")
	if err != nil || c.StatsRetention() != 60*24*time.Hour {
		t.Fatalf("env: %v %v", err, c)
	}
	for _, bad := range []string{"x", "10m"} {
		c.Stats.Retention = bad
		if c.Validate() == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestProjectDefaultQuota(t *testing.T) {
	c, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if got := c.ProjectDefaultQuota(); got != 100<<30 {
		t.Fatalf("default: %d", got)
	}
	t.Setenv("ANCHORAGE_PROJECT_DEFAULT_QUOTA_BYTES", "1048576")
	if c, err = Load(""); err != nil || c.ProjectDefaultQuota() != 1<<20 {
		t.Fatalf("env: %v %d", err, c.ProjectDefaultQuota())
	}
	t.Setenv("ANCHORAGE_PROJECT_DEFAULT_QUOTA_BYTES", "-1")
	if c, err = Load(""); err != nil || c.ProjectDefaultQuota() != 0 {
		t.Fatalf("unlimited: %v %d", err, c.ProjectDefaultQuota())
	}
}
