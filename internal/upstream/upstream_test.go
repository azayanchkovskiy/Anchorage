package upstream

import (
	"net/netip"
	"testing"
)

func TestParseRef(t *testing.T) {
	dg := "sha256:" + "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	cases := []struct {
		in, registry, host, repo, tag, digest, str string
	}{
		{"nginx", "docker.io", "registry-1.docker.io", "library/nginx", "latest", "", "docker.io/library/nginx:latest"},
		{"nginx:1.27", "docker.io", "registry-1.docker.io", "library/nginx", "1.27", "", "docker.io/library/nginx:1.27"},
		{"docker.io/library/nginx:1.27", "docker.io", "registry-1.docker.io", "library/nginx", "1.27", "", ""},
		{"index.docker.io/bitnami/redis:7", "docker.io", "registry-1.docker.io", "bitnami/redis", "7", "", ""},
		{"registry-1.docker.io/nginx", "docker.io", "registry-1.docker.io", "library/nginx", "latest", "", ""},
		{"ghcr.io/org/app@" + dg, "ghcr.io", "ghcr.io", "org/app", "", dg, "ghcr.io/org/app@" + dg},
		{"quay.io/org/app:v1@" + dg, "quay.io", "quay.io", "org/app", "v1", dg, ""},
		{"localhost:5000/team/app:dev", "localhost:5000", "localhost:5000", "team/app", "dev", "", ""},
		{"registry.k8s.io/pause:3.9", "registry.k8s.io", "registry.k8s.io", "pause", "3.9", "", ""},
		{"https://ghcr.io/org/app:1", "ghcr.io", "ghcr.io", "org/app", "1", "", ""},
	}
	for _, c := range cases {
		r, err := ParseRef(c.in)
		if err != nil {
			t.Fatalf("%s: %v", c.in, err)
		}
		if r.Registry != c.registry || r.Host != c.host || r.Repository != c.repo || r.Tag != c.tag || r.Digest != c.digest {
			t.Fatalf("%s: %+v", c.in, r)
		}
		if c.str != "" && r.String() != c.str {
			t.Fatalf("%s: String %s", c.in, r.String())
		}
	}
	for _, bad := range []string{"", "Nginx", "nginx:", "nginx@sha256:12", "http://docker.io/nginx", "a b", "ghcr.io/", "nginx:a/b", "x?y"} {
		if _, err := ParseRef(bad); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
}

func TestVersions(t *testing.T) {
	order := []string{"1.0.0-alpha", "1.0.0-rc.1", "1.0.0", "1.0.0.post1", "1.0.1", "1.2", "1.10", "2.0.0b1", "2.0.0", "v2.1.0"}
	for i := 0; i+1 < len(order); i++ {
		if CompareVersions(order[i], order[i+1]) >= 0 || CompareVersions(order[i+1], order[i]) <= 0 {
			t.Fatalf("%s < %s", order[i], order[i+1])
		}
	}
	if CompareVersions("1.0", "1.0.0") != 0 || CompareVersions("v1.2.3", "1.2.3") != 0 || CompareVersions("1.0+build", "1.0") != 0 {
		t.Fatal("equal versions")
	}
	for v, pre := range map[string]bool{"1.0": false, "1.0rc1": true, "1.0.0-beta.2": true, "2.0.dev3": true, "1.0.post1": false,
		"v0.0.0-20240102030405-abcdefabcdef": true, "1.27-alpine": false, "1.27-bookworm": false, "3.9.0a1": true} {
		if IsPrerelease(v) != pre {
			t.Fatalf("IsPrerelease(%s) != %v", v, pre)
		}
	}
	if got := NewestVersion("1.0", []string{"0.9", "1.1", "1.2rc1", "1.1.5", "x"}); got != "1.1.5" {
		t.Fatalf("NewestVersion: %s", got)
	}
	if got := NewestVersion("1.2rc1", []string{"1.2rc2", "1.1"}); got != "1.2rc2" {
		t.Fatalf("pre: %s", got)
	}
	tags := []string{"1.27", "1.27.3", "1.28", "1.28-alpine", "1.29-rc1", "latest", "2", "v1.30", "1.28.1"}
	if got := NewestTag("1.27", tags); got != "1.28" {
		t.Fatalf("1.27: %s", got)
	}
	if got := NewestTag("1.27.3", tags); got != "1.28.1" {
		t.Fatalf("1.27.3: %s", got)
	}
	if got := NewestTag("1.27-alpine", tags); got != "1.28-alpine" {
		t.Fatalf("alpine: %s", got)
	}
	if got := NewestTag("1.28-rc1", tags); got != "1.29-rc1" {
		t.Fatalf("rc: %s", got)
	}
	if got := NewestTag("latest", tags); got != "" {
		t.Fatalf("latest: %s", got)
	}
}

func TestChallengeAndHosts(t *testing.T) {
	s, p := parseChallenge(`Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:library/nginx:pull"`)
	if s != "bearer" || p["realm"] != "https://auth.docker.io/token" || p["service"] != "registry.docker.io" || p["scope"] != "repository:library/nginx:pull" {
		t.Fatalf("%s %v", s, p)
	}
	if !HostAllowed([]string{"docker.io"}, "Docker.IO.") || HostAllowed([]string{"docker.io"}, "evil.io") || !HostAllowed([]string{"*"}, "x.y") {
		t.Fatal("HostAllowed")
	}
	for a, ok := range map[string]bool{"8.8.8.8": true, "127.0.0.1": false, "10.1.2.3": false, "169.254.169.254": false, "::1": false,
		"2606:4700::1111": true, "100.64.1.1": false, "::ffff:127.0.0.1": false} {
		if PublicAddr(netip.MustParseAddr(a)) != ok {
			t.Fatalf("PublicAddr(%s)", a)
		}
	}
	if EscapeGoModule("github.com/Azure/SDK") != "github.com/!azure/!s!d!k" {
		t.Fatal("EscapeGoModule")
	}
	if nextLink("https://r.io/v2/a/tags/list?n=1", `</v2/a/tags/list?n=1&last=x>; rel="next"`) != "https://r.io/v2/a/tags/list?n=1&last=x" ||
		nextLink("https://r.io/v2/a/tags/list", `<https://evil.io/x>; rel="next"`) != "" {
		t.Fatal("nextLink")
	}
}
