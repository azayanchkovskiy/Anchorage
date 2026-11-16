package upstream

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// Package formats with an upstream version list.
const (
	FormatPyPI     = "pypi"
	FormatComposer = "composer"
	FormatNpm      = "npm"
	FormatGo       = "go"
)

// DefaultPackageUpstream is the public upstream of each package format.
var DefaultPackageUpstream = map[string]string{
	FormatPyPI:     "https://pypi.org",
	FormatComposer: "https://repo.packagist.org",
	FormatNpm:      "https://registry.npmjs.org",
	FormatGo:       "https://proxy.golang.org",
}

// MaxVersionDoc bounds a version document (npm packuments are big).
const MaxVersionDoc = 64 << 20

// PackageVersions lists the published versions of package name at the
// upstream base URL (format: pypi, composer, npm, go). Yanked PyPI
// releases, Composer dev branches and deprecated-only npm versions are
// left out.
func PackageVersions(ctx context.Context, c *http.Client, format, base, name string) ([]string, error) {
	base = strings.TrimRight(base, "/")
	if c == nil {
		c = guardedDefault()
	}
	switch format {
	case FormatPyPI:
		return pypiVersions(ctx, c, base, name)
	case FormatComposer:
		return packagistVersions(ctx, c, base, name)
	case FormatNpm:
		return npmVersions(ctx, c, base, name)
	case FormatGo:
		return goVersions(ctx, c, base, name)
	}
	return nil, fmt.Errorf("unsupported package format %q", format)
}

func get(ctx context.Context, c *http.Client, u, accept string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	req.Header.Set("User-Agent", "Anchorage (upstream version check)")
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		drain(resp)
		return nil, &Error{Status: resp.StatusCode, URL: u}
	}
	return resp, nil
}

func getJSON(ctx context.Context, c *http.Client, u, accept string, v any) error {
	resp, err := get(ctx, c, u, accept)
	if err != nil {
		return err
	}
	defer drain(resp)
	if err := json.NewDecoder(io.LimitReader(resp.Body, MaxVersionDoc)).Decode(v); err != nil {
		return fmt.Errorf("%s: %w", u, err)
	}
	return nil
}

func pypiVersions(ctx context.Context, c *http.Client, base, name string) ([]string, error) {
	var doc struct {
		Releases map[string][]struct {
			Yanked bool `json:"yanked"`
		} `json:"releases"`
	}
	if err := getJSON(ctx, c, base+"/pypi/"+url.PathEscape(name)+"/json", "application/json", &doc); err != nil {
		return nil, err
	}
	var out []string
	for v, files := range doc.Releases {
		yanked := len(files) > 0
		for _, f := range files {
			if !f.Yanked {
				yanked = false
			}
		}
		if !yanked {
			out = append(out, v)
		}
	}
	return out, nil
}

func packagistVersions(ctx context.Context, c *http.Client, base, name string) ([]string, error) {
	vendor, pkg, ok := strings.Cut(strings.ToLower(name), "/")
	if !ok || vendor == "" || pkg == "" {
		return nil, fmt.Errorf("composer package name must be vendor/name: %q", name)
	}
	var doc struct {
		Packages map[string][]map[string]any `json:"packages"`
	}
	if err := getJSON(ctx, c, base+"/p2/"+url.PathEscape(vendor)+"/"+url.PathEscape(pkg)+".json", "application/json", &doc); err != nil {
		return nil, err
	}
	var out []string
	for _, e := range doc.Packages[vendor+"/"+pkg] {
		v, _ := e["version"].(string)
		if v == "" || strings.HasPrefix(v, "dev-") || strings.HasSuffix(v, "-dev") {
			continue
		}
		out = append(out, v)
	}
	return out, nil
}

func npmVersions(ctx context.Context, c *http.Client, base, name string) ([]string, error) {
	esc := url.PathEscape(name)
	if strings.HasPrefix(name, "@") {
		esc = "@" + url.PathEscape(strings.TrimPrefix(name, "@")) // keeps the scope readable: @scope%2fname
	}
	var doc struct {
		Versions map[string]struct {
			Deprecated any `json:"deprecated"`
		} `json:"versions"`
	}
	if err := getJSON(ctx, c, base+"/"+esc, "application/vnd.npm.install-v1+json; q=1.0, application/json; q=0.8", &doc); err != nil {
		return nil, err
	}
	var out []string
	for v, meta := range doc.Versions {
		if s, ok := meta.Deprecated.(string); ok && s != "" {
			continue
		}
		out = append(out, v)
	}
	return out, nil
}

// EscapeGoModule escapes a module path for the GOPROXY protocol (upper-case
// letters become "!" + lower case).
func EscapeGoModule(path string) string {
	var b strings.Builder
	for _, r := range path {
		if r >= 'A' && r <= 'Z' {
			b.WriteByte('!')
			b.WriteRune(r + ('a' - 'A'))
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func goVersions(ctx context.Context, c *http.Client, base, name string) ([]string, error) {
	resp, err := get(ctx, c, base+"/"+EscapeGoModule(name)+"/@v/list", "text/plain")
	if err != nil {
		return nil, err
	}
	defer drain(resp)
	var out []string
	sc := bufio.NewScanner(io.LimitReader(resp.Body, 8<<20))
	for sc.Scan() {
		if v := strings.TrimSpace(sc.Text()); v != "" {
			out = append(out, v)
		}
	}
	return out, sc.Err()
}

// PackageLink is the public page of a package version upstream ("" if
// unknown).
func PackageLink(format, base, name, version string) string {
	switch {
	case format == FormatPyPI && strings.Contains(base, "pypi.org"):
		return "https://pypi.org/project/" + url.PathEscape(name) + "/" + url.PathEscape(version) + "/"
	case format == FormatNpm && strings.Contains(base, "registry.npmjs.org"):
		return "https://www.npmjs.com/package/" + name + "/v/" + url.PathEscape(version)
	case format == FormatComposer && strings.Contains(base, "packagist.org"):
		return "https://packagist.org/packages/" + name + "#" + url.PathEscape(version)
	case format == FormatGo && strings.Contains(base, "proxy.golang.org"):
		return "https://pkg.go.dev/" + name + "@" + url.PathEscape(version)
	}
	return ""
}

// ImageLink is the public page of an image tag ("" if unknown).
func ImageLink(r Ref, tag string) string {
	switch r.Registry {
	case DockerHub:
		if strings.HasPrefix(r.Repository, "library/") {
			return "https://hub.docker.com/_/" + strings.TrimPrefix(r.Repository, "library/") + "/tags?name=" + url.QueryEscape(tag)
		}
		return "https://hub.docker.com/r/" + r.Repository + "/tags?name=" + url.QueryEscape(tag)
	case "quay.io":
		return "https://quay.io/repository/" + r.Repository + "?tab=tags"
	}
	return ""
}
