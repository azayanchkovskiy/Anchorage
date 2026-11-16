package storagecfg

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"anchorage/internal/config"
)

// ---------- local paths (filesystem root, NFS mount point) ----------

// pathGuard keeps runtime-configured local directories away from the
// server's own state: a filesystem backend rooted at (or above) the
// database directory would let an administrator "migrate" the database and
// secret.key to an S3 bucket of their choice.
type pathGuard struct {
	// protected may be neither the root nor below it (database directory,
	// secret.key directory, Trivy cache).
	protected []string
	// owned may not contain the root either (Trivy cache: Trivy prunes it).
	owned []string
	// allowed, if non-empty, is the allow-list for filesystem roots.
	allowed []string
}

// newPathGuard derives the protected directories from the configuration.
func newPathGuard(c *config.Config) pathGuard {
	var g pathGuard
	if p := c.Database.Path; c.Database.Driver != config.DBPostgres && p != "" && p != ":memory:" && !strings.HasPrefix(p, "file:") {
		g.protected = append(g.protected, resolvePath(filepath.Dir(p)))
		// The key file lives next to the database (server.New); listed
		// separately in case that ever changes.
		g.protected = append(g.protected, resolvePath(filepath.Join(filepath.Dir(p), "secret.key")))
	}
	if d := trivyCacheDir(); d != "" {
		r := resolvePath(d)
		g.protected = append(g.protected, r)
		g.owned = append(g.owned, r)
	}
	for _, a := range c.Storage.AllowedFSRoots {
		if a = strings.TrimSpace(a); a != "" {
			g.allowed = append(g.allowed, resolvePath(a))
		}
	}
	return g
}

// trivyCacheDir is TRIVY_CACHE_DIR or Trivy's default (<user cache>/trivy).
func trivyCacheDir() string {
	if d := os.Getenv("TRIVY_CACHE_DIR"); d != "" {
		return d
	}
	if d, err := os.UserCacheDir(); err == nil {
		return filepath.Join(d, "trivy")
	}
	return ""
}

// resolvePath makes p absolute and resolves symlinks of its longest
// existing prefix (the rest is appended as is).
func resolvePath(p string) string {
	abs, err := filepath.Abs(p)
	if err != nil {
		abs = filepath.Clean(p)
	}
	var rest []string
	cur := abs
	for {
		if r, err := filepath.EvalSymlinks(cur); err == nil {
			return filepath.Join(append([]string{r}, rest...)...)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return abs
		}
		rest = append([]string{filepath.Base(cur)}, rest...)
		cur = parent
	}
}

// within reports whether p is dir or below it (both resolved).
func within(p, dir string) bool {
	if p == dir {
		return true
	}
	if dir == string(filepath.Separator) {
		return true
	}
	return strings.HasPrefix(p, dir+string(filepath.Separator))
}

// check validates a local directory; what names it in messages
// ("каталог", "точка монтирования"). useAllow applies the allow-list.
func (g pathGuard) check(dir, what string, useAllow bool) error {
	if dir == "" {
		return nil
	}
	if !filepath.IsAbs(dir) {
		return fmt.Errorf("%s — абсолютный путь, например /data/blobs", what)
	}
	r := resolvePath(dir)
	if r == string(filepath.Separator) {
		return fmt.Errorf("%s не может быть корнем файловой системы", what)
	}
	for _, p := range g.protected {
		if within(p, r) {
			return fmt.Errorf("%s %s совпадает со служебным каталогом Anchorage или содержит его (база данных, secret.key, кэш Trivy: %s) — выберите отдельный каталог", what, dir, p)
		}
	}
	for _, o := range g.owned {
		if within(r, o) {
			return fmt.Errorf("%s %s находится внутри кэша Trivy (%s) — выберите отдельный каталог", what, dir, o)
		}
	}
	if useAllow && len(g.allowed) > 0 {
		for _, a := range g.allowed {
			if within(r, a) {
				return nil
			}
		}
		return fmt.Errorf("%s %s вне разрешённых каталогов (storage.allowed_fs_roots / ANCHORAGE_STORAGE_FS_ROOTS: %s)", what, dir, strings.Join(g.allowed, ", "))
	}
	return nil
}

// ---------- network endpoints ----------

// metadataPrefixes are link-local and cloud metadata addresses a backend
// added in the UI may not reach unless storage.allow_private_endpoints is
// set. Private RFC 1918 networks stay allowed (on-prem MinIO, NAS).
var metadataPrefixes = []netip.Prefix{
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("fd00:ec2::254/128"),
	netip.MustParsePrefix("100.100.100.200/32"),
}

func blockedAddr(a netip.Addr) bool {
	a = a.Unmap().WithZone("")
	for _, p := range metadataPrefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

var errBlockedAddr = errors.New("адрес относится к link-local / метаданным облака (169.254.0.0/16, fe80::/10, fd00:ec2::254, 100.100.100.200) — такие адреса запрещены; разрешите storage.allow_private_endpoints, если это действительно нужно")

// dialControl refuses connections to blocked addresses (checked after DNS
// resolution, so a host name pointing there is refused too).
func dialControl(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		host = address
	}
	if a, err := netip.ParseAddr(host); err == nil && blockedAddr(a) {
		return errBlockedAddr
	}
	return nil
}

// literalBlocked reports whether host (optionally host:port or [v6]) is a
// literal blocked address.
func literalBlocked(host string) bool {
	h := host
	if hh, _, err := net.SplitHostPort(host); err == nil {
		h = hh
	}
	h = strings.Trim(h, "[]")
	if i := strings.IndexByte(h, '%'); i >= 0 {
		h = h[:i]
	}
	a, err := netip.ParseAddr(h)
	return err == nil && blockedAddr(a)
}

// ---------- driver policy ----------

// driverPolicy restricts drivers opened for backends configured at runtime.
// The zero value (no restrictions) is used for the config-file backend.
type driverPolicy struct {
	blockMetadata bool // refuse link-local / metadata addresses
	noAmbient     bool // S3 without keys must not use env / IAM credentials
}

type policyKey struct{}

func withPolicy(ctx context.Context, p driverPolicy) context.Context {
	return context.WithValue(ctx, policyKey{}, p)
}

func policyFrom(ctx context.Context) driverPolicy {
	p, _ := ctx.Value(policyKey{}).(driverPolicy)
	return p
}
