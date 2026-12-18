package perf

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"anchorage/internal/config"
	"anchorage/internal/storage"
)

type Config struct {
	Profile, Ref, DB, OutputDir string
	Seed                        int64
	Limits, Diagnostic          bool
	overviewArm                 string
}

type Stack struct {
	ID, URL, Revision                                 string
	Config                                            Config
	adminPassword, dir, endpoint, arch, source, owner string
	env                                               []string
	blob                                              config.S3Config
	image, created                                    bool
	done                                              chan struct{}
	once                                              sync.Once
	closeErr                                          error
}

var isolatedEnv = []string{"DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG", "COMPOSE_PROJECT_NAME", "COMPOSE_FILE", "ANCHORAGE_DB_DSN", "ANCHORAGE_S3_ENDPOINT", "ANCHORAGE_REDIS_URL", "ANCHORAGE_CONFIG", "ANCHORAGE_EXTERNAL_URL"}

func checkEnvironment() error {
	for _, name := range isolatedEnv {
		if os.Getenv(name) != "" {
			return fmt.Errorf("unset %s before starting a local benchmark", name)
		}
	}
	return nil
}

func localEndpoint(host string) bool {
	return strings.HasPrefix(host, "unix:///") && filepath.IsAbs(strings.TrimPrefix(host, "unix://"))
}

func localEnv() []string {
	return []string{"PATH=" + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME"), "COMPOSE_DISABLE_ENV_FILE=1"}
}

func command(ctx context.Context, dir string, env []string, name string, args ...string) (string, error) {
	c := exec.CommandContext(ctx, name, args...)
	c.Dir = dir
	c.Env = env
	out, err := c.Output()
	if err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", fmt.Errorf("%s %s: %w", name, args[0], err)
	}
	return strings.TrimSpace(string(out)), nil
}

func (s *Stack) docker(ctx context.Context, args ...string) (string, error) {
	return command(ctx, s.dir, append(localEnv(), "DOCKER_HOST="+s.endpoint), "docker", args...)
}

func (s *Stack) compose(ctx context.Context, args ...string) (string, error) {
	if s.owner != s.ID {
		return "", errors.New("invalid stack id")
	}
	base := []string{"compose", "--env-file", "/dev/null", "-p", s.ID, "-f", "compose.yaml"}
	if s.Config.DB == "postgres" {
		base = append(base, "--profile", "postgres")
	}
	return command(ctx, s.dir, append(append(localEnv(), "DOCKER_HOST="+s.endpoint), s.env...), "docker", append(base, args...)...)
}

func (s *Stack) preflight(ctx context.Context) error {
	if err := checkEnvironment(); err != nil {
		return err
	}
	endpoint, err := command(ctx, "", localEnv(), "docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}")
	if err != nil {
		return err
	}
	if !localEndpoint(endpoint) {
		return errors.New("a local Docker unix socket is required")
	}
	s.endpoint = endpoint
	arch, err := s.docker(ctx, "version", "--format", "{{.Server.Arch}}")
	if err != nil {
		return err
	}
	if arch != "arm64" && arch != "amd64" {
		return errors.New("unsupported Docker architecture")
	}
	s.arch = arch
	_, err = s.docker(ctx, "compose", "version")
	return err
}

func Doctor(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	var s Stack
	if err := s.preflight(ctx); err != nil {
		return err
	}
	for _, name := range []string{"git", "go", "node", "npm", "tar"} {
		if _, err := exec.LookPath(name); err != nil {
			return err
		}
	}
	return s.checkDisk(ctx)
}

func (s *Stack) checkDisk(ctx context.Context) error {
	disk, err := s.docker(ctx, "run", "--rm", "--network", "none", "alpine:3.20", "df", "-Pk", "/")
	if err != nil {
		return err
	}
	host, err := command(ctx, "", localEnv(), "df", "-Pk", ".")
	if err != nil {
		return err
	}
	for _, result := range []string{host, disk} {
		row := strings.Fields(result[strings.LastIndex(result, "\n")+1:])
		if len(row) < 4 {
			return errors.New("cannot determine available disk space")
		}
		n, err := strconv.ParseInt(row[3], 10, 64)
		if err != nil || n < 8*1024*1024 {
			return errors.New("benchmark requires 8 GiB free on host and Docker disk")
		}
	}
	return nil
}

func secret() string {
	var b [20]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

const overviewApp = "internal/ui/static/app.js"

const overviewDB = "internal/store/store.go"
const overviewStore = "internal/store/packages.go"
const overviewAPI = "internal/api/ecosystems.go"
const overviewLocale = "internal/ui/static/i18n.js"

func validStageOne(data []byte) bool {
	return fmt.Sprintf("%x", sha256.Sum256(data)) == "25be290c2d9d1c7d7841d562a5feec0c8a19dc90a4f277027abead7cff11acfb"
}

func overlayStageOne(root, dest string) error {
	checkout, err := os.OpenRoot(root)
	if err != nil {
		return err
	}
	defer checkout.Close()
	data, err := checkout.ReadFile("dist/perf/overview-3962496572/app.js")
	if err != nil {
		return err
	}
	if !validStageOne(data) {
		return errors.New("stage one app.js digest mismatch")
	}
	return atomicFile(filepath.Join(dest, overviewApp), data)
}

func overlayOverview(root, dest string) error {
	return overlayOverviewFile(root, dest, overviewApp)
}

var overviewCacheFiles = []string{overviewAPI, overviewStore, overviewDB, "internal/api/api.go", "internal/api/overview_cache.go", "internal/store/core.go", "internal/store/publish.go"}

var pageFiles = append([]string{"internal/api/users.go", "internal/api/artifacts.go", "internal/store/robots_cleanup.go"}, overviewCacheFiles...)

var transferFiles = append([]string{"internal/packages/npm/npm.go", "internal/packages/pkgutil/pkgutil.go", "internal/registry/docker/blobs.go", "internal/storage/s3.go"}, pageFiles...)

func overlayOverviewFile(root, dest, name string) error {
	if name != overviewApp && name != overviewLocale && !slices.Contains(transferFiles, name) {
		return errors.New("invalid overview file")
	}
	for _, base := range []string{root, dest} {
		for dir := filepath.Dir(name); dir != "."; dir = filepath.Dir(dir) {
			info, err := os.Lstat(filepath.Join(base, dir))
			if err != nil || !info.IsDir() {
				return errors.New("invalid overview source directory")
			}
		}
	}
	src := filepath.Join(root, name)
	info, err := os.Lstat(src)
	if err != nil || !info.Mode().IsRegular() {
		return errors.New("expected a regular source file")
	}
	checkout, err := os.OpenRoot(root)
	if err != nil {
		return err
	}
	defer checkout.Close()
	data, err := checkout.ReadFile(name)
	if err != nil {
		return err
	}
	return atomicFile(filepath.Join(dest, name), data)
}

func transferSnapshot(arm, file string) (string, string) {
	switch {
	case file == "internal/registry/docker/blobs.go" && (arm == "J" || arm == "K" || arm == "L"):
		return "dist/perf/s87/base.txt", "0a79189f47f52f4e3e1a1046e7718fdd3fcd4ecd4bbcd078018eab50fcc8d206"
	case arm == "J" && file == "internal/storage/s3.go":
		return "dist/perf/preflight/s81/s3.go.txt", "2fd4d749e9032b0513b2f0747e790876aafb4b01b643089e6a209b5308160741"
	case arm == "K" && file == "internal/storage/s3.go":
		return "dist/perf/s82/s3.go.txt", "4e39375c33ae0628169711d51c86be705737aee3d9ac4508fa9fec34f936c14a"
	}
	return "", ""
}

func overlayArm(root, dest, arm string) error {
	switch arm {
	case "B":
		return overlayStageOne(root, dest)
	case "C", "D", "E", "F", "G", "H", "I", "J", "K", "L":
	default:
		return errors.New("unknown overview comparison arm")
	}
	transfer := arm == "J" || arm == "K" || arm == "L"
	if arm != "I" && !transfer && arm != "H" {
		checkout, err := os.OpenRoot(root)
		if err != nil {
			return err
		}
		defer checkout.Close()
		data, err := checkout.ReadFile("dist/perf/waves-3537385170/app.js.txt")
		if err != nil {
			return err
		}
		if fmt.Sprintf("%x", sha256.Sum256(data)) != "ffaec64f6e8feffb3b521154afb3d6bad49f982eef07bf077ef8136b547b26fe" {
			return errors.New("stage two UI digest mismatch")
		}
		if err := atomicFile(filepath.Join(dest, overviewApp), data); err != nil {
			return err
		}
	}
	for _, file := range []string{overviewApp, overviewLocale} {
		if file == overviewApp && arm != "I" && !transfer {
			continue
		}
		if err := overlayOverviewFile(root, dest, file); err != nil {
			return err
		}
	}
	if arm == "D" {
		checkout, err := os.OpenRoot(root)
		if err != nil {
			return err
		}
		defer checkout.Close()
		data, err := checkout.ReadFile("dist/perf/overview-638820478/ecosystems.go.txt")
		if err != nil {
			return err
		}
		if fmt.Sprintf("%x", sha256.Sum256(data)) != "610fb97483a09cc03b1d8e0ac94edd519de5d2107af95714cbbec319199df913" {
			return errors.New("stage three digest mismatch")
		}
		return atomicFile(filepath.Join(dest, overviewAPI), data)
	}
	if arm == "E" || arm == "G" {
		checkout, err := os.OpenRoot(root)
		if err != nil {
			return err
		}
		defer checkout.Close()
		for file, sha := range map[string]string{overviewAPI: "4e872ff0b75c4345fd024870cf4ff41cae99b9343e86d7624696b47f6e8fe1f7", overviewStore: "934590b8c55d2711e5885fe641323bd9404d0908295c24c49a03a12676cef53b"} {
			data, err := checkout.ReadFile("dist/perf/waves-3864740340/" + filepath.Base(file) + ".txt")
			if err != nil {
				return err
			}
			if fmt.Sprintf("%x", sha256.Sum256(data)) != sha {
				return errors.New("stage four digest mismatch")
			}
			if err := atomicFile(filepath.Join(dest, file), data); err != nil {
				return err
			}
		}
	}
	if arm == "F" {
		checkout, err := os.OpenRoot(root)
		if err != nil {
			return err
		}
		defer checkout.Close()
		for file, sha := range map[string]string{overviewAPI: "4e872ff0b75c4345fd024870cf4ff41cae99b9343e86d7624696b47f6e8fe1f7", overviewStore: "6355569ba55ecefc311ce4d076fae272206ba95c6c660fcc2df7bf7f85cf37d8", overviewDB: "7c6bf58c099e91d96cf7b5897fc9c864a1993c76667bf73579af7d4b06027166"} {
			data, err := checkout.ReadFile("dist/perf/waves-2858941007/" + filepath.Base(file) + ".txt")
			if err != nil {
				return err
			}
			if fmt.Sprintf("%x", sha256.Sum256(data)) != sha {
				return errors.New("stage five digest mismatch")
			}
			if err := atomicFile(filepath.Join(dest, file), data); err != nil {
				return err
			}
		}
	}
	if arm == "H" {
		checkout, err := os.OpenRoot(root)
		if err != nil {
			return err
		}
		defer checkout.Close()
		for file, sha := range map[string]string{
			"internal/ui/static/app.js":      "ffaec64f6e8feffb3b521154afb3d6bad49f982eef07bf077ef8136b547b26fe",
			"internal/ui/static/i18n.js":     "0407a7c497635daf72a50abfa039bd7273d1c77c88a274663dc7edc87f382fa2",
			"internal/api/api.go":            "6549676aae8250b38a27c96f5b408bac98028e0b9088565a99ff629985913cc7",
			"internal/api/ecosystems.go":     "7444bb67152d8aaaf8790b10a07fba57b1a9047b0563259e91f026739e4c3a38",
			"internal/api/overview_cache.go": "eb099464816925038b1b5d808c3095b78d52bdd401790b054ba7a33195c2f5dc",
			"internal/store/core.go":         "7df5833b2b648f535fd54f59b0014c4a0a4000695e72bf2115f2c44fb366871b",
			"internal/store/store.go":        "bcd851ffe48f4aba424131afd6f27e971b0efca8b98ee22426f733d6a6f119d1",
			"internal/store/packages.go":     "6355569ba55ecefc311ce4d076fae272206ba95c6c660fcc2df7bf7f85cf37d8",
			"internal/store/publish.go":      "ac533a7c8883e55e23d159d7d839c9001392def9eb377eb9a3dfd5dae8c86ff1",
		} {
			data, err := checkout.ReadFile("dist/perf/waves-3537385170/" + filepath.Base(file) + ".txt")
			if err != nil {
				return err
			}
			if fmt.Sprintf("%x", sha256.Sum256(data)) != sha {
				return errors.New("stage six digest mismatch")
			}
			if err := atomicFile(filepath.Join(dest, file), data); err != nil {
				return err
			}
		}
	}
	if arm == "I" || transfer {
		files := pageFiles
		if transfer {
			files = transferFiles
		}
		for _, file := range files {
			if path, want := transferSnapshot(arm, file); path != "" {
				checkout, err := os.OpenRoot(root)
				if err != nil {
					return err
				}
				defer checkout.Close()
				data, err := checkout.ReadFile(path)
				if err != nil {
					return err
				}
				if fmt.Sprintf("%x", sha256.Sum256(data)) != want {
					return fmt.Errorf("transfer snapshot digest mismatch: %s", file)
				}
				if err := atomicFile(filepath.Join(dest, file), data); err != nil {
					return err
				}
				continue
			}
			if err := overlayOverviewFile(root, dest, file); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *Stack) build(ctx context.Context, root string) error {
	rev, err := command(ctx, root, localEnv(), "git", "rev-parse", "--verify", "--end-of-options", s.Config.Ref+"^{commit}")
	if err != nil {
		return fmt.Errorf("resolve benchmark revision: %w", err)
	}
	s.Revision = rev
	src := filepath.Join(s.dir, "src")
	if err = os.Mkdir(src, 0700); err != nil {
		return err
	}
	tar := filepath.Join(s.dir, "src.tar")
	if _, err = command(ctx, root, localEnv(), "git", "archive", "--output="+tar, rev); err != nil {
		return err
	}
	if _, err = command(ctx, src, localEnv(), "tar", "-xf", tar); err != nil {
		return err
	}
	if arm := s.Config.overviewArm; arm != "" && arm != "A" {
		if s.Config.Ref != "v0.7.2" || s.Config.Diagnostic {
			return errors.New("overview candidate requires clean v0.7.2")
		}
		if err := overlayArm(root, src, arm); err != nil {
			return err
		}
	}
	imageDir := filepath.Join(s.dir, "image")
	if err = os.Mkdir(imageDir, 0700); err != nil {
		return err
	}
	ldflags := "-s -w -X main.version=" + rev
	if s.Config.overviewArm == "F" {
		ldflags += " -X anchorage/internal/store.overviewReaders=4"
	}
	args := []string{"build", "-mod=readonly", "-trimpath", "-ldflags", ldflags, "-o", filepath.Join(imageDir, "anchorage")}
	if s.Config.Diagnostic {
		overlay, err := diagnosticOverlay(ctx, root, src)
		if err != nil {
			return err
		}
		args = append(args, "-overlay", overlay)
	}
	args = append(args, "./cmd/anchorage")
	if _, err = command(ctx, src, append(localEnv(), "GOOS=linux", "CGO_ENABLED=0", "GOARCH="+s.arch, "GOWORK=off", "GOENV=off"), "go", args...); err != nil {
		return fmt.Errorf("build benchmark app: %w", err)
	}
	if err = os.WriteFile(filepath.Join(imageDir, "Dockerfile"), []byte("FROM alpine:3.20\nCOPY anchorage /app\nENTRYPOINT [\"/app\"]\n"), 0600); err != nil {
		return err
	}
	_, err = s.docker(ctx, "build", "--network=none", "--label", "perf.anchorage.run="+s.ID, "-t", s.ID+":local", "image")
	s.image = err == nil
	return err
}

func Start(ctx context.Context, cfg Config) (*Stack, error) {
	if cfg.Ref == "" {
		cfg.Ref = "v0.7.2"
	}
	if cfg.DB == "" {
		cfg.DB = "sqlite"
	}
	if cfg.Profile == "" {
		cfg.Profile = "smoke"
	}
	if cfg.DB != "sqlite" && cfg.DB != "postgres" {
		return nil, errors.New("invalid database")
	}
	switch cfg.Profile {
	case "smoke", "baseline", "postgres", "transfer":
	default:
		return nil, errors.New("invalid profile")
	}
	s := &Stack{ID: "ancperf-" + secret()[:20], Config: cfg, done: make(chan struct{})}
	s.owner = s.ID
	start, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	if err := s.preflight(start); err != nil {
		return nil, err
	}
	if cfg.Profile != "smoke" {
		if err := s.checkDisk(start); err != nil {
			return nil, err
		}
	}
	root, err := command(start, "", localEnv(), "git", "rev-parse", "--show-toplevel")
	if err != nil {
		return nil, err
	}
	base := filepath.Join(root, "dist", "perf")
	if err = os.MkdirAll(base, 0700); err != nil {
		return nil, err
	}
	s.dir, err = os.MkdirTemp(base, ".stack-")
	if err != nil {
		return nil, err
	}
	if err = s.launch(start, root); err != nil {
		return nil, errors.Join(err, s.Close(context.Background()))
	}
	go func() {
		select {
		case <-ctx.Done():
			s.Close(context.Background())
		case <-s.done:
		}
	}()
	return s, nil
}

func validateOwner(owner string) error {
	if !regexp.MustCompile("^[0-9]+:[0-9]+$").MatchString(owner) {
		return errors.New("invalid data volume owner")
	}
	return nil
}

func (s *Stack) launch(ctx context.Context, root string) error {
	raw, err := os.ReadFile(filepath.Join(root, "scripts/perf/compose.yaml"))
	if err != nil {
		return err
	}
	if err = os.WriteFile(filepath.Join(s.dir, "compose.yaml"), raw, 0600); err != nil {
		return err
	}
	if err = s.build(ctx, root); err != nil {
		return err
	}
	if err = os.Mkdir(filepath.Join(s.dir, "data"), 0700); err != nil {
		return err
	}
	owner, err := s.docker(ctx, "run", "--rm", "--network", "none", "--mount", "type=bind,src="+filepath.Join(s.dir, "data")+",dst=/data,readonly", "alpine:3.20", "stat", "-c", "%u:%g", "/data")
	if err != nil {
		return fmt.Errorf("inspect data volume owner: %w", err)
	}
	if err = validateOwner(owner); err != nil {
		return err
	}
	s.adminPassword = secret()
	pg := secret()
	s.blob = config.S3Config{AccessKey: secret()[:16], SecretKey: secret(), Region: "us-east-1", Bucket: "anchorage", PathStyle: true, CreateBucket: true}
	s.env = []string{"RUN_ID=" + s.ID, "APP_USER=" + owner, "DB=" + s.Config.DB, "ADMIN_PASS=" + s.adminPassword, "KEY=" + secret(), "PG_PASS=" + pg, "ACCESS=" + s.blob.AccessKey, "SECRET=" + s.blob.SecretKey, "LIMITS=" + strconv.FormatBool(s.Config.Limits)}
	args := []string{"up", "-d", "--wait", "--wait-timeout", "70", "seaweedfs", "gateway"}
	if s.Config.DB == "postgres" {
		args = append(args, "postgres")
		s.env = append(s.env, "DSN=postgres://anchorage:"+pg+"@postgres:5432/anchorage?sslmode=disable")
	}
	s.created = true
	if _, err = s.compose(ctx, args...); err != nil {
		return fmt.Errorf("start dependencies: %w", err)
	}
	addr, err := s.port(ctx, "8080")
	if err != nil {
		return err
	}
	s.URL = "http://" + addr
	s.env = append(s.env, "APP_URL="+s.URL)
	s.blob.Endpoint, err = s.port(ctx, "8333")
	if err != nil {
		return err
	}
	s.source = filepath.Join(s.dir, "data", "anchorage.db")
	if s.Config.DB == "postgres" {
		host, err := s.port(ctx, "5432")
		if err != nil {
			return err
		}
		s.source = "postgres://anchorage:" + pg + "@" + host + "/anchorage?sslmode=disable"
	}
	if err = s.probe(ctx); err != nil {
		return fmt.Errorf("verify local S3: %w", err)
	}
	return s.StartApp(ctx)
}

func (s *Stack) port(ctx context.Context, port string) (string, error) {
	a, err := s.compose(ctx, "port", "gateway", port)
	if err != nil {
		return "", err
	}
	host, p, err := net.SplitHostPort(a)
	if err != nil || host != "127.0.0.1" || p == "" {
		return "", errors.New("gateway is not bound to IPv4 loopback")
	}
	return a, nil
}

func (s *Stack) probe(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	d, err := storage.NewS3(ctx, s.blob)
	if err != nil {
		return err
	}
	const key = "perf-probe"
	if err = d.Put(ctx, key, strings.NewReader(s.ID), int64(len(s.ID))); err != nil {
		return err
	}
	r, err := d.Get(ctx, key)
	if err != nil {
		return err
	}
	b, err := io.ReadAll(io.LimitReader(r, 128))
	r.Close()
	if err != nil || string(b) != s.ID {
		return errors.New("object did not round-trip")
	}
	return d.Delete(ctx, key)
}

func (s *Stack) DBSource() string { return s.source }

func (s *Stack) BlobConfig() config.S3Config { return s.blob }

func (s *Stack) StopApp(ctx context.Context) error {
	_, err := s.compose(ctx, "stop", "app")
	return err
}

func (s *Stack) StartApp(ctx context.Context) error {
	if _, err := s.compose(ctx, "up", "-d", "--no-deps", "app"); err != nil {
		return fmt.Errorf("start app: %w", err)
	}
	return s.ready(ctx)
}

func (s *Stack) Restart(ctx context.Context) error {
	if err := s.StopApp(ctx); err != nil {
		return err
	}
	return s.StartApp(ctx)
}

func (s *Stack) ready(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 35*time.Second)
	defer cancel()
	client := &http.Client{Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for {
		req, err := http.NewRequestWithContext(ctx, "GET", s.URL+"/healthz", nil)
		if err != nil {
			return err
		}
		r, err := client.Do(req)
		if err == nil {
			b, readErr := io.ReadAll(io.LimitReader(r.Body, 10))
			r.Body.Close()
			if r.StatusCode == 200 && readErr == nil && string(b) == "ok" {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("app readiness: %w", ctx.Err())
		case <-time.After(150 * time.Millisecond):
		}
	}
}

func owned(id, project, label string) bool { return id != "" && id == project && id == label }

func (s *Stack) Close(ctx context.Context) error {
	s.once.Do(func() {
		defer close(s.done)
		c, cancel := context.WithTimeout(context.WithoutCancel(ctx), 75*time.Second)
		defer cancel()
		s.closeErr = s.cleanup(c)
	})
	return s.closeErr
}

func (s *Stack) cleanup(ctx context.Context) error {
	if s.owner != s.ID || !regexp.MustCompile("^ancperf-[0-9a-f]{20}$").MatchString(s.ID) {
		return errors.New("invalid stack id")
	}
	if s.created {
		for _, kind := range []string{"container", "network", "volume"} {
			args := []string{kind, "ls", "-q", "--filter", "label=com.docker.compose.project=" + s.ID}
			if kind == "container" {
				args = append(args, "--all")
			}
			out, err := s.docker(ctx, args...)
			if err != nil {
				return err
			}
			ids := strings.Fields(out)
			if len(ids) == 0 {
				continue
			}
			labels := ".Labels"
			if kind == "container" {
				labels = ".Config.Labels"
			}
			rows, err := s.docker(ctx, append([]string{kind, "inspect", "--format", `{{index ` + labels + ` "com.docker.compose.project"}} {{index ` + labels + ` "perf.anchorage.run"}}`}, ids...)...)
			if err != nil {
				return err
			}
			for _, row := range strings.Split(rows, "\n") {
				proj, label, _ := strings.Cut(row, " ")
				if !owned(s.ID, proj, label) {
					return errors.New("refusing to clean up unowned " + kind)
				}
			}
		}
		if _, err := s.compose(ctx, "down", "-v", "--timeout", "10"); err != nil {
			return fmt.Errorf("teardown: %w", err)
		}
	}
	if s.image {
		owner, err := s.docker(ctx, "image", "inspect", "--format", `{{index .Config.Labels "perf.anchorage.run"}}`, s.ID+":local")
		if err != nil || owner != s.ID {
			return errors.New("unverified local image")
		}
		if _, err = s.docker(ctx, "image", "rm", s.ID+":local"); err != nil {
			return err
		}
	}
	return os.RemoveAll(s.dir)
}
