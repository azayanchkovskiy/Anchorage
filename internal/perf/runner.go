package perf

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"time"
)

type environment struct {
	Images                                                      map[string]string
	Revision, Tool, Resources, Platform, Browser, Profile, Cell string
	Seed                                                        int64
	Diagnostic                                                  bool
}

func identify(ctx context.Context, cfg Config, opt Options, cells []cell) (environment, error) {
	env := environment{Profile: cfg.Profile, Cell: opt.Cell, Diagnostic: cfg.Diagnostic, Seed: cfg.Seed}
	var err error
	env.Revision, err = command(ctx, "", localEnv(), "git", "rev-parse", "--verify", "--end-of-options", cfg.Ref+"^{commit}")
	if err != nil {
		return env, err
	}
	h := sha256.New()
	for _, pattern := range []string{"internal/perf/*.go", "cmd/anchorage-perf/*.go", "scripts/perf/compose.yaml", "scripts/perf/ui/*.mjs", "scripts/perf/ui/package*.json", "scripts/perf/diagnostic-overlay/*.txt", "go.mod", "go.sum"} {
		files, err := filepath.Glob(pattern)
		if err != nil || len(files) == 0 {
			return env, fmt.Errorf("missing benchmark inputs %s", pattern)
		}
		for _, file := range files {
			digest, err := digestFile(file)
			if err != nil {
				return env, err
			}
			fmt.Fprintln(h, file, digest)
		}
	}
	env.Tool = fmt.Sprintf("%s/%x", runtime.Version(), h.Sum(nil))
	var probe Stack
	if err = probe.preflight(ctx); err != nil {
		return env, err
	}
	host, err := probe.docker(ctx, "info", "--format", "{{.NCPU}}/{{.MemTotal}} {{.ServerVersion}} {{.Architecture}}")
	if err != nil {
		return env, err
	}
	env.Images, err = dependencyImages(ctx, &probe, cells, opt.Resume)
	if err != nil {
		return env, err
	}
	env.Resources = "application 2 CPU / 2 GiB; Docker " + host
	env.Platform = runtime.GOOS + "/" + runtime.GOARCH
	env.Browser, err = command(ctx, "scripts/perf/ui", localEnv(), "node", "-e", "const p=require('playwright');p.chromium.launch({args:['--disable-background-networking']}).then(async b=>{console.log(process.version,require('playwright/package.json').version,b.version());await b.close()})")
	if err != nil {
		return env, fmt.Errorf("check Playwright Chromium installation: %w", err)
	}
	return env, nil
}

type bench struct {
	stack   *Stack
	fixture Manifest
	images  map[string]string
}

func prepareBench(ctx context.Context, cfg Config, data Dataset) (b *bench, err error) {
	s, err := Start(ctx, cfg)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, s.Close(context.Background()))
		}
	}()
	m, err := Seed(ctx, s, data)
	if err != nil {
		return nil, err
	}
	if err = Verify(ctx, s, m); err != nil {
		return nil, err
	}
	images := map[string]string{}
	images["app"], err = digestFile(filepath.Join(s.dir, "image", "anchorage"))
	if err != nil {
		return nil, err
	}
	images["app-base"], err = s.docker(ctx, "image", "inspect", "--format", "{{index .RootFS.Layers 0}}", s.ID+":local")
	if err != nil {
		return nil, err
	}
	ids, err := s.compose(ctx, "ps", "-q")
	if err != nil {
		return nil, err
	}
	rows, err := s.docker(ctx, append([]string{"inspect", "--format", `{{index .Config.Labels "com.docker.compose.service"}} {{.Image}}`}, strings.Fields(ids)...)...)
	if err != nil {
		return nil, err
	}
	for _, row := range strings.Split(rows, "\n") {
		service, id, ok := strings.Cut(row, " ")
		if !ok {
			return nil, errors.New("missing image digest")
		}
		if service == "app" {
			service = "app-image"
		}
		images[service] = id
	}
	return &bench{s, m, images}, nil
}

type manager struct {
	cfg     Config
	env     environment
	current *bench
}

func (m *manager) close() error {
	if m.current == nil {
		return nil
	}
	b := m.current
	m.current = nil
	return b.stack.Close(context.Background())
}

func (m *manager) get(ctx context.Context, c cell) (*bench, error) {
	if b := m.current; b != nil && b.fixture.Dataset == c.Data && b.stack.Config.DB == c.DB {
		return b, nil
	}
	if err := m.close(); err != nil {
		return nil, err
	}
	cfg := m.cfg
	cfg.DB = c.DB
	cfg.Ref = m.env.Revision
	cfg.Limits = cfg.Profile == "smoke"
	b, err := prepareBench(ctx, cfg, c.Data)
	if err == nil {
		if e := checkImages(b.images, m.env.Images, c.DB); e != nil {
			return nil, errors.Join(e, b.stack.Close(context.Background()))
		}
		m.current = b
	}
	return b, err
}

func runSeries(ctx context.Context, b *bench, o *output, index int) error {
	c := o.meta.Cell
	s := b.stack
	if err := s.checkDisk(ctx); err != nil {
		return err
	}
	if err := Restore(ctx, s, b.fixture); err != nil {
		return err
	}
	sc := Scenario{Role: c.Role, Series: fmt.Sprint(index), Phase: c.Phase, Clients: c.Clients, Manifest: b.fixture, Route: c.Route, SizeMiB: c.SizeMiB, Write: c.Write, Repeats: c.Repeats, Duration: time.Duration(c.DurationSec) * time.Second, Warmup: c.Warmup}
	if sc.Phase == "cold" && sc.Route != "login" {
		token, err := PrepareSession(ctx, s, c.Role)
		if err != nil {
			return err
		}
		sc.Token = token
		if err = s.Restart(ctx); err != nil {
			return err
		}
	}
	var measurements Counters
	var err error
	switch c.Phase {
	case "transfer":
		measurements, err = CaptureAround(ctx, s, func() error { return RunTransfer(ctx, s, sc, o.emit) })
	case "ui":
		measurements, err = CaptureAround(ctx, s, func() error { return RunBrowser(ctx, s, sc, o.emit) })
	default:
		measurements, err = captureHTTP(ctx, s, sc, o.emit)
	}
	return errors.Join(err, o.record(measurements))
}

func (m *manager) measure(ctx context.Context, dir string, c cell) (err error) {
	b, err := m.get(ctx, c)
	if err != nil {
		return err
	}
	order := []int{0, 0, 0}
	names := []string{"result"}
	if c.Phase == "control" {
		names = []string{"control", "repeat"}
		order = pairOrder
	}
	var outputs []*output
	defer func() {
		for _, o := range outputs {
			err = errors.Join(err, o.close())
		}
	}()
	for _, name := range names {
		meta := runMeta{Cell: c, Profile: m.cfg.Profile, Revision: b.stack.Revision, Fixture: b.fixture.Checksum, Tool: m.env.Tool, Resources: m.env.Resources, Platform: m.env.Platform, Browser: m.env.Browser, Images: b.images, Diagnostic: m.cfg.Diagnostic, Limits: b.stack.Config.Limits}
		meta.Command = fmt.Sprintf("go run ./cmd/anchorage-perf %s --ref %s --seed %d", m.cfg.Profile, m.env.Revision, m.cfg.Seed)
		if m.env.Diagnostic {
			meta.Command += " --diagnostic"
		}
		if c.Phase != "control" {
			meta.Command += " --cell " + c.ID()
		}
		o, e := openOutput(filepath.Join(dir, name), meta)
		if e != nil {
			return e
		}
		outputs = append(outputs, o)
	}
	for _, idx := range order {
		o := outputs[idx]
		n := len(o.counters) + 1
		fmt.Printf("%s %s %d/3\n", c.ID(), names[idx], n)
		if err = runSeries(ctx, b, o, n); err != nil {
			return err
		}
	}
	var report strings.Builder
	var groups []results
	for _, o := range outputs {
		r, e := o.finish()
		if e != nil {
			return e
		}
		groups = append(groups, r)
		report.WriteString(r.markdown() + "\n")
	}
	if c.Phase == "control" {
		delta, e := compareResults(groups[0], groups[1], "aa")
		if e != nil {
			return e
		}
		report.WriteString(delta)
	}
	return atomicFile(filepath.Join(dir, "report.md"), []byte(report.String()))
}

func runCells(ctx context.Context, cfg Config, opt Options, cells []cell) (err error) {
	if cfg.OutputDir == "" {
		if opt.Resume {
			return errors.New("--resume requires --run")
		}
		cfg.OutputDir = cfg.Profile + "-" + time.Now().UTC().Format("20060102-150405") + "-" + secret()[:6]
	}
	if !validRunID(cfg.OutputDir) {
		return errors.New("invalid run ID")
	}
	env, err := identify(ctx, cfg, opt, cells)
	if err != nil {
		return err
	}
	root := filepath.Join("dist", "perf", cfg.OutputDir)
	for _, p := range []string{"dist", "dist/perf", root} {
		if stat, e := os.Lstat(p); e == nil && !stat.IsDir() {
			return errors.New("unsafe output directory")
		}
	}
	fmt.Println("Results", root)
	manifest := filepath.Join(root, "manifest.json")
	if !opt.Resume {
		if err = os.MkdirAll("dist/perf", 0700); err != nil {
			return err
		}
		if err = os.Mkdir(root, 0700); err != nil {
			return err
		}
	}
	lock, err := lockRun(root)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, lock.Close()) }()
	if opt.Resume {
		raw, e := os.ReadFile(manifest)
		if e != nil {
			return e
		}
		var previous environment
		if json.Unmarshal(raw, &previous) != nil || !reflect.DeepEqual(env, previous) {
			return errors.New("resume input mismatch")
		}
	} else if err = saveJSON(manifest, env); err != nil {
		return err
	}
	manager := manager{cfg: cfg, env: env}
	defer func() { err = errors.Join(err, manager.close()) }()
	aa := cell{Data: Dataset{10, 100, "uniform", cfg.Seed}, DB: cells[0].DB, Role: "admin", Phase: "control", Route: "projects", Clients: 1, Warmup: 1, Repeats: 20}
	if cfg.Profile == "smoke" {
		aa.Repeats = 2
	}
	var index strings.Builder
	fmt.Fprintf(&index, "# Anchorage · %s\n\nРевизия %s. Стенд SQLite или PostgreSQL с SeaweedFS.\n\n", cfg.Profile, env.Revision)
	for _, c := range append([]cell{aa}, cells...) {
		if err = ctx.Err(); err != nil {
			return err
		}
		id := c.ID()
		if c.Phase == "control" {
			id = "aa"
		}
		dir := filepath.Join(root, id)
		status := filepath.Join(dir, "status")
		data, e := os.ReadFile(status)
		if e != nil && !errors.Is(e, os.ErrNotExist) {
			return e
		}
		if string(data) == "complete" {
			if err = checkCompleted(dir, c, env); err != nil {
				return fmt.Errorf("invalid completed cell %s: %w", id, err)
			}
		} else {
			if _, e = os.Lstat(dir); e == nil {
				if !opt.Resume {
					return errors.New("cell already exists")
				}
				if err = os.Rename(dir, dir+".partial-"+secret()[:8]); err != nil {
					return err
				}
			}
			if err = os.Mkdir(dir, 0700); err != nil {
				return err
			}
			if err = atomicFile(status, []byte("running")); err != nil {
				return err
			}
			if err = manager.measure(ctx, dir, c); err != nil {
				return errors.Join(fmt.Errorf("cell %s: %w", id, err), atomicFile(status, []byte("failed")))
			}
			if err = atomicFile(status, []byte("complete")); err != nil {
				return err
			}
		}
		fmt.Fprintf(&index, "- [%s](%s/report.md)\n", id, id)
		if err = atomicFile(filepath.Join(root, "report.md"), []byte(index.String())); err != nil {
			return err
		}
	}
	return nil
}

func checkCompleted(dir string, c cell, env environment) error {
	names := []string{"result"}
	if c.Phase == "control" {
		names = []string{"control", "repeat"}
	}
	m, err := fixtureManifest(c.Data)
	if err != nil {
		return err
	}
	for _, name := range names {
		r, err := readResults(filepath.Join(dir, name))
		if err != nil {
			return err
		}
		meta := r.Meta
		if err = checkImages(meta.Images, env.Images, c.DB); err != nil {
			return err
		}
		if meta.Fixture != m.Checksum || meta.Tool != env.Tool || meta.Revision != env.Revision || meta.Cell != c || meta.Diagnostic != env.Diagnostic || meta.Profile != env.Profile || meta.Platform != env.Platform || meta.Resources != env.Resources || meta.Browser != env.Browser {
			return errors.New("completed cell does not match run manifest")
		}
	}
	return nil
}
