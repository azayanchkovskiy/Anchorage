package perf

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"regexp"
	"time"
)

type Options struct {
	Cell         string
	List, Resume bool
}

type cell struct {
	Data                                           Dataset
	DB, Role, Phase, Route                         string
	Clients, SizeMiB, Warmup, DurationSec, Repeats int
	Write                                          bool
}

func (c cell) ID() string {
	id := fmt.Sprintf("%s-%d-%d-%s-%s-%s-%d", c.DB, c.Data.Projects, c.Data.Versions, c.Data.Distribution, c.Role, c.Phase, c.Clients)
	if c.Route != "" {
		id += "-" + c.Route
	}
	if c.SizeMiB > 0 {
		id += fmt.Sprintf("-%dMiB", c.SizeMiB)
	}
	if c.Write {
		id += "-write"
	}
	return id
}

var pairOrder = []int{0, 1, 1, 0, 0, 1}

func matrix(cfg Config, opt Options) ([]cell, error) {
	var cells []cell
	add := func(c cell) {
		if opt.Cell == "" || opt.Cell == c.ID() {
			cells = append(cells, c)
		}
	}
	small := cell{Data: Dataset{10, 100, "uniform", cfg.Seed}, DB: "sqlite", Role: "admin", Clients: 1, Repeats: 1}
	roles := []string{"admin", "restricted"}
	switch cfg.Profile {
	case "smoke":
		for _, role := range roles {
			for _, phase := range []string{"warm", "ui"} {
				c := small
				c.Role = role
				c.Phase = phase
				add(c)
			}
		}
		small.Phase = "transfer"
		small.SizeMiB = 1
		add(small)
	case "transfer":
		small.Phase = "transfer"
		small.Route = "docker"
		small.Repeats = 3
		for _, n := range []int{1, 50, 500} {
			small.SizeMiB = n
			add(small)
		}
		small.SizeMiB = 1
		small.Route = "npm"
		add(small)
	case "baseline", "postgres":
		db := "sqlite"
		if cfg.Profile == "postgres" {
			db = "postgres"
		}
		for _, n := range []int{100, 1000} {
			for _, layout := range []string{"empty", "uniform", "concentrated"} {
				if db == "postgres" && (n == 100) != (layout == "empty") {
					continue
				}
				d := Dataset{n, 100000, layout, cfg.Seed}
				if layout == "empty" {
					d.Versions = 0
					d.Distribution = "uniform"
				}
				for _, role := range roles {
					base := cell{Data: d, DB: db, Role: role, Clients: 1, Repeats: 1}
					for _, route := range append([]string{"login"}, routes...) {
						c := base
						c.Phase = "cold"
						c.Route = route
						add(c)
					}
					for _, clients := range []int{1, 10, 50} {
						for _, write := range []bool{false, true} {
							c := base
							c.Clients = clients
							c.Write = write
							c.Phase = "warm"
							c.Warmup = 10
							c.DurationSec = 60
							add(c)
							c.Phase = "ui"
							c.Warmup = 0
							c.DurationSec = 0
							c.Repeats = 10
							add(c)
						}
					}
				}
			}
		}
	default:
		return nil, errors.New("unknown profile")
	}
	if len(cells) == 0 {
		return nil, errors.New("unrecognized cell, use --list")
	}
	return cells, nil
}

type runMeta struct {
	Cell                                                                    cell
	Profile, Revision, Fixture, Tool, Resources, Platform, Browser, Command string
	Images                                                                  map[string]string
	Diagnostic, Limits                                                      bool
}

func compatible(a, b runMeta, left, right []Counters, factor string) error {
	for i, counters := range [][]Counters{left, right} {
		m := []runMeta{a, b}[i]
		if len(counters) != 3 || m.Tool == "" || m.Fixture == "" || m.Resources == "" || m.Revision == "" || m.Images["app"] == "" {
			return errors.New("incomplete run metadata or series")
		}
		for _, c := range counters {
			if c.ClientNS <= 0 || c.PeakRSSBytes <= 0 || len(c.Process) < 2 || c.Diagnostic != m.Diagnostic {
				return errors.New("missing or inconsistent telemetry")
			}
		}
	}
	a.Command, b.Command = "", ""
	a.Images = maps.Clone(a.Images)
	b.Images = maps.Clone(b.Images)
	delete(a.Images, "app-image")
	delete(b.Images, "app-image")
	switch factor {
	case "revision":
		b.Revision = a.Revision
		b.Images = maps.Clone(b.Images)
		b.Images["app"] = a.Images["app"]
	case "aa":
	default:
		return errors.New("unknown comparison factor")
	}
	if !reflect.DeepEqual(a, b) {
		return errors.New("run inputs differ outside comparison factor")
	}
	return nil
}

func validRunID(name string) bool {
	return regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,95}$").MatchString(name)
}

func RunMatrix(ctx context.Context, cfg Config) error { return RunWithOptions(ctx, cfg, Options{}) }

func RunWithOptions(ctx context.Context, cfg Config, opt Options) error {
	if cfg.Profile == "" {
		cfg.Profile = "smoke"
	}
	if cfg.Ref == "" {
		cfg.Ref = "v0.7.2"
	}
	cells, err := matrix(cfg, opt)
	if err != nil {
		return err
	}
	if opt.List {
		minimum := 0
		for _, c := range cells {
			runs := 3
			minimum += runs * c.DurationSec
			fmt.Printf("%s  series=%d api_window=%ds\n", c.ID(), runs, c.DurationSec)
		}
		fmt.Printf("%d cells, fixed API windows %s plus setup, A/A, warmup, UI and transfers\n", len(cells), time.Duration(minimum)*time.Second)
		return nil
	}
	return runCells(ctx, cfg, opt, cells)
}
