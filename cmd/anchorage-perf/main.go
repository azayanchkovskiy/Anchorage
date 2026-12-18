package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"anchorage/internal/perf"
)

func run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: anchorage-perf doctor|smoke|baseline|postgres|transfer|compare")
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	cfg := perf.Config{Profile: args[0]}
	var opt perf.Options
	var before, after string
	switch args[0] {
	case "doctor":
	case "compare":
		fs.StringVar(&before, "before", "", "first result directory")
		fs.StringVar(&after, "after", "", "second result directory")
	case "smoke", "baseline", "postgres", "transfer":
		fs.StringVar(&cfg.Ref, "ref", "v0.7.2", "local git revision")
		fs.Int64Var(&cfg.Seed, "seed", 1729, "fixture seed")
		fs.StringVar(&cfg.OutputDir, "run", "", "run ID within dist/perf")
		fs.StringVar(&opt.Cell, "cell", "", "one exact matrix cell ID")
		fs.BoolVar(&opt.List, "list", false, "list cells without launching Docker")
		fs.BoolVar(&opt.Resume, "resume", false, "continue an interrupted run")
		fs.BoolVar(&cfg.Diagnostic, "diagnostic", false, "separate instrumented build")
	default:
		return errors.New("unknown command")
	}
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected positional argument")
	}
	switch args[0] {
	case "doctor":
		if err := perf.Doctor(ctx); err != nil {
			return err
		}
		fmt.Println("local Docker, Compose, disk, Go, Git, Node and npm: OK")
	case "compare":
		if before == "" || after == "" {
			return errors.New("provide --before and --after")
		}
		report, err := perf.CompareDirs(before, after)
		if err != nil {
			return err
		}
		fmt.Print(report)
	default:
		return perf.RunWithOptions(ctx, cfg, opt)
	}
	return nil
}

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := run(ctx, os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
