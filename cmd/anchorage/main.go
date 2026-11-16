// Command anchorage runs the artifact registry server.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"anchorage/internal/api"
	"anchorage/internal/config"
	"anchorage/internal/lifecycle"
	"anchorage/internal/registry/docker"
	"anchorage/internal/server"
	"anchorage/internal/store"
)

// version is set at build time via -ldflags "-X main.version=...".
var version = "dev"

func main() {
	if len(os.Args) > 1 && os.Args[1] == "migrate-db" {
		os.Exit(migrateDB(os.Args[2:]))
	}
	cfgPath := flag.String("config", os.Getenv("ANCHORAGE_CONFIG"), "path to config.yaml")
	flag.Parse()
	api.Version = version
	log := slog.New(slog.NewTextHandler(os.Stdout, nil))

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		log.Error("config", "err", err)
		os.Exit(1)
	}
	if err := run(cfg, log); err != nil {
		log.Error("fatal", "err", err)
		os.Exit(1)
	}
}

// run serves until SIGINT/SIGTERM, then shuts down in order: stop accepting
// connections and drain in-flight requests, flush recorded package
// downloads, wait for the scanner workers and
// the periodic GC to return, flush the statistics, and only then close the
// database.
func run(cfg *config.Config, log *slog.Logger) error {
	dsn := cfg.Database.Path
	if cfg.Database.Driver == config.DBPostgres {
		dsn = cfg.Database.DSN
	}
	st, err := store.OpenDriver(cfg.Database.Driver, dsn)
	if err != nil {
		return fmt.Errorf("database: %w", err)
	}
	defer st.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// The scanner gets its own context so it is stopped only after HTTP
	// handlers (which may enqueue scans) have finished.
	scanCtx, stopScanner := context.WithCancel(context.Background())
	defer stopScanner()

	srv, err := server.New(ctx, cfg, st, nil, log)
	if err != nil {
		return fmt.Errorf("init: %w", err)
	}
	// Background workers (scanner, periodic GC) use the database, so they
	// must all have returned before st.Close runs.
	var bg sync.WaitGroup
	if cfg.Scanner.Enabled {
		bg.Add(1)
		go func() { defer bg.Done(); srv.Scanner.Start(scanCtx) }()
	}
	// Periodic registry garbage collection shares the scanner's lifetime.
	if iv, _ := time.ParseDuration(cfg.GC.Interval); iv > 0 {
		bg.Add(1)
		go func() { defer bg.Done(); docker.RunGC(scanCtx, srv.Deps, iv) }()
	}
	// Notification delivery, retention of old records and the scheduled
	// image lifecycle also share the scanner's lifetime.
	bg.Add(3)
	go func() { defer bg.Done(); srv.Notify.Start(scanCtx) }()
	go func() { defer bg.Done(); (&lifecycle.Workers{D: srv.Deps, Watch: srv.Watch}).Run(scanCtx) }()
	// Image imports from upstream registries (background workers).
	go func() { defer bg.Done(); srv.Imports.Start(scanCtx) }()
	bgDone := make(chan struct{})

	hs := server.HTTPServer(cfg, srv.Handler)
	serveErr := make(chan error, 1)
	go func() {
		log.Info("anchorage listening", "version", version, "addr", cfg.Listen, "storage", srv.Deps.Blobs.Name())
		serveErr <- hs.ListenAndServe()
	}()

	var runErr error
	select {
	case err := <-serveErr:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			runErr = fmt.Errorf("listen: %w", err)
		}
	case <-ctx.Done():
		log.Info("shutting down")
		sctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		if err := hs.Shutdown(sctx); err != nil {
			log.Warn("http shutdown", "err", err)
			_ = hs.Close()
		}
		cancel()
		<-serveErr
	}

	// Write the queued package download events before the database closes.
	uctx, ucancel := context.WithTimeout(context.Background(), 10*time.Second)
	if err := srv.Usage.Close(uctx); err != nil {
		log.Warn("package usage not fully flushed", "err", err, "dropped", srv.Usage.Dropped())
	}
	ucancel()

	stopScanner()
	go func() { bg.Wait(); close(bgDone) }()
	select {
	case <-bgDone:
	case <-time.After(30 * time.Second):
		log.Warn("scanner/gc did not stop within 30s")
	}
	// Write the statistics counted since the last flush (requests, and
	// uploads removed by a GC run that has just finished).
	fctx, fcancel := context.WithTimeout(context.Background(), 10*time.Second)
	if err := srv.Stats.Close(fctx); err != nil {
		log.Warn("statistics not fully flushed", "err", err)
	}
	fcancel()
	// A running storage migration pauses here and resumes on the next start.
	srv.Storage.Close()
	if srv.Cache != nil {
		_ = srv.Cache.Close()
	}
	log.Info("stopped")
	return runErr
}
