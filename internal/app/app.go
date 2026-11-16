// Package app wires shared dependencies passed to every HTTP module.
package app

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"

	"anchorage/internal/auth"
	"anchorage/internal/config"
	"anchorage/internal/limits"
	"anchorage/internal/secrets"
	"anchorage/internal/stats"
	"anchorage/internal/storage"
	"anchorage/internal/store"
)

// ScanQueue schedules vulnerability scans of artifacts.
type ScanQueue interface {
	Enqueue(artifactID int64)
}

// PullPolicy decides whether an artifact may be downloaded (e.g. blocked
// because a scan found vulnerabilities above the project threshold).
type PullPolicy interface {
	CheckPull(ctx context.Context, project *store.Project, artifactID int64) error
}

// UsageRecorder records package file downloads (who consumed which
// version). RecordDownload must not block: implementations queue the event
// and drop it when overloaded.
type UsageRecorder interface {
	RecordDownload(artifactID int64, p *auth.Principal)
}

// ErrBlockedByPolicy is returned (wrapped) by PullPolicy.CheckPull.
var ErrBlockedByPolicy = errors.New("artifact blocked by vulnerability policy")

type Deps struct {
	Config *config.Config
	Store  *store.Store
	Blobs  storage.Driver
	Auth   *auth.Service
	Scans  ScanQueue
	Policy PullPolicy
	Usage  UsageRecorder // optional (nil: downloads are not recorded)
	// Stats counts downloads, uploads and requests for the overview
	// statistics (optional: a nil collector ignores events).
	Stats *stats.Collector
	// Secrets encrypts credentials kept in the database (see internal/secrets).
	Secrets *secrets.Box
	Log     *slog.Logger
	// Limits are the request limits, upload session caps and default
	// quota in force (web UI settings over the configuration); nil in
	// tests that build modules directly (built-in values apply).
	Limits *limits.Manager
}

// Module is an HTTP feature area (docker registry, pypi, api, ...).
type Module interface {
	Register(mux *http.ServeMux)
}

type NoopScans struct{}

func (NoopScans) Enqueue(int64) {}

type AllowAll struct{}

func (AllowAll) CheckPull(context.Context, *store.Project, int64) error { return nil }

// OnPush should be called by format modules after an artifact is stored:
// it writes an audit entry and enqueues a scan if the project has auto-scan.
func (d *Deps) OnPush(ctx context.Context, p *store.Project, a *store.Artifact) {
	pr := auth.FromContext(ctx)
	d.Store.Audit(ctx, store.AuditEntry{Username: pr.Name, ProjectID: &p.ID, Action: "push",
		Resource: a.Format + ":" + p.Name + "/" + a.Name + "@" + a.Version})
	if p.AutoScan && d.Scans != nil {
		d.Scans.Enqueue(a.ID)
	}
}

// ---------- JSON helpers for REST handlers ----------

func WriteJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func WriteError(w http.ResponseWriter, status int, msg string) {
	WriteJSON(w, status, map[string]string{"error": msg})
}

// Deny writes 401 (with Basic challenge) for anonymous callers, 403 otherwise.
func Deny(w http.ResponseWriter, r *http.Request) {
	if !auth.FromContext(r.Context()).Authenticated() {
		auth.Challenge(w)
		WriteError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	WriteError(w, http.StatusForbidden, "forbidden")
}
