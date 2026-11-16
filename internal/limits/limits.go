// Package limits applies the request limits, Docker upload session caps and
// the default project quota at run time: the server configuration
// (limits.*, projects.default_quota_bytes) is the base, the global limits
// of the web UI (store.LimitsSettings) override it, and a project's own
// limits (store.ProjectLimits) override those for that project. Changes
// apply without a restart: at once on the replica that saved them, within
// RefreshInterval on the others.
package limits

import (
	"context"
	"log/slog"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"anchorage/internal/config"
	"anchorage/internal/ratelimit"
	"anchorage/internal/store"
)

// Built-in Docker upload session caps (see registry/docker/quota.go).
const (
	DefaultUploadSessionsPerPrincipal = 256
	DefaultUploadSessionsPerProject   = 2048
)

// RefreshInterval: how often settings saved on another replica are picked up.
var RefreshInterval = 15 * time.Second

// Manager holds the limits in force.
type Manager struct {
	cfg     *config.Config
	st      *store.Store
	limiter *ratelimit.Limiter // nil: no request limiter (tests)
	log     *slog.Logger

	mu  sync.Mutex // serializes Reload
	cur atomic.Pointer[state]
}

type state struct {
	settings store.LimitsSettings
	eff      store.LimitsSettings
	byName   map[string]*store.ProjectLimits
	byID     map[int64]*store.ProjectLimits
}

// New returns a manager with the configuration values in force; call
// Reload to apply the stored settings.
func New(cfg *config.Config, st *store.Store, limiter *ratelimit.Limiter, log *slog.Logger) *Manager {
	if log == nil {
		log = slog.Default()
	}
	m := &Manager{cfg: cfg, st: st, limiter: limiter, log: log}
	base := m.Base()
	m.cur.Store(&state{eff: base, byName: map[string]*store.ProjectLimits{}, byID: map[int64]*store.ProjectLimits{}})
	m.apply(base)
	return m
}

// Base returns the values of the server configuration (0 = no limit).
func (m *Manager) Base() store.LimitsSettings {
	l := m.cfg.EffectiveLimits()
	on := m.cfg.LimitsEnabled()
	return store.LimitsSettings{
		Enabled: &on,
		IPRPS:   l.IPRPS, IPBurst: l.IPBurst,
		MaxConcurrentPerIP: l.MaxConcurrentPerIP, MaxUploadsPerIP: l.MaxUploadsPerIP, MaxConcurrent: l.MaxConcurrent,
		APIRPS: l.APIRPS, APIBurst: l.APIBurst,
		RegistryRPS: l.RegistryRPS, RegistryBurst: l.RegistryBurst,
		ExpensiveRPS: l.ExpensiveRPS, ExpensiveBurst: l.ExpensiveBurst,
		RobotFactor: l.RobotFactor, UserFactor: l.UserFactor,
		UploadSessionsPerPrincipal: DefaultUploadSessionsPerPrincipal,
		UploadSessionsPerProject:   DefaultUploadSessionsPerProject,
		DefaultProjectQuotaBytes:   m.cfg.ProjectDefaultQuota(),
	}
}

func overF(base, v float64) float64 {
	switch {
	case v == 0:
		return base
	case v < 0:
		return 0
	}
	return v
}

func overI(base, v int) int { return int(overF(float64(base), float64(v))) }

// Resolve applies the settings over base: 0 keeps the base value, a
// negative one disables the limit (0 in the result).
func Resolve(base, s store.LimitsSettings) store.LimitsSettings {
	e := base
	if s.Enabled != nil {
		on := *s.Enabled
		e.Enabled = &on
	}
	e.IPRPS, e.IPBurst = overF(base.IPRPS, s.IPRPS), overI(base.IPBurst, s.IPBurst)
	e.MaxConcurrentPerIP = overI(base.MaxConcurrentPerIP, s.MaxConcurrentPerIP)
	e.MaxUploadsPerIP = overI(base.MaxUploadsPerIP, s.MaxUploadsPerIP)
	e.MaxConcurrent = overI(base.MaxConcurrent, s.MaxConcurrent)
	e.APIRPS, e.APIBurst = overF(base.APIRPS, s.APIRPS), overI(base.APIBurst, s.APIBurst)
	e.RegistryRPS, e.RegistryBurst = overF(base.RegistryRPS, s.RegistryRPS), overI(base.RegistryBurst, s.RegistryBurst)
	e.ExpensiveRPS, e.ExpensiveBurst = overF(base.ExpensiveRPS, s.ExpensiveRPS), overI(base.ExpensiveBurst, s.ExpensiveBurst)
	if s.RobotFactor > 0 {
		e.RobotFactor = s.RobotFactor
	}
	if s.UserFactor > 0 {
		e.UserFactor = s.UserFactor
	}
	e.UploadSessionsPerPrincipal = overI(base.UploadSessionsPerPrincipal, s.UploadSessionsPerPrincipal)
	e.UploadSessionsPerProject = overI(base.UploadSessionsPerProject, s.UploadSessionsPerProject)
	e.DefaultProjectQuotaBytes = int64(overF(float64(base.DefaultProjectQuotaBytes), float64(s.DefaultProjectQuotaBytes)))
	return e
}

// Settings returns the stored global settings as last loaded.
func (m *Manager) Settings() store.LimitsSettings { return m.cur.Load().settings }

// Effective returns the global limits in force (0 = no limit).
func (m *Manager) Effective() store.LimitsSettings { return m.cur.Load().eff }

// Reload reads the settings and project limits and applies them.
func (m *Manager) Reload(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	set, err := m.st.LimitsSettings(ctx)
	if err != nil {
		return err
	}
	pls, err := m.st.AllProjectLimits(ctx)
	if err != nil {
		return err
	}
	st := &state{settings: set, eff: Resolve(m.Base(), set),
		byName: make(map[string]*store.ProjectLimits, len(pls)), byID: make(map[int64]*store.ProjectLimits, len(pls))}
	for _, pl := range pls {
		st.byName[pl.Project], st.byID[pl.ProjectID] = pl, pl
	}
	m.cur.Store(st)
	m.apply(st.eff)
	return nil
}

func (m *Manager) apply(e store.LimitsSettings) {
	store.SetDefaultProjectQuota(e.DefaultProjectQuotaBytes)
	if m.limiter != nil {
		m.limiter.SetConfig(RequestConfig(e))
	}
}

// RequestConfig converts resolved limits into the request limiter config.
func RequestConfig(e store.LimitsSettings) ratelimit.Config {
	return ratelimit.Config{
		Disabled:           e.Enabled != nil && !*e.Enabled,
		IP:                 ratelimit.Rate{Per: e.IPRPS, Burst: e.IPBurst},
		API:                ratelimit.Rate{Per: e.APIRPS, Burst: e.APIBurst},
		Registry:           ratelimit.Rate{Per: e.RegistryRPS, Burst: e.RegistryBurst},
		Expensive:          ratelimit.Rate{Per: e.ExpensiveRPS, Burst: e.ExpensiveBurst},
		RobotFactor:        e.RobotFactor,
		UserFactor:         e.UserFactor,
		MaxConcurrentPerIP: e.MaxConcurrentPerIP,
		MaxConcurrent:      e.MaxConcurrent,
		MaxUploadsPerIP:    e.MaxUploadsPerIP,
	}
}

// Run reloads the settings every RefreshInterval until ctx ends (picks up
// changes saved on other replicas).
func (m *Manager) Run(ctx context.Context) {
	t := time.NewTicker(RefreshInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := m.Reload(ctx); err != nil && ctx.Err() == nil {
				m.log.Warn("limits: reload settings", "err", err)
			}
		}
	}
}

// ProjectEffective resolves a project's limits over the global ones
// (0 = no limit). The registry budget of a project without its own is the
// global one (multiplied for robots and users by the factors).
func (m *Manager) ProjectEffective(pl *store.ProjectLimits) store.ProjectLimits {
	g := m.Effective()
	out := store.ProjectLimits{ProjectID: pl.ProjectID,
		RegistryRPS: g.RegistryRPS, RegistryBurst: g.RegistryBurst,
		UploadSessionsPerPrincipal: overI(g.UploadSessionsPerPrincipal, pl.UploadSessionsPerPrincipal),
		UploadSessionsPerProject:   overI(g.UploadSessionsPerProject, pl.UploadSessionsPerProject),
	}
	if pl.RegistryRPS != 0 || pl.RegistryBurst != 0 {
		out.RegistryRPS, out.RegistryBurst = projectRate(g, pl)
	}
	return out
}

func projectRate(g store.LimitsSettings, pl *store.ProjectLimits) (float64, int) {
	if pl.RegistryRPS < 0 || pl.RegistryBurst < 0 {
		return 0, 0
	}
	return overF(g.RegistryRPS, pl.RegistryRPS), overI(g.RegistryBurst, pl.RegistryBurst)
}

// ProjectRate is the ratelimit.Limiter hook: the registry budget of the
// project r addresses, when it has its own.
func (m *Manager) ProjectRate(r *http.Request) (string, ratelimit.Rate, bool) {
	name := ratelimit.ProjectOf(r.URL.Path)
	if name == "" {
		return "", ratelimit.Rate{}, false
	}
	st := m.cur.Load()
	pl := st.byName[name]
	if pl == nil || (pl.RegistryRPS == 0 && pl.RegistryBurst == 0) {
		return "", ratelimit.Rate{}, false
	}
	per, burst := projectRate(st.eff, pl)
	return name, ratelimit.Rate{Per: per, Burst: burst}, true
}

// SessionCaps returns the Docker upload session caps of a project:
// perPrincipal and perProject are the built-in ones (registry/docker),
// replaced by the global settings and then by the project's own limits
// (0 = no cap).
func (m *Manager) SessionCaps(projectID int64, perPrincipal, perProject int) (int, int) {
	st := m.cur.Load()
	perPrincipal = overI(perPrincipal, st.settings.UploadSessionsPerPrincipal)
	perProject = overI(perProject, st.settings.UploadSessionsPerProject)
	if pl := st.byID[projectID]; pl != nil {
		perPrincipal = overI(perPrincipal, pl.UploadSessionsPerPrincipal)
		perProject = overI(perProject, pl.UploadSessionsPerProject)
	}
	return perPrincipal, perProject
}

// Throttled returns the requests refused by the request limiter per reason
// since start (nil without a limiter).
func (m *Manager) Throttled() map[string]uint64 {
	if m.limiter == nil {
		return nil
	}
	return m.limiter.Throttled()
}
