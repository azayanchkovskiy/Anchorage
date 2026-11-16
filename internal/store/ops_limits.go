package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// Request limits, upload session caps and the default project quota set in
// the web UI (internal/limits applies them). They override the server
// configuration (limits.*, projects.default_quota_bytes) without a restart.
//
// Migration 505: per-project overrides.
func init() {
	RegisterMigration(505, "ops_project_limits", `
CREATE TABLE project_limits (
  project_id INTEGER PRIMARY KEY REFERENCES projects(id) ON DELETE CASCADE,
  registry_rps REAL NOT NULL DEFAULT 0,
  registry_burst INTEGER NOT NULL DEFAULT 0,
  upload_sessions_per_principal INTEGER NOT NULL DEFAULT 0,
  upload_sessions_per_project INTEGER NOT NULL DEFAULT 0,
  updated_at TIMESTAMP NOT NULL
);
`)
}

// LimitsSettings are the global limits of the web UI (GET/PUT
// /api/v1/admin/limits). For every number 0 means "the server
// configuration value" and a negative one "no limit"; Enabled nil means
// the configuration's limits.enabled.
type LimitsSettings struct {
	Enabled *bool `json:"enabled"`
	// Per client IP before authentication.
	IPRPS              float64 `json:"ip_rps"`
	IPBurst            int     `json:"ip_burst"`
	MaxConcurrentPerIP int     `json:"max_concurrent_per_ip"`
	MaxUploadsPerIP    int     `json:"max_uploads_per_ip"`
	MaxConcurrent      int     `json:"max_concurrent"`
	// Per principal (user / robot, or IP of anonymous callers).
	APIRPS         float64 `json:"api_rps"`
	APIBurst       int     `json:"api_burst"`
	RegistryRPS    float64 `json:"registry_rps"`
	RegistryBurst  int     `json:"registry_burst"`
	ExpensiveRPS   float64 `json:"expensive_rps"`
	ExpensiveBurst int     `json:"expensive_burst"`
	RobotFactor    float64 `json:"robot_factor"`
	UserFactor     float64 `json:"user_factor"`
	// Docker upload sessions active at once per principal in a project and
	// per project.
	UploadSessionsPerPrincipal int `json:"upload_sessions_per_principal"`
	UploadSessionsPerProject   int `json:"upload_sessions_per_project"`
	// DefaultProjectQuotaBytes: quota of projects without their own.
	DefaultProjectQuotaBytes int64 `json:"default_project_quota_bytes"`
}

// Upper bounds of the limit values (a typo must not switch a limit off).
const (
	MaxLimitRPS      = 1e6
	MaxLimitCount    = 1 << 24
	MaxLimitFactor   = 1000
	MaxLimitQuota    = 1 << 60
	limitsSettingKey = "limits"
)

func checkLimit(name string, v, max float64) error {
	if v > max {
		return fmt.Errorf("%s: не больше %g (0 — значение сервера, -1 — без ограничения)", name, max)
	}
	return nil
}

// Validate checks the ranges and normalizes negative values to -1.
func (s *LimitsSettings) Validate() error {
	floats := []struct {
		name string
		v    *float64
	}{{"ip_rps", &s.IPRPS}, {"api_rps", &s.APIRPS}, {"registry_rps", &s.RegistryRPS}, {"expensive_rps", &s.ExpensiveRPS}}
	for _, f := range floats {
		if err := checkLimit(f.name, *f.v, MaxLimitRPS); err != nil {
			return err
		}
		if *f.v < 0 {
			*f.v = -1
		}
	}
	ints := []struct {
		name string
		v    *int
	}{{"ip_burst", &s.IPBurst}, {"max_concurrent_per_ip", &s.MaxConcurrentPerIP}, {"max_uploads_per_ip", &s.MaxUploadsPerIP},
		{"max_concurrent", &s.MaxConcurrent}, {"api_burst", &s.APIBurst}, {"registry_burst", &s.RegistryBurst},
		{"expensive_burst", &s.ExpensiveBurst}, {"upload_sessions_per_principal", &s.UploadSessionsPerPrincipal},
		{"upload_sessions_per_project", &s.UploadSessionsPerProject}}
	for _, f := range ints {
		if err := checkLimit(f.name, float64(*f.v), MaxLimitCount); err != nil {
			return err
		}
		if *f.v < 0 {
			*f.v = -1
		}
	}
	for _, f := range []struct {
		name string
		v    float64
	}{{"robot_factor", s.RobotFactor}, {"user_factor", s.UserFactor}} {
		if f.v < 0 || f.v > MaxLimitFactor {
			return fmt.Errorf("%s: допустимо от 0 (значение сервера) до %d", f.name, MaxLimitFactor)
		}
	}
	if s.DefaultProjectQuotaBytes > MaxLimitQuota {
		return fmt.Errorf("default_project_quota_bytes: слишком большое значение")
	}
	if s.DefaultProjectQuotaBytes < 0 {
		s.DefaultProjectQuotaBytes = -1
	}
	return nil
}

// LimitsSettings returns the stored global limits (zero values: all from
// the server configuration).
func (s *Store) LimitsSettings(ctx context.Context) (LimitsSettings, error) {
	var out LimitsSettings
	raw, err := s.GetSetting(ctx, limitsSettingKey)
	if errors.Is(err, ErrNotFound) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	if json.Unmarshal(raw, &out) != nil || out.Validate() != nil {
		return LimitsSettings{}, nil
	}
	return out, nil
}

// SaveLimitsSettings validates and stores the global limits.
func (s *Store) SaveLimitsSettings(ctx context.Context, v LimitsSettings) error {
	if err := v.Validate(); err != nil {
		return err
	}
	return s.SetSetting(ctx, limitsSettingKey, v)
}

// ProjectLimits are a project's own limits; 0 inherits the global value,
// a negative one means no limit. RegistryRPS / RegistryBurst are the
// budget of every user or robot for this project's registry and package
// endpoints (no robot / user factors).
type ProjectLimits struct {
	ProjectID                  int64   `json:"-"`
	Project                    string  `json:"-"`
	RegistryRPS                float64 `json:"registry_rps"`
	RegistryBurst              int     `json:"registry_burst"`
	UploadSessionsPerPrincipal int     `json:"upload_sessions_per_principal"`
	UploadSessionsPerProject   int     `json:"upload_sessions_per_project"`
}

// IsZero reports whether the project inherits everything.
func (l *ProjectLimits) IsZero() bool {
	return l.RegistryRPS == 0 && l.RegistryBurst == 0 && l.UploadSessionsPerPrincipal == 0 && l.UploadSessionsPerProject == 0
}

// Validate checks the ranges and normalizes negative values to -1.
func (l *ProjectLimits) Validate() error {
	if err := checkLimit("registry_rps", l.RegistryRPS, MaxLimitRPS); err != nil {
		return err
	}
	if l.RegistryRPS < 0 {
		l.RegistryRPS = -1
	}
	for _, f := range []struct {
		name string
		v    *int
	}{{"registry_burst", &l.RegistryBurst}, {"upload_sessions_per_principal", &l.UploadSessionsPerPrincipal},
		{"upload_sessions_per_project", &l.UploadSessionsPerProject}} {
		if err := checkLimit(f.name, float64(*f.v), MaxLimitCount); err != nil {
			return err
		}
		if *f.v < 0 {
			*f.v = -1
		}
	}
	return nil
}

// ProjectLimits returns the project's own limits (all zero without a row).
func (s *Store) ProjectLimits(ctx context.Context, projectID int64) (*ProjectLimits, error) {
	l := &ProjectLimits{ProjectID: projectID}
	err := s.DB.QueryRowContext(ctx, `SELECT registry_rps, registry_burst, upload_sessions_per_principal, upload_sessions_per_project
		FROM project_limits WHERE project_id=?`, projectID).
		Scan(&l.RegistryRPS, &l.RegistryBurst, &l.UploadSessionsPerPrincipal, &l.UploadSessionsPerProject)
	if errors.Is(err, sql.ErrNoRows) {
		return l, nil
	}
	return l, err
}

// SetProjectLimits validates and stores the project's limits (a project
// that inherits everything keeps no row).
func (s *Store) SetProjectLimits(ctx context.Context, l *ProjectLimits) error {
	if err := l.Validate(); err != nil {
		return err
	}
	if l.IsZero() {
		_, err := s.DB.ExecContext(ctx, `DELETE FROM project_limits WHERE project_id=?`, l.ProjectID)
		return err
	}
	_, err := s.DB.ExecContext(ctx, `INSERT INTO project_limits(project_id,registry_rps,registry_burst,upload_sessions_per_principal,upload_sessions_per_project,updated_at)
		VALUES(?,?,?,?,?,?)
		ON CONFLICT(project_id) DO UPDATE SET registry_rps=excluded.registry_rps, registry_burst=excluded.registry_burst,
		  upload_sessions_per_principal=excluded.upload_sessions_per_principal,
		  upload_sessions_per_project=excluded.upload_sessions_per_project, updated_at=excluded.updated_at`,
		l.ProjectID, l.RegistryRPS, l.RegistryBurst, l.UploadSessionsPerPrincipal, l.UploadSessionsPerProject, now())
	return err
}

// AllProjectLimits returns the limits of every project that has its own,
// with the project name (lower-cased).
func (s *Store) AllProjectLimits(ctx context.Context) ([]*ProjectLimits, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT l.project_id, p.name, l.registry_rps, l.registry_burst,
		l.upload_sessions_per_principal, l.upload_sessions_per_project
		FROM project_limits l JOIN projects p ON p.id = l.project_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*ProjectLimits
	for rows.Next() {
		l := &ProjectLimits{}
		if err := rows.Scan(&l.ProjectID, &l.Project, &l.RegistryRPS, &l.RegistryBurst, &l.UploadSessionsPerPrincipal, &l.UploadSessionsPerProject); err != nil {
			return nil, err
		}
		l.Project = strings.ToLower(l.Project)
		out = append(out, l)
	}
	return out, rows.Err()
}
