package store

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"anchorage/internal/cache"
)

// Operations domain (migrations 500-599): global settings, retention,
// image lifecycle, vulnerability scores, notifications, reports.
//
// Migration 500: key/value settings (value is JSON) and indexes used by the
// audit log filters and the retention worker.
func init() {
	RegisterMigration(500, "ops_settings", `
CREATE TABLE settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  updated_at TIMESTAMP NOT NULL
);
CREATE INDEX audit_at ON audit_log(at);
CREATE INDEX audit_action ON audit_log(action, at);
CREATE INDEX scan_reports_finished ON scan_reports(finished_at);
`)
}

// LifecyclePolicy is an image retention rule (Harbor-style tag retention):
// in every repository manifests whose last push is older than KeepDays are
// deleted, but the KeepMin newest manifests are always kept, and manifests
// with a tag matching ExcludeTags are never deleted. KeepDays 0 means "no
// age limit" (nothing is deleted).
//
// IncludeTags scopes the rule to specific images by tag ("rotate only these").
// When it is empty the rule covers every manifest of the project; when it is
// set, only manifests with a tag matching one of the patterns are candidates
// for deletion (KeepDays, KeepMin and ExcludeTags then apply within that
// subset), and everything else — other tags and untagged manifests — is kept.
// Example: IncludeTags ["*dev*","team-dev*"] rotates the dev images and
// leaves releases alone.
type LifecyclePolicy struct {
	Enabled     bool     `json:"enabled"`
	KeepDays    int      `json:"keep_days"`
	KeepMin     int      `json:"keep_min"`
	ExcludeTags []string `json:"exclude_tags"`
	IncludeTags []string `json:"include_tags"`
}

// OpsSettings are the global operational settings (GET/PUT
// /api/v1/admin/settings). Retention days: 0 = keep forever.
type OpsSettings struct {
	AuditRetentionDays           int             `json:"audit_retention_days"`
	ScanReportRetentionDays      int             `json:"scan_report_retention_days"`
	NotificationLogRetentionDays int             `json:"notification_log_retention_days"`
	LifecycleDefault             LifecyclePolicy `json:"lifecycle_default"`
	LifecycleIntervalHours       int             `json:"lifecycle_interval_hours"`
	// UILanguage is the default web UI language ("ru" or "en") for users
	// without an own preference and for the login page.
	UILanguage string `json:"ui_language"`
	// RobotNamePrefix and RobotNameSeparator form the names of new robots
	// (robot_names.go): <prefix><name>, <prefix><project><separator><name>.
	RobotNamePrefix    string `json:"robot_name_prefix"`
	RobotNameSeparator string `json:"robot_name_separator"`
	// DefaultUserRole is the system role of new users when none is given
	// (users created by an administrator, and SSO / LDAP users whose
	// provider's default_role is "default"): a built-in role or a custom
	// one. The default is SysNoRole (no system rights; least privilege).
	DefaultUserRole SystemRole `json:"default_user_role"`
}

// RobotNames is the robot name template of the settings.
func (s OpsSettings) RobotNames() RobotNameTemplate {
	return RobotNameTemplate{Prefix: s.RobotNamePrefix, Separator: s.RobotNameSeparator}
}

// UI languages.
const (
	LangRU = "ru"
	LangEN = "en"
)

// ValidUILanguage reports whether l is a supported UI language.
func ValidUILanguage(l string) bool { return l == LangRU || l == LangEN }

// DefaultOpsSettings returns the built-in defaults.
func DefaultOpsSettings() OpsSettings {
	return OpsSettings{
		AuditRetentionDays:           365,
		ScanReportRetentionDays:      180,
		NotificationLogRetentionDays: 90,
		LifecycleDefault:             LifecyclePolicy{Enabled: false, KeepDays: 90, KeepMin: 10, ExcludeTags: []string{"latest"}, IncludeTags: []string{}},
		LifecycleIntervalHours:       24,
		UILanguage:                   LangRU,
		RobotNamePrefix:              LegacyRobotPrefix,
		RobotNameSeparator:           LegacyRobotSeparator,
		DefaultUserRole:              SysNoRole,
	}
}

// Limits of the settings values.
const (
	MaxRetentionDays     = 36500
	MaxLifecycleKeepDays = 3650
	MaxLifecycleKeepMin  = 10000
	MaxLifecycleInterval = 24 * 30
	MaxExcludePatterns   = 50
)

var tagPatternRe = regexp.MustCompile(`^[A-Za-z0-9_.*-]{1,128}$`)

// Validate checks the ranges (messages in Russian, shown in the UI).
func (s *OpsSettings) Validate() error {
	for _, f := range []struct {
		name string
		v    int
	}{
		{"audit_retention_days", s.AuditRetentionDays},
		{"scan_report_retention_days", s.ScanReportRetentionDays},
		{"notification_log_retention_days", s.NotificationLogRetentionDays},
	} {
		if f.v < 0 || f.v > MaxRetentionDays {
			return fmt.Errorf("%s: допустимо от 0 (хранить всегда) до %d дней", f.name, MaxRetentionDays)
		}
	}
	if s.LifecycleIntervalHours < 1 || s.LifecycleIntervalHours > MaxLifecycleInterval {
		return fmt.Errorf("lifecycle_interval_hours: допустимо от 1 до %d часов", MaxLifecycleInterval)
	}
	if err := s.LifecycleDefault.Validate(); err != nil {
		return fmt.Errorf("lifecycle_default.%w", err)
	}
	if !ValidUILanguage(s.UILanguage) {
		return fmt.Errorf("ui_language: допустимо «ru» или «en»")
	}
	if !s.DefaultUserRole.Valid() {
		return fmt.Errorf("default_user_role: неизвестная системная роль")
	}
	return s.RobotNames().Validate()
}

// Validate checks a lifecycle policy and normalizes ExcludeTags and
// IncludeTags (trimmed, deduplicated, never nil). Error messages start with
// the field name.
func (p *LifecyclePolicy) Validate() error {
	if p.KeepDays < 0 || p.KeepDays > MaxLifecycleKeepDays {
		return fmt.Errorf("keep_days: допустимо от 0 (без ограничения по возрасту) до %d дней", MaxLifecycleKeepDays)
	}
	if p.KeepMin < 0 || p.KeepMin > MaxLifecycleKeepMin {
		return fmt.Errorf("keep_min: допустимо от 0 до %d", MaxLifecycleKeepMin)
	}
	ex, err := normTagPatterns("exclude_tags", p.ExcludeTags)
	if err != nil {
		return err
	}
	in, err := normTagPatterns("include_tags", p.IncludeTags)
	if err != nil {
		return err
	}
	p.ExcludeTags, p.IncludeTags = ex, in
	return nil
}

// normTagPatterns trims, deduplicates and validates the tag patterns of a
// field (never nil). The field name prefixes error messages.
func normTagPatterns(field string, in []string) ([]string, error) {
	if len(in) > MaxExcludePatterns {
		return nil, fmt.Errorf("%s: не больше %d шаблонов", field, MaxExcludePatterns)
	}
	out := []string{}
	seen := map[string]bool{}
	for _, t := range in {
		t = strings.TrimSpace(t)
		if t == "" || seen[t] {
			continue
		}
		if !tagPatternRe.MatchString(t) {
			return nil, fmt.Errorf("%s: недопустимый шаблон %q (буквы, цифры, «_», «.», «-» и «*», до 128 символов)", field, t)
		}
		seen[t] = true
		out = append(out, t)
	}
	return out, nil
}

// MatchTagPattern reports whether tag matches pattern, where "*" matches
// any (possibly empty) sequence of characters. Matching is case-sensitive,
// like docker tags.
func MatchTagPattern(pattern, tag string) bool {
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == tag
	}
	if !strings.HasPrefix(tag, parts[0]) {
		return false
	}
	tag = tag[len(parts[0]):]
	last := parts[len(parts)-1]
	for _, p := range parts[1 : len(parts)-1] {
		i := strings.Index(tag, p)
		if i < 0 {
			return false
		}
		tag = tag[i+len(p):]
	}
	return strings.HasSuffix(tag, last)
}

// settingsKeys are the top-level keys of OpsSettings stored as rows.
var settingsKeys = []string{"audit_retention_days", "scan_report_retention_days", "notification_log_retention_days",
	"lifecycle_default", "lifecycle_interval_hours", "ui_language", "robot_name_prefix", "robot_name_separator", "default_user_role"}

// GetSetting returns the raw JSON value of key (ErrNotFound if unset).
func (s *Store) GetSetting(ctx context.Context, key string) (json.RawMessage, error) {
	var v string
	err := s.DB.QueryRowContext(ctx, `SELECT value FROM settings WHERE key=?`, key).Scan(&v)
	if err != nil {
		return nil, notFound(err)
	}
	return json.RawMessage(v), nil
}

// SetSetting stores the JSON value of key.
func (s *Store) SetSetting(ctx context.Context, key string, value any) error {
	defer s.invalidate(ctx, nsSettings)
	b, err := json.Marshal(value)
	if err != nil {
		return err
	}
	_, err = s.DB.ExecContext(ctx, `INSERT INTO settings(key,value,updated_at) VALUES(?,?,?)
		ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at`, key, string(b), now())
	return err
}

// OpsSettings returns the stored settings merged over the defaults.
// Unreadable values fall back to the default of that key.
// With the record cache the result is cached (namespace settings).
func (s *Store) OpsSettings(ctx context.Context) (OpsSettings, error) {
	out, err := cache.Load(ctx, s.records(), nsSettings, "ops", 0, func() (OpsSettings, error) { return s.opsSettingsDB(ctx) })
	if err != nil {
		return DefaultOpsSettings(), err
	}
	return out, nil
}

func (s *Store) opsSettingsDB(ctx context.Context) (OpsSettings, error) {
	out := DefaultOpsSettings()
	args := make([]any, len(settingsKeys))
	for i, k := range settingsKeys {
		args[i] = k
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT key, value FROM settings WHERE key IN (?`+strings.Repeat(",?", len(settingsKeys)-1)+`)`, args...)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	raw := map[string]json.RawMessage{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return out, err
		}
		raw[k] = json.RawMessage(v)
	}
	if err := rows.Err(); err != nil {
		return out, err
	}
	if len(raw) > 0 {
		b, _ := json.Marshal(raw)
		cand := out
		cand.LifecycleDefault.ExcludeTags = append([]string(nil), out.LifecycleDefault.ExcludeTags...)
		if json.Unmarshal(b, &cand) == nil && cand.Validate() == nil {
			out = cand
		}
	}
	if out.LifecycleDefault.ExcludeTags == nil {
		out.LifecycleDefault.ExcludeTags = []string{}
	}
	return out, nil
}

// SaveOpsSettings validates and stores all settings in one transaction.
func (s *Store) SaveOpsSettings(ctx context.Context, v OpsSettings) error {
	defer s.invalidate(ctx, nsSettings)
	if err := v.Validate(); err != nil {
		return err
	}
	vals := map[string]any{
		"audit_retention_days":            v.AuditRetentionDays,
		"scan_report_retention_days":      v.ScanReportRetentionDays,
		"notification_log_retention_days": v.NotificationLogRetentionDays,
		"lifecycle_default":               v.LifecycleDefault,
		"lifecycle_interval_hours":        v.LifecycleIntervalHours,
		"ui_language":                     v.UILanguage,
		"robot_name_prefix":               v.RobotNamePrefix,
		"robot_name_separator":            v.RobotNameSeparator,
		"default_user_role":               v.DefaultUserRole,
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	t := now()
	for _, k := range settingsKeys {
		b, err := json.Marshal(vals[k])
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO settings(key,value,updated_at) VALUES(?,?,?)
			ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at`, k, string(b), t); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// SettingTime reads a timestamp setting (zero time if unset/invalid).
func (s *Store) SettingTime(ctx context.Context, key string) time.Time {
	raw, err := s.GetSetting(ctx, key)
	if err != nil {
		return time.Time{}
	}
	var t time.Time
	if json.Unmarshal(raw, &t) != nil {
		return time.Time{}
	}
	return t
}
