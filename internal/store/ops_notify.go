package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// Migration 503: notification channels (global: project_id NULL, or per
// project), the per-project "also use global channels" flag, and the
// delivery log. Channel config secrets are encrypted by the caller
// (internal/secrets) before they reach the store.
func init() {
	RegisterMigration(503, "ops_notifications", `
CREATE TABLE notification_channels (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id INTEGER REFERENCES projects(id) ON DELETE CASCADE,
  type TEXT NOT NULL,
  name TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  min_score REAL NOT NULL DEFAULT 7,
  events TEXT NOT NULL DEFAULT '["scan_vulnerable"]',
  config TEXT NOT NULL DEFAULT '{}',
  created_at TIMESTAMP NOT NULL,
  updated_at TIMESTAMP NOT NULL
);
CREATE INDEX notification_channels_project ON notification_channels(project_id);
CREATE TABLE project_notify (
  project_id INTEGER PRIMARY KEY REFERENCES projects(id) ON DELETE CASCADE,
  inherit_global INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE notification_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  at TIMESTAMP NOT NULL,
  channel_id INTEGER NOT NULL,
  channel_name TEXT NOT NULL DEFAULT '',
  type TEXT NOT NULL DEFAULT '',
  project_id INTEGER,
  event TEXT NOT NULL,
  artifact TEXT NOT NULL DEFAULT '',
  artifact_id INTEGER,
  report_id INTEGER,
  status TEXT NOT NULL,
  error TEXT NOT NULL DEFAULT ''
);
CREATE INDEX notification_log_at ON notification_log(at);
CREATE INDEX notification_log_project ON notification_log(project_id, id);
CREATE INDEX notification_log_dedupe ON notification_log(channel_id, report_id, event, status);
`)
}

// Migration 504 (round 14): the notification log entry of a global channel
// belongs to the global scope (project_id NULL, administrators only); the
// project it was about is kept in context_project_id. Existing entries of
// channels that are not a channel of the entry's project move there, and
// the error texts of old failed entries are dropped: they could quote
// receiver response bodies or secret URLs in a form the redaction missed.
func init() {
	RegisterMigration(504, "notify_log_scope", `
ALTER TABLE notification_log ADD COLUMN context_project_id INTEGER;
UPDATE notification_log SET context_project_id = project_id;
UPDATE notification_log SET project_id = NULL
 WHERE project_id IS NOT NULL AND NOT EXISTS (
   SELECT 1 FROM notification_channels c WHERE c.id = notification_log.channel_id AND c.project_id = notification_log.project_id);
UPDATE notification_log SET error = 'текст ошибки скрыт при обновлении'
 WHERE status = 'failed' AND error <> '';
`)
}

// NotifyChannel is a notification destination. Config is the JSON config
// of the channel type with secret fields already encrypted.
type NotifyChannel struct {
	ID        int64
	ProjectID *int64
	Type      string
	Name      string
	Enabled   bool
	MinScore  float64
	Events    []string
	Config    json.RawMessage
	CreatedAt time.Time
	UpdatedAt time.Time
}

const notifyChannelCols = `id, project_id, type, name, enabled, min_score, events, config, created_at, updated_at`

func scanNotifyChannel(row interface{ Scan(...any) error }) (*NotifyChannel, error) {
	c := &NotifyChannel{}
	var pid sql.NullInt64
	var events, cfg string
	if err := row.Scan(&c.ID, &pid, &c.Type, &c.Name, &c.Enabled, &c.MinScore, &events, &cfg, &c.CreatedAt, &c.UpdatedAt); err != nil {
		return nil, notFound(err)
	}
	if pid.Valid {
		c.ProjectID = &pid.Int64
	}
	if json.Unmarshal([]byte(events), &c.Events) != nil || c.Events == nil {
		c.Events = []string{}
	}
	c.Config = json.RawMessage(cfg)
	return c, nil
}

func (s *Store) CreateNotifyChannel(ctx context.Context, c *NotifyChannel) error {
	c.CreatedAt = now()
	c.UpdatedAt = c.CreatedAt
	ev, _ := json.Marshal(c.Events)
	if len(c.Config) == 0 {
		c.Config = json.RawMessage(`{}`)
	}
	err := s.DB.QueryRowContext(ctx, `INSERT INTO notification_channels(project_id,type,name,enabled,min_score,events,config,created_at,updated_at)
		VALUES(?,?,?,?,?,?,?,?,?) RETURNING id`, c.ProjectID, c.Type, c.Name, c.Enabled, c.MinScore, string(ev), string(c.Config), c.CreatedAt, c.UpdatedAt).Scan(&c.ID)
	if err != nil {
		return err
	}
	return nil
}

func (s *Store) GetNotifyChannel(ctx context.Context, id int64) (*NotifyChannel, error) {
	return scanNotifyChannel(s.DB.QueryRowContext(ctx, `SELECT `+notifyChannelCols+` FROM notification_channels WHERE id=?`, id))
}

// ListNotifyChannels lists the channels of a project, or the global ones
// when projectID is nil.
func (s *Store) ListNotifyChannels(ctx context.Context, projectID *int64) ([]*NotifyChannel, error) {
	var rows *sql.Rows
	var err error
	if projectID == nil {
		rows, err = s.DB.QueryContext(ctx, `SELECT `+notifyChannelCols+` FROM notification_channels WHERE project_id IS NULL ORDER BY name, id`)
	} else {
		rows, err = s.DB.QueryContext(ctx, `SELECT `+notifyChannelCols+` FROM notification_channels WHERE project_id=? ORDER BY name, id`, *projectID)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*NotifyChannel{}
	for rows.Next() {
		c, err := scanNotifyChannel(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) UpdateNotifyChannel(ctx context.Context, c *NotifyChannel) error {
	c.UpdatedAt = now()
	ev, _ := json.Marshal(c.Events)
	res, err := s.DB.ExecContext(ctx, `UPDATE notification_channels SET name=?, enabled=?, min_score=?, events=?, config=?, updated_at=? WHERE id=?`,
		c.Name, c.Enabled, c.MinScore, string(ev), string(c.Config), c.UpdatedAt, c.ID)
	return affected(res, err)
}

func (s *Store) DeleteNotifyChannel(ctx context.Context, id int64) error {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM notification_channels WHERE id=?`, id)
	return affected(res, err)
}

// ProjectNotifyInherit reports whether the project also uses the global
// channels (default true).
func (s *Store) ProjectNotifyInherit(ctx context.Context, projectID int64) (bool, error) {
	var v bool
	err := s.DB.QueryRowContext(ctx, `SELECT inherit_global FROM project_notify WHERE project_id=?`, projectID).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return true, nil
	}
	return v, err
}

func (s *Store) SetProjectNotifyInherit(ctx context.Context, projectID int64, inherit bool) error {
	_, err := s.DB.ExecContext(ctx, `INSERT INTO project_notify(project_id,inherit_global) VALUES(?,?)
		ON CONFLICT(project_id) DO UPDATE SET inherit_global=excluded.inherit_global`, projectID, inherit)
	return err
}

// Notification delivery statuses.
const (
	NotifySent    = "sent"
	NotifyFailed  = "failed"
	NotifySkipped = "skipped"
)

// NotifyLogEntry is one delivery attempt outcome.
type NotifyLogEntry struct {
	ID          int64     `json:"id"`
	At          time.Time `json:"at"`
	ChannelID   int64     `json:"channel_id"`
	ChannelName string    `json:"channel_name"`
	Type        string    `json:"type"`
	ProjectID   *int64    `json:"project_id,omitempty"` // channel scope: nil for global channels
	// ContextProjectID is the project the event was about.
	ContextProjectID *int64 `json:"context_project_id,omitempty"`
	Event            string `json:"event"`
	Artifact         string `json:"artifact"`
	ArtifactID       *int64 `json:"artifact_id,omitempty"`
	ReportID         *int64 `json:"report_id,omitempty"`
	Status           string `json:"status"`
	Error            string `json:"error"`
}

func (s *Store) AddNotifyLog(ctx context.Context, e *NotifyLogEntry) error {
	if e.At.IsZero() {
		e.At = now()
	}
	err := s.DB.QueryRowContext(ctx, `INSERT INTO notification_log(at,channel_id,channel_name,type,project_id,context_project_id,event,artifact,artifact_id,report_id,status,error)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?) RETURNING id`, e.At, e.ChannelID, e.ChannelName, e.Type, e.ProjectID, e.ContextProjectID, e.Event, e.Artifact, e.ArtifactID, e.ReportID, e.Status, e.Error).Scan(&e.ID)
	if err != nil {
		return err
	}
	return nil
}

// ListNotifyLog returns the newest entries first; projectID nil = all,
// otherwise the entries of that project's own channels (deliveries of
// global channels about the project are not included).
func (s *Store) ListNotifyLog(ctx context.Context, projectID *int64, limit int) ([]*NotifyLogEntry, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	q := `SELECT id, at, channel_id, channel_name, type, project_id, context_project_id, event, artifact, artifact_id, report_id, status, error FROM notification_log`
	args := []any{}
	if projectID != nil {
		q += ` WHERE project_id=?`
		args = append(args, *projectID)
	}
	q += ` ORDER BY id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*NotifyLogEntry{}
	for rows.Next() {
		e := &NotifyLogEntry{}
		var pid, cid, aid, rid sql.NullInt64
		if err := rows.Scan(&e.ID, &e.At, &e.ChannelID, &e.ChannelName, &e.Type, &pid, &cid, &e.Event, &e.Artifact, &aid, &rid, &e.Status, &e.Error); err != nil {
			return nil, err
		}
		if pid.Valid {
			e.ProjectID = &pid.Int64
		}
		if cid.Valid {
			e.ContextProjectID = &cid.Int64
		}
		if aid.Valid {
			e.ArtifactID = &aid.Int64
		}
		if rid.Valid {
			e.ReportID = &rid.Int64
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// IntegrationStatus is a notification channel together with its recent
// delivery health, used by the overview "Integrations" section.
type IntegrationStatus struct {
	ChannelID   int64
	ProjectID   *int64     // nil: global (service-wide) channel
	Type        string     // telegram, slack, bitrix24, webhook
	Name        string     //
	Enabled     bool       //
	Failures    int64      // failed deliveries since the window start
	LastError   string     // the last failure's (redacted) error text, "" if none
	LastErrorAt *time.Time // when the last failure happened, nil if none
}

// IntegrationHealth lists notification channels with their delivery failures
// since `since`. includeGlobal adds the global channels (project_id NULL);
// projectIDs selects the per-project channels to include. Channels without a
// failure in the window are still returned (Failures 0). Ordered by name then
// id; the caller arranges scopes for display.
func (s *Store) IntegrationHealth(ctx context.Context, projectIDs []int64, includeGlobal bool, since time.Time) ([]*IntegrationStatus, error) {
	var conds []string
	var args []any
	if includeGlobal {
		conds = append(conds, "project_id IS NULL")
	}
	if len(projectIDs) > 0 {
		ph := make([]string, len(projectIDs))
		for i, id := range projectIDs {
			ph[i] = "?"
			args = append(args, id)
		}
		conds = append(conds, "project_id IN ("+strings.Join(ph, ",")+")")
	}
	if len(conds) == 0 {
		return []*IntegrationStatus{}, nil
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT id, project_id, type, name, enabled FROM notification_channels WHERE `+
		strings.Join(conds, " OR ")+` ORDER BY name, id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*IntegrationStatus{}
	byID := map[int64]*IntegrationStatus{}
	for rows.Next() {
		st := &IntegrationStatus{}
		var pid sql.NullInt64
		if err := rows.Scan(&st.ChannelID, &pid, &st.Type, &st.Name, &st.Enabled); err != nil {
			return nil, err
		}
		if pid.Valid {
			st.ProjectID = &pid.Int64
		}
		out = append(out, st)
		byID[st.ChannelID] = st
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return out, nil
	}

	// Failure counts per channel in the window. Deliveries of channels that no
	// longer exist are ignored (only channels listed above are kept).
	fr, err := s.DB.QueryContext(ctx, `SELECT channel_id, COUNT(*) FROM notification_log
		WHERE status=? AND at>=? GROUP BY channel_id`, NotifyFailed, since)
	if err != nil {
		return nil, err
	}
	defer fr.Close()
	for fr.Next() {
		var cid, n int64
		if err := fr.Scan(&cid, &n); err != nil {
			return nil, err
		}
		if st := byID[cid]; st != nil {
			st.Failures = n
		}
	}
	if err := fr.Err(); err != nil {
		return nil, err
	}

	// The newest failed row per channel gives the last error and its time (read
	// from the row itself, so the timestamp keeps its type across dialects).
	er, err := s.DB.QueryContext(ctx, `SELECT channel_id, at, error FROM notification_log WHERE id IN (
		SELECT MAX(id) FROM notification_log WHERE status=? AND at>=? GROUP BY channel_id)`, NotifyFailed, since)
	if err != nil {
		return nil, err
	}
	defer er.Close()
	for er.Next() {
		var cid int64
		var at time.Time
		var msg string
		if err := er.Scan(&cid, &at, &msg); err != nil {
			return nil, err
		}
		if st := byID[cid]; st != nil {
			lt := at
			st.LastError = msg
			st.LastErrorAt = &lt
		}
	}
	return out, er.Err()
}

// NotifyAlreadySent reports whether the channel already delivered event for
// the scan report.
func (s *Store) NotifyAlreadySent(ctx context.Context, channelID, reportID int64, event string) (bool, error) {
	var n int
	err := s.DB.QueryRowContext(ctx, `SELECT CASE WHEN EXISTS(SELECT 1 FROM notification_log WHERE channel_id=? AND report_id=? AND event=? AND status=?) THEN 1 ELSE 0 END`,
		channelID, reportID, event, NotifySent).Scan(&n)
	return n != 0, err
}
