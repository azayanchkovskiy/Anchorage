package api

import (
	"fmt"
	"testing"

	"anchorage/internal/store"
)

// UI language: system default in the admin settings (exposed publicly via
// systeminfo) and the per-user preference (GET /me, PUT /me/language).
func TestUILanguageSettings(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	var info map[string]any
	e.do(anon, "GET", "/api/v1/systeminfo", nil, &info)
	if info["ui_language"] != "ru" {
		t.Fatalf("default systeminfo ui_language: %v", info["ui_language"])
	}
	var s store.OpsSettings
	e.do(admin, "GET", "/api/v1/admin/settings", nil, &s)
	if s.UILanguage != "ru" {
		t.Fatalf("default settings: %+v", s)
	}
	e.expect(alice, "PUT", "/api/v1/admin/settings", map[string]any{"ui_language": "en"}, 403)
	for _, bad := range []any{"", "de", "EN", 1} {
		e.expect(admin, "PUT", "/api/v1/admin/settings", map[string]any{"ui_language": bad}, 400)
	}
	if code := e.do(admin, "PUT", "/api/v1/admin/settings", map[string]any{"ui_language": "en"}, &s); code != 200 ||
		s.UILanguage != "en" || s.AuditRetentionDays != 365 {
		t.Fatalf("put: %d %+v", code, s)
	}
	e.do(anon, "GET", "/api/v1/systeminfo", nil, &info)
	if info["ui_language"] != "en" {
		t.Fatalf("systeminfo after update: %v", info["ui_language"])
	}
	// Other keys keep the language.
	e.do(admin, "PUT", "/api/v1/admin/settings", map[string]any{"audit_retention_days": 30}, &s)
	if s.UILanguage != "en" {
		t.Fatalf("partial update reset the language: %+v", s)
	}
}

func TestOwnLanguage(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	type meLang struct {
		Language string `json:"language"`
		User     struct {
			Language string `json:"language"`
		} `json:"user"`
	}
	var me meLang
	e.do(alice, "GET", "/api/v1/me", nil, &me)
	if me.Language != "" || me.User.Language != "" {
		t.Fatalf("default: %+v", me)
	}
	e.expect(anon, "PUT", "/api/v1/me/language", map[string]any{"language": "en"}, 401)
	for _, bad := range []any{map[string]any{"language": "de"}, map[string]any{"language": "RU"}, map[string]any{}, map[string]any{"language": 5}} {
		e.expect(alice, "PUT", "/api/v1/me/language", bad, 400)
	}
	var out map[string]string
	if code := e.do(alice, "PUT", "/api/v1/me/language", map[string]any{"language": "en"}, &out); code != 200 || out["language"] != "en" {
		t.Fatalf("set en: %d %v", code, out)
	}
	e.do(alice, "GET", "/api/v1/me", nil, &me)
	if me.Language != "en" || me.User.Language != "en" {
		t.Fatalf("after set: %+v", me)
	}
	// Another user is unaffected; an admin password reset keeps the language.
	e.do(bob, "GET", "/api/v1/me", nil, &me)
	if me.Language != "" {
		t.Fatalf("bob: %+v", me)
	}
	e.expect(admin, "PUT", fmt.Sprintf("/api/v1/users/%d", e.userID("alice")), map[string]any{"email": "a@example.com"}, 200)
	e.do(alice, "GET", "/api/v1/me", nil, &me)
	if me.Language != "en" {
		t.Fatalf("update user reset the language: %+v", me)
	}
	e.expect(alice, "PUT", "/api/v1/me/language", map[string]any{"language": ""}, 200)
	e.do(alice, "GET", "/api/v1/me", nil, &me)
	if me.Language != "" {
		t.Fatalf("reset to system: %+v", me)
	}
	// Robots have no preference.
	var sec secretResponse
	e.do(admin, "POST", "/api/v1/robots", map[string]any{"name": "langbot", "duration_days": 1,
		"permissions": []map[string]any{{"project": "*", "actions": []string{"read"}}}}, &sec)
	e.expect(cred{sec.Name, sec.Secret}, "PUT", "/api/v1/me/language", map[string]any{"language": "en"}, 400)
}
