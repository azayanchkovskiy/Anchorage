package api

import (
	"testing"

	"anchorage/internal/store"
)

func TestLimitsSettingsAPI(t *testing.T) {
	e := newEnv(t)
	defer store.SetDefaultProjectQuota(store.DefaultProjectQuotaBytes)
	e.expect(alice, "GET", "/api/v1/admin/limits", nil, 403)
	e.expect(alice, "PUT", "/api/v1/admin/limits", map[string]any{"registry_rps": 1}, 403)

	var v limitsView
	e.do(admin, "GET", "/api/v1/admin/limits", nil, &v)
	if v.Base.MaxUploadsPerIP != 256 || v.Effective.MaxUploadsPerIP != 256 || v.Settings.MaxUploadsPerIP != 0 ||
		v.Effective.DefaultProjectQuotaBytes != store.DefaultProjectQuotaBytes || v.Effective.UploadSessionsPerPrincipal != 256 {
		t.Fatalf("defaults: %+v", v)
	}
	// override, disable one limit (-1), change the default quota
	e.do(admin, "PUT", "/api/v1/admin/limits", map[string]any{"max_uploads_per_ip": 1000, "ip_rps": -5,
		"default_project_quota_bytes": 1 << 30}, &v)
	if v.Settings.MaxUploadsPerIP != 1000 || v.Effective.MaxUploadsPerIP != 1000 || v.Settings.IPRPS != -1 || v.Effective.IPRPS != 0 ||
		v.Effective.DefaultProjectQuotaBytes != 1<<30 || store.DefaultProjectQuota() != 1<<30 {
		t.Fatalf("override: %+v", v)
	}
	// partial update keeps the other values; the GET response can be sent back
	e.do(admin, "PUT", "/api/v1/admin/limits", map[string]any{"registry_burst": 5000}, &v)
	if v.Settings.MaxUploadsPerIP != 1000 || v.Effective.RegistryBurst != 5000 {
		t.Fatalf("partial: %+v", v)
	}
	e.expect(admin, "PUT", "/api/v1/admin/limits", v, 200)
	e.expect(admin, "PUT", "/api/v1/admin/limits", map[string]any{"robot_factor": -1}, 400)
	e.expect(admin, "PUT", "/api/v1/admin/limits", map[string]any{"ip_rps": 1e9}, 400)
	e.expect(admin, "PUT", "/api/v1/admin/limits", map[string]any{"nope": 1}, 400)
	// the emergency switch
	e.do(admin, "PUT", "/api/v1/admin/limits", map[string]any{"enabled": false}, &v)
	if *v.Effective.Enabled || *e.d.Limits.Effective().Enabled {
		t.Fatalf("switch off: %+v", v)
	}
	e.do(admin, "PUT", "/api/v1/admin/limits", map[string]any{"enabled": nil}, &v)
	if !*v.Effective.Enabled {
		t.Fatalf("switch back to the configuration: %+v", v)
	}
	var info map[string]any
	e.do(alice, "GET", "/api/v1/systeminfo", nil, &info)
	if info["default_project_quota_bytes"].(float64) != 1<<30 {
		t.Fatalf("systeminfo quota: %v", info["default_project_quota_bytes"])
	}
	// back to the configuration
	e.do(admin, "PUT", "/api/v1/admin/limits", map[string]any{"max_uploads_per_ip": 0, "ip_rps": 0, "registry_burst": 0,
		"default_project_quota_bytes": 0}, &v)
	if *v.Effective.Enabled != *v.Base.Enabled {
		t.Fatalf("enabled: %v", *v.Effective.Enabled)
	}
	v.Effective.Enabled, v.Base.Enabled = nil, nil
	if v.Effective != v.Base {
		t.Fatalf("reset: %+v vs %+v", v.Effective, v.Base)
	}
}

func TestProjectLimitsAPI(t *testing.T) {
	e := newEnv(t)
	e.expect(alice, "POST", "/api/v1/projects", map[string]any{"name": "team"}, 201)
	var v projectLimitsView
	e.do(alice, "GET", "/api/v1/projects/team/limits", nil, &v)
	if v.CanEdit || v.Effective.UploadSessionsPerPrincipal != 256 || v.Global.RegistryRPS != 200 || v.Effective.RegistryRPS != 200 {
		t.Fatalf("inherit: %+v", v)
	}
	e.expect(bob, "GET", "/api/v1/projects/team/limits", nil, 404)
	// a project administrator must not lift the server's protection
	e.expect(alice, "PUT", "/api/v1/projects/team/limits", map[string]any{"registry_rps": -1}, 403)

	e.do(admin, "PUT", "/api/v1/projects/team/limits", map[string]any{"registry_rps": 1000, "upload_sessions_per_principal": 1000,
		"upload_sessions_per_project": -1}, &v)
	if !v.CanEdit || v.RegistryRPS != 1000 || v.Effective.RegistryRPS != 1000 || v.Effective.RegistryBurst != 1000 ||
		v.Effective.UploadSessionsPerPrincipal != 1000 || v.Effective.UploadSessionsPerProject != 0 || v.UploadSessionsPerProject != -1 {
		t.Fatalf("own: %+v", v)
	}
	p, err := e.d.Store.GetProjectByName(t.Context(), "team")
	if err != nil {
		t.Fatal(err)
	}
	if pp, pj := e.d.Limits.SessionCaps(p.ID, 64, 512); pp != 1000 || pj != 0 {
		t.Fatalf("session caps: %d %d", pp, pj)
	}
	e.expect(admin, "PUT", "/api/v1/projects/team/limits", map[string]any{"registry_rps": 1e9}, 400)
	// all zero: inherit again (no row kept)
	e.do(admin, "PUT", "/api/v1/projects/team/limits", map[string]any{"registry_rps": 0, "upload_sessions_per_principal": 0,
		"upload_sessions_per_project": 0}, &v)
	if v.Effective.RegistryRPS != 200 || v.Effective.UploadSessionsPerProject != 2048 {
		t.Fatalf("reset: %+v", v)
	}
	if pp, pj := e.d.Limits.SessionCaps(p.ID, 64, 512); pp != 64 || pj != 512 {
		t.Fatalf("session caps after reset: %d %d", pp, pj)
	}
}
