package limits

import (
	"testing"

	"anchorage/internal/store"
)

func TestResolve(t *testing.T) {
	on := true
	base := store.LimitsSettings{Enabled: &on, IPRPS: 1000, IPBurst: 2000, RegistryRPS: 200, RobotFactor: 4,
		UploadSessionsPerPrincipal: 256, DefaultProjectQuotaBytes: 100 << 30}
	off := false
	e := Resolve(base, store.LimitsSettings{Enabled: &off, IPRPS: 5, IPBurst: -1, RobotFactor: 0, DefaultProjectQuotaBytes: -1})
	if *e.Enabled || e.IPRPS != 5 || e.IPBurst != 0 || e.RegistryRPS != 200 || e.RobotFactor != 4 ||
		e.UploadSessionsPerPrincipal != 256 || e.DefaultProjectQuotaBytes != 0 {
		t.Fatalf("resolve: %+v", e)
	}
	if !*base.Enabled {
		t.Fatal("base modified")
	}
	if c := RequestConfig(e); !c.Disabled || c.IP.Per != 5 || c.IP.Enabled() {
		t.Fatalf("request config: %+v", c)
	}
}

func TestProjectRateAndCaps(t *testing.T) {
	m := &Manager{}
	m.cur.Store(&state{
		settings: store.LimitsSettings{UploadSessionsPerPrincipal: 100},
		eff:      store.LimitsSettings{RegistryRPS: 200, RegistryBurst: 1000, UploadSessionsPerPrincipal: 100, UploadSessionsPerProject: 2048},
		byName: map[string]*store.ProjectLimits{
			"big":  {ProjectID: 1, RegistryBurst: 5000, UploadSessionsPerProject: -1},
			"free": {ProjectID: 2, RegistryRPS: -1},
		},
		byID: map[int64]*store.ProjectLimits{1: {ProjectID: 1, RegistryBurst: 5000, UploadSessionsPerProject: -1}},
	})
	if pp, pj := m.SessionCaps(1, 64, 512); pp != 100 || pj != 0 {
		t.Fatalf("caps of project 1: %d %d", pp, pj)
	}
	if pp, pj := m.SessionCaps(9, 64, 512); pp != 100 || pj != 512 {
		t.Fatalf("caps of project 9: %d %d", pp, pj)
	}
	e := m.ProjectEffective(&store.ProjectLimits{RegistryBurst: 5000})
	if e.RegistryRPS != 200 || e.RegistryBurst != 5000 {
		t.Fatalf("project effective: %+v", e)
	}
	if e := m.ProjectEffective(&store.ProjectLimits{RegistryRPS: -1}); e.RegistryRPS != 0 || e.RegistryBurst != 0 {
		t.Fatalf("project without limit: %+v", e)
	}
}
