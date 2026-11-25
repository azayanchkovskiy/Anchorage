package api

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"anchorage/internal/auth"
	"anchorage/internal/store"
)

type ecoScan struct {
	Status  string         `json:"status"`
	Summary map[string]int `json:"summary"`
}

type ecoVersion struct {
	Version    string    `json:"version"`
	Normalized string    `json:"version_normalized"`
	ArtifactID int64     `json:"artifact_id"`
	Project    string    `json:"project"`
	Size       int64     `json:"size"`
	Scan       *ecoScan  `json:"scan"`
	PushedAt   time.Time `json:"pushed_at"`
	UsedBy     *ecoUsed  `json:"used_by"`
}

type ecoUsed struct {
	Projects []struct {
		Name     string `json:"name"`
		Kind     string `json:"kind"`
		Outdated bool   `json:"outdated"`
		Versions []struct {
			Version           string `json:"version"`
			VersionNormalized string `json:"version_normalized"`
			Outdated          bool   `json:"outdated"`
		} `json:"versions"`
	} `json:"projects"`
	Images []struct {
		Project    string   `json:"project"`
		Repository string   `json:"repository"`
		Tags       []string `json:"tags"`
		Version    string   `json:"version"`
		ArtifactID int64    `json:"artifact_id"`
		Normalized string   `json:"version_normalized"`
		Outdated   bool     `json:"outdated"`
	} `json:"images"`
}

type ecoItem struct {
	Name            string        `json:"name"`
	Latest          *ecoVersion   `json:"latest"`
	LatestAny       *ecoVersion   `json:"latest_any"`
	VersionsCount   int           `json:"versions_count"`
	Older           []*ecoVersion `json:"older"`
	Repositories    []string      `json:"repositories"`
	UsedBy          *ecoUsed      `json:"used_by"`
	Vulnerable      bool          `json:"vulnerable"`
	Versions        []*ecoVersion `json:"versions"`
	RecentDownloads []struct {
		Principal string  `json:"principal"`
		Project   *string `json:"project"`
		Version   string  `json:"version"`
		Downloads int64   `json:"downloads"`
	} `json:"recent_downloads"`
}

type ecoPage struct {
	Items    []*ecoItem `json:"items"`
	Total    int        `json:"total"`
	Page     int        `json:"page"`
	PageSize int        `json:"page_size"`
}

func usedProjects(u *ecoUsed) []string {
	out := []string{}
	for _, p := range u.Projects {
		var vs []string
		for _, v := range p.Versions {
			vs = append(vs, v.Version)
		}
		out = append(out, p.Name+":"+strings.Join(vs, ","))
	}
	return out
}

func usedImages(u *ecoUsed) []string {
	out := []string{}
	for _, im := range u.Images {
		out = append(out, im.Project+"/"+im.Repository+"@"+im.Version)
	}
	return out
}

func versionsOf(vs []*ecoVersion) []string {
	out := []string{}
	for _, v := range vs {
		out = append(out, v.Project+":"+v.Version)
	}
	return out
}

// ecoFixture: shared (internal packages), privpkg (private packages, alice),
// svca (service, alice), svcb (service, bob), pubpkg (public packages).
func ecoFixture(t *testing.T) (*env, map[string]*store.Artifact) {
	e := newEnv(t)
	ctx := context.Background()
	mk := func(name, kind string, internal, public bool, member *cred) {
		p := &store.Project{Name: name, Kind: kind, Internal: internal, Public: public}
		if err := e.d.Store.CreateProject(ctx, p); err != nil {
			t.Fatal(err)
		}
		if member != nil {
			if err := e.d.Store.SetMember(ctx, p.ID, e.userID(member.user), store.RoleDeveloper); err != nil {
				t.Fatal(err)
			}
		}
	}
	mk("shared", store.KindPackages, true, false, nil)
	mk("privpkg", store.KindPackages, false, false, &alice)
	mk("svca", store.KindService, false, false, &alice)
	mk("svcb", store.KindService, false, false, &bob)
	mk("pubpkg", store.KindPackages, false, true, nil)

	arts := map[string]*store.Artifact{}
	add := func(project, format, name, version string) {
		arts[project+":"+name+"@"+version] = e.addArtifact(project, format, name, version, false)
	}
	for _, v := range []string{"1.0.0", "1.10.0", "1.2.0"} {
		add("shared", store.FormatComposer, "acme/log", v)
	}
	add("privpkg", store.FormatComposer, "acme/log", "9.0.0")
	add("privpkg", store.FormatComposer, "acme/secret", "1.0.0")
	add("shared", store.FormatPyPI, "requests", "2.0")
	add("shared", store.FormatPyPI, "requests", "2.10")
	add("shared", store.FormatPyPI, "requests", "2.10rc1")
	add("shared", store.FormatGo, "example.com/m", "v1.0.0")
	add("shared", store.FormatGo, "example.com/m", "v1.1.0-rc.1")
	add("shared", store.FormatGo, "example.com/m", "v1.0.1")
	add("pubpkg", store.FormatPyPI, "flask", "3.0.0")
	img := e.addArtifact("svcb", store.FormatDocker, "web", "sha256:"+strings.Repeat("b", 64), false)
	arts["svcb:web"] = img

	svca, _ := e.d.Store.GetProjectByName(ctx, "svca")
	svcb, _ := e.d.Store.GetProjectByName(ctx, "svcb")
	log120 := arts["shared:acme/log@1.2.0"].ID
	if err := e.d.Store.RecordUsage(ctx, []store.UsageEvent{
		{ArtifactID: log120, ConsumerProjectID: svca.ID, Principal: "robot$svca+ci"},
		{ArtifactID: log120, ConsumerProjectID: svca.ID, Principal: "robot$svca+ci"},
		{ArtifactID: log120, ConsumerProjectID: svcb.ID, Principal: "robot$svcb+ci"},
		{ArtifactID: log120, Principal: "carol"},
		{ArtifactID: arts["privpkg:acme/log@9.0.0"].ID, ConsumerProjectID: svca.ID, Principal: "robot$svca+ci"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.d.Store.ReplaceImagePackages(ctx, img.ID, []store.ImagePackage{
		{Ecosystem: "php", Name: "acme/log", Version: "1.2.0"},
		{Ecosystem: "php", Name: "acme/log", Version: "v1.10.0"},
		{Ecosystem: "python", Name: "requests", Version: "2.10.0"},
		{Ecosystem: "php", Name: "other/unknown", Version: "1.0.0"},
	}); err != nil {
		t.Fatal(err)
	}
	fin := time.Now().UTC()
	rep := &store.ScanReport{ArtifactID: arts["shared:acme/log@1.10.0"].ID, Scanner: "osv", Status: store.ScanSuccess,
		StartedAt: &fin, FinishedAt: &fin, Summary: map[string]int{"HIGH": 1}}
	if err := e.d.Store.CreateScanReport(ctx, rep); err != nil {
		t.Fatal(err)
	}
	return e, arts
}

func TestEcosystemsCounts(t *testing.T) {
	t.Parallel()
	e, _ := ecoFixture(t)
	type eco struct {
		ID       string `json:"id"`
		Title    string `json:"title"`
		Format   string `json:"format"`
		Packages int    `json:"packages"`
		Versions int    `json:"versions"`
	}
	get := func(c cred) map[string]eco {
		var list []eco
		if code := e.do(c, "GET", "/api/v1/ecosystems", nil, &list); code != 200 {
			t.Fatalf("ecosystems: %d", code)
		}
		if len(list) != 5 || list[3].ID != "node" || list[3].Format != "npm" || list[3].Title != "Node.js · npm" || list[0].ID != "php" || list[0].Title != "PHP · Composer" || list[0].Format != "composer" ||
			list[1].ID != "go" || list[1].Format != "go" || list[2].ID != "python" || list[2].Title != "Python · PyPI" || list[2].Format != "pypi" ||
			list[4].ID != "terraform" || list[4].Format != "terraform" || list[4].Title != "Terraform" {
			t.Fatalf("ecosystems: %+v", list)
		}
		out := map[string]eco{}
		for _, x := range list {
			out[x.ID] = x
		}
		return out
	}
	a := get(alice)
	if a["php"].Packages != 2 || a["php"].Versions != 5 || a["go"].Packages != 1 || a["go"].Versions != 3 || a["python"].Packages != 2 || a["python"].Versions != 4 {
		t.Fatalf("alice: %+v", a)
	}
	b := get(bob)
	if b["php"].Packages != 1 || b["php"].Versions != 3 {
		t.Fatalf("bob: %+v", b)
	}
	an := get(anon)
	if an["php"].Packages != 0 || an["go"].Versions != 0 || an["python"].Packages != 1 || an["python"].Versions != 1 {
		t.Fatalf("anonymous: %+v", an)
	}
}

func TestEcosystemPackagesList(t *testing.T) {
	t.Parallel()
	e, _ := ecoFixture(t)
	var pg ecoPage
	if code := e.do(alice, "GET", "/api/v1/ecosystems/php/packages", nil, &pg); code != 200 {
		t.Fatalf("list: %d", code)
	}
	if pg.Total != 2 || pg.Page != 1 || pg.PageSize != 50 || len(pg.Items) != 2 || pg.Items[0].Name != "acme/log" || pg.Items[1].Name != "acme/secret" {
		t.Fatalf("page: %+v", pg)
	}
	log := pg.Items[0]
	if log.Latest.Version != "9.0.0" || log.Latest.Project != "privpkg" || log.VersionsCount != 4 ||
		!reflect.DeepEqual(versionsOf(log.Older), []string{"shared:1.10.0", "shared:1.2.0", "shared:1.0.0"}) ||
		!reflect.DeepEqual(log.Repositories, []string{"privpkg", "shared"}) {
		t.Fatalf("alice acme/log: %+v", log)
	}
	// alice cannot read svcb: neither its robot's downloads nor its image.
	if got := usedProjects(log.UsedBy); !reflect.DeepEqual(got, []string{"svca:9.0.0,1.2.0"}) || len(log.UsedBy.Images) != 0 {
		t.Fatalf("alice used_by: %v %v", got, usedImages(log.UsedBy))
	}
	if log.Vulnerable { // the latest (9.0.0) is not scanned
		t.Fatal("alice: 9.0.0 is not vulnerable")
	}
	// older[] carries the scan of each version (null when never scanned).
	if s := log.Older[0].Scan; s == nil || s.Status != "success" || s.Summary["HIGH"] != 1 || len(s.Summary) != 5 {
		t.Fatalf("older[0].scan: %+v", s)
	}
	if log.Older[1].Scan != nil {
		t.Fatalf("unscanned version has scan: %+v", log.Older[1].Scan)
	}

	pg = ecoPage{}
	e.do(bob, "GET", "/api/v1/ecosystems/php/packages", nil, &pg)
	if pg.Total != 1 {
		t.Fatalf("bob total %d", pg.Total)
	}
	log = pg.Items[0]
	if log.Latest.Version != "1.10.0" || !log.Vulnerable || !reflect.DeepEqual(log.Repositories, []string{"shared"}) {
		t.Fatalf("bob acme/log: %+v", log)
	}
	if got := usedProjects(log.UsedBy); !reflect.DeepEqual(got, []string{"svcb:1.2.0"}) {
		t.Fatalf("bob used_by projects: %v", got)
	}
	imgs := usedImages(log.UsedBy)
	sortStrings(imgs)
	if !reflect.DeepEqual(imgs, []string{"svcb/web@1.2.0", "svcb/web@v1.10.0"}) || len(log.UsedBy.Images[0].Tags) != 2 {
		t.Fatalf("bob used_by images: %v %+v", imgs, log.UsedBy.Images)
	}

	// Ordering per ecosystem: PEP 440 and semver.
	pg = ecoPage{}
	e.do(bob, "GET", "/api/v1/ecosystems/python/packages", nil, &pg)
	if len(pg.Items) != 2 || pg.Items[0].Name != "flask" { // flask: public repository
		t.Fatalf("python: %+v", pg.Items)
	}
	pg.Items = pg.Items[1:]
	if pg.Items[0].Name != "requests" || pg.Items[0].Latest.Version != "2.10" || !reflect.DeepEqual(versionsOf(pg.Items[0].Older), []string{"shared:2.10rc1", "shared:2.0"}) {
		t.Fatalf("python: %+v", pg.Items)
	}
	if imgs := usedImages(pg.Items[0].UsedBy); !reflect.DeepEqual(imgs, []string{"svcb/web@2.10.0"}) {
		t.Fatalf("python images: %v", imgs)
	}
	pg = ecoPage{}
	e.do(bob, "GET", "/api/v1/ecosystems/go/packages", nil, &pg)
	// R11-4: latest is the newest stable version; the newer pre-release is latest_any.
	if len(pg.Items) != 1 || pg.Items[0].Latest.Version != "v1.0.1" || pg.Items[0].LatestAny == nil || pg.Items[0].LatestAny.Version != "v1.1.0-rc.1" ||
		!reflect.DeepEqual(versionsOf(pg.Items[0].Older), []string{"shared:v1.1.0-rc.1", "shared:v1.0.0"}) {
		t.Fatalf("go: %+v", pg.Items)
	}

	// Anonymous sees only public repositories.
	pg = ecoPage{}
	e.do(anon, "GET", "/api/v1/ecosystems/python/packages", nil, &pg)
	if pg.Total != 1 || pg.Items[0].Name != "flask" {
		t.Fatalf("anonymous python: %+v", pg)
	}

	// Search, paging, sorting.
	pg = ecoPage{}
	e.do(alice, "GET", "/api/v1/ecosystems/php/packages?q=secr", nil, &pg)
	if pg.Total != 1 || pg.Items[0].Name != "acme/secret" {
		t.Fatalf("q: %+v", pg)
	}
	pg = ecoPage{}
	e.do(alice, "GET", "/api/v1/ecosystems/php/packages?page=2&page_size=1&sort=name", nil, &pg)
	if pg.Total != 2 || len(pg.Items) != 1 || pg.Items[0].Name != "acme/secret" || pg.Page != 2 || pg.PageSize != 1 {
		t.Fatalf("paging: %+v", pg)
	}
	if _, err := e.d.Store.DB.Exec(`UPDATE artifacts SET updated_at=? WHERE name='acme/secret'`, time.Now().UTC().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	pg = ecoPage{}
	e.do(alice, "GET", "/api/v1/ecosystems/php/packages?sort=updated", nil, &pg)
	if pg.Items[0].Name != "acme/secret" {
		t.Fatalf("sort=updated: %s first", pg.Items[0].Name)
	}
	pg = ecoPage{}
	e.do(alice, "GET", "/api/v1/ecosystems/php/packages?sort=usage&page_size=1", nil, &pg)
	if pg.Items[0].Name != "acme/log" {
		t.Fatalf("sort=usage: %s first", pg.Items[0].Name)
	}
	e.expect(alice, "GET", "/api/v1/ecosystems/php/packages?sort=bogus", nil, 400)
	e.expect(alice, "GET", "/api/v1/ecosystems/rust/packages", nil, 404)
}

func sortStrings(xs []string) {
	for i := 1; i < len(xs); i++ {
		for j := i; j > 0 && xs[j] < xs[j-1]; j-- {
			xs[j], xs[j-1] = xs[j-1], xs[j]
		}
	}
}

func TestEcosystemPackageDetail(t *testing.T) {
	t.Parallel()
	e, _ := ecoFixture(t)
	var it ecoItem
	if code := e.do(admin, "GET", "/api/v1/ecosystems/php/packages/acme/log", nil, &it); code != 200 {
		t.Fatalf("detail: %d", code)
	}
	if it.Name != "acme/log" || len(it.Versions) != 4 || it.Versions[0].Version != "9.0.0" || it.Latest == nil || len(it.Older) != 3 {
		t.Fatalf("detail: %+v", it)
	}
	var v120, v1100 *ecoVersion
	for _, v := range it.Versions {
		switch v.Version {
		case "1.2.0":
			v120 = v
		case "1.10.0":
			v1100 = v
		}
	}
	if got := usedProjects(v120.UsedBy); !reflect.DeepEqual(got, []string{"svca:", "svcb:"}) {
		t.Fatalf("1.2.0 used_by projects: %v", got)
	}
	if got := usedImages(v120.UsedBy); !reflect.DeepEqual(got, []string{"svcb/web@1.2.0"}) {
		t.Fatalf("1.2.0 images: %v", got)
	}
	if got := usedImages(v1100.UsedBy); !reflect.DeepEqual(got, []string{"svcb/web@v1.10.0"}) || len(v1100.UsedBy.Projects) != 0 {
		t.Fatalf("1.10.0 used_by: %v", got)
	}
	if v1100.Scan == nil || v1100.Scan.Summary["HIGH"] != 1 {
		t.Fatalf("1.10.0 scan: %+v", v1100.Scan)
	}
	if len(it.RecentDownloads) != 4 {
		t.Fatalf("admin downloads: %+v", it.RecentDownloads)
	}
	var robotA int64
	for _, d := range it.RecentDownloads {
		if d.Principal == "robot$svca+ci" && d.Version == "1.2.0" {
			robotA = d.Downloads
			if d.Project == nil || *d.Project != "svca" {
				t.Fatalf("robot download project: %+v", d)
			}
		}
		if d.Principal == "carol" && d.Project != nil {
			t.Fatalf("user download has a project: %+v", d)
		}
	}
	if robotA != 2 {
		t.Fatalf("svca robot downloads = %d", robotA)
	}

	// bob: no privpkg version, no svca robot, keeps svcb robot and the user.
	it = ecoItem{}
	if code := e.do(bob, "GET", "/api/v1/ecosystems/php/packages/acme/log", nil, &it); code != 200 {
		t.Fatalf("bob detail: %d", code)
	}
	var who []string
	for _, d := range it.RecentDownloads {
		who = append(who, d.Principal)
	}
	sortStrings(who)
	// R11-1: carol's name is hidden from bob (aggregated "—"); svcb's robot
	// is shown because bob reads its consumer project.
	if len(it.Versions) != 3 || !reflect.DeepEqual(who, []string{"robot$svcb+ci", "—"}) {
		t.Fatalf("bob detail: versions %d downloads %v", len(it.Versions), who)
	}
	raw := e.expect(bob, "GET", "/api/v1/ecosystems/php/packages/acme/log", nil, 200)
	for _, leak := range []string{"svca", "privpkg", "9.0.0"} {
		if strings.Contains(raw, leak) {
			t.Fatalf("bob sees %q: %s", leak, raw)
		}
	}
	// recent_downloads and versions are always arrays.
	var m map[string]json.RawMessage
	_ = json.Unmarshal([]byte(e.expect(alice, "GET", "/api/v1/ecosystems/python/packages/Requests", nil, 200)), &m)
	if string(m["recent_downloads"]) != "[]" || !strings.HasPrefix(string(m["versions"]), "[") {
		t.Fatalf("python detail (name normalized): %s", m["recent_downloads"])
	}

	e.expect(bob, "GET", "/api/v1/ecosystems/php/packages/acme/secret", nil, 404)
	e.expect(anon, "GET", "/api/v1/ecosystems/php/packages/acme/log", nil, 401)
	e.expect(anon, "GET", "/api/v1/ecosystems/python/packages/flask", nil, 200)
	e.expect(alice, "GET", "/api/v1/ecosystems/go/packages/example.com/m", nil, 200)
}

// A project robot of a service project sees internal package repositories
// (read only) in the REST API, but not private ones.
func TestServiceRobotSeesInternalPackages(t *testing.T) {
	t.Parallel()
	e, _ := ecoFixture(t)
	ctx := context.Background()
	svca, _ := e.d.Store.GetProjectByName(ctx, "svca")
	sec, h := auth.NewRobotSecret()
	rb := &store.Robot{Name: "robot$svca+ci", ProjectID: &svca.ID, SecretHash: h,
		Permissions: []store.RobotPermission{{Project: "svca", ProjectID: svca.ID, Actions: []string{"pull"}}}}
	if err := e.d.Store.CreateRobot(ctx, rb); err != nil {
		t.Fatal(err)
	}
	robot := cred{rb.Name, sec}
	e.expect(robot, "GET", "/api/v1/projects/shared/artifacts", nil, 200)
	e.expect(robot, "GET", "/api/v1/projects/privpkg/artifacts", nil, 404)
	e.expect(robot, "GET", "/api/v1/projects/svcb/artifacts", nil, 404)
	names := projectNames(e, robot)
	if !contains(names, "shared") || contains(names, "privpkg") || contains(names, "svcb") {
		t.Fatalf("robot projects: %v", names)
	}
}

// Artifact lists carry the latest scan report of each item.
func TestArtifactListScan(t *testing.T) {
	t.Parallel()
	e, arts := ecoFixture(t)
	var page struct {
		Items []struct {
			ID   int64    `json:"id"`
			Scan *ecoScan `json:"scan"`
		} `json:"items"`
	}
	if code := e.do(bob, "GET", "/api/v1/projects/shared/artifacts?format=composer", nil, &page); code != 200 || len(page.Items) != 3 {
		t.Fatalf("list: %d %+v", code, page)
	}
	scanned := arts["shared:acme/log@1.10.0"].ID
	for _, it := range page.Items {
		if it.ID == scanned {
			if it.Scan == nil || it.Scan.Status != "success" || len(it.Scan.Summary) != 5 || it.Scan.Summary["HIGH"] != 1 || it.Scan.Summary["CRITICAL"] != 0 {
				t.Fatalf("scanned item: %+v", it.Scan)
			}
		} else if it.Scan != nil {
			t.Fatalf("unscanned item has scan: %+v", it.Scan)
		}
	}
	raw := e.expect(bob, "GET", "/api/v1/projects/shared/artifacts", nil, 200)
	if !strings.Contains(raw, `"scan":null`) {
		t.Fatalf("scan:null missing: %s", raw)
	}
	var search struct {
		Items []struct {
			ID   int64    `json:"id"`
			Scan *ecoScan `json:"scan"`
		} `json:"items"`
	}
	e.do(bob, "GET", "/api/v1/search?q=acme/log", nil, &search)
	found := false
	for _, it := range search.Items {
		if it.ID == scanned {
			found = it.Scan != nil && it.Scan.Summary["HIGH"] == 1
		}
	}
	if !found {
		t.Fatalf("search scan: %+v", search)
	}
}

// ?vulnerable=1 keeps only packages whose latest version has findings, over
// all pages; vulnerable_total counts them whether or not the filter is on.
func TestEcosystemPackagesVulnerableFilter(t *testing.T) {
	t.Parallel()
	e, _ := ecoFixture(t)
	type page struct {
		Items           []*ecoItem `json:"items"`
		Total           int        `json:"total"`
		VulnerableTotal int        `json:"vulnerable_total"`
	}
	var all, only page
	e.do(bob, "GET", "/api/v1/ecosystems/php/packages", nil, &all)
	e.do(bob, "GET", "/api/v1/ecosystems/php/packages?vulnerable=1&page_size=1", nil, &only)
	if all.VulnerableTotal != 1 || only.VulnerableTotal != 1 || only.Total != 1 || len(only.Items) != 1 ||
		only.Items[0].Name != "acme/log" || !only.Items[0].Vulnerable {
		t.Fatalf("bob: all=%+v only=%+v", all, only)
	}
	// alice's acme/log latest (9.0.0, private repo) is unscanned: nothing vulnerable for her.
	var a page
	e.do(alice, "GET", "/api/v1/ecosystems/php/packages?vulnerable=1", nil, &a)
	if a.Total != 0 || len(a.Items) != 0 || a.VulnerableTotal != 0 {
		t.Fatalf("alice: %+v", a)
	}
}
