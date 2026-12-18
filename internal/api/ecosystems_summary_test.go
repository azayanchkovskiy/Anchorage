package api

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"
	"time"

	"anchorage/internal/store"
)

func TestOverviewSummaryEquivalent(t *testing.T) {
	rng := rand.New(rand.NewPCG(1729, 3))
	for _, eco := range store.Ecosystems {
		t.Run(eco.ID, func(t *testing.T) {
			var arts []*store.Artifact
			check := func() {
				t.Helper()
				groups := groupPackages(eco.ID, arts)
				want := make([]int64, len(groups))
				for i, g := range groups {
					want[i] = g.latestArt().ID
				}
				var blocks [][]store.PackageVersion
				for chunk := range slices.Chunk(arts, 7) {
					var block []store.PackageVersion
					for _, a := range chunk {
						block = append(block, packageVersion(a))
					}
					blocks = append(blocks, block)
				}
				versions, packages, got := summarizeEcosystem(eco.ID, blocks)
				if versions != int64(len(arts)) || packages != int64(len(groups)) || !slices.Equal(got, want) {
					t.Fatalf("got %d versions, %d packages, ids %v; want %d, %d, %v", versions, packages, got, len(arts), len(groups), want)
				}
			}
			check()
			for name, versions := range map[string][]string{
				"mixed":      {"1.0.0", "1.10.0", "1.9.0", "2.0.0-rc.1", "3.0.0.dev1", "v1.0.0", "v1.9.0", "v1.10.0", "v2.0.0-rc.1", "dev-main", "invalid"},
				"prerelease": {"2.0.0-beta.1", "2.0.0-beta.2", "2.0.0-rc.1", "v2.0.0-beta.2", "v2.0.0-rc.1"},
				"ties":       {"1.0", "1.0.0", "v1.0.0", "1.0.0+build", "1.0.0+other"},
				"only":       {"1.2.3"},
			} {
				for project := 1; project <= 4; project++ {
					for _, v := range versions {
						arts = append(arts, &store.Artifact{ID: int64(len(arts) + 1), Name: name, Version: v, ProjectID: int64(project), CreatedAt: time.Unix(int64(project%2), 0)})
					}
				}
			}
			for range 20 {
				rng.Shuffle(len(arts), func(i, j int) { arts[i], arts[j] = arts[j], arts[i] })
				check()
			}
		})
	}
}

func TestOverviewProjectChunks(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	for i := 1; i <= 501; i++ {
		p := store.Project{Name: fmt.Sprintf("chunk-%03d", i), Public: i <= 500}
		if err := e.d.Store.CreateProject(ctx, &p); err != nil {
			t.Fatal(err)
		}
		if i != 1 && i < 500 {
			continue
		}
		a := e.addArtifact(p.Name, store.FormatNpm, "shared", fmt.Sprintf("1.0.%d", i), false)
		if i == 500 {
			if err := e.d.Store.SetPackageFrameworks(ctx, a.ID, []string{"vue"}); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, tc := range []struct {
		who           cred
		versions, vue int64
	}{{admin, 3, 0}, {bob, 2, 1}} {
		var list []ecosystemView
		if code := e.do(tc.who, "GET", "/api/v1/ecosystems", nil, &list); code != 200 {
			t.Fatal(code)
		}
		i := slices.IndexFunc(list, func(v ecosystemView) bool { return v.ID == store.EcosystemNode })
		if i < 0 || list[i].Versions != tc.versions || list[i].Packages != 1 || list[i].Frameworks["vue"] != tc.vue {
			t.Fatalf("%s: %+v", tc.who.user, list)
		}
	}
}

func TestOverviewComparisonTies(t *testing.T) {
	a := store.PackageVersion{ID: 1, Name: "test", Version: "1.0", CreatedAt: time.Unix(0, 1)}
	b := store.PackageVersion{ID: 2, Name: "test", Version: "1.0.0", CreatedAt: time.Unix(0, 2)}
	memo := make(map[[2]string]int)
	if newerArtifact(store.EcosystemPython, a, b, memo) {
		t.Fatal("wrong timestamp order")
	}
	a.CreatedAt = time.Unix(0, 3)
	if !newerArtifact(store.EcosystemPython, a, b, memo) {
		t.Fatal("stale timestamp order")
	}
	a.CreatedAt = b.CreatedAt
	if newerArtifact(store.EcosystemPython, a, b, memo) {
		t.Fatal("wrong id order")
	}
	a.ID = 3
	if !newerArtifact(store.EcosystemPython, a, b, memo) {
		t.Fatal("stale id order")
	}
}
