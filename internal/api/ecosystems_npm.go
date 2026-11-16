package api

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sort"
	"strings"

	"anchorage/internal/store"
)

// npm specifics of the ecosystems API: framework markers (the «Vue»
// filter) and the package details shown on the package page.

func isBadInput(err error) bool {
	var ii invalidInput
	return errors.As(err, &ii)
}

// frameworkCounts counts the artifacts (latest versions) per framework.
func (m *Module) frameworkCounts(ctx context.Context, latestIDs []int64) (map[string]int64, error) {
	fws, err := m.d.Store.PackageFrameworks(ctx, latestIDs)
	if err != nil {
		return nil, err
	}
	out := map[string]int64{}
	for _, f := range store.Frameworks {
		out[f] = 0
	}
	for _, l := range fws {
		for _, f := range l {
			out[f]++
		}
	}
	return out, nil
}

// filterFramework keeps the packages whose latest version has framework
// (all when framework is ""). For the npm ecosystem it also returns the
// per-framework counts over all groups (before filtering); nil otherwise.
func (m *Module) filterFramework(ctx context.Context, eco store.Ecosystem, groups []*pkgGroup, framework string) (map[string]int64, []*pkgGroup, error) {
	framework = strings.ToLower(strings.TrimSpace(framework))
	if eco.ID != store.EcosystemNode {
		if framework != "" {
			return nil, nil, invalidInput("framework filter is only available for the node ecosystem")
		}
		return nil, groups, nil
	}
	if framework != "" && !slices.Contains(store.Frameworks, framework) {
		return nil, nil, invalidInput("unknown framework (" + strings.Join(store.Frameworks, ", ") + ")")
	}
	ids := make([]int64, len(groups))
	for i, g := range groups {
		ids[i] = g.latestArt().ID
	}
	fws, err := m.d.Store.PackageFrameworks(ctx, ids)
	if err != nil {
		return nil, nil, err
	}
	totals := map[string]int64{}
	for _, f := range store.Frameworks {
		totals[f] = 0
	}
	kept := groups[:0:0]
	for _, g := range groups {
		l := fws[g.latestArt().ID]
		for _, f := range l {
			totals[f]++
		}
		if framework == "" || slices.Contains(l, framework) {
			kept = append(kept, g)
		}
	}
	return totals, kept, nil
}

// npmDetail is the npm part of a package page: manifest data of the latest
// version and the dist-tags of every repository holding the package.
type npmDetail struct {
	Version              string                       `json:"version"`
	Description          string                       `json:"description"`
	License              string                       `json:"license"`
	Keywords             []string                     `json:"keywords"`
	Homepage             string                       `json:"homepage,omitempty"`
	Dependencies         map[string]string            `json:"dependencies"`
	PeerDependencies     map[string]string            `json:"peer_dependencies"`
	OptionalDependencies map[string]string            `json:"optional_dependencies"`
	Deprecated           string                       `json:"deprecated,omitempty"`
	Frameworks           []string                     `json:"frameworks"`
	LockFile             string                       `json:"lock_file,omitempty"`
	LockedDependencies   int                          `json:"locked_dependencies"`
	Proxied              bool                         `json:"proxied"`
	DistTags             map[string]map[string]string `json:"dist_tags"` // repository -> tag -> version
}

type npmMeta struct {
	Manifest             map[string]any    `json:"manifest"`
	Description          string            `json:"description"`
	License              string            `json:"license"`
	Keywords             []string          `json:"keywords"`
	Dependencies         map[string]string `json:"dependencies"`
	PeerDependencies     map[string]string `json:"peer_dependencies"`
	OptionalDependencies map[string]string `json:"optional_dependencies"`
	Deprecated           string            `json:"deprecated"`
	Frameworks           []string          `json:"frameworks"`
	LockFile             string            `json:"lock_file"`
	Locked               []json.RawMessage `json:"locked_dependencies"`
	Proxied              bool              `json:"proxied"`
}

func (m *Module) npmPackageDetail(ctx context.Context, g *pkgGroup, readable map[int64]*store.Project) (*npmDetail, error) {
	a, err := m.d.Store.GetArtifact(ctx, g.latestArt().ID)
	if err != nil {
		return nil, err
	}
	var md npmMeta
	_ = json.Unmarshal(a.Metadata, &md)
	nonNil := func(m map[string]string) map[string]string {
		if m == nil {
			return map[string]string{}
		}
		return m
	}
	d := &npmDetail{Version: a.Version, Description: md.Description, License: md.License, Keywords: md.Keywords,
		Dependencies: nonNil(md.Dependencies), PeerDependencies: nonNil(md.PeerDependencies),
		OptionalDependencies: nonNil(md.OptionalDependencies), Deprecated: md.Deprecated, Frameworks: md.Frameworks,
		LockFile: md.LockFile, LockedDependencies: len(md.Locked), Proxied: md.Proxied, DistTags: map[string]map[string]string{}}
	if d.Keywords == nil {
		d.Keywords = []string{}
	}
	if d.Frameworks == nil {
		d.Frameworks = []string{}
	}
	if hp, ok := md.Manifest["homepage"].(string); ok && (strings.HasPrefix(hp, "https://") || strings.HasPrefix(hp, "http://")) {
		d.Homepage = hp
	}
	var pids []int64
	seen := map[int64]bool{}
	for _, x := range g.arts {
		if !seen[x.ProjectID] {
			seen[x.ProjectID] = true
			pids = append(pids, x.ProjectID)
		}
	}
	sort.Slice(pids, func(i, j int) bool { return pids[i] < pids[j] })
	tags, err := m.d.Store.NpmDistTagsByProject(ctx, pids, g.name)
	if err != nil {
		return nil, err
	}
	for pid, t := range tags {
		if p := readable[pid]; p != nil {
			d.DistTags[p.Name] = t
		}
	}
	return d, nil
}
