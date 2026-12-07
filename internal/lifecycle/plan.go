// Package lifecycle implements Harbor-style image retention ("lifecycle")
// for docker repositories and the retention of operational data (audit
// log, scan reports, notification log).
//
// Image rule, per repository of a project: manifests whose last push is
// older than keep_days are deleted, but the keep_min newest manifests of
// the repository are always kept, and a manifest with a tag matching one of
// exclude_tags ("*" wildcard) is never deleted. When include_tags is set the
// rule is scoped to it: only manifests with a tag matching one of those
// patterns are candidates (keep_days/keep_min/exclude_tags then apply within
// that subset), so a policy can rotate just the "*dev*" images and leave the
// rest untouched; an empty include_tags means the whole project. Child
// manifests of an image
// index are never ranked: they go with their index (only when untagged and
// not used by a kept index), so a kept index keeps all its platforms; Apply
// deletes them explicitly after their parents (the database trigger removes
// direct children only, nested indexes would leave orphans).
//
// Referrers (signatures, SBOMs) are never ranked and never count toward
// keep_min: manifests with a subject field (OCI referrers API) and manifests
// tagged in the legacy cosign tag scheme "sha256-<hex>.sig|.att|.sbom",
// which names the subject digest. A referrer of a kept subject is always
// kept, whatever its tags; a referrer of a deleted subject is deleted with
// it unless one of its tags matches exclude_tags (the cosign tag itself does
// not protect it). A referrer whose subject is not in the repository is
// ranked like any manifest. Package versions (PyPI, Composer, Go) are never
// touched. Blobs are reclaimed by the registry GC.
package lifecycle

import (
	"encoding/json"
	"regexp"
	"sort"
	"time"

	"anchorage/internal/store"
)

// Item is a manifest the rule deletes.
type Item struct {
	ID         int64     `json:"-"`
	Repository string    `json:"repository"`
	Digest     string    `json:"digest"`
	Tags       []string  `json:"tags"`
	PushedAt   time.Time `json:"pushed_at"`
	Size       int64     `json:"size"`
	// Child marks an index child removed together with its index (not
	// deleted directly); Referrer one that follows its deleted subject.
	Child    bool `json:"child,omitempty"`
	Referrer bool `json:"referrer,omitempty"`
	// Depth is the nesting level of an index child (1: child of a
	// top-level index, 2: child of a child index, ...); 0 otherwise. Apply
	// deletes in increasing depth.
	Depth int `json:"-"`
}

// Plan is the outcome of the rule for one project.
type Plan struct {
	Delete     []*Item `json:"delete"`
	Keep       int     `json:"keep"`
	FreedBytes int64   `json:"freed_bytes"`
}

type meta struct {
	Config    string `json:"config"`
	Subject   string `json:"subject"`
	Manifests []struct {
		Digest string `json:"digest"`
	} `json:"manifests"`
	Layers []struct {
		Digest string   `json:"digest"`
		Size   int64    `json:"size"`
		URLs   []string `json:"urls"`
	} `json:"layers"`
	ManifestSize int64 `json:"manifest_size"`
}

type node struct {
	m        *store.LifecycleManifest
	meta     meta
	children []*node
	parents  []*node
	subjects []*node // when this is a referrer: its subject(s) in the repo
	del      bool
	child    bool
	depth    int // index nesting level (children only), -1: computing
}

// cosignTagRe matches the legacy cosign tag scheme: the signature,
// attestation or SBOM of manifest sha256:<hex> is tagged sha256-<hex>.sig
// (.att, .sbom).
var cosignTagRe = regexp.MustCompile(`^sha256-([0-9a-f]{64})\.(sig|att|sbom)$`)

// CosignSubject returns the subject digest named by a legacy cosign tag.
func CosignSubject(tag string) (string, bool) {
	m := cosignTagRe.FindStringSubmatch(tag)
	if m == nil {
		return "", false
	}
	return "sha256:" + m[1], true
}

func (n *node) referrer() bool { return len(n.subjects) > 0 }

// subjectsDeleted reports whether every subject of a referrer is deleted.
func (n *node) subjectsDeleted() bool {
	for _, s := range n.subjects {
		if !s.del {
			return false
		}
	}
	return len(n.subjects) > 0
}

// nesting returns the index nesting level of a child (1 + deepest parent).
func (n *node) nesting() int {
	if !n.child {
		return 0
	}
	if n.depth != 0 {
		if n.depth < 0 {
			return 1 // cycle guard (cannot happen with content addressing)
		}
		return n.depth
	}
	n.depth = -1
	d := 0
	for _, p := range n.parents {
		d = max(d, p.nesting())
	}
	n.depth = d + 1
	return n.depth
}

// matchAny reports whether any tag matches one of the patterns.
func matchAny(tags, patterns []string) bool {
	for _, t := range tags {
		for _, p := range patterns {
			if store.MatchTagPattern(p, t) {
				return true
			}
		}
	}
	return false
}

// Excluded reports whether any tag matches one of the patterns.
func Excluded(tags, patterns []string) bool { return matchAny(tags, patterns) }

// inScope reports whether a top-level manifest with these tags is within the
// rule's rotation scope: everything when IncludeTags is empty, otherwise only
// manifests with a tag matching one of the include patterns. A manifest out of
// scope is never ranked and never deleted.
func inScope(tags, include []string) bool {
	return len(include) == 0 || matchAny(tags, include)
}

// Compute applies policy p (its Enabled flag is ignored) to all docker
// manifests of a project at time now.
func Compute(all []*store.LifecycleManifest, p store.LifecyclePolicy, now time.Time) *Plan {
	plan := &Plan{Delete: []*Item{}}
	repos := map[string][]*node{}
	var order []string
	var nodes []*node
	for _, m := range all {
		n := &node{m: m}
		_ = json.Unmarshal(m.Metadata, &n.meta)
		if _, ok := repos[m.Repository]; !ok {
			order = append(order, m.Repository)
		}
		repos[m.Repository] = append(repos[m.Repository], n)
		nodes = append(nodes, n)
	}
	sort.Strings(order)
	cutoff := now.Add(-time.Duration(p.KeepDays) * 24 * time.Hour)
	for _, repo := range order {
		ns := repos[repo]
		byDigest := map[string]*node{}
		for _, n := range ns {
			byDigest[n.m.Digest] = n
		}
		for _, n := range ns {
			for _, c := range n.meta.Manifests {
				if ch := byDigest[c.Digest]; ch != nil && ch != n {
					n.children = append(n.children, ch)
					ch.parents = append(ch.parents, n)
					ch.child = true
				}
			}
			if s := byDigest[n.meta.Subject]; n.meta.Subject != "" && s != nil && s != n {
				n.subjects = append(n.subjects, s)
			}
			if n.meta.Subject == "" {
				for _, t := range n.m.Tags {
					if d, ok := CosignSubject(t); ok {
						if s := byDigest[d]; s != nil && s != n {
							n.subjects = append(n.subjects, s)
						}
					}
				}
			}
		}
		// Ranked manifests: neither index children nor referrers, and within
		// the rotation scope (IncludeTags). Out-of-scope manifests are kept.
		var ranked []*node
		for _, n := range ns {
			if !n.child && !n.referrer() && inScope(n.m.Tags, p.IncludeTags) {
				ranked = append(ranked, n)
			}
		}
		sort.SliceStable(ranked, func(i, j int) bool {
			if !ranked[i].m.PushedAt.Equal(ranked[j].m.PushedAt) {
				return ranked[i].m.PushedAt.After(ranked[j].m.PushedAt)
			}
			return ranked[i].m.ID > ranked[j].m.ID
		})
		for i, n := range ranked {
			switch {
			case i < p.KeepMin:
			case p.KeepDays <= 0:
			case !n.m.PushedAt.Before(cutoff):
			case Excluded(n.m.Tags, p.ExcludeTags):
			default:
				n.del = true
			}
		}
		// Children of deleted indexes go with them (trigger) when untagged
		// and not used by a kept index; repeat for nested indexes.
		for changed := true; changed; {
			changed = false
			for _, n := range ns {
				if n.del || !n.child || len(n.m.Tags) > 0 {
					continue
				}
				all := true
				for _, par := range n.parents {
					all = all && par.del
				}
				if all {
					n.del, changed = true, true
				}
			}
		}
		// Referrers follow their subject: a referrer is deleted only when all
		// its subjects are, and then only unless a tag of its own matches
		// exclude_tags. Referrers of kept subjects are never marked, tagged
		// or not (they are not ranked above). Index children are left to the
		// child rule.
		for changed := true; changed; {
			changed = false
			for _, n := range ns {
				if !n.del && !n.child && n.subjectsDeleted() && !Excluded(n.m.Tags, p.ExcludeTags) {
					n.del, changed = true, true
				}
			}
		}
	}
	// Bytes referenced only by deleted manifests (estimate: layers and
	// manifest bodies; blobs shared with other projects are not freed).
	keepRefs := map[string]bool{}
	for _, n := range nodes {
		if !n.del {
			for _, d := range refs(n) {
				keepRefs[d] = true
			}
		}
	}
	freed := map[string]int64{}
	for _, n := range nodes {
		if !n.del {
			plan.Keep++
			continue
		}
		plan.Delete = append(plan.Delete, &Item{ID: n.m.ID, Repository: n.m.Repository, Digest: n.m.Digest, Tags: n.m.Tags,
			PushedAt: n.m.PushedAt, Size: n.m.Size, Child: n.child, Referrer: n.referrer(), Depth: n.nesting()})
		if !keepRefs[n.m.Digest] {
			freed[n.m.Digest] = n.meta.ManifestSize
		}
		for _, l := range n.meta.Layers {
			if len(l.URLs) == 0 && !keepRefs[l.Digest] {
				freed[l.Digest] = l.Size
			}
		}
	}
	for _, sz := range freed {
		plan.FreedBytes += sz
	}
	sort.SliceStable(plan.Delete, func(i, j int) bool {
		a, b := plan.Delete[i], plan.Delete[j]
		if a.Repository != b.Repository {
			return a.Repository < b.Repository
		}
		return a.PushedAt.Before(b.PushedAt)
	})
	return plan
}

func refs(n *node) []string {
	out := []string{n.m.Digest}
	if n.meta.Config != "" {
		out = append(out, n.meta.Config)
	}
	for _, l := range n.meta.Layers {
		out = append(out, l.Digest)
	}
	for _, c := range n.meta.Manifests {
		out = append(out, c.Digest)
	}
	return out
}
