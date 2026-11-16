package api

import (
	"context"
	"encoding/json"
	"sort"
	"strings"

	"anchorage/internal/store"
)

// Image structure of docker artifacts (multi-arch indexes, platforms,
// layers, attestations) for the REST API. The docker registry module keeps
// the manifest structure in the artifact metadata (internal/registry/docker
// Metadata); rows written by older versions lack "created" only.

// dockerMeta is the part of docker artifact metadata read here.
type dockerMeta struct {
	Config       string            `json:"config"`
	Layers       []dockerDesc      `json:"layers"`
	Manifests    []dockerDesc      `json:"manifests"`
	Architecture string            `json:"architecture"`
	OS           string            `json:"os"`
	Variant      string            `json:"variant"`
	Created      string            `json:"created"`
	Subject      string            `json:"subject"`
	ArtifactType string            `json:"artifact_type"`
	Annotations  map[string]string `json:"annotations"`
}

type dockerDesc struct {
	MediaType   string            `json:"mediaType"`
	Digest      string            `json:"digest"`
	Size        int64             `json:"size"`
	URLs        []string          `json:"urls"`
	Annotations map[string]string `json:"annotations"`
	Platform    *struct {
		Architecture string `json:"architecture"`
		OS           string `json:"os"`
		Variant      string `json:"variant"`
	} `json:"platform"`
}

func parseDockerMeta(a *store.Artifact) dockerMeta {
	var m dockerMeta
	if len(a.Metadata) > 0 {
		_ = json.Unmarshal(a.Metadata, &m)
	}
	return m
}

// isAttestationEntry: an index entry that is not a platform image (BuildKit
// marks attestations by annotation and the platform unknown/unknown).
func isAttestationEntry(d dockerDesc) bool {
	if d.Annotations[store.DockerRefTypeAnnotation] != "" {
		return true
	}
	return d.Platform != nil && d.Platform.OS == "unknown" && d.Platform.Architecture == "unknown"
}

// layerView is one layer of an image manifest.
type layerView struct {
	Digest    string `json:"digest"`
	Size      int64  `json:"size"`
	MediaType string `json:"media_type"`
	// Foreign: a non-distributable layer (fetched from its URLs, not stored).
	Foreign bool `json:"foreign,omitempty"`
}

func layersOf(m dockerMeta) []layerView {
	out := make([]layerView, 0, len(m.Layers))
	for _, l := range m.Layers {
		out = append(out, layerView{Digest: l.Digest, Size: l.Size, MediaType: l.MediaType, Foreign: len(l.URLs) > 0})
	}
	return out
}

// platformView is one platform image of a multi-arch index.
type platformView struct {
	ArtifactID   int64       `json:"artifact_id,omitempty"` // 0: the manifest is not stored in the repository
	Digest       string      `json:"digest"`
	MediaType    string      `json:"media_type"`
	OS           string      `json:"os"`
	Architecture string      `json:"architecture"`
	Variant      string      `json:"variant,omitempty"`
	Size         int64       `json:"size"`
	Config       string      `json:"config,omitempty"`
	Created      string      `json:"created,omitempty"`
	Scan         *scanView   `json:"scan"`
	Layers       []layerView `json:"layers"`
}

// attestationView is an auxiliary manifest of an image: a BuildKit
// attestation entry of the index, or an OCI referrer (subject).
type attestationView struct {
	ArtifactID int64  `json:"artifact_id,omitempty"`
	Digest     string `json:"digest"`
	// Type: provenance, sbom, signature or attestation (mixed / unknown).
	Type      string   `json:"type"`
	Types     []string `json:"types"`
	ForDigest string   `json:"for_digest,omitempty"` // the image it describes
	Size      int64    `json:"size"`
}

// ImageDetail is the image structure added to GET /api/v1/artifacts/{id}
// of a docker artifact.
type ImageDetail struct {
	// ImageKind: "index" (multi-arch), "image" (single platform) or
	// "auxiliary" (attestation, signature, SBOM).
	ImageKind    string             `json:"image_kind"`
	Platforms    []*platformView    `json:"platforms"`
	Attestations []*attestationView `json:"attestations"`
	Layers       []layerView        `json:"layers"`
	Config       string             `json:"config,omitempty"`
	OS           string             `json:"os,omitempty"`
	Architecture string             `json:"architecture,omitempty"`
	Variant      string             `json:"variant,omitempty"`
	Created      string             `json:"created,omitempty"`
}

// attestationKind maps an in-toto predicate type or an OCI artifact type to
// provenance / sbom / signature ("" if unknown).
func attestationKind(s string) string {
	s = strings.ToLower(s)
	switch {
	case s == "":
		return ""
	case strings.Contains(s, "provenance") || strings.Contains(s, "slsa"):
		return "provenance"
	case strings.Contains(s, "spdx") || strings.Contains(s, "cyclonedx") || strings.Contains(s, "sbom") || strings.Contains(s, "syft"):
		return "sbom"
	case strings.Contains(s, "signature") || strings.Contains(s, "cosign") || strings.Contains(s, "notary"):
		return "signature"
	}
	return ""
}

// attestationTypes returns the distinct kinds of an auxiliary manifest (nil
// a: unknown) and the single type that sums them up.
func attestationTypes(a *store.Artifact) (string, []string) {
	seen := map[string]bool{}
	if a != nil {
		m := parseDockerMeta(a)
		if k := attestationKind(m.ArtifactType); k != "" {
			seen[k] = true
		}
		for _, l := range m.Layers {
			k := attestationKind(l.Annotations["in-toto.io/predicate-type"])
			if k == "" && l.MediaType != store.MediaTypeInToto {
				k = attestationKind(l.MediaType)
			}
			if k != "" {
				seen[k] = true
			}
		}
	}
	types := make([]string, 0, len(seen))
	for k := range seen {
		types = append(types, k)
	}
	sort.Strings(types)
	if len(types) == 1 {
		return types[0], types
	}
	if len(types) == 0 {
		types = append(types, "attestation")
	}
	return "attestation", types
}

// dockerDetail builds the image structure of a docker artifact: platforms
// (with their layers and latest scans) and attestations of an index; layers
// and config of a single image. A few queries per request, none per layer.
func (m *Module) dockerDetail(ctx context.Context, a *store.Artifact) (*ImageDetail, error) {
	meta := parseDockerMeta(a)
	d := &ImageDetail{Platforms: []*platformView{}, Attestations: []*attestationView{}, Layers: layersOf(meta),
		Config: meta.Config, OS: meta.OS, Architecture: meta.Architecture, Variant: meta.Variant, Created: meta.Created}
	switch {
	case store.IsDockerAuxiliary(a):
		d.ImageKind = "auxiliary"
	case len(meta.Manifests) > 0:
		d.ImageKind = "index"
	default:
		d.ImageKind = "image"
	}
	// Referrers may point at the image itself or (for an index) at one of
	// its platforms.
	subjects := []string{a.Digest}
	if len(meta.Manifests) > 0 {
		digests := make([]string, 0, len(meta.Manifests))
		for _, c := range meta.Manifests {
			digests = append(digests, c.Digest)
		}
		kids, err := m.d.Store.FindDockerManifests(ctx, a.ProjectID, a.Name, digests)
		if err != nil {
			return nil, err
		}
		var ids []int64
		for _, c := range meta.Manifests {
			child := kids[c.Digest]
			if isAttestationEntry(c) || store.IsDockerAuxiliary(child) {
				at := &attestationView{Digest: c.Digest, ForDigest: c.Annotations[store.DockerRefDigestAnnotation], Size: c.Size}
				at.Type, at.Types = attestationTypes(child)
				if child != nil {
					at.ArtifactID, at.Size = child.ID, child.Size
				}
				d.Attestations = append(d.Attestations, at)
				continue
			}
			p := &platformView{Digest: c.Digest, MediaType: c.MediaType, Size: c.Size, Layers: []layerView{}}
			if c.Platform != nil {
				p.OS, p.Architecture, p.Variant = c.Platform.OS, c.Platform.Architecture, c.Platform.Variant
			}
			if child != nil {
				cm := parseDockerMeta(child)
				p.ArtifactID, p.Size, p.MediaType, p.Config, p.Created, p.Layers = child.ID, child.Size, child.MediaType, cm.Config, cm.Created, layersOf(cm)
				if p.OS == "" && p.Architecture == "" {
					p.OS, p.Architecture, p.Variant = cm.OS, cm.Architecture, cm.Variant
				}
				ids = append(ids, child.ID)
			}
			d.Platforms = append(d.Platforms, p)
			subjects = append(subjects, c.Digest)
		}
		scans, err := m.latestScans(ctx, ids)
		if err != nil {
			return nil, err
		}
		for _, p := range d.Platforms {
			if p.ArtifactID != 0 {
				p.Scan = scans[p.ArtifactID]
			}
		}
	}
	refs, err := m.d.Store.ListDockerReferrers(ctx, a.ProjectID, a.Name, subjects)
	if err != nil {
		return nil, err
	}
	for _, r := range refs {
		at := &attestationView{ArtifactID: r.ID, Digest: r.Digest, ForDigest: parseDockerMeta(r).Subject, Size: r.Size}
		at.Type, at.Types = attestationTypes(r)
		d.Attestations = append(d.Attestations, at)
	}
	return d, nil
}

// attachDockerTotals sets TotalSize on docker items (an index: its manifest
// plus its stored platforms; an image: its own size) and PlatformCount on
// indexes. One query for the whole page.
func (m *Module) attachDockerTotals(ctx context.Context, items []*artifactView) error {
	var ids []int64
	for _, it := range items {
		if it.Format == store.FormatDocker {
			ids = append(ids, it.ID)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	sizes, counts, err := m.d.Store.DockerIndexTotals(ctx, ids)
	if err != nil {
		return err
	}
	for _, it := range items {
		if it.Format != store.FormatDocker {
			continue
		}
		total := it.Size + sizes[it.ID]
		it.TotalSize = &total
		if n, ok := counts[it.ID]; ok {
			it.PlatformCount = &n
		}
	}
	return nil
}
