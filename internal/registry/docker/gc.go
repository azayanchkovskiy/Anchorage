package docker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"anchorage/internal/app"
	"anchorage/internal/stats"
	"anchorage/internal/storage"
	"anchorage/internal/store"
)

var (
	// GCBlobGracePeriod protects recently written blobs (uploaded but whose
	// manifest has not been pushed yet) from garbage collection.
	GCBlobGracePeriod = time.Hour
	// GCUploadMaxAge is the age after which unfinished uploads are removed.
	GCUploadMaxAge = store.UploadStaleAfter
)

// GC deletes blobs under docker/blobs/ that are not referenced by any stored
// manifest (and are older than GCBlobGracePeriod), plus upload sessions and
// chunk objects older than GCUploadMaxAge (empty sessions: older than
// EmptyUploadMaxAge). It also drops repository links older than
// GCBlobGracePeriod that no manifest of the repository references (mounts
// and failed pushes would otherwise count towards the quota forever) and
// links whose blob is gone from storage. It returns the number of storage
// objects deleted and the bytes freed.
//
// GC stops at the next item once ctx is cancelled. Database rows are always
// removed before the storage object they describe, so an interrupted run
// leaves at most unreferenced objects (removed by the next run), never links
// to missing blobs.
func GC(ctx context.Context, d *app.Deps) (deleted int, freed int64, err error) {
	seen := map[int64]bool{}
	refs := map[string]bool{}
	if err := collectRefs(ctx, d, seen, refs); err != nil {
		return 0, 0, err
	}
	now := time.Now()
	graceCutoff := now.Add(-GCBlobGracePeriod)

	// Links no manifest of their repository references.
	links, err := d.Store.DeleteUnreferencedDockerBlobLinks(ctx, graceCutoff)
	if err != nil {
		return 0, 0, err
	}

	keys, err := d.Blobs.List(ctx, "docker/blobs/")
	if err != nil {
		return 0, 0, err
	}
	type cand struct {
		key, digest string
		size        int64
	}
	stored := make(map[string]bool, len(keys))
	var cands []cand
	for _, key := range keys {
		dg, ok := digestFromKey(key)
		if !ok {
			continue
		}
		stored[dg] = true
		if refs[dg] {
			continue
		}
		info, err := d.Blobs.Stat(ctx, key)
		if err != nil {
			continue
		}
		if info.ModTime.After(graceCutoff) {
			continue
		}
		cands = append(cands, cand{key, dg, info.Size})
	}
	// Re-check manifests pushed while we were listing blobs, and keep blobs
	// linked recently: an old object re-uploaded (or mounted) for a push in
	// progress keeps its old modification time.
	if len(cands) > 0 {
		if err := collectRefs(ctx, d, seen, refs); err != nil {
			return 0, 0, err
		}
		recent, err := d.Store.DockerRecentlyLinkedDigests(ctx, graceCutoff)
		if err != nil {
			return 0, 0, err
		}
		for _, dg := range recent {
			refs[dg] = true
		}
	}
	for _, c := range cands {
		if err := ctx.Err(); err != nil {
			return deleted, freed, err
		}
		if refs[c.digest] {
			continue
		}
		// Links first: if the process stops in between, an unreferenced
		// object remains and the next run removes it.
		if err := d.Store.DeleteDockerBlobLinks(ctx, c.digest); err != nil {
			return deleted, freed, err
		}
		if err := d.Blobs.Delete(ctx, c.key); err != nil {
			return deleted, freed, err
		}
		deleted++
		freed += c.size
	}

	// Links to blobs missing from storage (left by an interrupted GC of an
	// older version, or objects removed by hand). Blobs are written before
	// they are linked, so an old link without an object is dangling.
	linked, err := d.Store.DockerLinkedDigests(ctx, graceCutoff)
	if err != nil {
		return deleted, freed, err
	}
	for _, dg := range linked {
		if stored[dg] {
			continue
		}
		if err := ctx.Err(); err != nil {
			return deleted, freed, err
		}
		if _, err := d.Blobs.Stat(ctx, BlobKey(dg)); !errors.Is(err, storage.ErrNotFound) {
			continue // present after all, or unknown
		}
		if err := d.Store.DeleteDockerBlobLinks(ctx, dg); err != nil {
			return deleted, freed, err
		}
		links++
	}

	// Stale upload sessions, and sessions that never received a byte. The
	// delete is conditional so that a session a PATCH just started on stays.
	cutoff := now.Add(-GCUploadMaxAge)
	stale, err := d.Store.ListStaleDockerUploads(ctx, cutoff)
	if err != nil {
		return deleted, freed, err
	}
	empty, err := d.Store.ListEmptyDockerUploads(ctx, now.Add(-EmptyUploadMaxAge))
	if err != nil {
		return deleted, freed, err
	}
	gone := map[string]bool{}
	for _, u := range stale {
		gone[u.UUID] = true
	}
	for _, u := range empty {
		gone[u.UUID] = true
	}
	sessions := 0
	for _, u := range append(stale, empty...) {
		if err := ctx.Err(); err != nil {
			return deleted, freed, err
		}
		before := cutoff
		if u.Size == 0 {
			before = now.Add(-EmptyUploadMaxAge)
		}
		ok, err := d.Store.DeleteIdleDockerUpload(ctx, u.UUID, before)
		if err != nil {
			return deleted, freed, err
		}
		if ok {
			sessions++
			d.Stats.Add(u.ProjectID, stats.UploadsAbandoned, 1)
		} else {
			delete(gone, u.UUID)
		}
	}
	// Chunk objects whose upload session is gone or stale.
	ukeys, err := d.Blobs.List(ctx, "docker/uploads/")
	if err != nil {
		return deleted, freed, err
	}
	live := map[string]bool{}
	for _, key := range ukeys {
		if err := ctx.Err(); err != nil {
			return deleted, freed, err
		}
		rest := strings.TrimPrefix(key, "docker/uploads/")
		uuid, _, _ := strings.Cut(rest, "/")
		alive, checked := live[uuid]
		if !checked {
			_, gerr := d.Store.GetDockerUpload(ctx, uuid)
			alive = gerr == nil
			if gerr != nil && !errors.Is(gerr, store.ErrNotFound) {
				return deleted, freed, gerr
			}
			live[uuid] = alive
		}
		if alive {
			continue
		}
		info, err := d.Blobs.Stat(ctx, key)
		if err != nil {
			continue
		}
		// An orphan chunk may belong to an upload whose row is being created
		// right now; only remove chunks that are old enough.
		if info.ModTime.After(cutoff) && !gone[uuid] {
			continue
		}
		if err := d.Blobs.Delete(ctx, key); err != nil {
			return deleted, freed, err
		}
		deleted++
		freed += info.Size
	}
	if d.Log != nil {
		d.Log.Info("docker gc", "deleted", deleted, "freed_bytes", freed, "unlinked", links, "upload_sessions", sessions)
	}
	return deleted, freed, nil
}

// RunGC calls GC every interval until ctx is cancelled. It blocks; start it
// in a goroutine. interval <= 0 disables periodic collection. Errors are
// logged and do not stop the loop.
func RunGC(ctx context.Context, d *app.Deps, interval time.Duration) {
	if interval <= 0 {
		return
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if _, _, err := GC(ctx, d); err != nil && ctx.Err() == nil && d.Log != nil {
				d.Log.Error("docker gc", "err", err)
			}
		}
	}
}

// collectRefs adds digests referenced by docker artifacts not yet in seen.
func collectRefs(ctx context.Context, d *app.Deps, seen map[int64]bool, refs map[string]bool) error {
	arts, err := d.Store.ListArtifacts(ctx, store.ArtifactFilter{Format: store.FormatDocker})
	if err != nil {
		return err
	}
	for _, a := range arts {
		if seen[a.ID] {
			continue
		}
		seen[a.ID] = true
		refs[a.Digest] = true
		// Metadata is a fallback in case the manifest blob is unreadable.
		var meta Metadata
		if json.Unmarshal(a.Metadata, &meta) == nil {
			if meta.Config != "" {
				refs[meta.Config] = true
			}
			for _, l := range meta.Layers {
				refs[l.Digest] = true
			}
			for _, c := range meta.Manifests {
				refs[c.Digest] = true
			}
		}
		rd, err := d.Blobs.Get(ctx, BlobKey(a.Digest))
		if errors.Is(err, storage.ErrNotFound) {
			continue
		}
		if err != nil {
			return fmt.Errorf("gc: read manifest %s: %w", a.Digest, err)
		}
		body, err := io.ReadAll(io.LimitReader(rd, maxManifestSize+1))
		rd.Close()
		if err != nil {
			return fmt.Errorf("gc: read manifest %s: %w", a.Digest, err)
		}
		var mf manifest
		if err := json.Unmarshal(body, &mf); err != nil {
			return fmt.Errorf("gc: parse manifest %s: %w", a.Digest, err)
		}
		for _, r := range mf.references() {
			refs[r] = true
		}
	}
	return nil
}

// digestFromKey converts "docker/blobs/<algo>/<xx>/<hex>" to "<algo>:<hex>".
func digestFromKey(key string) (string, bool) {
	parts := strings.Split(strings.TrimPrefix(key, "docker/blobs/"), "/")
	if len(parts) != 3 || len(parts[2]) < 2 || parts[1] != parts[2][:2] {
		return "", false
	}
	return parts[0] + ":" + parts[2], true
}
