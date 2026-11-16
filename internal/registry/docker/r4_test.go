package docker

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"anchorage/internal/storage"
	"anchorage/internal/store"
)

// ---------- R3-1: upload session cap ----------

func setVar[T any](t *testing.T, p *T, v T) {
	old := *p
	*p = v
	t.Cleanup(func() { *p = old })
}

func (e *env) uploadAge(uuid string, age time.Duration) {
	e.t.Helper()
	if _, err := e.d.Store.DB.Exec(`UPDATE docker_uploads SET updated_unix=? WHERE uuid=?`, time.Now().Add(-age).Unix(), uuid); err != nil {
		e.t.Fatal(err)
	}
}

// Abandoned sessions of one principal block only that principal, and only
// until they are idle longer than UploadSessionWindow.
func TestUploadSessionCapPerPrincipal(t *testing.T) {
	e := newEnv(t)
	setVar(t, &MaxPrincipalUploads, 3)
	setVar(t, &MaxProjectUploads, 5)
	var devSessions []string
	for i := 0; i < 3; i++ {
		r := e.do("POST", "/v2/proj/app/blobs/uploads/", "dev", nil, nil)
		expect(t, r, http.StatusAccepted)
		devSessions = append(devSessions, r.Header.Get("Docker-Upload-UUID"))
	}
	r := e.do("POST", "/v2/proj/other/blobs/uploads/", "dev", nil, nil)
	expect(t, r, http.StatusTooManyRequests)
	if r.errCode() != codeTooManyRequests {
		t.Fatalf("code = %s", r.errCode())
	}
	// Another principal is not affected by dev's abandoned sessions...
	expect(t, e.do("POST", "/v2/proj/app/blobs/uploads/", "admin", nil, nil), http.StatusAccepted)
	expect(t, e.do("POST", "/v2/proj/app/blobs/uploads/", "admin", nil, nil), http.StatusAccepted)
	// ...up to the project-wide cap.
	expect(t, e.do("POST", "/v2/proj/app/blobs/uploads/", "admin", nil, nil), http.StatusTooManyRequests)

	// Idle sessions stop counting after UploadSessionWindow (not an hour).
	for _, u := range devSessions {
		e.uploadAge(u, UploadSessionWindow+time.Second)
	}
	expect(t, e.do("POST", "/v2/proj/app/blobs/uploads/", "dev", nil, nil), http.StatusAccepted)
}

// GC removes upload sessions that never received a byte once they are idle
// for EmptyUploadMaxAge, with chunks of an aborted PATCH; sessions with data
// stay until GCUploadMaxAge.
func TestGCRemovesEmptyUploadSessions(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	open := func() (uuid, loc string) {
		r := e.do("POST", "/v2/proj/app/blobs/uploads/", "dev", nil, nil)
		expect(t, r, http.StatusAccepted)
		return r.Header.Get("Docker-Upload-UUID"), r.Header.Get("Location")
	}
	emptyOld, _ := open()
	emptyFresh, _ := open()
	withData, loc := open()
	expect(t, e.do("PATCH", loc, "dev", []byte("some bytes"), nil), http.StatusAccepted)
	e.uploadAge(emptyOld, EmptyUploadMaxAge+time.Minute)
	e.uploadAge(withData, EmptyUploadMaxAge+time.Minute)
	// A chunk object left behind by an interrupted PATCH of the empty session.
	if err := e.d.Blobs.Put(ctx, chunkKey(emptyOld, 0), bytes.NewReader([]byte("partial")), 7); err != nil {
		t.Fatal(err)
	}
	if _, _, err := GC(ctx, e.d); err != nil {
		t.Fatal(err)
	}
	if _, err := e.d.Store.GetDockerUpload(ctx, emptyOld); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("old empty session survived GC: %v", err)
	}
	for _, u := range []string{emptyFresh, withData} {
		if _, err := e.d.Store.GetDockerUpload(ctx, u); err != nil {
			t.Fatalf("session %s removed by GC: %v", u, err)
		}
	}
	if _, err := e.d.Blobs.Stat(ctx, chunkKey(emptyOld, 0)); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("chunk of removed session survived GC: %v", err)
	}
}

// A long PATCH keeps its (still empty) session active, so it keeps counting
// against the cap and is not collected as an empty session.
func TestLongPatchKeepsSessionActive(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	setVar(t, &UploadTouchInterval, 10*time.Millisecond)
	r := e.do("POST", "/v2/proj/app/blobs/uploads/", "dev", nil, nil)
	uuid := r.Header.Get("Docker-Upload-UUID")
	pr, pw := io.Pipe()
	req, _ := http.NewRequest("PATCH", e.srv.URL+r.Header.Get("Location"), pr)
	req.SetBasicAuth("dev", testPassword)
	done := make(chan int, 1)
	go func() {
		res, err := http.DefaultTransport.RoundTrip(req)
		if err != nil {
			done <- 0
			return
		}
		res.Body.Close()
		done <- res.StatusCode
	}()
	if _, err := pw.Write([]byte("first bytes")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	e.uploadAge(uuid, time.Hour)
	deadline := time.Now().Add(3 * time.Second)
	for {
		u, err := e.d.Store.GetDockerUpload(ctx, uuid)
		if err != nil {
			t.Fatal(err)
		}
		if time.Since(u.UpdatedAt) < 10*time.Second {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("PATCH in progress does not touch its session")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, _, err := GC(ctx, e.d); err != nil {
		t.Fatal(err)
	}
	pw.Close()
	if code := <-done; code != http.StatusAccepted {
		t.Fatalf("PATCH status %d", code)
	}
	if u, err := e.d.Store.GetDockerUpload(ctx, uuid); err != nil || u.Size != int64(len("first bytes")) {
		t.Fatalf("session after PATCH: %+v, %v", u, err)
	}
}

// ---------- R3-2: orphan links and index children ----------

func (e *env) usageOf(p *store.Project) int64 {
	e.t.Helper()
	u, err := e.d.Store.ProjectQuotaUsage(context.Background(), p.ID, time.Now().Add(-GCUploadMaxAge), "")
	if err != nil {
		e.t.Fatal(err)
	}
	return u
}

// A layer mounted into a repository without a manifest is not counted
// forever: GC drops the link after the grace period although the blob stays
// (another project's image uses it).
func TestGCDropsUnreferencedLinks(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	layer := bytes.Repeat([]byte("B"), 3000)
	e.pushImage("pub/src", "v1", "dev", "amd64", layer)
	ldg := sha256Digest(layer)
	expect(t, e.do("POST", "/v2/proj/orphan/blobs/uploads/?mount="+ldg+"&from=pub/src", "dev", nil, nil), http.StatusCreated)
	// A failed push: the blob was uploaded but the manifest never came.
	failed := e.pushBlob("proj/failed", "dev", bytes.Repeat([]byte("F"), 500))
	kept, _ := e.pushImage("proj/app", "v1", "dev", "amd64", []byte("kept layer"))
	before := e.usage()
	if before < 3500 {
		t.Fatalf("usage before GC = %d", before)
	}
	// Recent links are protected (push in progress).
	if _, _, err := GC(ctx, e.d); err != nil {
		t.Fatal(err)
	}
	if u := e.usage(); u != before {
		t.Fatalf("GC dropped recent links: usage %d -> %d", before, u)
	}
	if _, err := e.d.Store.DB.Exec(`UPDATE docker_blob_links SET created_at=?`, time.Now().Add(-72*time.Hour).UTC().Truncate(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := GC(ctx, e.d); err != nil {
		t.Fatal(err)
	}
	if u := e.usage(); u != before-3000-500 {
		t.Fatalf("usage after GC = %d, want %d", u, before-3500)
	}
	expect(t, e.do("HEAD", "/v2/proj/orphan/blobs/"+ldg, "dev", nil, nil), http.StatusNotFound)
	expect(t, e.do("HEAD", "/v2/proj/failed/blobs/"+failed, "dev", nil, nil), http.StatusNotFound)
	// Referenced blobs keep their links and the shared blob stays readable.
	expect(t, e.do("GET", "/v2/pub/src/blobs/"+ldg, "dev", nil, nil), http.StatusOK)
	r := e.do("GET", "/v2/proj/app/manifests/"+kept, "dev", nil, nil)
	expect(t, r, http.StatusOK)
	expect(t, e.do("GET", "/v2/proj/app/blobs/"+sha256Digest([]byte("kept layer")), "dev", nil, nil), http.StatusOK)

	// A manifest pushed later on top of an old, unreferenced link restores it.
	expect(t, e.do("POST", "/v2/proj/late/blobs/uploads/?mount="+ldg+"&from=pub/src", "dev", nil, nil), http.StatusCreated)
	if _, err := e.d.Store.DB.Exec(`UPDATE docker_blob_links SET created_at=? WHERE repository='late'`, time.Now().Add(-72*time.Hour).UTC().Truncate(time.Second)); err != nil {
		t.Fatal(err)
	}
	e.pushImage("proj/late", "v1", "dev", "amd64", layer)
	if _, _, err := GC(ctx, e.d); err != nil {
		t.Fatal(err)
	}
	expect(t, e.do("GET", "/v2/proj/late/blobs/"+ldg, "dev", nil, nil), http.StatusOK)
}

// Deleting an index deletes its untagged child manifests that no other
// manifest of the repository uses.
func TestDeleteIndexCascadesToChildren(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	untag := func(tag string) {
		expect(t, e.do("DELETE", "/v2/proj/multi/manifests/"+tag, "admin", nil, nil), http.StatusAccepted)
	}
	only, onlyMf := e.pushImage("proj/multi", "c1", "dev", "amd64", []byte("only layer"))
	tagged, taggedMf := e.pushImage("proj/multi", "c2", "dev", "arm64", []byte("tagged layer"))
	shared, sharedMf := e.pushImage("proj/multi", "c3", "dev", "s390x", []byte("shared layer"))
	untag("c1")
	untag("c3")
	desc := func(dg string, mf []byte, arch string) string {
		return fmt.Sprintf(`{"mediaType":%q,"digest":%q,"size":%d,"platform":{"architecture":%q,"os":"linux"}}`, MediaTypeDockerManifest, dg, len(mf), arch)
	}
	idx := []byte(fmt.Sprintf(`{"schemaVersion":2,"mediaType":%q,"manifests":[%s,%s,%s]}`, MediaTypeOCIIndex,
		desc(only, onlyMf, "amd64"), desc(tagged, taggedMf, "arm64"), desc(shared, sharedMf, "s390x")))
	expect(t, e.do("PUT", "/v2/proj/multi/manifests/latest", "dev", idx, map[string]string{"Content-Type": MediaTypeOCIIndex}), http.StatusCreated)
	other := []byte(fmt.Sprintf(`{"schemaVersion":2,"mediaType":%q,"manifests":[%s]}`, MediaTypeOCIIndex, desc(shared, sharedMf, "s390x")))
	expect(t, e.do("PUT", "/v2/proj/multi/manifests/other", "dev", other, map[string]string{"Content-Type": MediaTypeOCIIndex}), http.StatusCreated)

	expect(t, e.do("DELETE", "/v2/proj/multi/manifests/"+sha256Digest(idx), "admin", nil, nil), http.StatusAccepted)
	if _, err := e.d.Store.FindArtifact(ctx, e.proj.ID, "docker", "multi", only); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("untagged child survived index deletion: %v", err)
	}
	// Its layer link went with it (docker_unlink_deleted_manifest).
	expect(t, e.do("HEAD", "/v2/proj/multi/blobs/"+sha256Digest([]byte("only layer")), "dev", nil, nil), http.StatusNotFound)
	for _, dg := range []string{tagged, shared, sha256Digest(other)} {
		if _, err := e.d.Store.FindArtifact(ctx, e.proj.ID, "docker", "multi", dg); err != nil {
			t.Fatalf("manifest %s deleted with the index: %v", dg, err)
		}
	}
	// Deleting the other index (REST API path: store.DeleteArtifact) removes
	// the now unreferenced child too.
	a, _ := e.d.Store.FindArtifact(ctx, e.proj.ID, "docker", "multi", sha256Digest(other))
	if err := e.d.Store.DeleteArtifact(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.d.Store.FindArtifact(ctx, e.proj.ID, "docker", "multi", shared); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("child of the second index survived: %v", err)
	}
}

// ---------- R3-3: blob commit outside the project lock ----------

// blockingDriver blocks Put of one key until release is closed.
type blockingDriver struct {
	storage.Driver
	key     string
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (b *blockingDriver) Put(ctx context.Context, key string, r io.Reader, size int64) error {
	if key == b.key {
		b.once.Do(func() { close(b.entered) })
		<-b.release
	}
	return b.Driver.Put(ctx, key, r, size)
}

func TestCommitDoesNotHoldProjectLock(t *testing.T) {
	e := newEnv(t)
	e.setQuota(10000)
	big := bytes.Repeat([]byte("A"), 3000)
	dg := sha256Digest(big)
	bd := &blockingDriver{Driver: e.d.Blobs, key: BlobKey(dg), entered: make(chan struct{}), release: make(chan struct{})}
	e.d.Blobs = bd
	done := make(chan *resp, 1)
	go func() { done <- e.do("POST", "/v2/proj/app/blobs/uploads/?digest="+dg, "dev", big, nil) }()
	select {
	case <-bd.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("commit did not start")
	}
	// While the blob is being assembled the project lock is free...
	got := make(chan func())
	go func() { got <- e.d.Store.Quota().Lock(e.proj.ID) }()
	select {
	case u := <-got:
		u()
	case <-time.After(2 * time.Second):
		close(bd.release)
		t.Fatal("project lock is held during the blob commit")
	}
	// ...other uploads of the project proceed...
	small := e.pushBlob("proj/other", "dev", bytes.Repeat([]byte("s"), 2000))
	// ...and the bytes being committed still count towards the quota.
	y := bytes.Repeat([]byte("y"), 6000)
	expectQuota(t, e.do("POST", "/v2/proj/other/blobs/uploads/?digest="+sha256Digest(y), "dev", y, nil))
	close(bd.release)
	expect(t, <-done, http.StatusCreated)
	expect(t, e.do("GET", "/v2/proj/app/blobs/"+dg, "dev", nil, nil), http.StatusOK)
	expect(t, e.do("GET", "/v2/proj/other/blobs/"+small, "dev", nil, nil), http.StatusOK)
	if u := e.usage(); u != 5000 {
		t.Fatalf("usage = %d, want 5000", u)
	}
}

// ---------- R3-4: interrupted GC ----------

// cancellingDriver cancels the GC context after n deletions under
// docker/blobs/ (FS.Delete itself ignores ctx).
type cancellingDriver struct {
	storage.Driver
	n      int32
	cancel context.CancelFunc
}

func (c *cancellingDriver) Delete(ctx context.Context, key string) error {
	err := c.Driver.Delete(ctx, key)
	if atomic.AddInt32(&c.n, -1) == 0 {
		c.cancel()
	}
	return err
}

func TestInterruptedGCLeavesNoDanglingLinks(t *testing.T) {
	e := newEnv(t)
	setVar(t, &GCBlobGracePeriod, 0)
	const n = 30
	var digests []string
	for i := 0; i < n; i++ {
		digests = append(digests, e.pushBlob("proj/app", "dev", []byte(fmt.Sprintf("orphan blob %d", i))))
	}
	time.Sleep(1100 * time.Millisecond) // links must be older than the (zero) grace period
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	fs := e.d.Blobs
	e.d.Blobs = &cancellingDriver{Driver: fs, n: 5, cancel: cancel}
	deleted, _, err := GC(ctx, e.d)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("GC err = %v, want context.Canceled", err)
	}
	if deleted >= n {
		t.Fatalf("GC deleted %d blobs after cancellation", deleted)
	}
	e.d.Blobs = fs
	bg := context.Background()
	files := 0
	for _, dg := range digests {
		_, lerr := e.d.Store.DockerBlobLink(bg, e.proj.ID, "app", dg)
		_, serr := fs.Stat(bg, BlobKey(dg))
		if serr == nil {
			files++
		} else if lerr == nil {
			t.Fatalf("link to %s left without its blob", dg)
		}
	}
	if files == 0 || files == n {
		t.Fatalf("blobs left = %d, expected a partial run", files)
	}
	if _, _, err := GC(bg, e.d); err != nil {
		t.Fatal(err)
	}
	if u := e.usage(); u != 0 {
		t.Fatalf("usage after the second GC = %d", u)
	}
}

// Links whose blob is missing (left by an interrupted GC of an older
// version) are removed by GC once they are older than the grace period.
func TestGCDropsDanglingLinks(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	gone := e.pushBlob("proj/app", "dev", bytes.Repeat([]byte("g"), 700))
	fresh := e.pushBlob("proj/app", "dev", bytes.Repeat([]byte("h"), 300))
	for _, dg := range []string{gone, fresh} {
		if err := e.d.Blobs.Delete(ctx, BlobKey(dg)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.d.Store.DB.Exec(`UPDATE docker_blob_links SET created_at=? WHERE digest=?`,
		time.Now().Add(-72*time.Hour).UTC().Truncate(time.Second), gone); err != nil {
		t.Fatal(err)
	}
	if _, _, err := GC(ctx, e.d); err != nil {
		t.Fatal(err)
	}
	if _, err := e.d.Store.DockerBlobLink(ctx, e.proj.ID, "app", gone); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("dangling link survived GC: %v", err)
	}
	if _, err := e.d.Store.DockerBlobLink(ctx, e.proj.ID, "app", fresh); err != nil {
		t.Fatalf("recent link removed: %v", err)
	}
}

// ---------- R3-5: client disconnects are not errors ----------

type levelRecorder struct {
	mu     sync.Mutex
	levels []slog.Level
}

func (l *levelRecorder) Enabled(context.Context, slog.Level) bool { return true }
func (l *levelRecorder) Handle(_ context.Context, r slog.Record) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.levels = append(l.levels, r.Level)
	return nil
}
func (l *levelRecorder) WithAttrs([]slog.Attr) slog.Handler { return l }
func (l *levelRecorder) WithGroup(string) slog.Handler      { return l }

func TestClientDisconnectLoggedAtDebug(t *testing.T) {
	e := newEnv(t)
	rec := &levelRecorder{}
	e.d.Log = slog.New(rec)
	m := New(e.d)
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	cases := []struct {
		ctx  context.Context
		err  error
		want slog.Level
	}{
		{cancelled, context.Canceled, slog.LevelDebug},
		{cancelled, errors.New(`Put "http://minio/x/00000000": context canceled`), slog.LevelDebug},
		{context.Background(), fmt.Errorf("read chunk: %w", io.ErrUnexpectedEOF), slog.LevelDebug},
		{context.Background(), errors.New("disk full"), slog.LevelError},
	}
	for i, c := range cases {
		r := httptest.NewRequest("PATCH", "/v2/proj/app/blobs/uploads/x", nil).WithContext(c.ctx)
		w := httptest.NewRecorder()
		m.internal(w, r, c.err)
		if w.Code != http.StatusInternalServerError {
			t.Fatalf("case %d: status %d", i, w.Code)
		}
		if got := rec.levels[len(rec.levels)-1]; got != c.want {
			t.Fatalf("case %d (%v): level %v, want %v", i, c.err, got, c.want)
		}
	}
}

// Upload locks are per session: an upload whose commit is stuck in storage
// must not block another upload, whatever their UUIDs hash to. With the old
// 64 striped mutexes about 1 in 64 pairs collided.
func TestUploadLocksArePerSession(t *testing.T) {
	m := &Module{}
	unlockA := m.lockUpload("a")
	done := make(chan struct{})
	go func() {
		for i := 0; i < 500; i++ { // many distinct sessions, none may wait for "a"
			m.lockUpload(fmt.Sprintf("other-%d", i))()
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("an unrelated upload waited for another session's lock")
	}
	// The same session still serializes.
	got := make(chan struct{})
	go func() { m.lockUpload("a")(); close(got) }()
	select {
	case <-got:
		t.Fatal("second lock of the same session did not wait")
	case <-time.After(50 * time.Millisecond):
	}
	unlockA()
	<-got
	m.uploadMu.Lock()
	n := len(m.uploadLocks)
	m.uploadMu.Unlock()
	if n != 0 {
		t.Fatalf("%d unused upload locks kept", n)
	}
}
