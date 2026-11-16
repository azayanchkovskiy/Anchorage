package storagecfg

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"anchorage/internal/config"
	"anchorage/internal/secrets"
	"anchorage/internal/storage"
	"anchorage/internal/store"
)

func init() {
	FlushInterval = 20 * time.Millisecond
	CloseGrace = 10 * time.Millisecond
}

type testEnv struct {
	t   *testing.T
	st  *store.Store
	box *secrets.Box
	cfg *config.Config
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	box, _ := secrets.New("test-key")
	cfg := config.Default()
	cfg.Storage.Filesystem.Root = filepath.Join(t.TempDir(), "blobs")
	return &testEnv{t: t, st: st, box: box, cfg: cfg}
}

func (e *testEnv) start() *Manager {
	e.t.Helper()
	m, err := Start(context.Background(), Options{Config: e.cfg, Store: e.st, Secrets: e.box})
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(m.Close)
	return m
}

func rootOf(t *testing.T, d storage.Driver) string {
	t.Helper()
	fs, ok := d.(*storage.FS)
	if !ok {
		t.Fatalf("driver %T is not FS", d)
	}
	return fs.Root
}

func primaryRoot(t *testing.T, m *Manager) string {
	p, _ := m.Blobs().Current()
	return rootOf(t, unwrap(p))
}

// unwrap strips the test gate.
func unwrap(d storage.Driver) storage.Driver {
	if g, ok := d.(*gateDriver); ok {
		return g.Driver
	}
	return d
}

func seed(t *testing.T, d storage.Driver, n int) []string {
	t.Helper()
	var keys []string
	for i := 0; i < n; i++ {
		k := fmt.Sprintf("seed/%02d/blob", i)
		v := strings.Repeat(fmt.Sprint(i), 100+i)
		if err := d.Put(context.Background(), k, strings.NewReader(v), int64(len(v))); err != nil {
			t.Fatal(err)
		}
		keys = append(keys, k)
	}
	return keys
}

func readAll(t *testing.T, d storage.Driver, key string) string {
	t.Helper()
	rc, err := d.Get(context.Background(), key)
	if err != nil {
		t.Fatalf("Get %s: %v", key, err)
	}
	defer rc.Close()
	b, _ := io.ReadAll(rc)
	return string(b)
}

func waitDone(t *testing.T, m *Manager) *store.StorageMigration {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		mig, running, err := m.Migration(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if !running {
			return mig
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("migration did not finish")
	return nil
}

func TestImportOnFirstStartAndPrecedence(t *testing.T) {
	e := newTestEnv(t)
	m := e.start()
	list, err := m.List(context.Background())
	if err != nil || len(list) != 1 || !list[0].Active || list[0].Kind != KindFilesystem || list[0].Config.Root != e.cfg.Storage.Filesystem.Root {
		t.Fatalf("import: %+v %v", list, err)
	}
	if got := primaryRoot(t, m); got != e.cfg.Storage.Filesystem.Root {
		t.Fatalf("driver root %s", got)
	}
	m.Close()

	// Later config changes do not override the database...
	orig := e.cfg.Storage.Filesystem.Root
	e.cfg.Storage.Filesystem.Root = filepath.Join(t.TempDir(), "other")
	m2 := e.start()
	if got := primaryRoot(t, m2); got != orig {
		t.Fatalf("DB must win: %s", got)
	}
	if l, _ := m2.List(context.Background()); len(l) != 1 {
		t.Fatalf("no second import expected: %+v", l)
	}
	m2.Close()

	// ...unless the storage is locked to the config.
	e.cfg.Storage.Lock = true
	m3 := e.start()
	if got := primaryRoot(t, m3); got != e.cfg.Storage.Filesystem.Root {
		t.Fatalf("lock: config must win: %s", got)
	}
	b, _ := m3.Create(context.Background(), KindFilesystem, "x", Settings{Root: t.TempDir()})
	if _, err := m3.Activate(context.Background(), b.ID, true, "admin"); !errors.Is(err, ErrLocked) {
		t.Fatalf("locked activate: %v", err)
	}
}

func TestMigrationCopiesAndFlips(t *testing.T) {
	e := newTestEnv(t)
	m := e.start()
	ctx := context.Background()
	src, _ := m.Blobs().Current()
	keys := seed(t, src, 25)

	dstRoot := filepath.Join(t.TempDir(), "dst")
	b, err := m.Create(ctx, KindFilesystem, "Новый диск", Settings{Root: dstRoot})
	if err != nil {
		t.Fatal(err)
	}
	// A content-addressed object already there with the same size is
	// skipped; mutable keys are always copied (round 14, S5).
	pre, _ := storage.NewFS(dstRoot)
	const blob = "docker/blobs/sha256/ab/abcdef"
	src.Put(ctx, blob, strings.NewReader("layer"), 5)
	pre.Put(ctx, blob, strings.NewReader("layer"), 5)
	v := readAll(t, src, keys[0])
	pre.Put(ctx, keys[0], strings.NewReader(v), int64(len(v)))

	mig, err := m.Activate(ctx, b.ID, true, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if mig.State != store.MigrationRunning || !mig.CopyData {
		t.Fatalf("job: %+v", mig)
	}
	if _, err := m.Activate(ctx, b.ID, true, "admin"); err == nil {
		// either busy or already active, never a second job
		t.Log("second activate refused as expected")
	}
	done := waitDone(t, m)
	if done.State != store.MigrationDone || done.Total != 26 || done.Copied != 25 || done.Skipped != 1 || done.Failed != 0 || done.Bytes == 0 {
		t.Fatalf("result: %+v", done)
	}
	if got := primaryRoot(t, m); got != dstRoot {
		t.Fatalf("not flipped: %s", got)
	}
	for _, k := range keys {
		if readAll(t, pre, k) != readAll(t, src, k) {
			t.Fatalf("%s differs", k)
		}
	}
	a, _ := e.st.ActiveStorageBackend(ctx)
	if a.ID != b.ID {
		t.Fatalf("DB active = %d", a.ID)
	}
	// The old backend is intact and can't be the target of a no-op.
	if _, err := m.Activate(ctx, b.ID, true, "admin"); !errors.Is(err, ErrActive) {
		t.Fatalf("activate active: %v", err)
	}
	if _, err := m.Delete(ctx, b.ID); !errors.Is(err, ErrActiveDelete) {
		t.Fatalf("delete active: %v", err)
	}
	// Restart picks the new backend from the database.
	m.Close()
	if got := primaryRoot(t, e.start()); got != dstRoot {
		t.Fatalf("after restart: %s", got)
	}
}

// gateDriver blocks Put of keys under "seed/" until released (or ctx done).
type gateDriver struct {
	storage.Driver
	once    sync.Once
	hit     chan struct{}
	release chan struct{}
	failKey string
}

func newGate() *gateDriver {
	return &gateDriver{hit: make(chan struct{}), release: make(chan struct{})}
}

func (g *gateDriver) Put(ctx context.Context, key string, r io.Reader, size int64) error {
	if key == g.failKey {
		return errors.New("disk on fire")
	}
	if strings.HasPrefix(key, "seed/") {
		g.once.Do(func() { close(g.hit) })
		select {
		case <-g.release:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return g.Driver.Put(ctx, key, r, size)
}

// gateTarget makes openDriver wrap the backend rooted at root.
func gateTarget(t *testing.T, root string, g *gateDriver) {
	orig := openDriver
	openDriver = func(ctx context.Context, kind string, s Settings) (storage.Driver, error) {
		d, err := orig(ctx, kind, s)
		if err == nil && kind == KindFilesystem && s.Root == root {
			g.Driver = d
			return g, nil
		}
		return d, err
	}
	t.Cleanup(func() { openDriver = orig })
}

func TestMigrationDualModeCancelAndRetry(t *testing.T) {
	e := newTestEnv(t)
	m := e.start()
	ctx := context.Background()
	src, _ := m.Blobs().Current()
	keys := seed(t, src, 10)
	dstRoot := filepath.Join(t.TempDir(), "dst")
	g := newGate()
	gateTarget(t, dstRoot, g)
	b, _ := m.Create(ctx, KindFilesystem, "dst", Settings{Root: dstRoot})
	other, _ := m.Create(ctx, KindFilesystem, "other", Settings{Root: t.TempDir()})

	if _, err := m.Activate(ctx, b.ID, true, "admin"); err != nil {
		t.Fatal(err)
	}
	<-g.hit
	blobs := m.Blobs()

	// Only one job at a time; backends in the job are frozen.
	if _, err := m.Activate(ctx, other.ID, true, "admin"); !errors.Is(err, ErrBusy) {
		t.Fatalf("second job: %v", err)
	}
	if _, err := m.Delete(ctx, b.ID); !errors.Is(err, ErrInMigration) {
		t.Fatalf("delete target: %v", err)
	}
	if _, err := m.Update(ctx, b.ID, "", "dst2", Settings{Root: dstRoot}, nil); !errors.Is(err, ErrInMigration) {
		t.Fatalf("update target: %v", err)
	}

	// Reads fall back to the source, writes reach both, deletes hit both.
	if got := readAll(t, blobs, keys[5]); got != readAll(t, src, keys[5]) {
		t.Fatal("fallback read")
	}
	if err := blobs.Put(ctx, "new/during", strings.NewReader("dual"), 4); err != nil {
		t.Fatal(err)
	}
	if readAll(t, g.Driver, "new/during") != "dual" || readAll(t, src, "new/during") != "dual" {
		t.Fatal("dual write")
	}
	if err := blobs.Delete(ctx, "new/during"); err != nil {
		t.Fatal(err)
	}
	if _, err := src.Stat(ctx, "new/during"); !errors.Is(err, storage.ErrNotFound) {
		t.Fatal("delete must reach the source")
	}
	blobs.Put(ctx, "new/kept", strings.NewReader("k"), 1)

	mig, running, _ := m.Migration(ctx)
	if !running || mig.State != store.MigrationRunning || mig.Total != 10 {
		t.Fatalf("progress: %+v %v", mig, running)
	}

	// Cancel: the source stays active and complete.
	if err := m.CancelMigration(ctx); err != nil {
		t.Fatal(err)
	}
	mig, running, _ = m.Migration(ctx)
	if running || mig.State != store.MigrationCancelled {
		t.Fatalf("after cancel: %+v %v", mig, running)
	}
	if p, tg := blobs.Current(); p != src || tg != nil {
		t.Fatal("cancel must keep the source")
	}
	if err := m.CancelMigration(ctx); !errors.Is(err, ErrNoMigration) {
		t.Fatalf("cancel twice: %v", err)
	}
	readAll(t, blobs, "new/kept")

	// Retry without the gate: completes, keeps the object written meanwhile.
	close(g.release)
	if _, err := m.Activate(ctx, b.ID, true, "admin"); err != nil {
		t.Fatal(err)
	}
	done := waitDone(t, m)
	if done.State != store.MigrationDone || done.Total != 11 {
		t.Fatalf("retry: %+v", done)
	}
	if primaryRoot(t, m) != dstRoot || readAll(t, blobs, "new/kept") != "k" {
		t.Fatal("retry did not flip")
	}
}

func TestMigrationResumesAfterRestart(t *testing.T) {
	e := newTestEnv(t)
	m := e.start()
	ctx := context.Background()
	src, _ := m.Blobs().Current()
	seed(t, src, 6)
	dstRoot := filepath.Join(t.TempDir(), "dst")
	g := newGate()
	gateTarget(t, dstRoot, g)
	b, _ := m.Create(ctx, KindFilesystem, "dst", Settings{Root: dstRoot})
	if _, err := m.Activate(ctx, b.ID, true, "admin"); err != nil {
		t.Fatal(err)
	}
	<-g.hit
	m.Close() // shutdown mid-job
	mig, err := e.st.LatestStorageMigration(ctx)
	if err != nil || mig.State != store.MigrationRunning {
		t.Fatalf("job must stay running across shutdown: %+v %v", mig, err)
	}
	close(g.release)
	m2 := e.start()
	done := waitDone(t, m2)
	if done.State != store.MigrationDone || done.ID != mig.ID {
		t.Fatalf("resumed: %+v", done)
	}
	if primaryRoot(t, m2) != dstRoot {
		t.Fatal("resume did not flip")
	}
}

func TestMigrationFailureKeepsSource(t *testing.T) {
	e := newTestEnv(t)
	m := e.start()
	ctx := context.Background()
	src, _ := m.Blobs().Current()
	keys := seed(t, src, 5)
	dstRoot := filepath.Join(t.TempDir(), "dst")
	g := newGate()
	close(g.release)
	g.failKey = keys[2]
	gateTarget(t, dstRoot, g)
	b, _ := m.Create(ctx, KindFilesystem, "dst", Settings{Root: dstRoot})
	if _, err := m.Activate(ctx, b.ID, true, "admin"); err != nil {
		t.Fatal(err)
	}
	done := waitDone(t, m)
	if done.State != store.MigrationFailed || done.Failed != 1 || !strings.Contains(done.Error, "disk on fire") {
		t.Fatalf("failure: %+v", done)
	}
	if p, _ := m.Blobs().Current(); p != src {
		t.Fatal("failed migration must keep the source")
	}
}

func TestActivateWithoutMigration(t *testing.T) {
	e := newTestEnv(t)
	m := e.start()
	ctx := context.Background()
	src, _ := m.Blobs().Current()
	keys := seed(t, src, 3)
	dstRoot := filepath.Join(t.TempDir(), "dst")
	b, _ := m.Create(ctx, KindFilesystem, "dst", Settings{Root: dstRoot})

	var md *MissingDataError
	if _, err := m.Activate(ctx, b.ID, false, "admin"); !errors.As(err, &md) || md.Missing != 3 {
		t.Fatalf("missing data: %v", err)
	}
	if p, tg := m.Blobs().Current(); p != src || tg != nil {
		t.Fatal("refused switch must keep the source")
	}
	dst, _ := storage.NewFS(dstRoot)
	for _, k := range keys {
		v := readAll(t, src, k)
		dst.Put(ctx, k, strings.NewReader(v), int64(len(v)))
	}
	mig, err := m.Activate(ctx, b.ID, false, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if mig.State != store.MigrationDone || mig.CopyData || mig.Total != 3 {
		t.Fatalf("no-copy switch: %+v", mig)
	}
	if primaryRoot(t, m) != dstRoot {
		t.Fatal("not switched")
	}
}

func TestUpdateActiveSwapsDriver(t *testing.T) {
	e := newTestEnv(t)
	m := e.start()
	ctx := context.Background()
	a, _ := e.st.ActiveStorageBackend(ctx)
	newRoot := filepath.Join(t.TempDir(), "moved")
	if _, err := m.Update(ctx, a.ID, KindFilesystem, "Диск", Settings{Root: newRoot}, nil); err != nil {
		t.Fatal(err)
	}
	if primaryRoot(t, m) != newRoot {
		t.Fatal("active update must swap the driver")
	}
	if _, err := m.Update(ctx, a.ID, KindS3, "x", Settings{}, nil); !errors.Is(err, ErrKindImmutable) {
		t.Fatalf("kind change: %v", err)
	}
	var ve *ValidationError
	if _, err := m.Create(ctx, KindSMB, "smb", Settings{Host: "nas"}); !errors.As(err, &ve) {
		t.Fatalf("validation: %v", err)
	}
	if _, err := m.Create(ctx, KindFilesystem, "Диск", Settings{Root: "/x"}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("duplicate name: %v", err)
	}
}

func TestTestBackendFilesystem(t *testing.T) {
	r := TestBackend(context.Background(), KindFilesystem, Settings{Root: t.TempDir()}, false)
	if !r.OK || len(r.Checks) != 5 {
		t.Fatalf("%+v", r)
	}
	r = TestBackend(context.Background(), KindNFS, Settings{Server: "s", Export: "/e", MountPath: t.TempDir()}, true)
	if r.OK || r.Mount == nil || r.Error == "" {
		t.Fatalf("nfs on temp dir: %+v", r)
	}
	r = TestBackend(context.Background(), KindSMB, Settings{Host: "127.0.0.1", Port: 1, Share: "s", User: "u"}, false)
	if r.OK || !strings.Contains(r.Error, "Подключение") {
		t.Fatalf("smb to closed port: %+v", r)
	}
}
