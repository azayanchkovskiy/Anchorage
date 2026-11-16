package storagecfg

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"anchorage/internal/storage"
	"anchorage/internal/store"
)

// Tunables (tests shorten them).
var (
	// Concurrency is the number of objects copied in parallel.
	Concurrency = 4
	// FlushInterval is how often job progress is written to the database.
	FlushInterval = time.Second
	// CloseGrace delays closing a replaced driver (requests may still use it).
	CloseGrace = time.Minute
)

func afterGrace() <-chan time.Time { return time.After(CloseGrace) }

var errUserCancel = errors.New("cancelled by user")

// jobRun is the in-memory state of the running migration.
type jobRun struct {
	mig    store.StorageMigration // static fields; counters live below
	cancel context.CancelCauseFunc
	done   chan struct{}

	total, copied, skipped, failed, bytes atomic.Int64
	warnedForeign                         atomic.Bool

	errMu   sync.Mutex
	lastErr string
}

func (j *jobRun) setErr(s string) {
	j.errMu.Lock()
	j.lastErr = s
	j.errMu.Unlock()
}

func (j *jobRun) snapshot() *store.StorageMigration {
	m := j.mig
	m.Total, m.Copied, m.Skipped, m.Failed, m.Bytes = j.total.Load(), j.copied.Load(), j.skipped.Load(), j.failed.Load(), j.bytes.Load()
	j.errMu.Lock()
	m.Error = j.lastErr
	j.errMu.Unlock()
	return &m
}

// Activate switches to backend id. With migrate (the default) a background
// job copies every object from the current backend first, then flips; it
// returns the job. Without migrate the switch is immediate, but only if the
// target already holds every object of the current backend
// (*MissingDataError otherwise).
func (m *Manager) Activate(ctx context.Context, id int64, migrate bool, by string) (*store.StorageMigration, error) {
	if m.locked {
		return nil, ErrLocked
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.job != nil {
		return nil, ErrBusy
	}
	b, err := m.st.GetStorageBackend(ctx, id)
	if err != nil {
		return nil, err
	}
	if b.Active {
		return nil, ErrActive
	}
	src, err := m.st.ActiveStorageBackend(ctx)
	if err != nil {
		return nil, err
	}
	s, err := decode(m.box, b.Kind, b.Config)
	if err != nil {
		return nil, &ValidationError{Humanize(err)}
	}
	if err := m.validate(b.Kind, s); err != nil {
		return nil, err
	}
	cctx, cancel := withTimeout(ctx, TestTimeout)
	drv, err := openDriver(m.ctxFor(cctx, b.Kind, s), b.Kind, s)
	cancel()
	if err != nil {
		return nil, &ValidationError{"не удалось подключиться к хранилищу «" + b.Name + "»: " + Humanize(err)}
	}
	mig := store.StorageMigration{SourceID: src.ID, TargetID: id, State: store.MigrationRunning, CopyData: migrate, StartedBy: by}
	if !migrate {
		return m.switchWithoutCopy(ctx, &mig, drv)
	}
	if err := m.st.CreateStorageMigration(ctx, &mig); err != nil {
		closeDriver(drv)
		return nil, err
	}
	j := m.startJob(mig, drv)
	return j.snapshot(), nil
}

// switchWithoutCopy enters dual mode (so no write is lost while checking),
// verifies the target holds every object, then flips.
func (m *Manager) switchWithoutCopy(ctx context.Context, mig *store.StorageMigration, dst storage.Driver) (*store.StorageMigration, error) {
	src, _ := m.sw.Current()
	if err := m.sw.BeginMigration(ctx, dst); err != nil {
		m.sw.Abort()
		closeDriver(dst)
		return nil, err
	}
	fail := func(err error) (*store.StorageMigration, error) {
		m.sw.Abort()
		m.closeLater(dst)
		return nil, err
	}
	n, err := verifyTarget(ctx, src, dst)
	if err != nil {
		return fail(err)
	}
	mig.Total, mig.Skipped = int64(n), int64(n)
	if err := m.st.CreateStorageMigration(ctx, mig); err != nil {
		return fail(err)
	}
	if err := m.st.CompleteStorageMigration(ctx, mig); err != nil {
		// Never leave a "running" row behind: it would be resumed (as a
		// copying job) on the next start.
		mig.State, mig.Error = store.MigrationFailed, "не удалось сохранить переключение: "+err.Error()
		if uerr := m.st.UpdateStorageMigration(context.WithoutCancel(ctx), mig); uerr != nil {
			m.log.Error("storage: mark migration failed", "id", mig.ID, "err", uerr)
		}
		return fail(err)
	}
	if err := m.sw.Commit(); err != nil {
		return nil, err
	}
	m.closeLater(src)
	return mig, nil
}

// verifyTarget checks that dst holds every object of src with the same
// size (dual mode must be on, so writes reach both meanwhile). It returns
// the number of objects compared or *MissingDataError.
func verifyTarget(ctx context.Context, src, dst storage.Driver) (int, error) {
	srcKeys, err := src.List(ctx, "")
	if err != nil {
		return 0, &ValidationError{"не удалось получить список объектов текущего хранилища: " + Humanize(err)}
	}
	dstKeys, err := dst.List(ctx, "")
	if err != nil {
		return 0, &ValidationError{"не удалось получить список объектов целевого хранилища: " + Humanize(err)}
	}
	have := make(map[string]struct{}, len(dstKeys))
	for _, k := range dstKeys {
		have[k] = struct{}{}
	}
	miss := &MissingDataError{}
	var mu sync.Mutex
	note := func(k, why string) {
		mu.Lock()
		miss.Missing++
		if len(miss.Examples) < 3 {
			miss.Examples = append(miss.Examples, k+why)
		}
		mu.Unlock()
	}
	var both []string
	n := 0
	for _, k := range srcKeys {
		// Probe objects and chunks of unfinished uploads are transient;
		// foreign keys are not ours.
		if strings.HasPrefix(k, probePrefix) || strings.HasPrefix(k, "docker/uploads/") || foreignKey(k) {
			continue
		}
		n++
		if _, ok := have[k]; !ok {
			note(k, "")
			continue
		}
		both = append(both, k)
	}
	// Same key, same size: compare sizes in parallel.
	ch := make(chan string)
	var wg sync.WaitGroup
	var statErr atomic.Value
	for i := 0; i < max(1, Concurrency); i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for k := range ch {
				si, err := src.Stat(ctx, k)
				if errors.Is(err, storage.ErrNotFound) {
					continue // deleted meanwhile (from both)
				}
				di, derr := dst.Stat(ctx, k)
				switch {
				case err != nil:
					statErr.CompareAndSwap(nil, err)
				case errors.Is(derr, storage.ErrNotFound):
					note(k, "")
				case derr != nil:
					statErr.CompareAndSwap(nil, derr)
				case di.Size != si.Size:
					note(k, " (другой размер)")
				}
			}
		}()
	}
feed:
	for _, k := range both {
		select {
		case ch <- k:
		case <-ctx.Done():
			break feed
		}
	}
	close(ch)
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if e, _ := statErr.Load().(error); e != nil {
		return 0, &ValidationError{"не удалось сверить объекты: " + Humanize(e)}
	}
	if miss.Missing > 0 {
		return 0, miss
	}
	return n, nil
}

// startJob runs the migration in the background; m.mu must be held.
func (m *Manager) startJob(mig store.StorageMigration, dst storage.Driver) *jobRun {
	ctx, cancel := context.WithCancelCause(m.ctx)
	j := &jobRun{mig: mig, cancel: cancel, done: make(chan struct{})}
	m.job = j
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		m.run(ctx, j, dst)
	}()
	return j
}

// resume restarts a job left running by a previous process.
func (m *Manager) resume(ctx context.Context) error {
	mig, err := m.st.RunningStorageMigration(ctx)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	failJob := func(msg string) error {
		mig.State, mig.Error = store.MigrationFailed, msg
		return m.st.UpdateStorageMigration(ctx, mig)
	}
	active, err := m.st.ActiveStorageBackend(ctx)
	if err != nil {
		return err
	}
	if active.ID != mig.SourceID {
		return failJob("после перезапуска активным оказалось другое хранилище — перенос прерван")
	}
	b, err := m.st.GetStorageBackend(ctx, mig.TargetID)
	if err != nil {
		return failJob("целевое хранилище удалено — перенос прерван")
	}
	s, err := decode(m.box, b.Kind, b.Config)
	if err != nil {
		return failJob(Humanize(err))
	}
	if err := m.validate(b.Kind, s); err != nil {
		return failJob(err.Error())
	}
	cctx, cancel := withTimeout(ctx, TestTimeout)
	dst, err := openDriver(m.ctxFor(cctx, b.Kind, s), b.Kind, s)
	cancel()
	if err != nil {
		return failJob("не удалось подключиться к целевому хранилищу после перезапуска: " + Humanize(err))
	}
	m.log.Info("storage: resuming migration", "id", mig.ID, "target", b.Name)
	m.mu.Lock()
	m.startJob(*mig, dst)
	m.mu.Unlock()
	return nil
}

func (m *Manager) run(ctx context.Context, j *jobRun, dst storage.Driver) {
	defer close(j.done)
	defer func() {
		m.mu.Lock()
		m.job = nil
		m.mu.Unlock()
	}()
	bg := context.WithoutCancel(ctx)
	save := func(state, msg string) {
		snap := j.snapshot()
		snap.State = state
		if msg != "" {
			snap.Error = msg
		}
		if err := m.st.UpdateStorageMigration(bg, snap); err != nil {
			m.log.Error("storage: save migration state", "err", err)
		}
	}
	src, _ := m.sw.Current()
	if err := m.sw.BeginMigration(ctx, dst); err != nil {
		m.sw.Abort()
		m.closeLater(dst)
		m.stopped(ctx, save)
		return
	}

	flushDone := make(chan struct{})
	flushStop := make(chan struct{})
	go func() {
		defer close(flushDone)
		t := time.NewTicker(FlushInterval)
		defer t.Stop()
		for {
			select {
			case <-flushStop:
				return
			case <-t.C:
				save(store.MigrationRunning, "")
			}
		}
	}()

	listErr := func() error {
		keys, err := src.List(ctx, "")
		if err != nil {
			return err
		}
		keys = m.migratable(j, keys)
		j.total.Store(int64(len(keys)))
		m.copyAll(ctx, j, src, dst, keys)
		if ctx.Err() != nil || j.failed.Load() > 0 {
			return nil
		}
		// Catch-up: anything that reached only the source meanwhile.
		again, err := src.List(ctx, "")
		if err != nil {
			return err
		}
		seen := make(map[string]struct{}, len(keys))
		for _, k := range keys {
			seen[k] = struct{}{}
		}
		var extra []string
		for _, k := range m.migratable(j, again) {
			if _, ok := seen[k]; !ok {
				extra = append(extra, k)
			}
		}
		j.total.Add(int64(len(extra)))
		m.copyAll(ctx, j, src, dst, extra)
		return nil
	}()
	close(flushStop)
	<-flushDone

	switch {
	case ctx.Err() != nil:
		m.sw.Abort()
		m.closeLater(dst)
		m.stopped(ctx, save)
	case listErr != nil:
		m.sw.Abort()
		m.closeLater(dst)
		save(store.MigrationFailed, "не удалось получить список объектов текущего хранилища: "+Humanize(listErr))
	case j.failed.Load() > 0:
		m.sw.Abort()
		m.closeLater(dst)
		save(store.MigrationFailed, fmt.Sprintf("не удалось скопировать %d объект(ов); последняя ошибка: %s. Текущее хранилище не изменилось — повторите «Сделать активным», уже скопированное будет пропущено",
			j.failed.Load(), j.snapshot().Error))
	default:
		snap := j.snapshot()
		if err := m.st.CompleteStorageMigration(bg, snap); err != nil {
			m.sw.Abort()
			m.closeLater(dst)
			save(store.MigrationFailed, "не удалось сохранить переключение: "+err.Error())
			return
		}
		if err := m.sw.Commit(); err != nil {
			m.log.Error("storage: commit migration", "err", err)
		}
		m.log.Info("storage: migration finished, backend switched", "id", snap.ID, "copied", snap.Copied, "skipped", snap.Skipped, "bytes", snap.Bytes)
		m.closeLater(src)
	}
}

// stopped records a job interrupted by the admin (cancelled) or by
// shutdown (stays running, resumed on the next start).
func (m *Manager) stopped(ctx context.Context, save func(string, string)) {
	if errors.Is(context.Cause(ctx), errUserCancel) {
		save(store.MigrationCancelled, "перенос отменён; текущее хранилище не изменилось, скопированные объекты остались в целевом")
		return
	}
	save(store.MigrationRunning, "")
}

// foreignKey reports a key Anchorage never writes and drivers refuse
// (".." segments, backslashes) — e.g. another application's objects in a
// shared bucket.
func foreignKey(k string) bool {
	return strings.Contains(k, "..") || strings.Contains(k, `\`)
}

// migratable drops probe objects and foreign keys (logged once per job,
// they would fail every copy and so the whole migration).
func (m *Manager) migratable(j *jobRun, keys []string) []string {
	out := keys[:0:0]
	var foreign []string
	for _, k := range keys {
		switch {
		case strings.HasPrefix(k, probePrefix):
		case foreignKey(k):
			foreign = append(foreign, k)
		default:
			out = append(out, k)
		}
	}
	if len(foreign) > 0 && j.warnedForeign.CompareAndSwap(false, true) {
		ex := foreign[:min(3, len(foreign))]
		m.log.Warn("storage: migration skips objects with keys Anchorage does not use (\"..\" or \\); they stay in the source only",
			"count", len(foreign), "examples", strings.Join(ex, ", "))
		j.setErr(fmt.Sprintf("пропущено %d чужих объектов с недопустимыми ключами (например: %s) — они остаются только в текущем хранилище",
			len(foreign), strings.Join(ex, ", ")))
	}
	return out
}

func (m *Manager) copyAll(ctx context.Context, j *jobRun, src, dst storage.Driver, keys []string) {
	if len(keys) == 0 {
		return
	}
	ch := make(chan string)
	var wg sync.WaitGroup
	for i := 0; i < max(1, Concurrency); i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for k := range ch {
				m.copyOne(ctx, j, src, dst, k)
			}
		}()
	}
feed:
	for _, k := range keys {
		select {
		case ch <- k:
		case <-ctx.Done():
			break feed
		}
	}
	close(ch)
	wg.Wait()
}

func (m *Manager) copyOne(ctx context.Context, j *jobRun, src, dst storage.Driver, key string) {
	var (
		copied bool
		n      int64
		err    error
	)
	for attempt := 0; attempt < 2; attempt++ {
		if copied, n, err = copyKey(ctx, m.sw, src, dst, key); err == nil || ctx.Err() != nil {
			break
		}
	}
	switch {
	case ctx.Err() != nil:
	case err != nil:
		j.failed.Add(1)
		j.setErr(key + ": " + Humanize(err))
		m.log.Warn("storage: migration copy failed", "key", key, "err", err)
	case copied:
		j.copied.Add(1)
		j.bytes.Add(n)
	default:
		j.skipped.Add(1)
	}
}

// contentAddressed: keys whose name is the SHA-256 of their content, so an
// object of the same size under the same key is (barring corruption) the
// same object. Everything else (tags, manifests by tag, package indexes)
// is mutable and always copied.
const contentAddressed = "docker/blobs/sha256/"

// copyKey copies key from src to dst under the switchable's key lock. A
// content-addressed key already in dst with the same size, or a key gone
// from src, is skipped; other keys are always overwritten (a stale copy of
// a mutable object of the same size must not survive).
func copyKey(ctx context.Context, sw *storage.Switchable, src, dst storage.Driver, key string) (bool, int64, error) {
	defer sw.LockKey(key)()
	si, err := src.Stat(ctx, key)
	if errors.Is(err, storage.ErrNotFound) {
		return false, 0, nil
	}
	if err != nil {
		return false, 0, err
	}
	if strings.HasPrefix(key, contentAddressed) {
		if di, err := dst.Stat(ctx, key); err == nil && di.Size == si.Size {
			return false, 0, nil
		}
	}
	rc, err := src.Get(ctx, key)
	if errors.Is(err, storage.ErrNotFound) {
		return false, 0, nil
	}
	if err != nil {
		return false, 0, err
	}
	defer rc.Close()
	if err := dst.Put(ctx, key, rc, si.Size); err != nil {
		return false, 0, err
	}
	return true, si.Size, nil
}

// Migration returns the running job (running=true) or the latest finished
// one (nil if there never was one).
func (m *Manager) Migration(ctx context.Context) (*store.StorageMigration, bool, error) {
	m.mu.Lock()
	j := m.job
	m.mu.Unlock()
	if j != nil {
		return j.snapshot(), true, nil
	}
	mig, err := m.st.LatestStorageMigration(ctx)
	if errors.Is(err, store.ErrNotFound) {
		return nil, false, nil
	}
	return mig, false, err
}

// CancelMigration stops the running job; the current backend stays active.
func (m *Manager) CancelMigration(ctx context.Context) error {
	m.mu.Lock()
	j := m.job
	m.mu.Unlock()
	if j == nil {
		return ErrNoMigration
	}
	j.cancel(errUserCancel)
	select {
	case <-j.done:
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(30 * time.Second):
	}
	return nil
}
