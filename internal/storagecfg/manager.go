package storagecfg

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"

	"anchorage/internal/config"
	"anchorage/internal/secrets"
	"anchorage/internal/storage"
	"anchorage/internal/store"
)

// Errors returned by Manager; the HTTP layer maps them to statuses.
var (
	ErrLocked        = errors.New("хранилище зафиксировано в конфигурации (ANCHORAGE_STORAGE_LOCK=1): переключение из интерфейса отключено")
	ErrBusy          = errors.New("уже идёт перенос данных между хранилищами — дождитесь окончания или отмените его")
	ErrActive        = errors.New("это хранилище уже активно")
	ErrActiveDelete  = errors.New("нельзя удалить активное хранилище — сначала сделайте активным другое")
	ErrInMigration   = errors.New("хранилище участвует в идущем переносе данных — дождитесь окончания или отмените его")
	ErrNoMigration   = errors.New("перенос данных сейчас не выполняется")
	ErrKindImmutable = errors.New("тип хранилища изменить нельзя — создайте новое")
)

// ValidationError is a user error in the submitted configuration.
type ValidationError struct{ Msg string }

func (e *ValidationError) Error() string { return e.Msg }

// MissingDataError: activation without migration while the target lacks
// objects of the current backend.
// Missing counts objects absent from the target or of a different size.
type MissingDataError struct {
	Missing  int
	Examples []string
	// Advice replaces the default "включите перенос данных".
	Advice string
}

func (e *MissingDataError) Error() string {
	advice := e.Advice
	if advice == "" {
		advice = "включите перенос данных"
	}
	return fmt.Sprintf("в целевом хранилище нет %d объектов текущего или они отличаются по размеру (например: %s) — %s",
		e.Missing, strings.Join(e.Examples, ", "), advice)
}

// Options configure Start.
type Options struct {
	Config  *config.Config
	Store   *store.Store
	Secrets *secrets.Box
	Log     *slog.Logger
	// Blobs, if set, is used as the current backend instead of building one
	// (tests, embedding). The database still records a backend for it.
	Blobs storage.Driver
}

// Manager owns the active blob driver and the configured backends.
type Manager struct {
	st     *store.Store
	box    *secrets.Box
	log    *slog.Logger
	sw     *storage.Switchable
	locked bool

	scfg        config.StorageConfig
	guard       pathGuard
	cfgKind     string   // the config-file/env backend
	cfgSettings Settings // (exempt from the runtime policy)

	ctx    context.Context // background jobs; cancelled by Close
	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu  sync.Mutex // guards job and serializes backend changes
	job *jobRun
}

// Start selects the blob backend at startup:
//
//   - with storage.lock (ANCHORAGE_STORAGE_LOCK=1) the config-file/env
//     storage section is used and runtime switching is disabled;
//   - otherwise, on the first start (no backend in the database) the
//     config section is imported as the active backend, and from then on
//     the active database backend is used — later config/env changes are
//     ignored (a warning is logged when they differ).
//
// A migration left running by a previous process is resumed.
func Start(ctx context.Context, o Options) (*Manager, error) {
	if o.Log == nil {
		o.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	m := &Manager{st: o.Store, box: o.Secrets, log: o.Log, locked: o.Config.Storage.Lock,
		scfg: o.Config.Storage, guard: newPathGuard(o.Config)}
	m.ctx, m.cancel = context.WithCancel(context.WithoutCancel(ctx))

	cfgKind, cfgSettings := FromConfig(o.Config.Storage)
	if fs, ok := o.Blobs.(*storage.FS); ok {
		cfgKind, cfgSettings = KindFilesystem, Settings{Root: fs.Root}.Normalize(KindFilesystem)
	}
	m.cfgKind, m.cfgSettings = cfgKind, cfgSettings
	if o.Blobs == nil {
		// The config-file backend must not expose the database either.
		if err := m.checkPaths(cfgKind, absSettings(cfgKind, cfgSettings), false); err != nil {
			m.log.Error("storage: refusing the configured storage", "err", err)
			return nil, fmt.Errorf("storage section of config/env: %w", err)
		}
	}
	active, err := m.importIfEmpty(ctx, cfgKind, cfgSettings)
	if err != nil {
		return nil, err
	}

	var drv storage.Driver
	switch {
	case o.Blobs != nil:
		drv = o.Blobs
	case m.locked:
		if drv, err = openDriver(ctx, cfgKind, cfgSettings); err != nil {
			return nil, err
		}
		if active != nil && (active.Kind != cfgKind || !sameLocation(cfgKind, m.mustDecode(active), cfgSettings)) {
			m.log.Warn("storage: ANCHORAGE_STORAGE_LOCK is set, using the config/env storage instead of the backend chosen in the UI",
				"ui_backend", active.Name)
		}
	default:
		s, err := decode(m.box, active.Kind, active.Config)
		if err != nil {
			return nil, err
		}
		if active.Kind != cfgKind || !sameLocation(cfgKind, s, cfgSettings) {
			m.log.Warn("storage: the storage section of config/env differs from the active backend chosen in Administration → Storage; "+
				"the database wins (set ANCHORAGE_STORAGE_LOCK=1 to force the config)", "backend", active.Name, "location", s.Location(active.Kind))
		}
		if err := m.checkPaths(active.Kind, absSettings(active.Kind, s), false); err != nil {
			m.log.Error("storage: refusing the active backend", "backend", active.Name, "err", err)
			return nil, fmt.Errorf("storage backend %q: %w", active.Name, err)
		}
		if drv, err = openDriver(m.ctxFor(ctx, active.Kind, s), active.Kind, s); err != nil {
			return nil, fmt.Errorf("storage backend %q: %w", active.Name, err)
		}
	}
	m.sw = storage.NewSwitchable(drv)

	if !m.locked {
		if err := m.resume(ctx); err != nil {
			m.log.Error("storage: cannot resume migration", "err", err)
		}
	}
	return m, nil
}

// fromConfig reports whether kind/s is the config-file/env backend, which
// the operator configured and which is exempt from the runtime policy.
func (m *Manager) fromConfig(kind string, s Settings) bool {
	return kind == m.cfgKind && sameLocation(kind, s, m.cfgSettings)
}

// policyFor returns the driver restrictions for a backend.
func (m *Manager) policyFor(kind string, s Settings) driverPolicy {
	if m.fromConfig(kind, s) {
		return driverPolicy{}
	}
	return driverPolicy{blockMetadata: !m.scfg.AllowPrivateEndpoints, noAmbient: !m.scfg.AllowAmbientCredentials}
}

// ctxFor carries the driver policy of kind/s to OpenDriver.
func (m *Manager) ctxFor(ctx context.Context, kind string, s Settings) context.Context {
	return withPolicy(ctx, m.policyFor(kind, s))
}

// absSettings makes a relative filesystem root (config default
// "data/blobs") absolute for the path checks.
func absSettings(kind string, s Settings) Settings {
	if kind == KindFilesystem && s.Root != "" && !filepath.IsAbs(s.Root) {
		if a, err := filepath.Abs(s.Root); err == nil {
			s.Root = a
		}
	}
	return s
}

// checkPaths applies the path guard to the local directory of kind/s.
func (m *Manager) checkPaths(kind string, s Settings, useAllow bool) error {
	switch kind {
	case KindFilesystem:
		return m.guard.check(s.Root, "каталог", useAllow && !m.fromConfig(kind, s))
	case KindNFS:
		return m.guard.check(s.MountPath, "точка монтирования", false)
	}
	return nil
}

// validate checks a normalized configuration of a runtime backend: field
// rules, local paths and the network/credential policy.
func (m *Manager) validate(kind string, s Settings) error {
	pol := m.policyFor(kind, s)
	cfgBackend := m.fromConfig(kind, s)
	if cfgBackend {
		// The imported config backend may use a relative root ("data/blobs").
		s = absSettings(kind, s)
	}
	if err := s.Validate(kind); err != nil {
		return &ValidationError{err.Error()}
	}
	if err := m.checkPaths(kind, s, !cfgBackend); err != nil {
		return &ValidationError{err.Error()}
	}
	switch kind {
	case KindS3:
		if pol.noAmbient && s.AccessKey == "" && s.SecretKey == "" {
			return &ValidationError{"укажите ключ доступа и секретный ключ: ключи из окружения (AWS_*, IAM-роль) для хранилищ, добавленных в интерфейсе, отключены (storage.allow_ambient_credentials)"}
		}
		if pol.blockMetadata && literalBlocked(s.Endpoint) {
			return &ValidationError{errBlockedAddr.Error()}
		}
	case KindSMB:
		if pol.blockMetadata && literalBlocked(s.Host) {
			return &ValidationError{errBlockedAddr.Error()}
		}
	}
	return nil
}

// Test runs a connection check of kind/s under the runtime policy.
func (m *Manager) Test(ctx context.Context, kind string, s Settings, mountOnly bool) TestReport {
	ps, cfgBackend := s, m.fromConfig(kind, s)
	if cfgBackend {
		ps = absSettings(kind, s)
	}
	if err := m.checkPaths(kind, ps, !cfgBackend); err != nil {
		msg := err.Error()
		return TestReport{Error: msg, Checks: []Check{{Name: "Настройки", Detail: msg}}}
	}
	return TestBackend(m.ctxFor(ctx, kind, s), kind, s, mountOnly)
}

// SecretKeyWeak reports a configured ANCHORAGE_SECRET_KEY shorter than
// secrets.MinKeyLen.
func (m *Manager) SecretKeyWeak() bool { return m.box.Weak() }

func (m *Manager) mustDecode(b *store.StorageBackend) Settings {
	s, _ := decode(m.box, b.Kind, b.Config)
	return s
}

// importIfEmpty stores the config storage as the active backend when the
// table is empty; it returns the active backend.
func (m *Manager) importIfEmpty(ctx context.Context, kind string, s Settings) (*store.StorageBackend, error) {
	list, err := m.st.ListStorageBackends(ctx)
	if err != nil {
		return nil, err
	}
	if len(list) == 0 {
		raw, err := encode(m.box, kind, s)
		if err != nil {
			return nil, err
		}
		b := &store.StorageBackend{Kind: kind, Name: "Основное (из конфигурации)", Config: raw, Active: true}
		if err := m.st.CreateStorageBackend(ctx, b); err != nil {
			return nil, fmt.Errorf("import storage backend: %w", err)
		}
		m.log.Info("storage: imported the configured storage as the active backend", "kind", kind, "location", s.Location(kind))
		return b, nil
	}
	a, err := m.st.ActiveStorageBackend(ctx)
	if errors.Is(err, store.ErrNotFound) {
		// Should not happen; repair by activating the first backend.
		if err := m.st.ActivateStorageBackend(ctx, list[0].ID); err != nil {
			return nil, err
		}
		return m.st.GetStorageBackend(ctx, list[0].ID)
	}
	return a, err
}

// Blobs returns the driver modules use.
func (m *Manager) Blobs() *storage.Switchable { return m.sw }

// Locked reports whether runtime switching is disabled.
func (m *Manager) Locked() bool { return m.locked }

// Close stops background jobs (a running migration stays "running" in the
// database and is resumed on the next start).
func (m *Manager) Close() {
	m.cancel()
	m.wg.Wait()
}

// ---------- backends ----------

// Backend is the API view of a backend (no secrets).
type Backend struct {
	ID        int64                      `json:"id"`
	Kind      string                     `json:"kind"`
	Name      string                     `json:"name"`
	Active    bool                       `json:"active"`
	Location  string                     `json:"location"`
	Config    Settings                   `json:"config"`
	Secrets   map[string]map[string]bool `json:"secrets"`
	Error     string                     `json:"error,omitempty"`
	CreatedAt string                     `json:"created_at"`
	UpdatedAt string                     `json:"updated_at"`
}

func (m *Manager) view(b *store.StorageBackend) Backend {
	v := Backend{ID: b.ID, Kind: b.Kind, Name: b.Name, Active: b.Active,
		CreatedAt: b.CreatedAt.UTC().Format("2006-01-02T15:04:05Z"), UpdatedAt: b.UpdatedAt.UTC().Format("2006-01-02T15:04:05Z")}
	s, err := decode(m.box, b.Kind, b.Config)
	if err != nil {
		v.Error = Humanize(err)
	}
	v.Location = s.Location(b.Kind)
	v.Config, v.Secrets = Redacted(b.Kind, s)
	return v
}

// List returns all backends.
func (m *Manager) List(ctx context.Context) ([]Backend, error) {
	list, err := m.st.ListStorageBackends(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]Backend, 0, len(list))
	for _, b := range list {
		out = append(out, m.view(b))
	}
	return out, nil
}

// Get returns one backend.
func (m *Manager) Get(ctx context.Context, id int64) (Backend, error) {
	b, err := m.st.GetStorageBackend(ctx, id)
	if err != nil {
		return Backend{}, err
	}
	return m.view(b), nil
}

func validName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", &ValidationError{"укажите название хранилища"}
	}
	if len([]rune(name)) > 100 {
		return "", &ValidationError{"название длиннее 100 символов"}
	}
	return name, nil
}

// Create adds an inactive backend.
func (m *Manager) Create(ctx context.Context, kind, name string, s Settings) (Backend, error) {
	name, err := validName(name)
	if err != nil {
		return Backend{}, err
	}
	if !KindValid(kind) {
		return Backend{}, &ValidationError{fmt.Sprintf("неизвестный тип хранилища %q (s3, smb, nfs, filesystem)", kind)}
	}
	s = s.Normalize(kind)
	if err := m.validate(kind, s); err != nil {
		return Backend{}, err
	}
	raw, err := encode(m.box, kind, s)
	if err != nil {
		return Backend{}, err
	}
	b := &store.StorageBackend{Kind: kind, Name: name, Config: raw}
	if err := m.st.CreateStorageBackend(ctx, b); err != nil {
		return Backend{}, err
	}
	return m.view(b), nil
}

// Update changes name and configuration. Empty secrets keep the stored
// ones (unless listed in clearSecrets), but only while the server and
// account stay the same (mergeSecrets). Updating the active backend
// reconnects with the new settings and swaps the driver; when the location
// changes, the new location must already hold every object (checked in
// dual mode like an activation without migration), otherwise the update is
// refused.
func (m *Manager) Update(ctx context.Context, id int64, kind, name string, s Settings, clearSecrets []string) (Backend, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	b, err := m.st.GetStorageBackend(ctx, id)
	if err != nil {
		return Backend{}, err
	}
	if kind != "" && kind != b.Kind {
		return Backend{}, ErrKindImmutable
	}
	if m.job != nil && (m.job.mig.SourceID == id || m.job.mig.TargetID == id) {
		return Backend{}, ErrInMigration
	}
	if name, err = validName(name); err != nil {
		return Backend{}, err
	}
	old, _ := decode(m.box, b.Kind, b.Config)
	if s, err = mergeSecrets(b.Kind, s.Normalize(b.Kind), old, clearSecrets); err != nil {
		return Backend{}, err
	}
	if err := m.validate(b.Kind, s); err != nil {
		return Backend{}, err
	}
	var drv storage.Driver
	moved := false // the active backend now points at another location
	if b.Active && !m.locked {
		cctx, cancel := withTimeout(ctx, TestTimeout)
		drv, err = openDriver(m.ctxFor(cctx, b.Kind, s), b.Kind, s)
		cancel()
		if err != nil {
			return Backend{}, &ValidationError{"не удалось подключиться с новыми настройками, активное хранилище не изменено: " + Humanize(err)}
		}
		if !sameLocation(b.Kind, old, s) {
			moved = true
			src, _ := m.sw.Current()
			if err := m.sw.BeginMigration(ctx, drv); err != nil {
				m.sw.Abort()
				closeDriver(drv)
				return Backend{}, err
			}
			if _, err := verifyTarget(ctx, src, drv); err != nil {
				m.sw.Abort()
				m.closeLater(drv)
				var md *MissingDataError
				if errors.As(err, &md) {
					md.Advice = "новые настройки указывают на другое место; для переезда добавьте новое хранилище и используйте «Сделать активным» с миграцией"
				}
				return Backend{}, err
			}
		}
	}
	raw, err := encode(m.box, b.Kind, s)
	if err == nil {
		b.Name, b.Config = name, raw
		err = m.st.UpdateStorageBackend(ctx, b)
	}
	if err != nil {
		if moved {
			m.sw.Abort()
			m.closeLater(drv)
		} else if drv != nil {
			closeDriver(drv)
		}
		return Backend{}, err
	}
	if drv != nil {
		prev, _ := m.sw.Current()
		if moved {
			err = m.sw.Commit()
		} else {
			err = m.sw.Replace(drv)
		}
		if err != nil {
			closeDriver(drv)
			return Backend{}, err
		}
		m.closeLater(prev)
	}
	return m.view(b), nil
}

// Delete removes an inactive backend (its data is left untouched).
func (m *Manager) Delete(ctx context.Context, id int64) (Backend, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	b, err := m.st.GetStorageBackend(ctx, id)
	if err != nil {
		return Backend{}, err
	}
	if b.Active {
		return Backend{}, ErrActiveDelete
	}
	if m.job != nil && (m.job.mig.SourceID == id || m.job.mig.TargetID == id) {
		return Backend{}, ErrInMigration
	}
	if err := m.st.DeleteStorageBackend(ctx, id); err != nil {
		return Backend{}, err
	}
	return m.view(b), nil
}

// Settings returns the decrypted configuration of a backend (for checks).
func (m *Manager) Settings(ctx context.Context, id int64) (string, Settings, error) {
	b, err := m.st.GetStorageBackend(ctx, id)
	if err != nil {
		return "", Settings{}, err
	}
	s, err := decode(m.box, b.Kind, b.Config)
	return b.Kind, s, err
}

// MergedSettings is the configuration of an unsaved edit of backend id:
// empty secrets are taken from the stored backend.
func (m *Manager) MergedSettings(ctx context.Context, id int64, kind string, s Settings) (Settings, error) {
	s = s.Normalize(kind)
	if id == 0 {
		return s, nil
	}
	b, err := m.st.GetStorageBackend(ctx, id)
	if err != nil {
		return s, err
	}
	if b.Kind != kind {
		return s, ErrKindImmutable
	}
	old, err := decode(m.box, b.Kind, b.Config)
	if err != nil {
		return s, err
	}
	return mergeSecrets(kind, s, old, nil)
}

// Usage is the size of the active storage estimated from metadata.
type Usage struct {
	Objects int64  `json:"objects"`
	Bytes   int64  `json:"bytes"`
	Source  string `json:"source"`
}

func (m *Manager) Usage(ctx context.Context) (Usage, error) {
	n, b, err := m.st.StorageUsage(ctx)
	return Usage{Objects: n, Bytes: b, Source: "metadata"}, err
}

// closeLater closes a replaced driver once requests that may still hold it
// are done (SMB sessions); drivers without resources are ignored.
func (m *Manager) closeLater(d storage.Driver) {
	if _, ok := d.(interface{ Close() error }); !ok {
		return
	}
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		select {
		case <-m.ctx.Done():
		case <-afterGrace():
		}
		closeDriver(d)
	}()
}
