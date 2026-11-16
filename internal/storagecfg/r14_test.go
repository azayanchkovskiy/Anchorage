package storagecfg

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/minio/minio-go/v7"

	"anchorage/internal/storage"
	"anchorage/internal/store"
)

// Round 14 (master review round 13) regression tests for the storage
// administration.

// S1: a stored secret is reused only for the same server and account.
func TestMergeSecretsRequiresReentryForNewIdentity(t *testing.T) {
	s3old := Settings{Endpoint: "s3.example.com", Bucket: "b", AccessKey: "AK", SecretKey: "SK", UseSSL: true}.Normalize(KindS3)
	for name, upd := range map[string]Settings{
		"endpoint":   {Endpoint: "evil.example.com", Bucket: "b", AccessKey: "AK", UseSSL: true},
		"bucket":     {Endpoint: "s3.example.com", Bucket: "other", AccessKey: "AK", UseSSL: true},
		"region":     {Endpoint: "s3.example.com", Bucket: "b", AccessKey: "AK", UseSSL: true, Region: "eu-west-1"},
		"access key": {Endpoint: "s3.example.com", Bucket: "b", AccessKey: "AK2", UseSSL: true},
		"https off":  {Endpoint: "s3.example.com", Bucket: "b", AccessKey: "AK"},
	} {
		_, err := mergeSecrets(KindS3, upd.Normalize(KindS3), s3old, nil)
		var ve *ValidationError
		if !errors.As(err, &ve) || !strings.Contains(ve.Msg, "введите секретный ключ заново") {
			t.Errorf("s3 %s change must require the secret again: %v", name, err)
		}
	}
	// Same identity (prefix/path style change): kept. New secret given: used.
	got, err := mergeSecrets(KindS3, Settings{Endpoint: "s3.example.com", Bucket: "b", AccessKey: "AK", UseSSL: true, Prefix: "p", PathStyle: true}.Normalize(KindS3), s3old, nil)
	if err != nil || got.SecretKey != "SK" {
		t.Fatalf("same identity: %+v %v", got, err)
	}
	got, err = mergeSecrets(KindS3, Settings{Endpoint: "new.example.com", Bucket: "b", SecretKey: "NEW"}.Normalize(KindS3), s3old, nil)
	if err != nil || got.SecretKey != "NEW" {
		t.Fatalf("explicit secret: %+v %v", got, err)
	}

	smbOld := Settings{Host: "nas", Share: "s", User: "u", Password: "P"}.Normalize(KindSMB)
	for name, upd := range map[string]Settings{
		"host":   {Host: "evil", Share: "s", User: "u"},
		"port":   {Host: "nas", Port: 4445, Share: "s", User: "u"},
		"share":  {Host: "nas", Share: "t", User: "u"},
		"user":   {Host: "nas", Share: "s", User: "admin"},
		"domain": {Host: "nas", Share: "s", User: "u", Domain: "CORP"},
	} {
		if _, err := mergeSecrets(KindSMB, upd.Normalize(KindSMB), smbOld, nil); err == nil || !strings.Contains(err.Error(), "пароль заново") {
			t.Errorf("smb %s change must require the password again: %v", name, err)
		}
	}
	// Clearing is always allowed (guest access).
	if got, err := mergeSecrets(KindSMB, Settings{Host: "nas2", Share: "s", User: "guest"}.Normalize(KindSMB), smbOld, []string{"password"}); err != nil || got.Password != "" {
		t.Fatalf("clear: %+v %v", got, err)
	}
}

// S1 through the manager: Update and the unsaved-settings check refuse to
// carry the stored secret to another host.
func TestUpdateAndTestRefuseSecretForNewHost(t *testing.T) {
	e := newTestEnv(t)
	m := e.start()
	ctx := context.Background()
	b, err := m.Create(ctx, KindSMB, "NAS", Settings{Host: "nas.local", Share: "registry", User: "svc", Password: "Top-Secret-1"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.MergedSettings(ctx, b.ID, KindSMB, Settings{Host: "attacker.example", Share: "registry", User: "svc"}); err == nil {
		t.Fatal("test of a new host must not reuse the stored password")
	}
	if _, err := m.Update(ctx, b.ID, "", "NAS", Settings{Host: "attacker.example", Share: "registry", User: "svc"}, nil); err == nil {
		t.Fatal("update to a new host must not reuse the stored password")
	}
	if _, err := m.Update(ctx, b.ID, "", "NAS", Settings{Host: "attacker.example", Share: "registry", User: "svc", Password: "typed-again"}, nil); err != nil {
		t.Fatalf("with the password typed again: %v", err)
	}
}

// S2: filesystem roots / NFS mount points may not expose the database,
// secret.key or the Trivy cache; relative roots and "/" are refused; the
// allow-list applies; symlinks are resolved.
func TestFilesystemRootGuard(t *testing.T) {
	dataDir := t.TempDir()
	trivy := filepath.Join(t.TempDir(), "trivy-cache")
	os.MkdirAll(trivy, 0o755)
	t.Setenv("TRIVY_CACHE_DIR", trivy)
	e := newTestEnv(t)
	e.cfg.Database.Path = filepath.Join(dataDir, "anchorage.db")
	m := e.start()
	ctx := context.Background()

	link := filepath.Join(t.TempDir(), "innocent")
	if err := os.Symlink(dataDir, link); err != nil {
		t.Fatal(err)
	}
	bad := map[string]string{
		"relative":          "data/blobs",
		"root":              "/",
		"db dir":            dataDir,
		"parent of db dir":  filepath.Dir(dataDir),
		"trivy cache":       trivy,
		"inside trivy":      filepath.Join(trivy, "blobs"),
		"symlink to db dir": link,
		"via symlink, new":  filepath.Join(link, "..", filepath.Base(link)),
	}
	for name, root := range bad {
		var ve *ValidationError
		if _, err := m.Create(ctx, KindFilesystem, "fs "+name, Settings{Root: root}); !errors.As(err, &ve) {
			t.Errorf("%s (%s) must be refused: %v", name, root, err)
		}
	}
	// A directory next to the database is fine (the default /data/blobs layout).
	if _, err := m.Create(ctx, KindFilesystem, "blobs", Settings{Root: filepath.Join(dataDir, "blobs")}); err != nil {
		t.Fatalf("subdirectory of the data dir: %v", err)
	}
	// NFS mount points follow the same rules.
	if _, err := m.Create(ctx, KindNFS, "nfs", Settings{Server: "nas", Export: "/e", MountPath: dataDir}); err == nil {
		t.Fatal("NFS mount point at the database directory must be refused")
	}
	// The check endpoint refuses before touching the directory.
	if rep := m.Test(ctx, KindFilesystem, Settings{Root: dataDir}, false); rep.OK || !strings.Contains(rep.Error, "служебным") {
		t.Fatalf("test of the db dir: %+v", rep)
	}
	if left, _ := filepath.Glob(filepath.Join(dataDir, ".anchorage-probe*")); len(left) != 0 {
		t.Fatalf("probe written into the db dir: %v", left)
	}

	// Allow-list.
	allowed := t.TempDir()
	e2 := newTestEnv(t)
	e2.cfg.Storage.AllowedFSRoots = []string{allowed}
	m2 := e2.start()
	if _, err := m2.Create(ctx, KindFilesystem, "in", Settings{Root: filepath.Join(allowed, "x")}); err != nil {
		t.Fatalf("inside the allow-list: %v", err)
	}
	if _, err := m2.Create(ctx, KindFilesystem, "out", Settings{Root: t.TempDir()}); err == nil || !strings.Contains(err.Error(), "allowed_fs_roots") {
		t.Fatalf("outside the allow-list: %v", err)
	}
}

// S2: the config-file backend is checked at startup too.
func TestStartRefusesConfigRootAtDatabase(t *testing.T) {
	dataDir := t.TempDir()
	e := newTestEnv(t)
	e.cfg.Database.Path = filepath.Join(dataDir, "anchorage.db")
	e.cfg.Storage.Filesystem.Root = dataDir
	if _, err := Start(context.Background(), Options{Config: e.cfg, Store: e.st, Secrets: e.box}); err == nil {
		t.Fatal("start with the blob root at the database directory must fail")
	}
}

// S3: S3 error bodies are never shown; link-local / metadata endpoints are
// refused unless allowed; private networks stay allowed.
func TestS3ErrorsSanitizedAndMetadataBlocked(t *testing.T) {
	body := "INTERNAL-ADMIN-PAGE secret=hunter2"
	err := minio.ErrorResponse{StatusCode: 500, Code: "500 Internal Server Error", Message: body}
	if got := Humanize(errors.Join(errors.New("s3: check bucket"), err)); strings.Contains(got, "hunter2") || !strings.Contains(got, "HTTP 500") {
		t.Fatalf("Humanize leaks the body: %q", got)
	}
	if got := Humanize(minio.ErrorResponse{StatusCode: 403, Code: "AccessDenied", Message: body}); !strings.Contains(got, "AccessDenied") || strings.Contains(got, "hunter2") {
		t.Fatalf("Humanize S3 code: %q", got)
	}

	// A non-S3 HTTP service behind the endpoint: its body must not reach
	// the report.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		w.Write([]byte(body))
	}))
	defer srv.Close()
	e := newTestEnv(t)
	m := e.start()
	ctx := context.Background()
	ep := strings.TrimPrefix(srv.URL, "http://")
	rep := m.Test(ctx, KindS3, Settings{Endpoint: ep, Bucket: "bucket", AccessKey: "a", SecretKey: "b", PathStyle: true}.Normalize(KindS3), false)
	if rep.OK || strings.Contains(rep.Error, "hunter2") || strings.Contains(testDetail(rep), "hunter2") {
		t.Fatalf("report leaks the body: %+v", rep)
	}
	for _, c := range rep.Checks {
		if strings.Contains(c.Detail, "hunter2") {
			t.Fatalf("check leaks the body: %+v", c)
		}
	}

	for _, a := range []string{"169.254.169.254", "fd00:ec2::254", "100.100.100.200", "fe80::1", "::ffff:169.254.1.1"} {
		if !blockedAddr(netip.MustParseAddr(a)) {
			t.Errorf("%s must be blocked", a)
		}
	}
	for _, a := range []string{"10.0.0.5", "192.168.1.10", "172.16.0.1", "127.0.0.1", "8.8.8.8"} {
		if blockedAddr(netip.MustParseAddr(a)) {
			t.Errorf("%s must stay allowed", a)
		}
	}
	if err := m.validate(KindS3, Settings{Endpoint: "169.254.169.254", Bucket: "bucket", AccessKey: "a", SecretKey: "b"}.Normalize(KindS3)); err == nil {
		t.Fatal("metadata endpoint must be refused")
	}
	if err := m.validate(KindSMB, Settings{Host: "169.254.169.254", Share: "s", User: "u"}.Normalize(KindSMB)); err == nil {
		t.Fatal("metadata SMB host must be refused")
	}
	if err := m.validate(KindS3, Settings{Endpoint: "10.0.0.5:9000", Bucket: "bucket", AccessKey: "a", SecretKey: "b"}.Normalize(KindS3)); err != nil {
		t.Fatalf("private endpoint must stay allowed: %v", err)
	}
	// Resolved addresses are checked at dial time.
	if err := dialControl("tcp", "169.254.169.254:80", nil); err == nil {
		t.Fatal("dial control must refuse metadata addresses")
	}
	if err := dialControl("tcp", "10.0.0.5:445", nil); err != nil {
		t.Fatalf("dial control must allow private: %v", err)
	}
	e2 := newTestEnv(t)
	e2.cfg.Storage.AllowPrivateEndpoints = true
	if err := e2.start().validate(KindS3, Settings{Endpoint: "169.254.169.254", Bucket: "bucket", AccessKey: "a", SecretKey: "b"}.Normalize(KindS3)); err != nil {
		t.Fatalf("allow_private_endpoints: %v", err)
	}
}

// S4: runtime S3 backends need static keys unless ambient credentials are
// allowed.
func TestS3RequiresStaticKeys(t *testing.T) {
	e := newTestEnv(t)
	m := e.start()
	ctx := context.Background()
	if _, err := m.Create(ctx, KindS3, "s3", Settings{Endpoint: "minio:9000", Bucket: "bucket"}); err == nil || !strings.Contains(err.Error(), "allow_ambient_credentials") {
		t.Fatalf("S3 without keys must be refused: %v", err)
	}
	pctx := withPolicy(ctx, driverPolicy{noAmbient: true})
	if _, err := OpenDriver(pctx, KindS3, Settings{Endpoint: "127.0.0.1:1", Bucket: "bucket"}); !errors.Is(err, storage.ErrAmbientCredentials) {
		t.Fatalf("driver must refuse ambient credentials: %v", err)
	}
	e2 := newTestEnv(t)
	e2.cfg.Storage.AllowAmbientCredentials = true
	if _, err := e2.start().Create(ctx, KindS3, "s3", Settings{Endpoint: "minio:9000", Bucket: "bucket"}); err != nil {
		t.Fatalf("allow_ambient_credentials: %v", err)
	}
}

// S5: mutable keys are always copied; content-addressed ones are skipped
// only when the size matches; no-copy activation compares sizes.
func TestMigrationSkipOnlyContentAddressed(t *testing.T) {
	ctx := context.Background()
	src, _ := storage.NewFS(t.TempDir())
	dst, _ := storage.NewFS(t.TempDir())
	sw := storage.NewSwitchable(src)
	put := func(d storage.Driver, k, v string) {
		if err := d.Put(ctx, k, strings.NewReader(v), int64(len(v))); err != nil {
			t.Fatal(err)
		}
	}
	tag := "docker/repositories/p/r/_tags/latest"
	put(src, tag, "sha256:aaaa")
	put(dst, tag, "sha256:bbbb") // same size, stale content
	blob := "docker/blobs/sha256/ab/abcdef"
	put(src, blob, "layer")
	put(dst, blob, "layer")
	if copied, _, err := copyKey(ctx, sw, src, dst, tag); err != nil || !copied {
		t.Fatalf("mutable key must be copied: %v %v", copied, err)
	}
	if readAll(t, dst, tag) != "sha256:aaaa" {
		t.Fatal("stale mutable object survived")
	}
	if copied, _, err := copyKey(ctx, sw, src, dst, blob); err != nil || copied {
		t.Fatalf("content-addressed key of the same size must be skipped: %v %v", copied, err)
	}

	e := newTestEnv(t)
	m := e.start()
	cur, _ := m.Blobs().Current()
	put(cur, "packages/pypi/x/index", "v1")
	dstRoot := filepath.Join(t.TempDir(), "dst")
	d2, _ := storage.NewFS(dstRoot)
	put(d2, "packages/pypi/x/index", "v1-longer")
	b, _ := m.Create(ctx, KindFilesystem, "dst", Settings{Root: dstRoot})
	var md *MissingDataError
	if _, err := m.Activate(ctx, b.ID, false, "admin"); !errors.As(err, &md) || md.Missing != 1 || !strings.Contains(md.Error(), "размер") {
		t.Fatalf("size mismatch must block the no-copy switch: %v", err)
	}
}

// S6: changing the location of the active backend requires the data to be
// there already.
func TestUpdateActiveToOtherLocationNeedsData(t *testing.T) {
	e := newTestEnv(t)
	m := e.start()
	ctx := context.Background()
	src, _ := m.Blobs().Current()
	keys := seed(t, src, 3)
	a, _ := e.st.ActiveStorageBackend(ctx)
	newRoot := filepath.Join(t.TempDir(), "moved")
	var md *MissingDataError
	if _, err := m.Update(ctx, a.ID, KindFilesystem, "Диск", Settings{Root: newRoot}, nil); !errors.As(err, &md) || !strings.Contains(err.Error(), "Сделать активным") {
		t.Fatalf("moving the active backend to an empty location must be refused: %v", err)
	}
	if p, tg := m.Blobs().Current(); p != src || tg != nil {
		t.Fatal("refused update must keep the current driver")
	}
	if got := m.mustDecode(mustGet(t, e.st, a.ID)).Root; got != e.cfg.Storage.Filesystem.Root {
		t.Fatalf("refused update changed the row: %s", got)
	}
	dst, _ := storage.NewFS(newRoot)
	for _, k := range keys {
		v := readAll(t, src, k)
		dst.Put(ctx, k, strings.NewReader(v), int64(len(v)))
	}
	if _, err := m.Update(ctx, a.ID, KindFilesystem, "Диск", Settings{Root: newRoot}, nil); err != nil {
		t.Fatal(err)
	}
	if primaryRoot(t, m) != newRoot {
		t.Fatal("update with the data in place must swap the driver")
	}
}

func mustGet(t *testing.T, st *store.Store, id int64) *store.StorageBackend {
	t.Helper()
	b, err := st.GetStorageBackend(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// S8: foreign keys in a shared location are skipped, not fatal; a failed
// no-copy switch leaves no "running" job behind; bucket names are checked.
func TestMigrationSkipsForeignKeys(t *testing.T) {
	e := newTestEnv(t)
	m := e.start()
	ctx := context.Background()
	src, _ := m.Blobs().Current()
	keys := seed(t, src, 2)
	root := rootOf(t, unwrap(src))
	os.MkdirAll(filepath.Join(root, "other-app"), 0o755)
	if err := os.WriteFile(filepath.Join(root, "other-app", "file..bak"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	dstRoot := filepath.Join(t.TempDir(), "dst")
	b, _ := m.Create(ctx, KindFilesystem, "dst", Settings{Root: dstRoot})
	if _, err := m.Activate(ctx, b.ID, true, "admin"); err != nil {
		t.Fatal(err)
	}
	done := waitDone(t, m)
	if done.State != store.MigrationDone || done.Total != int64(len(keys)) || done.Failed != 0 {
		t.Fatalf("foreign key must be skipped: %+v", done)
	}
}

func TestNoCopySwitchFailureLeavesNoRunningJob(t *testing.T) {
	e := newTestEnv(t)
	m := e.start()
	ctx := context.Background()
	b, _ := m.Create(ctx, KindFilesystem, "dst", Settings{Root: filepath.Join(t.TempDir(), "dst")})
	if _, err := e.st.DB.Exec(`CREATE TRIGGER r14_fail BEFORE UPDATE OF active ON storage_backends WHEN NEW.active=1 BEGIN SELECT RAISE(ABORT, 'boom'); END`); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Activate(ctx, b.ID, false, "admin"); err == nil {
		t.Fatal("expected the switch to fail")
	}
	if _, err := e.st.RunningStorageMigration(ctx); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a running job was left behind: %v", err)
	}
	if mig, _ := e.st.LatestStorageMigration(ctx); mig == nil || mig.State != store.MigrationFailed {
		t.Fatalf("latest job: %+v", mig)
	}
}

func TestValidateBucketAndNFSFields(t *testing.T) {
	for _, b := range []string{"ab", "Upper", "under_score", "-start", "end-", "a..b", "192.168.1.1", strings.Repeat("a", 64), "a.-b"} {
		if err := (Settings{Endpoint: "s3", Bucket: b}).Validate(KindS3); err == nil {
			t.Errorf("bucket %q must be refused", b)
		}
	}
	for _, b := range []string{"abc", "my-bucket.v2", strings.Repeat("a", 63)} {
		if err := (Settings{Endpoint: "s3", Bucket: b}).Validate(KindS3); err != nil {
			t.Errorf("bucket %q: %v", b, err)
		}
	}
	ok := Settings{Server: "nas.example.local", Export: "/export/a", Options: "nfsvers=4,rw", MountPath: "/data/nfs"}
	for _, srv := range []string{"10.0.0.5", "fd00::5", "[fd00::5]", "nas_1.local"} {
		s := ok
		s.Server = srv
		if err := s.Validate(KindNFS); err != nil {
			t.Errorf("server %q: %v", srv, err)
		}
	}
	for _, srv := range []string{"nas,addr=evil", "nas evil", "nas#x", "nas:/x", "-o", "[nas]", "a b"} {
		s := ok
		s.Server = srv
		if err := s.Validate(KindNFS); err == nil {
			t.Errorf("server %q must be refused", srv)
		}
	}
	for _, exp := range []string{"/a b", "/a,b", "rel", "/a\nb"} {
		s := ok
		s.Export = exp
		if err := s.Validate(KindNFS); err == nil {
			t.Errorf("export %q must be refused", exp)
		}
	}
	for _, mp := range []string{"/data/a:b", "/data/a b", "/a,b", "rel"} {
		s := ok
		s.MountPath = mp
		if err := s.Validate(KindNFS); err == nil {
			t.Errorf("mount path %q must be refused", mp)
		}
	}
	if err := (Settings{Root: "relative/dir"}).Validate(KindFilesystem); err == nil {
		t.Error("relative filesystem root must be refused")
	}
}

// The default relative config root ("data/blobs" next to data/anchorage.db)
// keeps working and the imported backend stays editable, even with an
// allow-list that does not cover it.
func TestImportedRelativeConfigRootStaysUsable(t *testing.T) {
	t.Chdir(t.TempDir())
	e := newTestEnv(t)
	e.cfg.Storage.Filesystem.Root = "data/blobs"
	e.cfg.Storage.AllowedFSRoots = []string{t.TempDir()}
	m := e.start()
	a, _ := e.st.ActiveStorageBackend(context.Background())
	if _, err := m.Update(context.Background(), a.ID, "", "Переименовано", Settings{Root: "data/blobs"}, nil); err != nil {
		t.Fatalf("rename of the imported backend: %v", err)
	}
	if rep := m.Test(context.Background(), KindFilesystem, Settings{Root: "data/blobs"}, false); !rep.OK {
		t.Fatalf("check of the imported backend: %+v", rep)
	}
}
