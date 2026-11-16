package storagecfg

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"anchorage/internal/config"
	"anchorage/internal/secrets"
)

func TestNormalizeAndValidate(t *testing.T) {
	s := Settings{Endpoint: " https://s3.example.com/ ", Bucket: "bucket", Prefix: "/p/q/", Host: "dropped"}.Normalize(KindS3)
	if s.Endpoint != "s3.example.com" || !s.UseSSL || s.Region != "us-east-1" || s.Prefix != "p/q" || s.Host != "" {
		t.Fatalf("s3 normalize: %+v", s)
	}
	if err := s.Validate(KindS3); err != nil {
		t.Fatal(err)
	}
	smb := Settings{Host: "nas", Share: `\registry\`, Path: `\a\b\`, User: "u"}.Normalize(KindSMB)
	if smb.Port != 445 || smb.Share != "registry" || smb.Path != "a/b" {
		t.Fatalf("smb normalize: %+v", smb)
	}
	if err := smb.Validate(KindSMB); err != nil {
		t.Fatal(err)
	}
	nfs := Settings{Server: "10.0.0.5", Export: "/export/a", MountPath: "/data/nfs/"}.Normalize(KindNFS)
	if nfs.Options != DefaultNFSOptions || nfs.MountPath != "/data/nfs" {
		t.Fatalf("nfs normalize: %+v", nfs)
	}
	if err := nfs.Validate(KindNFS); err != nil {
		t.Fatal(err)
	}
	bad := map[string]Settings{
		KindS3:         {Endpoint: "s3.example.com"},
		KindSMB:        {Host: "nas", Share: "s"}, // no user
		KindNFS:        {Server: "x", Export: "relative", MountPath: "/m"},
		KindFilesystem: {},
	}
	for kind, s := range bad {
		if err := s.Normalize(kind).Validate(kind); err == nil {
			t.Errorf("%s: expected validation error for %+v", kind, s)
		}
	}
	if err := (Settings{}).Validate("ftp"); err == nil {
		t.Error("unknown kind must fail")
	}
	if err := (Settings{Server: "x", Export: "/e", MountPath: "/m", Options: "rw, hard"}).Validate(KindNFS); err == nil {
		t.Error("options with spaces must fail")
	}
}

func TestSecretsEncryptedAndRedacted(t *testing.T) {
	box, err := secrets.New("k")
	if err != nil {
		t.Fatal(err)
	}
	s := Settings{Host: "nas", Share: "s", User: "u", Password: "Sup3r-secret"}.Normalize(KindSMB)
	raw, err := encode(box, KindSMB, s)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(raw, "Sup3r-secret") || !strings.Contains(raw, "enc:v1:") {
		t.Fatalf("password stored in clear: %s", raw)
	}
	back, err := decode(box, KindSMB, raw)
	if err != nil || back.Password != "Sup3r-secret" {
		t.Fatalf("decode: %+v %v", back, err)
	}
	red, set := Redacted(KindSMB, back)
	if red.Password != "" || !set["password"]["set"] {
		t.Fatalf("redacted: %+v %v", red, set)
	}
	// Empty secret on update keeps the stored one, unless cleared.
	same := Settings{Host: "nas", Share: "s", User: "u", Path: "other/dir"}.Normalize(KindSMB)
	upd, err := mergeSecrets(KindSMB, same, back, nil)
	if err != nil || upd.Password != "Sup3r-secret" {
		t.Fatalf("merge must keep the secret: %v", err)
	}
	upd, err = mergeSecrets(KindSMB, same, back, []string{"password"})
	if err != nil || upd.Password != "" {
		t.Fatal("clear_secrets must clear")
	}
	other, _ := secrets.New("other")
	if _, err := decode(other, KindSMB, raw); !errors.Is(err, secrets.ErrDecrypt) {
		t.Fatalf("wrong key: %v", err)
	}
}

func TestFromConfig(t *testing.T) {
	c := config.Default()
	kind, s := FromConfig(c.Storage)
	if kind != KindFilesystem || s.Root != filepath.Clean("data/blobs") {
		t.Fatalf("%s %+v", kind, s)
	}
	c.Storage.Driver = "s3"
	c.Storage.S3 = config.S3Config{Endpoint: "minio:9000", Bucket: "b", SecretKey: "x", PathStyle: true}
	kind, s = FromConfig(c.Storage)
	if kind != KindS3 || s.Endpoint != "minio:9000" || s.SecretKey != "x" || !s.PathStyle {
		t.Fatalf("%s %+v", kind, s)
	}
}

func TestHumanize(t *testing.T) {
	for in, want := range map[string]string{
		"dial tcp 10.0.0.1:445: connect: connection refused":                    "соединение отклонено",
		"response error: The attempted logon is invalid (STATUS_LOGON_FAILURE)": "неверный логин",
		"lookup nas.local: no such host":                                        "DNS",
	} {
		if got := Humanize(errors.New(in)); !strings.Contains(got, want) || !strings.Contains(got, in) {
			t.Errorf("Humanize(%q) = %q", in, got)
		}
	}
}

func TestParseMountInfo(t *testing.T) {
	const info = `22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw
40 22 0:35 / /data rw,relatime shared:2 - ext4 /dev/sdb1 rw
41 40 0:50 / /data/nfs rw,relatime shared:30 - nfs4 10.0.0.5:/export/anchorage rw,vers=4.2
42 22 0:51 / /mnt/with\040space rw - nfs nas:/vol rw
`
	entries, err := parseMountInfo(strings.NewReader(info))
	if err != nil || len(entries) != 4 {
		t.Fatalf("%v %v", entries, err)
	}
	if entries[3].MountPoint != "/mnt/with space" {
		t.Fatalf("unescape: %q", entries[3].MountPoint)
	}
	for path, want := range map[string]string{
		"/data/nfs":         "nfs4",
		"/data/nfs/blobs":   "nfs4",
		"/data/nfsx":        "ext4",
		"/data":             "ext4",
		"/srv":              "ext4",
		"/mnt/with space/x": "nfs",
	} {
		e, ok := containingMount(entries, path)
		if !ok || e.FSType != want {
			t.Errorf("containingMount(%q) = %+v, want %s", path, e, want)
		}
	}
	if !sameNFSSource("10.0.0.5:/export/anchorage/", "10.0.0.5", "/export/anchorage") || sameNFSSource("x:/a", "y", "/a") {
		t.Error("sameNFSSource")
	}
}

func TestVerifyMountNotAMount(t *testing.T) {
	dir := t.TempDir()
	if r := VerifyMount(filepath.Join(dir, "missing"), "", ""); r.OK || !strings.Contains(r.Error, "не найден") {
		t.Fatalf("missing dir: %+v", r)
	}
	f := filepath.Join(dir, "file")
	os.WriteFile(f, []byte("x"), 0o644)
	if r := VerifyMount(f, "", ""); r.OK || !strings.Contains(r.Error, "не каталог") {
		t.Fatalf("file: %+v", r)
	}
	if r := VerifyMount("relative", "", ""); r.OK {
		t.Fatal("relative path accepted")
	}
	// A plain temp directory is not an NFS mount, whatever the platform:
	// via mountinfo (Linux: "not NFS") or device IDs (elsewhere: "not a mount point").
	r := VerifyMount(dir, "10.0.0.5", "/export")
	if r.OK || !strings.Contains(r.Error, "NFS") {
		t.Fatalf("temp dir accepted as NFS: %+v", r)
	}
	// And the driver refuses to open it.
	if _, err := OpenDriver(t.Context(), KindNFS, Settings{Server: "s", Export: "/e", MountPath: dir}); err == nil {
		t.Fatal("OpenDriver(nfs) on a non-mount must fail")
	}
}

func TestVerifyMountFakeNFS(t *testing.T) {
	dir := t.TempDir()
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	info := filepath.Join(t.TempDir(), "mountinfo")
	content := "22 1 8:1 / / rw - ext4 /dev/sda1 rw\n41 22 0:50 / " + strings.ReplaceAll(real, " ", `\040`) + " rw - nfs4 10.0.0.5:/export/a rw\n"
	if err := os.WriteFile(info, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	old := mountInfoPath
	mountInfoPath = info
	t.Cleanup(func() { mountInfoPath = old })

	r := VerifyMount(dir, "10.0.0.5", "/export/a")
	if !r.OK || r.FSType != "nfs4" || len(r.Checks) != 3 {
		t.Fatalf("fake nfs: %+v", r)
	}
	r = VerifyMount(dir, "10.0.0.9", "/other")
	if !r.OK || !strings.Contains(r.Checks[1].Detail, "внимание") {
		t.Fatalf("source mismatch must warn: %+v", r)
	}
	if err := os.Chmod(dir, 0o500); err == nil && os.Geteuid() != 0 {
		defer os.Chmod(dir, 0o755)
		if r := VerifyMount(dir, "", ""); r.OK || !strings.Contains(r.Error, "запись") {
			t.Fatalf("read-only dir accepted: %+v", r)
		}
	}
}
