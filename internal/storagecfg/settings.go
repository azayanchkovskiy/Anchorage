// Package storagecfg manages blob storage backends configured at runtime
// (Administration → Storage): S3, SMB, NFS (a mounted directory) and the
// local filesystem. Backends live in the database (store.StorageBackend)
// with secrets encrypted by secrets.Box; the active one is served through a
// storage.Switchable, and switching to another backend runs a background
// migration that copies every object first (see Manager).
package storagecfg

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/minio/minio-go/v7"

	"anchorage/internal/config"
	"anchorage/internal/secrets"
	"anchorage/internal/storage"
)

// Backend kinds.
const (
	KindS3         = "s3"
	KindSMB        = "smb"
	KindNFS        = "nfs"
	KindFilesystem = "filesystem"
)

// KindValid reports whether k is a known backend kind.
func KindValid(k string) bool {
	switch k {
	case KindS3, KindSMB, KindNFS, KindFilesystem:
		return true
	}
	return false
}

// Settings is the flat configuration of every kind; only the fields of the
// backend's kind are kept (Normalize). Secret fields (SecretKey, Password)
// are stored encrypted and never returned by the API.
type Settings struct {
	// s3
	Endpoint     string `json:"endpoint,omitempty"`
	Region       string `json:"region,omitempty"`
	Bucket       string `json:"bucket,omitempty"`
	AccessKey    string `json:"access_key,omitempty"`
	SecretKey    string `json:"secret_key,omitempty"`
	Prefix       string `json:"prefix,omitempty"`
	UseSSL       bool   `json:"use_ssl,omitempty"`
	PathStyle    bool   `json:"path_style,omitempty"`
	CreateBucket bool   `json:"create_bucket,omitempty"`
	// smb
	Host     string `json:"host,omitempty"`
	Port     int    `json:"port,omitempty"`
	Share    string `json:"share,omitempty"`
	Path     string `json:"path,omitempty"`
	Domain   string `json:"domain,omitempty"`
	User     string `json:"user,omitempty"`
	Password string `json:"password,omitempty"`
	// nfs
	Server    string `json:"server,omitempty"`
	Export    string `json:"export,omitempty"`
	Options   string `json:"options,omitempty"`
	MountPath string `json:"mount_path,omitempty"`
	// filesystem
	Root string `json:"root,omitempty"`
}

// secretFields lists the secret JSON fields per kind.
var secretFields = map[string][]string{KindS3: {"secret_key"}, KindSMB: {"password"}}

func (s *Settings) secret(name string) *string {
	switch name {
	case "secret_key":
		return &s.SecretKey
	case "password":
		return &s.Password
	}
	return nil
}

// DefaultNFSOptions are the mount options suggested for a new NFS backend.
const DefaultNFSOptions = "nfsvers=4,rw"

// Normalize trims values, applies defaults and drops the fields of other
// kinds.
func (s Settings) Normalize(kind string) Settings {
	tr := strings.TrimSpace
	switch kind {
	case KindS3:
		ep := tr(s.Endpoint)
		// Accept a URL: the scheme decides use_ssl.
		if rest, ok := strings.CutPrefix(ep, "https://"); ok {
			ep, s.UseSSL = rest, true
		} else if rest, ok := strings.CutPrefix(ep, "http://"); ok {
			ep, s.UseSSL = rest, false
		}
		ep = strings.TrimRight(ep, "/")
		region := tr(s.Region)
		if region == "" {
			region = "us-east-1"
		}
		return Settings{Endpoint: ep, Region: region, Bucket: tr(s.Bucket), AccessKey: tr(s.AccessKey), SecretKey: s.SecretKey,
			Prefix: strings.Trim(tr(s.Prefix), "/"), UseSSL: s.UseSSL, PathStyle: s.PathStyle, CreateBucket: s.CreateBucket}
	case KindSMB:
		port := s.Port
		if port == 0 {
			port = 445
		}
		path, _ := storage.SMBBasePath(s.Path)
		if path == "" && strings.Contains(s.Path, "..") {
			path = s.Path // keep it so Validate reports it
		}
		return Settings{Host: tr(s.Host), Port: port, Share: strings.Trim(tr(s.Share), `\/`), Path: strings.ReplaceAll(path, `\`, "/"),
			Domain: tr(s.Domain), User: tr(s.User), Password: s.Password}
	case KindNFS:
		opts := tr(s.Options)
		if opts == "" {
			opts = DefaultNFSOptions
		}
		return Settings{Server: tr(s.Server), Export: tr(s.Export), Options: opts, MountPath: cleanPath(s.MountPath)}
	case KindFilesystem:
		return Settings{Root: cleanPath(s.Root)}
	}
	return Settings{}
}

func cleanPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	return filepath.Clean(p)
}

// Validate checks a normalized configuration; messages are user-facing.
func (s Settings) Validate(kind string) error {
	switch kind {
	case KindS3:
		if s.Endpoint == "" {
			return errors.New("укажите адрес S3 (endpoint), например s3.amazonaws.com или minio:9000")
		}
		if strings.ContainsAny(s.Endpoint, "/ ") {
			return errors.New("endpoint — это host[:port] без пути, например storage.yandexcloud.net")
		}
		if s.Bucket == "" {
			return errors.New("укажите имя бакета")
		}
		if err := validBucket(s.Bucket); err != nil {
			return err
		}
		if strings.Contains(s.Prefix, "..") {
			return errors.New("префикс не может содержать «..»")
		}
	case KindSMB:
		if s.Host == "" {
			return errors.New("укажите адрес SMB-сервера")
		}
		if strings.ContainsAny(s.Host, `/\ `) {
			return errors.New("адрес сервера — только имя или IP, без \\\\ и пути")
		}
		if s.Port < 1 || s.Port > 65535 {
			return errors.New("порт должен быть от 1 до 65535")
		}
		if s.Share == "" || strings.ContainsAny(s.Share, `/\`) {
			return errors.New("укажите имя общей папки (share) без слешей")
		}
		if strings.Contains(s.Path, "..") {
			return errors.New("путь внутри общей папки не может содержать «..»")
		}
		if s.User == "" {
			return errors.New("укажите пользователя (для гостевого доступа — guest)")
		}
	case KindNFS:
		if s.Server == "" {
			return errors.New("укажите адрес NFS-сервера")
		}
		if !validNFSServer(s.Server) {
			return errors.New("адрес NFS-сервера — имя хоста или IP (IPv6 можно в [скобках]), без пробелов, запятых, «#» и «:»")
		}
		if !strings.HasPrefix(s.Export, "/") || strings.ContainsAny(s.Export, ",#") || hasSpaceOrCtl(s.Export) {
			return errors.New("экспорт — абсолютный путь на NFS-сервере без пробелов и запятых, например /export/anchorage")
		}
		if strings.ContainsAny(s.Options, " \t\"'#:") || hasSpaceOrCtl(s.Options) || strings.HasPrefix(s.Options, "-") {
			return errors.New("опции монтирования — через запятую, без пробелов, кавычек, «#» и «:»")
		}
		if !filepath.IsAbs(s.MountPath) || strings.ContainsAny(s.MountPath, ":,#") || hasSpaceOrCtl(s.MountPath) {
			return errors.New("точка монтирования — абсолютный путь внутри контейнера без пробелов, «:» и запятых, например /data/nfs")
		}
		if s.MountPath == "/" {
			return errors.New("точка монтирования не может быть корнем файловой системы")
		}
	case KindFilesystem:
		if s.Root == "" {
			return errors.New("укажите каталог для блобов")
		}
		if !filepath.IsAbs(s.Root) {
			return errors.New("каталог — абсолютный путь, например /data/blobs")
		}
		if s.Root == "/" {
			return errors.New("каталог не может быть корнем файловой системы")
		}
	default:
		return fmt.Errorf("неизвестный тип хранилища %q (s3, smb, nfs, filesystem)", kind)
	}
	return nil
}

// bucketRe: S3 bucket naming rules (3-63 lowercase letters, digits, dots
// and hyphens, starting and ending with a letter or digit).
var bucketRe = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)

func validBucket(b string) error {
	if !bucketRe.MatchString(b) || strings.Contains(b, "..") || strings.Contains(b, ".-") || strings.Contains(b, "-.") {
		return errors.New("имя бакета — 3–63 символа: строчные латинские буквы, цифры, точки и дефисы; начинается и заканчивается буквой или цифрой")
	}
	if _, err := netip.ParseAddr(b); err == nil {
		return errors.New("имя бакета не может быть IP-адресом")
	}
	return nil
}

// hostRe is a DNS host name (labels of letters, digits, "-" and "_").
var hostRe = regexp.MustCompile(`^[A-Za-z0-9_]([A-Za-z0-9_-]{0,62})(\.[A-Za-z0-9_]([A-Za-z0-9_-]{0,62}))*\.?$`)

// validNFSServer accepts a host name, an IPv4/IPv6 address or a bracketed
// IPv6 address: nothing that could break out of a "server:/export" source,
// an fstab field, a compose "addr=" option or a shell word.
func validNFSServer(s string) bool {
	if inner, ok := strings.CutPrefix(s, "["); ok {
		inner, ok = strings.CutSuffix(inner, "]")
		a, err := netip.ParseAddr(inner)
		return ok && err == nil && a.Is6() && a.Zone() == ""
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Zone() == ""
	}
	return len(s) <= 253 && hostRe.MatchString(s)
}

func hasSpaceOrCtl(s string) bool {
	for _, r := range s {
		if unicode.IsSpace(r) || unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
			return true
		}
	}
	return false
}

// Location is a short human description of where the data lives.
func (s Settings) Location(kind string) string {
	switch kind {
	case KindS3:
		l := s.Endpoint + "/" + s.Bucket
		if s.Prefix != "" {
			l += "/" + s.Prefix
		}
		return l
	case KindSMB:
		l := `\\` + s.Host + `\` + s.Share
		if s.Path != "" {
			l += `\` + strings.ReplaceAll(s.Path, "/", `\`)
		}
		return l
	case KindNFS:
		return s.Server + ":" + s.Export + " → " + s.MountPath
	case KindFilesystem:
		return s.Root
	}
	return ""
}

// sameLocation reports whether a and b point at the same data (secrets and
// options ignored).
func sameLocation(kind string, a, b Settings) bool {
	return a.Location(kind) == b.Location(kind)
}

// FromConfig converts the config-file/env storage section.
func FromConfig(c config.StorageConfig) (kind string, s Settings) {
	if c.Driver == "s3" {
		s3 := c.S3
		return KindS3, Settings{Endpoint: s3.Endpoint, Region: s3.Region, Bucket: s3.Bucket, AccessKey: s3.AccessKey,
			SecretKey: s3.SecretKey, Prefix: s3.Prefix, UseSSL: s3.UseSSL, PathStyle: s3.PathStyle, CreateBucket: s3.CreateBucket}.Normalize(KindS3)
	}
	return KindFilesystem, Settings{Root: c.Filesystem.Root}.Normalize(KindFilesystem)
}

// ---------- encryption ----------

// encode encrypts the secrets of s and returns the JSON stored in the DB.
func encode(box *secrets.Box, kind string, s Settings) (string, error) {
	for _, f := range secretFields[kind] {
		p := s.secret(f)
		enc, err := box.Encrypt(*p)
		if err != nil {
			return "", err
		}
		*p = enc
	}
	b, err := json.Marshal(s)
	return string(b), err
}

// decode parses stored JSON and decrypts the secrets.
func decode(box *secrets.Box, kind, raw string) (Settings, error) {
	var s Settings
	if err := json.Unmarshal([]byte(raw), &s); err != nil {
		return s, fmt.Errorf("storage backend config: %w", err)
	}
	for _, f := range secretFields[kind] {
		p := s.secret(f)
		plain, err := box.Decrypt(*p)
		if err != nil {
			return s, fmt.Errorf("storage backend %s: %w", f, err)
		}
		*p = plain
	}
	return s, nil
}

// Redacted returns s without secrets plus which secrets are set.
func Redacted(kind string, s Settings) (Settings, map[string]map[string]bool) {
	set := map[string]map[string]bool{}
	for _, f := range secretFields[kind] {
		p := s.secret(f)
		set[f] = map[string]bool{"set": *p != ""}
		*p = ""
	}
	return s, set
}

// sameIdentity reports whether a stored secret may be reused for upd: the
// server and account it authenticates against are unchanged.
func sameIdentity(kind string, a, b Settings) bool {
	switch kind {
	case KindS3:
		return strings.EqualFold(a.Endpoint, b.Endpoint) && a.Bucket == b.Bucket && a.Region == b.Region &&
			a.AccessKey == b.AccessKey && a.UseSSL == b.UseSSL
	case KindSMB:
		return strings.EqualFold(a.Host, b.Host) && a.Port == b.Port && strings.EqualFold(a.Share, b.Share) &&
			a.User == b.User && strings.EqualFold(a.Domain, b.Domain)
	}
	return true
}

// secretLabels name the secrets in messages.
var secretLabels = map[string]string{"secret_key": "секретный ключ", "password": "пароль"}

// mergeSecrets keeps the old secret where the update leaves it empty, unless
// it is listed in clear. A stored secret is never reused for another
// server, bucket, region or account: then it must be entered again
// (*ValidationError), so an administrator cannot send it to a host of their
// choice.
func mergeSecrets(kind string, upd, old Settings, clear []string) (Settings, error) {
	for _, f := range secretFields[kind] {
		p := upd.secret(f)
		if *p != "" || contains(clear, f) || *old.secret(f) == "" {
			continue
		}
		if !sameIdentity(kind, upd, old) {
			what := "адрес сервера, бакет, регион или ключ доступа"
			if kind == KindSMB {
				what = "сервер, порт, общая папка, домен или пользователь"
			}
			return upd, &ValidationError{fmt.Sprintf("изменились %s — введите %s заново: сохранённый секрет не используется для другого сервера или учётной записи", what, secretLabels[f])}
		}
		*p = *old.secret(f)
	}
	return upd, nil
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// ---------- drivers ----------

// openDriver is OpenDriver; tests wrap it.
var openDriver = OpenDriver

// OpenDriver builds the driver for a backend. For NFS the mount is verified first
// (path exists, is NFS, is writable) so data never lands in the container's
// own filesystem by mistake. Restrictions for runtime-configured backends
// (driverPolicy) come with ctx (Manager sets them).
func OpenDriver(ctx context.Context, kind string, s Settings) (storage.Driver, error) {
	pol := policyFrom(ctx)
	switch kind {
	case KindS3:
		o := storage.S3Options{NoAmbientCredentials: pol.noAmbient}
		if pol.blockMetadata {
			if literalBlocked(s.Endpoint) {
				return nil, errBlockedAddr
			}
			o.DialControl = dialControl
		}
		return storage.NewS3With(ctx, config.S3Config{Endpoint: s.Endpoint, Region: s.Region, Bucket: s.Bucket, AccessKey: s.AccessKey,
			SecretKey: s.SecretKey, Prefix: s.Prefix, UseSSL: s.UseSSL, PathStyle: s.PathStyle, CreateBucket: s.CreateBucket}, o)
	case KindSMB:
		c := storage.SMBConfig{Host: s.Host, Port: s.Port, Share: s.Share, Path: s.Path,
			Domain: s.Domain, User: s.User, Password: s.Password}
		if pol.blockMetadata {
			if literalBlocked(s.Host) {
				return nil, errBlockedAddr
			}
			c.DialControl = dialControl
		}
		return storage.NewSMB(ctx, c)
	case KindNFS:
		if r := VerifyMount(s.MountPath, s.Server, s.Export); !r.OK {
			return nil, errors.New(r.Error)
		}
		return storage.NewFS(s.MountPath)
	case KindFilesystem:
		return storage.NewFS(s.Root)
	}
	return nil, fmt.Errorf("unknown storage kind %q", kind)
}

// closeDriver releases a driver's resources (SMB sessions).
func closeDriver(d storage.Driver) {
	if c, ok := d.(interface{ Close() error }); ok {
		_ = c.Close()
	}
}

// ---------- error messages ----------

// s3Hints classify S3 error codes.
var s3Hints = map[string]string{
	"AccessDenied":                 "доступ запрещён: проверьте учётные данные и права на запись",
	"AllAccessDisabled":            "доступ запрещён: проверьте учётные данные и права на запись",
	"SignatureDoesNotMatch":        "неверный ключ доступа или секретный ключ",
	"InvalidAccessKeyId":           "неверный ключ доступа или секретный ключ",
	"NoSuchBucket":                 "бакет не найден — создайте его или включите «создать бакет»",
	"InvalidBucketName":            "недопустимое имя бакета",
	"AuthorizationHeaderMalformed": "неверный регион или ключ доступа",
	"InvalidRegion":                "неверный регион",
	"PermanentRedirect":            "бакет находится в другом регионе или по другому адресу",
	"RequestTimeTooSkewed":         "часы сервера Anchorage расходятся с часами S3 — синхронизируйте время",
	"BucketAlreadyOwnedByYou":      "бакет уже существует",
	"BucketAlreadyExists":          "бакет с таким именем уже занят другим владельцем",
}

var s3CodeRe = regexp.MustCompile(`^[A-Za-z0-9.]{1,64}$`)

// humanizeS3 describes an S3 error response by its HTTP status and S3 error
// code only: the message and body come from the remote server and are
// never shown or audited (it may be an internal service, not S3).
func humanizeS3(e minio.ErrorResponse) string {
	hint, ok := s3Hints[e.Code]
	if !ok {
		switch e.StatusCode {
		case 401, 403:
			hint = "доступ запрещён: проверьте учётные данные и права на запись"
		case 404:
			hint = "не найдено: проверьте адрес и имя бакета"
		default:
			hint = "сервер вернул ошибку — это S3? проверьте адрес"
		}
	}
	detail := fmt.Sprintf("HTTP %d", e.StatusCode)
	if e.StatusCode == 0 {
		detail = "ответ S3"
	}
	if s3CodeRe.MatchString(e.Code) {
		detail += ", " + e.Code
	}
	return hint + " (" + detail + ")"
}

// maxErrLen caps error text shown in check reports and the audit log.
const maxErrLen = 300

// sanitizeMsg drops control characters and caps the length.
func sanitizeMsg(msg string) string {
	msg = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
			return ' '
		}
		return r
	}, msg)
	if r := []rune(msg); len(r) > maxErrLen {
		msg = string(r[:maxErrLen]) + "…"
	}
	return msg
}

// Humanize explains a storage error in Russian, keeping the original text
// (sanitized and capped; S3 error responses are reduced to status and code).
func Humanize(err error) string {
	if err == nil {
		return ""
	}
	var s3e minio.ErrorResponse
	if errors.As(err, &s3e) {
		return humanizeS3(s3e)
	}
	if errors.Is(err, errBlockedAddr) {
		return errBlockedAddr.Error()
	}
	msg := sanitizeMsg(err.Error())
	low := strings.ToLower(msg)
	var hint string
	var nerr net.Error
	switch {
	case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &nerr) && nerr.Timeout()) || strings.Contains(low, "timeout"):
		hint = "превышено время ожидания: сервер не отвечает (адрес, порт, файрвол)"
	case strings.Contains(low, "connection refused"):
		hint = "соединение отклонено: на этом адресе и порту сервис не слушает"
	case strings.Contains(low, "no such host"):
		hint = "имя сервера не найдено в DNS"
	case strings.Contains(low, "network is unreachable") || strings.Contains(low, "no route to host"):
		hint = "сервер недоступен по сети"
	case strings.Contains(low, "logon_failure") || strings.Contains(low, "logon failure"):
		hint = "неверный логин или пароль"
	case strings.Contains(low, "bad_network_name"):
		hint = "общая папка (share) с таким именем не найдена"
	case strings.Contains(low, "access_denied") || strings.Contains(low, "access denied") || strings.Contains(low, "permission denied") ||
		strings.Contains(low, "accessdenied") || strings.Contains(low, "forbidden"):
		hint = "доступ запрещён: проверьте учётные данные и права на запись"
	case strings.Contains(low, "signaturedoesnotmatch") || strings.Contains(low, "invalidaccesskeyid") || strings.Contains(low, "secret key"):
		hint = "неверный ключ доступа или секретный ключ"
	case strings.Contains(low, "does not exist") && strings.Contains(low, "bucket"):
		hint = "бакет не найден — создайте его или включите «создать бакет»"
	case strings.Contains(low, "certificate") || strings.Contains(low, "x509") || strings.Contains(low, "tls"):
		hint = "ошибка TLS: проверьте сертификат или выключите HTTPS для локального S3"
	case strings.Contains(low, "secrets: cannot decrypt"):
		hint = "сохранённый секрет не расшифровывается: изменился ключ ANCHORAGE_SECRET_KEY — введите пароль заново"
	}
	if hint == "" {
		return msg
	}
	return hint + " (" + msg + ")"
}

// withTimeout bounds connection checks.
func withTimeout(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, d)
}
