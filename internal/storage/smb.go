package storage

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/cloudsoda/go-smb2"
)

// SMBConfig describes an SMB2/3 share (Windows Server, Samba, NAS).
type SMBConfig struct {
	Host     string // server name or IP
	Port     int    // default 445
	Share    string // share name, e.g. "registry"
	Path     string // optional directory inside the share ("anchorage/prod")
	Domain   string // NTLM domain / workgroup (optional)
	User     string
	Password string
	// MaxConns caps the number of SMB sessions (TCP connections) held open;
	// default 8. A Get keeps its session until the reader is closed.
	MaxConns int
	// DialTimeout bounds connecting and authenticating; default 15s.
	DialTimeout time.Duration
	// DialControl, if set, is called before every TCP connection (see
	// net.Dialer.Control); an error aborts the connection.
	DialControl func(network, address string, c syscall.RawConn) error
}

// smbIdleCheck: a pooled session idle for longer is checked before reuse
// (servers drop idle sessions).
const smbIdleCheck = time.Minute

// SMB stores blobs on an SMB share using a pure-Go client (no kernel mount,
// works in an unprivileged container). Sessions are pooled; a session that
// fails with a transport or session error is discarded and the operation is
// retried once on a fresh one (except the data transfer of Put).
type SMB struct {
	cfg  SMBConfig
	base string // backslash-separated directory inside the share, "" = root
	sem  chan struct{}

	mu     sync.Mutex
	idle   []*smbConn
	closed bool
}

type smbConn struct {
	tcp   net.Conn
	sess  *smb2.Session
	share *smb2.Share
	used  time.Time
}

func (c *smbConn) close() {
	if c.share != nil {
		_ = c.share.Umount()
	}
	if c.sess != nil {
		_ = c.sess.Logoff()
	}
	if c.tcp != nil {
		_ = c.tcp.Close()
	}
}

// NewSMB connects to the share and creates the base directory.
func NewSMB(ctx context.Context, c SMBConfig) (*SMB, error) {
	c.Host = strings.TrimSpace(c.Host)
	c.Share = strings.Trim(strings.TrimSpace(c.Share), `\/`)
	if c.Host == "" || c.Share == "" {
		return nil, errors.New("smb: host and share are required")
	}
	if c.User == "" {
		return nil, errors.New("smb: user is required (use \"guest\" for guest access)")
	}
	if strings.ContainsAny(c.Share, `\/`) {
		return nil, fmt.Errorf("smb: invalid share name %q", c.Share)
	}
	if c.Port == 0 {
		c.Port = 445
	}
	if c.MaxConns <= 0 {
		c.MaxConns = 8
	}
	if c.DialTimeout <= 0 {
		c.DialTimeout = 15 * time.Second
	}
	base, err := SMBBasePath(c.Path)
	if err != nil {
		return nil, err
	}
	s := &SMB{cfg: c, base: base, sem: make(chan struct{}, c.MaxConns)}
	err = s.do(ctx, func(sh *smb2.Share) error {
		if base == "" {
			_, err := sh.Stat(".")
			return err
		}
		return sh.MkdirAll(base, 0o755)
	})
	if err != nil {
		s.Close()
		return nil, fmt.Errorf("smb: %w", err)
	}
	return s, nil
}

func (s *SMB) Name() string { return "smb" }

// SMBBasePath normalizes a directory inside a share ("a/b", "\a\b\") to
// "a\b"; "" is the share root.
func SMBBasePath(p string) (string, error) {
	p = strings.ReplaceAll(strings.TrimSpace(p), "/", `\`)
	var parts []string
	for _, seg := range strings.Split(p, `\`) {
		switch seg {
		case "", ".":
			continue
		case "..":
			return "", fmt.Errorf("smb: invalid path %q", p)
		}
		parts = append(parts, seg)
	}
	return strings.Join(parts, `\`), nil
}

// smbPath maps a storage key to a path inside the share.
func smbPath(base, key string) (string, error) {
	k := strings.Trim(key, "/")
	if k == "" || strings.Contains(key, "..") || strings.Contains(key, `\`) {
		return "", fmt.Errorf("storage: invalid key %q", key)
	}
	var parts []string
	for _, seg := range strings.Split(k, "/") {
		if seg != "" && seg != "." {
			parts = append(parts, seg)
		}
	}
	if len(parts) == 0 {
		return "", fmt.Errorf("storage: invalid key %q", key)
	}
	p := strings.Join(parts, `\`)
	if base != "" {
		p = base + `\` + p
	}
	return p, nil
}

// smbKey maps a path inside the share back to a storage key.
func smbKey(base, p string) string {
	if base != "" {
		p = strings.TrimPrefix(p, base+`\`)
	}
	return strings.ReplaceAll(p, `\`, "/")
}

func smbDir(p string) string {
	if i := strings.LastIndexByte(p, '\\'); i >= 0 {
		return p[:i]
	}
	return ""
}

// ---------- session pool ----------

func (s *SMB) dial(ctx context.Context) (*smbConn, error) {
	dctx, cancel := context.WithTimeout(ctx, s.cfg.DialTimeout)
	defer cancel()
	nd := net.Dialer{Control: s.cfg.DialControl}
	tcp, err := nd.DialContext(dctx, "tcp", net.JoinHostPort(s.cfg.Host, strconv.Itoa(s.cfg.Port)))
	if err != nil {
		return nil, err
	}
	c := &smbConn{tcp: tcp}
	d := &smb2.Dialer{Initiator: &smb2.NTLMInitiator{User: s.cfg.User, Password: s.cfg.Password, Domain: s.cfg.Domain}}
	if c.sess, err = d.DialConn(dctx, tcp, s.cfg.Host); err != nil {
		c.close()
		return nil, err
	}
	if c.share, err = c.sess.WithContext(dctx).Mount(`\\` + s.cfg.Host + `\` + s.cfg.Share); err != nil {
		c.close()
		return nil, err
	}
	c.used = time.Now()
	return c, nil
}

// acquire returns a session (pooled or new) holding one pool slot.
func (s *SMB) acquire(ctx context.Context, fresh bool) (*smbConn, error) {
	select {
	case s.sem <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	for !fresh {
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			<-s.sem
			return nil, errors.New("smb: driver closed")
		}
		n := len(s.idle)
		if n == 0 {
			s.mu.Unlock()
			break
		}
		c := s.idle[n-1]
		s.idle = s.idle[:n-1]
		s.mu.Unlock()
		if time.Since(c.used) > smbIdleCheck {
			if _, err := c.share.WithContext(ctx).Stat("."); err != nil {
				c.close()
				continue
			}
		}
		return c, nil
	}
	c, err := s.dial(ctx)
	if err != nil {
		<-s.sem
		return nil, err
	}
	return c, nil
}

// release returns c to the pool, or closes it when broken.
func (s *SMB) release(c *smbConn, broken bool) {
	defer func() { <-s.sem }()
	s.mu.Lock()
	if broken || s.closed {
		s.mu.Unlock()
		c.close()
		return
	}
	c.used = time.Now()
	s.idle = append(s.idle, c)
	s.mu.Unlock()
}

// Close drops every idle session. Sessions in use are closed on release.
func (s *SMB) Close() error {
	s.mu.Lock()
	idle := s.idle
	s.idle, s.closed = nil, true
	s.mu.Unlock()
	for _, c := range idle {
		c.close()
	}
	return nil
}

// isSMBBroken reports whether err may mean the session is unusable (as
// opposed to an ordinary "file not found" / "access denied" answer).
func isSMBBroken(err error) bool {
	if err == nil || errors.Is(err, fs.ErrNotExist) || errors.Is(err, fs.ErrExist) ||
		errors.Is(err, fs.ErrPermission) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	// Any other error (transport, invalid response, server reset) may mean
	// the pooled session is unusable; do() retries once on a fresh one.
	return true
}

// do runs fn on a pooled session, retrying once on a fresh session when the
// session turns out to be broken.
func (s *SMB) do(ctx context.Context, fn func(*smb2.Share) error) error {
	var err error
	for attempt := 0; attempt < 2; attempt++ {
		var c *smbConn
		if c, err = s.acquire(ctx, attempt > 0); err != nil {
			return err
		}
		err = fn(c.share.WithContext(ctx))
		broken := isSMBBroken(err)
		s.release(c, broken)
		if !broken || ctx.Err() != nil {
			return err
		}
	}
	return err
}

// ---------- Driver ----------

func randSuffix() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// Put writes the object to a temporary file and renames it into place.
//
// Overwriting an existing key is NOT atomic: SMB rename does not replace an
// existing file, so the old object is removed first and the new one renamed
// in. A reader opening the key between the two steps gets ErrNotFound, and
// a crash in between leaves the key missing (the data stays in the
// ".upload-*" temp file). Anchorage overwrites only mutable keys (tags,
// package indexes), which are rewritten on the next change; blobs are
// content-addressed and never overwritten with different data.
func (s *SMB) Put(ctx context.Context, key string, r io.Reader, size int64) error {
	p, err := smbPath(s.base, key)
	if err != nil {
		return err
	}
	dir := smbDir(p)
	tmp := ".upload-" + randSuffix()
	if dir != "" {
		tmp = dir + `\` + tmp
	}
	// Opening the temp file is retryable; the data transfer is not.
	var (
		c *smbConn
		f *smb2.File
	)
	for attempt := 0; attempt < 2; attempt++ {
		if c, err = s.acquire(ctx, attempt > 0); err != nil {
			return err
		}
		sh := c.share.WithContext(ctx)
		if dir != "" {
			err = sh.MkdirAll(dir, 0o755)
		}
		if err == nil {
			f, err = sh.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		}
		if err == nil {
			break
		}
		broken := isSMBBroken(err)
		s.release(c, broken)
		c = nil
		if !broken || ctx.Err() != nil {
			return err
		}
	}
	if c == nil {
		return err
	}
	sh := c.share.WithContext(ctx)
	_, err = io.Copy(f, r)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = sh.Rename(tmp, p)
		if errors.Is(err, fs.ErrExist) {
			// SMB rename does not replace: drop the old object first.
			if err = sh.Remove(p); err == nil || errors.Is(err, fs.ErrNotExist) {
				err = sh.Rename(tmp, p)
			}
		}
	}
	if err != nil {
		_ = sh.Remove(tmp)
	}
	s.release(c, isSMBBroken(err))
	return err
}

// smbReader keeps the session until the file is closed.
type smbReader struct {
	*smb2.File
	once sync.Once
	done func(broken bool)
	err  error
}

func (r *smbReader) Read(p []byte) (int, error) {
	n, err := r.File.Read(p)
	if err != nil && err != io.EOF {
		r.err = err
	}
	return n, err
}

func (r *smbReader) Close() error {
	err := r.File.Close()
	r.once.Do(func() { r.done(isSMBBroken(r.err) || isSMBBroken(err)) })
	return err
}

func (s *SMB) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	p, err := smbPath(s.base, key)
	if err != nil {
		return nil, err
	}
	for attempt := 0; attempt < 2; attempt++ {
		c, err := s.acquire(ctx, attempt > 0)
		if err != nil {
			return nil, err
		}
		sh := c.share.WithContext(ctx)
		f, err := sh.Open(p)
		if err == nil {
			var st os.FileInfo
			if st, err = f.Stat(); err == nil && st.IsDir() {
				f.Close()
				s.release(c, false)
				return nil, ErrNotFound
			}
			if err == nil {
				return &smbReader{File: f, done: func(b bool) { s.release(c, b) }}, nil
			}
			f.Close()
		}
		broken := isSMBBroken(err)
		s.release(c, broken)
		if errors.Is(err, fs.ErrNotExist) {
			return nil, ErrNotFound
		}
		if !broken || ctx.Err() != nil {
			return nil, err
		}
	}
	return nil, fmt.Errorf("smb: get %s: session lost", key)
}

func (s *SMB) Stat(ctx context.Context, key string) (Info, error) {
	p, err := smbPath(s.base, key)
	if err != nil {
		return Info{}, err
	}
	var info Info
	err = s.do(ctx, func(sh *smb2.Share) error {
		st, err := sh.Stat(p)
		if err != nil {
			return err
		}
		if st.IsDir() {
			return fs.ErrNotExist
		}
		info = Info{Key: key, Size: st.Size(), ModTime: st.ModTime()}
		return nil
	})
	if errors.Is(err, fs.ErrNotExist) {
		return Info{}, ErrNotFound
	}
	return info, err
}

func (s *SMB) Delete(ctx context.Context, key string) error {
	p, err := smbPath(s.base, key)
	if err != nil {
		return err
	}
	err = s.do(ctx, func(sh *smb2.Share) error { return sh.Remove(p) })
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

func (s *SMB) List(ctx context.Context, prefix string) ([]string, error) {
	prefix = strings.TrimLeft(prefix, "/")
	if strings.Contains(prefix, "..") || strings.Contains(prefix, `\`) {
		return nil, fmt.Errorf("storage: invalid prefix %q", prefix)
	}
	// Walk from the deepest directory the prefix names.
	start := s.base
	if i := strings.LastIndexByte(prefix, '/'); i > 0 {
		if p, err := smbPath(s.base, prefix[:i]); err == nil {
			start = p
		}
	}
	var keys []string
	err := s.do(ctx, func(sh *smb2.Share) error {
		keys = keys[:0]
		return smbWalk(ctx, sh, start, func(p string) {
			if k := smbKey(s.base, p); strings.HasPrefix(k, prefix) {
				keys = append(keys, k)
			}
		})
	})
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return keys, err
}

func smbWalk(ctx context.Context, sh *smb2.Share, dir string, fn func(string)) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	name := dir
	if name == "" {
		name = "."
	}
	entries, err := sh.ReadDir(name)
	if err != nil {
		return err
	}
	for _, e := range entries {
		n := e.Name()
		if n == "." || n == ".." || strings.HasPrefix(n, ".upload-") {
			continue
		}
		p := n
		if dir != "" {
			p = dir + `\` + n
		}
		if e.IsDir() {
			if err := smbWalk(ctx, sh, p, fn); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
			continue
		}
		fn(p)
	}
	return nil
}
