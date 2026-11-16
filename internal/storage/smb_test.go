package storage

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strconv"
	"testing"
	"time"
)

func TestSMBBasePath(t *testing.T) {
	for in, want := range map[string]string{
		"":                 "",
		"/":                "",
		`\`:                "",
		"anchorage":        "anchorage",
		"/anchorage/prod/": `anchorage\prod`,
		`\a\.\b\`:          `a\b`,
		" a/b ":            `a\b`,
	} {
		got, err := SMBBasePath(in)
		if err != nil || got != want {
			t.Errorf("SMBBasePath(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"..", "a/../b", `a\..\b`} {
		if _, err := SMBBasePath(bad); err == nil {
			t.Errorf("SMBBasePath(%q): expected error", bad)
		}
	}
}

func TestSMBPathMapping(t *testing.T) {
	cases := []struct{ base, key, want string }{
		{"", "docker/blobs/sha256/ab/abcdef", `docker\blobs\sha256\ab\abcdef`},
		{`anchorage\prod`, "packages/pypi/p/foo/1.0/foo-1.0.tar.gz", `anchorage\prod\packages\pypi\p\foo\1.0\foo-1.0.tar.gz`},
		{"x", "/abs/key", `x\abs\key`},
		{"", "a//b", `a\b`},
	}
	for _, c := range cases {
		got, err := smbPath(c.base, c.key)
		if err != nil || got != c.want {
			t.Errorf("smbPath(%q, %q) = %q, %v; want %q", c.base, c.key, got, err, c.want)
			continue
		}
		if k := smbKey(c.base, got); k != stripSlashes(c.key) {
			t.Errorf("smbKey(%q, %q) = %q", c.base, got, k)
		}
	}
	for _, bad := range []string{"", "/", "../etc/passwd", "a/../../b", `a\b`} {
		if _, err := smbPath("base", bad); err == nil {
			t.Errorf("smbPath(%q): expected error", bad)
		}
	}
	if d := smbDir(`a\b\c`); d != `a\b` {
		t.Errorf("smbDir = %q", d)
	}
	if d := smbDir("c"); d != "" {
		t.Errorf("smbDir(c) = %q", d)
	}
}

func stripSlashes(k string) string {
	out := []byte{}
	for i := 0; i < len(k); i++ {
		if k[i] == '/' && (len(out) == 0 || out[len(out)-1] == '/') {
			continue
		}
		out = append(out, k[i])
	}
	return string(out)
}

func TestSMBBrokenClassification(t *testing.T) {
	for _, err := range []error{nil, fs.ErrNotExist, &fs.PathError{Op: "open", Err: fs.ErrNotExist}, fs.ErrPermission, context.Canceled} {
		if isSMBBroken(err) {
			t.Errorf("isSMBBroken(%v) = true", err)
		}
	}
	if !isSMBBroken(errors.New("connection reset by peer")) {
		t.Error("transport error must count as broken")
	}
}

func TestNewSMBValidation(t *testing.T) {
	ctx := context.Background()
	for _, c := range []SMBConfig{
		{Share: "s", User: "u"},
		{Host: "h", User: "u"},
		{Host: "h", Share: "s"},
		{Host: "h", Share: "a/b", User: "u"},
		{Host: "h", Share: "s", User: "u", Path: "../x"},
	} {
		if _, err := NewSMB(ctx, c); err == nil {
			t.Errorf("NewSMB(%+v): expected error", c)
		}
	}
	// Nothing listens there: a clear connection error, quickly.
	start := time.Now()
	_, err := NewSMB(ctx, SMBConfig{Host: "127.0.0.1", Port: 1, Share: "s", User: "u", DialTimeout: 2 * time.Second})
	if err == nil || time.Since(start) > 10*time.Second {
		t.Fatalf("NewSMB to closed port: %v after %v", err, time.Since(start))
	}
}

// TestSMBConformance runs against a real SMB server, configured by
// ANCHORAGE_TEST_SMB_HOST, _SHARE, _USER, _PASSWORD (optional: _PORT,
// _DOMAIN). For example:
//
//	docker run -d -p 1445:445 dperson/samba -u "u;p" -s "share;/share;yes;no;no;u"
//	ANCHORAGE_TEST_SMB_HOST=127.0.0.1 ANCHORAGE_TEST_SMB_PORT=1445 \
//	ANCHORAGE_TEST_SMB_SHARE=share ANCHORAGE_TEST_SMB_USER=u ANCHORAGE_TEST_SMB_PASSWORD=p go test ./internal/storage
func TestSMBConformance(t *testing.T) {
	env := func(k string) string { return os.Getenv("ANCHORAGE_TEST_SMB_" + k) }
	if env("HOST") == "" || env("SHARE") == "" || env("USER") == "" {
		t.Skip("ANCHORAGE_TEST_SMB_HOST/_SHARE/_USER/_PASSWORD not set")
	}
	port, _ := strconv.Atoi(env("PORT"))
	ctx := context.Background()
	cfg := SMBConfig{
		Host: env("HOST"), Port: port, Share: env("SHARE"), Domain: env("DOMAIN"),
		User: env("USER"), Password: env("PASSWORD"),
		Path: fmt.Sprintf("anchorage-test/%d", time.Now().UnixNano()),
	}
	d, err := NewSMB(ctx, cfg)
	if err != nil {
		t.Fatalf("NewSMB: %v", err)
	}
	t.Cleanup(func() {
		keys, _ := d.List(ctx, "")
		for _, k := range keys {
			_ = d.Delete(ctx, k)
		}
		d.Close()
	})
	testDriver(t, d)

	t.Run("ReconnectAfterBrokenSession", func(t *testing.T) {
		// Kill every pooled TCP connection behind the driver's back.
		d.mu.Lock()
		for _, c := range d.idle {
			c.tcp.Close()
		}
		d.mu.Unlock()
		if _, err := d.List(ctx, ""); err != nil {
			t.Fatalf("List after broken session: %v", err)
		}
	})
}
