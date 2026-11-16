package secrets

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestRoundTripAndKeyFile(t *testing.T) {
	kf := filepath.Join(t.TempDir(), "secret.key")
	b, err := Load("", kf)
	if err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(kf); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("key file: %v %v", st, err)
	}
	ct, err := b.Encrypt("s3cr3t")
	if err != nil || ct == "s3cr3t" {
		t.Fatalf("encrypt: %q %v", ct, err)
	}
	b2, _ := Load("", kf) // same key file → same key
	if pt, err := b2.Decrypt(ct); err != nil || pt != "s3cr3t" {
		t.Fatalf("decrypt: %q %v", pt, err)
	}
	other, _ := New("other")
	if _, err := other.Decrypt(ct); err != ErrDecrypt {
		t.Fatalf("wrong key must fail, got %v", err)
	}
	if _, err := b.Decrypt("plain"); err != ErrDecrypt {
		t.Fatal("plaintext must not decrypt")
	}
	if e, _ := b.Encrypt(""); e != "" {
		t.Fatal("empty stays empty")
	}
}

// R13 S7: concurrent first starts agree on one key and never read a
// partial file; a short configured key is flagged weak; broad permissions
// of an existing key file are tightened.
func TestKeyFileConcurrentCreate(t *testing.T) {
	kf := filepath.Join(t.TempDir(), "sub", "secret.key")
	const n = 16
	boxes := make([]*Box, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			boxes[i], errs[i] = Load("", kf)
		}(i)
	}
	wg.Wait()
	ct, _ := boxes[0].Encrypt("x")
	for i := 0; i < n; i++ {
		if errs[i] != nil {
			t.Fatalf("load %d: %v", i, errs[i])
		}
		if pt, err := boxes[i].Decrypt(ct); err != nil || pt != "x" {
			t.Fatalf("box %d uses another key: %v", i, err)
		}
	}
	if left, _ := filepath.Glob(filepath.Join(filepath.Dir(kf), ".secret.key-*")); len(left) != 0 {
		t.Fatalf("temp files left: %v", left)
	}
	if st, _ := os.Stat(kf); st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode())
	}
}

func TestWeakKeyAndPermTightening(t *testing.T) {
	b, err := Load("short", "")
	if err != nil || !b.Weak() {
		t.Fatalf("short key must be weak: %v", err)
	}
	b, err = Load(strings.Repeat("k", MinKeyLen), "")
	if err != nil || b.Weak() {
		t.Fatalf("32-byte key is not weak: %v", err)
	}
	kf := filepath.Join(t.TempDir(), "secret.key")
	if err := os.WriteFile(kf, []byte("existing-key\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	os.Chmod(kf, 0o644)
	if _, err := Load("", kf); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(kf); st.Mode().Perm() != 0o600 {
		t.Fatalf("perms not tightened: %v", st.Mode())
	}
	empty := filepath.Join(t.TempDir(), "secret.key")
	os.WriteFile(empty, nil, 0o600)
	if _, err := Load("", empty); err == nil {
		t.Fatal("empty key file must be an error")
	}
}
