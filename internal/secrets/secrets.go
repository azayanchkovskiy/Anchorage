// Package secrets encrypts small secrets stored in the database (SSO client
// secrets, LDAP bind passwords, S3/SMB credentials) with AES-256-GCM.
//
// The key comes from ANCHORAGE_SECRET_KEY / config secret_key (any string,
// hashed to 32 bytes). Without it a random key is generated once and kept in
// a 0600 file next to the database, so a copied database alone does not
// reveal the secrets.
//
// Future work: bind each ciphertext to its row (table/column/id as GCM
// additional data) so a value cannot be copied between rows; today all
// values share the "enc:v1:" additional data.
package secrets

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
)

// MinKeyLen is the recommended minimum length of ANCHORAGE_SECRET_KEY;
// shorter keys work but are reported as weak (Box.Weak).
const MinKeyLen = 32

// prefix marks encrypted values so plaintext is never mistaken for ciphertext.
const prefix = "enc:v1:"

var ErrDecrypt = errors.New("secrets: cannot decrypt (wrong key or corrupted value)")

type Box struct {
	aead cipher.AEAD
	weak bool
}

// Weak reports that the configured key is shorter than MinKeyLen bytes.
func (b *Box) Weak() bool { return b != nil && b.weak }

// New derives the key from secret (any non-empty string).
func New(secret string) (*Box, error) {
	if secret == "" {
		return nil, errors.New("secrets: empty key")
	}
	k := sha256.Sum256([]byte(secret))
	block, err := aes.NewCipher(k[:])
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Box{aead: aead}, nil
}

// Load returns a Box for the configured secret, or for the key stored in
// keyFile (created with a random key if missing).
//
// A configured secret shorter than MinKeyLen bytes is accepted but logged
// as weak (Box.Weak). The key file is created atomically (written to a
// temporary file, synced, then hard-linked into place), so a concurrent
// Load never reads a partial file and two processes agree on one key; an
// existing key file readable by group/others is tightened to 0600.
func Load(secret, keyFile string) (*Box, error) {
	if secret != "" {
		b, err := New(secret)
		if err != nil {
			return nil, err
		}
		if len(secret) < MinKeyLen {
			b.weak = true
			slog.Warn("secrets: ANCHORAGE_SECRET_KEY / secret_key is shorter than the recommended 32 bytes; use a long random value (e.g. openssl rand -base64 32)",
				"length", len(secret))
		}
		return b, nil
	}
	b, err := os.ReadFile(keyFile)
	if errors.Is(err, os.ErrNotExist) {
		key, err := createKeyFile(keyFile)
		if err != nil {
			return nil, err
		}
		return New(key)
	}
	if err != nil {
		return nil, fmt.Errorf("secrets: read key file: %w", err)
	}
	tightenPerms(keyFile)
	key := strings.TrimSpace(string(b))
	if key == "" {
		return nil, fmt.Errorf("secrets: key file %s is empty — restore it from a backup (stored secrets cannot be decrypted without it)", keyFile)
	}
	return New(key)
}

// tightenPerms makes an existing key file 0600 if it is group/other accessible.
func tightenPerms(keyFile string) {
	st, err := os.Stat(keyFile)
	if err != nil || st.Mode().Perm()&0o077 == 0 {
		return
	}
	slog.Warn("secrets: key file was accessible to other users; permissions tightened to 0600", "file", keyFile, "mode", st.Mode().Perm().String())
	if err := os.Chmod(keyFile, 0o600); err != nil {
		slog.Warn("secrets: cannot tighten key file permissions", "file", keyFile, "err", err)
	}
}

// createKeyFile generates a random key and publishes it at keyFile
// atomically; if another process wins the race its key is returned.
func createKeyFile(keyFile string) (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	key := base64.RawStdEncoding.EncodeToString(raw)
	dir := filepath.Dir(keyFile)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp(dir, ".secret.key-*")
	if err != nil {
		return "", fmt.Errorf("secrets: create key file: %w", err)
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return "", err
	}
	if _, err := tmp.WriteString(key + "\n"); err != nil {
		tmp.Close()
		return "", err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	// link fails if keyFile exists: never replaces a key another process
	// has already published.
	if err := os.Link(tmp.Name(), keyFile); err != nil {
		if !errors.Is(err, os.ErrExist) {
			return "", fmt.Errorf("secrets: create key file: %w", err)
		}
		b, rerr := os.ReadFile(keyFile)
		if rerr != nil {
			return "", fmt.Errorf("secrets: read key file: %w", rerr)
		}
		if k := strings.TrimSpace(string(b)); k != "" {
			return k, nil
		}
		return "", fmt.Errorf("secrets: key file %s is empty", keyFile)
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return key, nil
}

// Encrypt returns "enc:v1:<base64(nonce|ciphertext)>". An empty string stays empty.
func (b *Box) Encrypt(plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	nonce := make([]byte, b.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	ct := b.aead.Seal(nonce, nonce, []byte(plain), []byte(prefix))
	return prefix + base64.RawStdEncoding.EncodeToString(ct), nil
}

// Decrypt reverses Encrypt. An empty string stays empty.
func (b *Box) Decrypt(v string) (string, error) {
	if v == "" {
		return "", nil
	}
	if !strings.HasPrefix(v, prefix) {
		return "", ErrDecrypt
	}
	raw, err := base64.RawStdEncoding.DecodeString(strings.TrimPrefix(v, prefix))
	if err != nil || len(raw) < b.aead.NonceSize() {
		return "", ErrDecrypt
	}
	n := b.aead.NonceSize()
	pt, err := b.aead.Open(nil, raw[:n], raw[n:], []byte(prefix))
	if err != nil {
		return "", ErrDecrypt
	}
	return string(pt), nil
}
