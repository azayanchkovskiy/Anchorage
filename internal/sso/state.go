package sso

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sync"
	"time"
)

// Stateless OIDC sign-in state (R13-M1) and one-time exchange codes
// (R13-L7).
//
// /start seals a flowState with AES-256-GCM under a random key of this
// process and sends it as the OAuth state parameter: anonymous requests
// store nothing on the server, so they cannot exhaust any table. The state
// carries the hash of the browser binding cookie (anchorage_sso); the
// callback accepts it only together with that cookie. A restart invalidates
// sign-ins in progress (the user simply clicks the button again).
//
// The callback then hands the browser a one-time code (60 s, single use)
// instead of a session token; the web UI redeems it with
// POST /api/v1/auth/sso/exchange, which again requires the binding cookie,
// so an attacker cannot log a victim into the attacker's account by
// sending a crafted #/sso link (login CSRF).

// flowState is the sealed content of the state parameter.
type flowState struct {
	V        int    `json:"v"`
	Provider int64  `json:"p"`
	Nonce    string `json:"n"`
	Verifier string `json:"k"` // PKCE code verifier
	Binding  string `json:"b"` // bindingHash of the browser cookie
	Next     string `json:"x,omitempty"`
	Expires  int64  `json:"e"` // unix seconds
	ID       string `json:"i"` // random, for the single-use check
}

const sealAAD = "anchorage-oidc-state-v1"

// maxStateLen bounds the state parameter accepted by the callback.
const maxStateLen = 2048

type sealer struct{ aead cipher.AEAD }

func newSealer() *sealer {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		panic(err)
	}
	block, err := aes.NewCipher(k)
	if err != nil {
		panic(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	return &sealer{aead: aead}
}

func (s *sealer) seal(fs *flowState) (string, error) {
	pt, err := json.Marshal(fs)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(s.aead.Seal(nonce, nonce, pt, []byte(sealAAD))), nil
}

var errBadState = errors.New("invalid state")

func (s *sealer) open(state string) (*flowState, error) {
	if state == "" || len(state) > maxStateLen {
		return nil, errBadState
	}
	raw, err := base64.RawURLEncoding.DecodeString(state)
	n := s.aead.NonceSize()
	if err != nil || len(raw) < n+s.aead.Overhead() {
		return nil, errBadState
	}
	pt, err := s.aead.Open(nil, raw[:n], raw[n:], []byte(sealAAD))
	if err != nil {
		return nil, errBadState
	}
	fs := &flowState{}
	if err := json.Unmarshal(pt, fs); err != nil {
		return nil, errBadState
	}
	return fs, nil
}

// bindingHash is what the sealed state and the exchange grants keep of the
// binding cookie.
func bindingHash(v string) string {
	h := sha256.Sum256([]byte("anchorage-sso-binding\x00" + v))
	return hex.EncodeToString(h[:])
}

// usedStates remembers the IDs of redeemed states until they expire.
// Entries are only added by callbacks that present a valid sealed state
// and its binding cookie. It is defence in depth (the IdP's authorization
// code is single use and bound to the PKCE verifier), so when the table is
// full the oldest entries are dropped rather than refusing sign-ins.
type usedStates struct {
	mu sync.Mutex
	m  map[string]time.Time
}

const maxUsedStates = 50000

// mark records id and reports whether it was new.
func (u *usedStates) mark(id string, exp, now time.Time) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	if _, seen := u.m[id]; seen {
		return false
	}
	if len(u.m) >= maxUsedStates {
		for k, e := range u.m {
			if !now.Before(e) {
				delete(u.m, k)
			}
		}
		for k := range u.m {
			if len(u.m) < maxUsedStates {
				break
			}
			delete(u.m, k)
		}
	}
	u.m[id] = exp
	return true
}

// ---------- one-time exchange codes ----------

// grantTTL is the lifetime of an exchange code.
const grantTTL = 60 * time.Second

// maxGrants bounds the pending exchange codes. Codes are created only after
// a successful sign-in at the identity provider; when the table is full the
// oldest codes are dropped.
const maxGrants = 10000

type grant struct {
	userID  int64
	method  string
	binding string
	expires time.Time
}

type grants struct {
	mu sync.Mutex
	m  map[string]*grant // sha256(code) -> grant
}

func codeKey(code string) string {
	h := sha256.Sum256([]byte(code))
	return hex.EncodeToString(h[:])
}

// add stores g and returns its code.
func (gs *grants) add(g *grant, now time.Time) string {
	code := randToken(32)
	gs.mu.Lock()
	defer gs.mu.Unlock()
	if len(gs.m) >= maxGrants {
		var oldestK string
		var oldest time.Time
		for k, x := range gs.m {
			if !now.Before(x.expires) {
				delete(gs.m, k)
				continue
			}
			if oldestK == "" || x.expires.Before(oldest) {
				oldestK, oldest = k, x.expires
			}
		}
		if len(gs.m) >= maxGrants && oldestK != "" {
			delete(gs.m, oldestK)
		}
	}
	gs.m[codeKey(code)] = g
	return code
}

// take removes and returns the live grant of code (nil if unknown or
// expired). A code is consumed by its first use, valid or not.
func (gs *grants) take(code string, now time.Time) *grant {
	if code == "" || len(code) > 128 {
		return nil
	}
	gs.mu.Lock()
	defer gs.mu.Unlock()
	k := codeKey(code)
	g := gs.m[k]
	delete(gs.m, k)
	if g == nil || !now.Before(g.expires) {
		return nil
	}
	return g
}
