package sso

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	_ "crypto/sha256" // register SHA-256 for crypto.SHA256
	_ "crypto/sha512" // register SHA-384 / SHA-512
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"
)

// ClockSkew is the tolerance for exp / nbf / iat checks of ID tokens.
const ClockSkew = 60 * time.Second

// maxTokenSize bounds an ID token (header + claims + signature).
const maxTokenSize = 64 << 10

// jwk is one JSON Web Key (only the fields used for RSA / EC signatures).
type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

// verifyKey is a parsed public key of a JWKS.
type verifyKey struct {
	kid string
	alg string // optional restriction from the JWK
	rsa *rsa.PublicKey
	ec  *ecdsa.PublicKey
}

func b64(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
}

// parseJWKS returns the signing keys of a JWKS document (unknown or
// encryption keys are skipped).
func parseJWKS(raw []byte) ([]verifyKey, error) {
	var doc struct {
		Keys []jwk `json:"keys"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("jwks: %w", err)
	}
	var out []verifyKey
	for _, k := range doc.Keys {
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		switch k.Kty {
		case "RSA":
			n, err1 := b64(k.N)
			e, err2 := b64(k.E)
			if err1 != nil || err2 != nil || len(n) < 256 || len(e) == 0 || len(e) > 4 { // RSA >= 2048 bit
				continue
			}
			ev := 0
			for _, b := range e {
				ev = ev<<8 | int(b)
			}
			if ev < 3 {
				continue
			}
			out = append(out, verifyKey{kid: k.Kid, alg: k.Alg, rsa: &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: ev}})
		case "EC":
			var c elliptic.Curve
			switch k.Crv {
			case "P-256":
				c = elliptic.P256()
			case "P-384":
				c = elliptic.P384()
			case "P-521":
				c = elliptic.P521()
			default:
				continue
			}
			x, err1 := b64(k.X)
			y, err2 := b64(k.Y)
			if err1 != nil || err2 != nil {
				continue
			}
			size := (c.Params().BitSize + 7) / 8
			if len(x) != size || len(y) != size {
				continue
			}
			// Validate the point via the uncompressed encoding.
			enc := append(append([]byte{4}, x...), y...)
			pub, err := ecdsa.ParseUncompressedPublicKey(c, enc)
			if err != nil {
				continue
			}
			out = append(out, verifyKey{kid: k.Kid, alg: k.Alg, ec: pub})
		}
	}
	return out, nil
}

// errUnknownKey means the token's kid is not in the JWKS (refresh it).
var errUnknownKey = errors.New("id token: signing key not found")

// algInfo maps an accepted JWS algorithm to its hash and key type.
var algInfo = map[string]struct {
	hash  crypto.Hash
	ec    bool
	curve string
}{
	"RS256": {crypto.SHA256, false, ""},
	"RS384": {crypto.SHA384, false, ""},
	"RS512": {crypto.SHA512, false, ""},
	"ES256": {crypto.SHA256, true, "P-256"},
	"ES384": {crypto.SHA384, true, "P-384"},
	"ES512": {crypto.SHA512, true, "P-521"},
}

// verifyJWS checks the signature of a compact JWS with one of keys and
// returns the decoded payload. Only RS256/384/512 and ES256/384/512 are
// accepted ("none" and HMAC never).
func verifyJWS(token string, keys []verifyKey) ([]byte, error) {
	if len(token) > maxTokenSize {
		return nil, errors.New("id token too large")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("id token: malformed")
	}
	hb, err := b64(parts[0])
	if err != nil {
		return nil, errors.New("id token: malformed header")
	}
	var hdr struct {
		Alg  string `json:"alg"`
		Kid  string `json:"kid"`
		Crit []any  `json:"crit"`
	}
	if err := json.Unmarshal(hb, &hdr); err != nil {
		return nil, errors.New("id token: malformed header")
	}
	if len(hdr.Crit) > 0 {
		return nil, errors.New("id token: unsupported critical header")
	}
	ai, ok := algInfo[hdr.Alg]
	if !ok {
		return nil, fmt.Errorf("id token: algorithm %q not allowed", hdr.Alg)
	}
	sig, err := b64(parts[2])
	if err != nil {
		return nil, errors.New("id token: malformed signature")
	}
	h := ai.hash.New()
	h.Write([]byte(parts[0] + "." + parts[1]))
	digest := h.Sum(nil)

	var candidates []verifyKey
	for _, k := range keys {
		if (k.ec != nil) != ai.ec || (k.alg != "" && k.alg != hdr.Alg) {
			continue
		}
		if ai.ec && k.ec.Curve.Params().Name != ai.curve {
			continue
		}
		if hdr.Kid != "" && k.kid != hdr.Kid {
			continue
		}
		candidates = append(candidates, k)
	}
	if len(candidates) == 0 || (hdr.Kid == "" && len(candidates) > 1) {
		return nil, errUnknownKey
	}
	k := candidates[0]
	if ai.ec {
		size := (k.ec.Curve.Params().BitSize + 7) / 8
		if len(sig) != 2*size {
			return nil, errors.New("id token: bad signature")
		}
		r := new(big.Int).SetBytes(sig[:size])
		s := new(big.Int).SetBytes(sig[size:])
		if !ecdsa.Verify(k.ec, digest, r, s) {
			return nil, errors.New("id token: bad signature")
		}
	} else if err := rsa.VerifyPKCS1v15(k.rsa, ai.hash, digest, sig); err != nil {
		return nil, errors.New("id token: bad signature")
	}
	payload, err := b64(parts[1])
	if err != nil {
		return nil, errors.New("id token: malformed payload")
	}
	return payload, nil
}

// idClaims are the validated standard claims plus the raw claim set.
type idClaims struct {
	Subject string
	Raw     map[string]any
}

// numericDate reads a NumericDate claim (seconds, possibly fractional).
func numericDate(v any) (time.Time, bool) {
	switch x := v.(type) {
	case float64:
		return time.Unix(int64(x), 0), true
	case json.Number:
		f, err := x.Float64()
		return time.Unix(int64(f), 0), err == nil
	}
	return time.Time{}, false
}

// validateClaims checks iss, aud/azp, exp, nbf, iat and nonce of an ID
// token payload.
func validateClaims(payload []byte, issuer, clientID, nonce string, now time.Time) (*idClaims, error) {
	dec := json.NewDecoder(strings.NewReader(string(payload)))
	dec.UseNumber()
	var raw map[string]any
	if err := dec.Decode(&raw); err != nil {
		return nil, errors.New("id token: malformed claims")
	}
	str := func(k string) string { s, _ := raw[k].(string); return s }
	if str("iss") != issuer {
		return nil, fmt.Errorf("id token: issuer %q does not match %q", str("iss"), issuer)
	}
	var aud []string
	switch a := raw["aud"].(type) {
	case string:
		aud = []string{a}
	case []any:
		for _, x := range a {
			if s, ok := x.(string); ok {
				aud = append(aud, s)
			}
		}
	}
	found := false
	for _, a := range aud {
		if a == clientID {
			found = true
		}
	}
	if !found {
		return nil, errors.New("id token: audience does not contain the client ID")
	}
	if azp := str("azp"); (len(aud) > 1 || azp != "") && azp != clientID {
		return nil, errors.New("id token: authorized party (azp) is not this client")
	}
	exp, ok := numericDate(raw["exp"])
	if !ok {
		return nil, errors.New("id token: exp is missing")
	}
	if !now.Before(exp.Add(ClockSkew)) {
		return nil, errors.New("id token: expired")
	}
	if v, present := raw["nbf"]; present {
		nbf, ok := numericDate(v)
		if !ok || now.Add(ClockSkew).Before(nbf) {
			return nil, errors.New("id token: not valid yet (nbf)")
		}
	}
	if v, present := raw["iat"]; present {
		iat, ok := numericDate(v)
		if !ok || now.Add(ClockSkew).Before(iat) {
			return nil, errors.New("id token: issued in the future (iat)")
		}
	}
	if nonce == "" || str("nonce") != nonce {
		return nil, errors.New("id token: nonce mismatch")
	}
	sub := str("sub")
	if sub == "" || len(sub) > 255 {
		return nil, errors.New("id token: sub is missing")
	}
	return &idClaims{Subject: sub, Raw: raw}, nil
}
