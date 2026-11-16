package sso

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// OpenID Connect relying party (authorization code flow with PKCE S256,
// state and nonce), implemented with the standard library.
//
// Pending sign-ins are stateless (R13-M1): the state parameter is an
// AEAD-sealed blob (flowState, see state.go) holding the provider, nonce,
// PKCE verifier, next route, expiry and the hash of the browser binding
// cookie, so anonymous /start requests store nothing on the server.

const (
	discoveryTTL   = time.Hour
	jwksTTL        = time.Hour
	jwksMinRefetch = time.Minute
	// fetchFailTTL caches a failed discovery / JWKS fetch (R13-L9), so an
	// unreachable IdP is not hammered by every sign-in attempt.
	fetchFailTTL = 30 * time.Second
	pendingTTL   = 10 * time.Minute
	maxDocBytes  = 1 << 20
)

// discovery is the subset of the OpenID Provider metadata we use.
type discovery struct {
	Issuer                string   `json:"issuer"`
	AuthorizationEndpoint string   `json:"authorization_endpoint"`
	TokenEndpoint         string   `json:"token_endpoint"`
	UserinfoEndpoint      string   `json:"userinfo_endpoint"`
	JWKSURI               string   `json:"jwks_uri"`
	IDTokenSigningAlgs    []string `json:"id_token_signing_alg_values_supported"`
}

type discoEntry struct {
	doc     *discovery
	err     error
	fetched time.Time
}

type jwksEntry struct {
	keys    []verifyKey
	fetched time.Time
	failed  time.Time // last failed fetch
	err     error
}

// flight is one in-progress fetch shared by concurrent callers.
type flight struct {
	done chan struct{}
	val  any
	err  error
}

type oidcClient struct {
	http *http.Client
	now  func() time.Time

	mu      sync.Mutex
	disco   map[string]discoEntry // issuer (+ insecure flag) -> metadata
	jwks    map[string]jwksEntry  // jwks_uri -> keys
	flights map[string]*flight
	fetches int // network fetches started (tests)

	seal *sealer
	used usedStates
}

func newOIDCClient() *oidcClient {
	return &oidcClient{
		http:    &http.Client{Timeout: 15 * time.Second},
		now:     time.Now,
		disco:   map[string]discoEntry{},
		jwks:    map[string]jwksEntry{},
		flights: map[string]*flight{},
		seal:    newSealer(),
		used:    usedStates{m: map[string]time.Time{}},
	}
}

func randToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func pkceChallenge(verifier string) string {
	s := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(s[:])
}

// once runs fn for key unless a call for key is already in progress, in
// which case it waits for that call's result (singleflight, R13-L9).
func (c *oidcClient) once(key string, fn func() (any, error)) (any, error) {
	c.mu.Lock()
	if f, ok := c.flights[key]; ok {
		c.mu.Unlock()
		<-f.done
		return f.val, f.err
	}
	f := &flight{done: make(chan struct{})}
	c.flights[key] = f
	c.fetches++
	c.mu.Unlock()
	f.val, f.err = fn()
	c.mu.Lock()
	delete(c.flights, key)
	c.mu.Unlock()
	close(f.done)
	return f.val, f.err
}

func (c *oidcClient) getJSON(ctx context.Context, rawURL, bearer string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxDocBytes+1))
	if err != nil {
		return err
	}
	if len(body) > maxDocBytes {
		return fmt.Errorf("%s: response too large", rawURL)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: HTTP %d", rawURL, resp.StatusCode)
	}
	if raw, ok := v.(*[]byte); ok {
		*raw = body
		return nil
	}
	if err := json.Unmarshal(body, v); err != nil {
		return fmt.Errorf("%s: %w", rawURL, err)
	}
	return nil
}

// absURL reports whether s is an absolute https URL (http too with
// allowInsecure, R13-L8).
func absURL(s string, allowInsecure bool) bool {
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "https" || (allowInsecure && u.Scheme == "http")) && u.Host != ""
}

// trimSlash removes one trailing slash: issuers are compared after trimming
// one slash on both sides (R13-INFO), and the token's iss must then equal
// the issuer exactly as discovery reports it.
func trimSlash(s string) string { return strings.TrimSuffix(s, "/") }

// discover returns the provider metadata (cached for discoveryTTL unless
// fresh is set; failures are cached for fetchFailTTL). The discovered issuer
// must equal the configured one (up to one trailing slash) and every
// endpoint must be https unless allowInsecure.
func (c *oidcClient) discover(ctx context.Context, issuer string, allowInsecure, fresh bool) (*discovery, error) {
	key := issuer
	if allowInsecure {
		key += "\x00insecure"
	}
	if !absURL(issuer, allowInsecure) {
		return nil, errors.New("discovery: the issuer must be an https URL (or set allow_insecure)")
	}
	c.mu.Lock()
	e, ok := c.disco[key]
	c.mu.Unlock()
	if ok && !fresh {
		age := c.now().Sub(e.fetched)
		if e.err == nil && age < discoveryTTL {
			return e.doc, nil
		}
		if e.err != nil && age < fetchFailTTL {
			return nil, e.err
		}
	}
	v, err := c.once("disco:"+key, func() (any, error) {
		fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), c.http.Timeout+time.Second)
		defer cancel()
		d, err := c.fetchDiscovery(fctx, issuer, allowInsecure)
		c.mu.Lock()
		c.disco[key] = discoEntry{doc: d, err: err, fetched: c.now()}
		c.mu.Unlock()
		return d, err
	})
	if err != nil {
		return nil, err
	}
	return v.(*discovery), nil
}

func (c *oidcClient) fetchDiscovery(ctx context.Context, issuer string, allowInsecure bool) (*discovery, error) {
	d := &discovery{}
	if err := c.getJSON(ctx, trimSlash(issuer)+"/.well-known/openid-configuration", "", d); err != nil {
		return nil, fmt.Errorf("discovery: %w", err)
	}
	if d.Issuer == "" || trimSlash(d.Issuer) != trimSlash(issuer) {
		return nil, fmt.Errorf("discovery: issuer %q does not match the configured %q", d.Issuer, issuer)
	}
	if !absURL(d.AuthorizationEndpoint, allowInsecure) || !absURL(d.TokenEndpoint, allowInsecure) || !absURL(d.JWKSURI, allowInsecure) {
		if !allowInsecure && absURL(d.AuthorizationEndpoint, true) && absURL(d.TokenEndpoint, true) && absURL(d.JWKSURI, true) {
			return nil, errors.New("discovery: an endpoint uses http:// (set allow_insecure to accept it)")
		}
		return nil, errors.New("discovery: authorization_endpoint, token_endpoint and jwks_uri are required")
	}
	if d.UserinfoEndpoint != "" && !absURL(d.UserinfoEndpoint, allowInsecure) {
		d.UserinfoEndpoint = ""
	}
	return d, nil
}

// keys returns the JWKS signing keys (cached; refetched when stale, when
// fresh is set, or at most once a minute when a key is missing). A failed
// fetch is not retried for fetchFailTTL; cached keys keep being served.
func (c *oidcClient) keys(ctx context.Context, jwksURI string, fresh bool) ([]verifyKey, error) {
	c.mu.Lock()
	e, ok := c.jwks[jwksURI]
	c.mu.Unlock()
	now := c.now()
	age := now.Sub(e.fetched)
	if ok && len(e.keys) > 0 && age < jwksTTL && (!fresh || age < jwksMinRefetch) {
		return e.keys, nil
	}
	if ok && !e.failed.IsZero() && now.Sub(e.failed) < fetchFailTTL {
		if len(e.keys) > 0 {
			return e.keys, nil
		}
		return nil, e.err
	}
	v, err := c.once("jwks:"+jwksURI, func() (any, error) {
		fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), c.http.Timeout+time.Second)
		defer cancel()
		var raw []byte
		err := c.getJSON(fctx, jwksURI, "", &raw)
		var ks []verifyKey
		if err == nil {
			ks, err = parseJWKS(raw)
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		cur := c.jwks[jwksURI]
		if err != nil {
			cur.failed, cur.err = c.now(), fmt.Errorf("jwks: %w", err)
			c.jwks[jwksURI] = cur
			if len(cur.keys) > 0 {
				return cur.keys, nil // keep serving the cached keys while the IdP is unreachable
			}
			return nil, cur.err
		}
		c.jwks[jwksURI] = jwksEntry{keys: ks, fetched: c.now()}
		return ks, nil
	})
	if err != nil {
		return nil, err
	}
	return v.([]verifyKey), nil
}

// begin seals a new authorization request and returns the IdP URL.
// binding is the value of the browser binding cookie.
func (c *oidcClient) begin(ctx context.Context, providerID int64, cfg *Config, redirectURI, binding, next string) (string, error) {
	d, err := c.discover(ctx, cfg.IssuerURL, cfg.AllowInsecure, false)
	if err != nil {
		return "", err
	}
	fs := &flowState{V: 1, Provider: providerID, Nonce: randToken(24), Verifier: randToken(48), Binding: bindingHash(binding),
		Next: next, Expires: c.now().Add(pendingTTL).Unix(), ID: randToken(12)}
	state, err := c.seal.seal(fs)
	if err != nil {
		return "", err
	}
	u, err := url.Parse(d.AuthorizationEndpoint)
	if err != nil {
		return "", err
	}
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", cfg.ClientID)
	q.Set("redirect_uri", redirectURI)
	q.Set("scope", cfg.Scopes)
	q.Set("state", state)
	q.Set("nonce", fs.Nonce)
	q.Set("code_challenge", pkceChallenge(fs.Verifier))
	q.Set("code_challenge_method", "S256")
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// take opens state, checks its expiry and marks it used (a state works
// once). It returns nil for a forged, expired or replayed state.
func (c *oidcClient) take(state string) *flowState {
	fs, err := c.seal.open(state)
	if err != nil || fs.V != 1 {
		return nil
	}
	now := c.now()
	exp := time.Unix(fs.Expires, 0)
	if !now.Before(exp) {
		return nil
	}
	if !c.used.mark(fs.ID, exp, now) {
		return nil
	}
	return fs
}

// tokenResponse is the token endpoint answer.
type tokenResponse struct {
	IDToken     string `json:"id_token"`
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	Error       string `json:"error"`
	ErrorDesc   string `json:"error_description"`
}

// exchange redeems the authorization code and returns the validated ID
// token claims plus the access token.
func (c *oidcClient) exchange(ctx context.Context, cfg *Config, p *flowState, code, redirectURI string) (*idClaims, string, *discovery, error) {
	d, err := c.discover(ctx, cfg.IssuerURL, cfg.AllowInsecure, false)
	if err != nil {
		return nil, "", nil, err
	}
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", redirectURI)
	form.Set("client_id", cfg.ClientID)
	if cfg.ClientSecret != "" {
		form.Set("client_secret", cfg.ClientSecret)
	}
	form.Set("code_verifier", p.Verifier)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, "", nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, "", nil, fmt.Errorf("token endpoint: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxDocBytes))
	if err != nil {
		return nil, "", nil, err
	}
	var tr tokenResponse
	_ = json.Unmarshal(body, &tr)
	if resp.StatusCode != http.StatusOK || tr.IDToken == "" {
		msg := tr.Error
		if msg == "" {
			msg = fmt.Sprintf("HTTP %d", resp.StatusCode)
		}
		return nil, "", nil, fmt.Errorf("token endpoint: %s", msg)
	}
	keys, err := c.keys(ctx, d.JWKSURI, false)
	if err != nil {
		return nil, "", nil, err
	}
	payload, err := verifyJWS(tr.IDToken, keys)
	if errors.Is(err, errUnknownKey) {
		// Key rotation: refetch the JWKS (rate limited) and retry once.
		if keys, err = c.keys(ctx, d.JWKSURI, true); err == nil {
			payload, err = verifyJWS(tr.IDToken, keys)
		}
	}
	if err != nil {
		return nil, "", nil, err
	}
	// The token's iss must equal the issuer exactly as discovery reports it
	// (which matched the configured one up to one trailing slash).
	claims, err := validateClaims(payload, d.Issuer, cfg.ClientID, p.Nonce, c.now())
	if err != nil {
		return nil, "", nil, err
	}
	return claims, tr.AccessToken, d, nil
}

// userinfo fetches the UserInfo claims; sub must match the ID token.
func (c *oidcClient) userinfo(ctx context.Context, d *discovery, accessToken, sub string) (map[string]any, error) {
	if d.UserinfoEndpoint == "" || accessToken == "" {
		return nil, errors.New("userinfo endpoint is not available")
	}
	var raw []byte
	if err := c.getJSON(ctx, d.UserinfoEndpoint, accessToken, &raw); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("userinfo: %w", err)
	}
	if s, _ := m["sub"].(string); s != sub {
		return nil, errors.New("userinfo: sub does not match the ID token")
	}
	return m, nil
}

// claimString reads a string claim; a dotted name walks nested objects.
func claimString(m map[string]any, name string) string {
	v := claimValue(m, name)
	s, _ := v.(string)
	return s
}

func claimValue(m map[string]any, name string) any {
	if v, ok := m[name]; ok {
		return v
	}
	cur := any(m)
	for _, part := range strings.Split(name, ".") {
		obj, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = obj[part]
	}
	return cur
}

// claimGroups reads a groups claim: a list of strings or one string.
func claimGroups(m map[string]any, name string) ([]string, bool) {
	switch v := claimValue(m, name).(type) {
	case []any:
		var out []string
		for _, x := range v {
			if s, ok := x.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out, true
	case string:
		if v == "" {
			return nil, true
		}
		return []string{v}, true
	}
	return nil, false
}
