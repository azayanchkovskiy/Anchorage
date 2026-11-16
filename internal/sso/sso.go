// Package sso implements sign-in: web UI sessions (password and LDAP),
// OpenID Connect (Keycloak, GitLab, any OIDC provider), LDAP directories,
// group-to-role mappings with just-in-time user provisioning, per-user CLI
// secrets and the administration API of identity providers.
//
// Routes:
//
//	GET    /api/v1/auth/providers                    enabled providers (public, for the login page)
//	POST   /api/v1/auth/login                        {username,password} -> session cookie (+ token for API clients)
//	POST   /api/v1/auth/logout                       ends the current session, clears the cookie
//	GET    /api/v1/auth/oidc/{id}/start              redirect to the IdP
//	GET    /api/v1/auth/oidc/{id}/callback           IdP redirect target -> /#/sso?code=…
//	POST   /api/v1/auth/sso/exchange                 {code} -> session cookie + token (needs the anchorage_sso cookie)
//	POST   /api/v1/me/cli-secret                     {password} new CLI secret (shown once)
//	DELETE /api/v1/me/cli-secret                     revoke the CLI secret
//	DELETE /api/v1/users/{id}/sessions               (users) end every session of a user
//	DELETE /api/v1/users/{id}/cli-secret             (users) revoke a user's CLI secret
//	GET    /api/v1/admin/auth/providers              (admin) list
//	POST   /api/v1/admin/auth/providers              (admin) create
//	GET    /api/v1/admin/auth/providers/{id}         (admin)
//	PUT    /api/v1/admin/auth/providers/{id}         (admin)
//	DELETE /api/v1/admin/auth/providers/{id}         (admin)
//	POST   /api/v1/admin/auth/providers/{id}/test    (admin) check connection
//	GET    /api/v1/admin/auth/providers/{id}/mappings (admin)
//	PUT    /api/v1/admin/auth/providers/{id}/mappings (admin) replace
package sso

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"anchorage/internal/app"
	"anchorage/internal/auth"
	"anchorage/internal/store"
)

const maxBody = 1 << 20

// Module serves the sign-in and identity provider endpoints.
type Module struct {
	d        *app.Deps
	oidc     *oidcClient
	grants   grants       // one-time codes of finished OIDC sign-ins
	dialLDAP ldapDialFunc // tests replace the LDAP connection
}

func New(d *app.Deps) *Module {
	return &Module{d: d, oidc: newOIDCClient(), grants: grants{m: map[string]*grant{}}}
}

func (s *Module) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/auth/providers", s.publicProviders)
	mux.HandleFunc("POST /api/v1/auth/login", s.login)
	mux.HandleFunc("POST /api/v1/auth/logout", s.logout)
	mux.HandleFunc("GET /api/v1/auth/oidc/{id}/start", s.oidcStart)
	mux.HandleFunc("GET /api/v1/auth/oidc/{id}/callback", s.oidcCallback)
	mux.HandleFunc("POST /api/v1/auth/sso/exchange", s.ssoExchange)
	mux.HandleFunc("POST /api/v1/me/cli-secret", s.newCLISecret)
	mux.HandleFunc("DELETE /api/v1/me/cli-secret", s.deleteCLISecret)
	mux.HandleFunc("DELETE /api/v1/users/{id}/sessions", s.adminEndSessions)
	mux.HandleFunc("DELETE /api/v1/users/{id}/cli-secret", s.adminRevokeCLISecret)

	mux.HandleFunc("GET /api/v1/admin/auth/providers", s.listProviders)
	mux.HandleFunc("POST /api/v1/admin/auth/providers", s.createProvider)
	mux.HandleFunc("GET /api/v1/admin/auth/providers/{id}", s.getProvider)
	mux.HandleFunc("PUT /api/v1/admin/auth/providers/{id}", s.updateProvider)
	mux.HandleFunc("DELETE /api/v1/admin/auth/providers/{id}", s.deleteProvider)
	mux.HandleFunc("POST /api/v1/admin/auth/providers/{id}/test", s.testProvider)
	mux.HandleFunc("GET /api/v1/admin/auth/providers/{id}/mappings", s.getMappings)
	mux.HandleFunc("PUT /api/v1/admin/auth/providers/{id}/mappings", s.putMappings)
}

// ---------- helpers ----------

func principal(r *http.Request) *auth.Principal { return auth.FromContext(r.Context()) }

func deny(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Requested-With") != "" {
		if !principal(r).Authenticated() {
			app.WriteError(w, http.StatusUnauthorized, "authentication required")
		} else {
			app.WriteError(w, http.StatusForbidden, "forbidden")
		}
		return
	}
	app.Deny(w, r)
}

func requireCap(w http.ResponseWriter, r *http.Request, c auth.Capability) bool {
	if !principal(r).Has(c) {
		deny(w, r)
		return false
	}
	return true
}

func badRequest(w http.ResponseWriter, msg string) { app.WriteError(w, http.StatusBadRequest, msg) }

func (s *Module) internal(w http.ResponseWriter, r *http.Request, err error) {
	if s.d.Log != nil {
		s.d.Log.Error("sso", "path", r.URL.Path, "err", err)
	}
	app.WriteError(w, http.StatusInternalServerError, "internal error")
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || (mt != "application/json" && !strings.HasSuffix(mt, "+json")) {
		app.WriteError(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
		return false
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	if err := dec.Decode(v); err != nil {
		var mbe *http.MaxBytesError
		var ne net.Error
		if errors.As(err, &mbe) {
			app.WriteError(w, http.StatusRequestEntityTooLarge, "request body too large")
		} else if errors.As(err, &ne) && ne.Timeout() {
			app.WriteError(w, http.StatusRequestTimeout, "request body timeout")
		} else if errors.Is(err, io.EOF) {
			badRequest(w, "request body is required")
		} else {
			badRequest(w, "invalid JSON: "+err.Error())
		}
		return false
	}
	return true
}

func pathID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		badRequest(w, "invalid id")
		return 0, false
	}
	return id, true
}

func (s *Module) auditReq(r *http.Request, action, resource, detail string) {
	s.audit(r.Context(), principal(r).Name, nil, action, resource, detail)
}

// externalBase is the configured external URL of the server, "" when it is
// not set. The OIDC redirect URI is never derived from the request's Host
// header (R13-L6): a forged Host would send authorization codes elsewhere.
func (s *Module) externalBase() string {
	if s.d.Config != nil && s.d.Config.ExternalURL != "" {
		return strings.TrimRight(s.d.Config.ExternalURL, "/")
	}
	return ""
}

// RedirectURL is the OIDC redirect URI of provider id.
func RedirectURL(base string, id int64) string {
	return strings.TrimRight(base, "/") + "/api/v1/auth/oidc/" + strconv.FormatInt(id, 10) + "/callback"
}

// ---------- sessions ----------

type loginUser struct {
	Name       string           `json:"name"`
	SystemRole store.SystemRole `json:"system_role"`
	IsAdmin    bool             `json:"is_admin"`
}

func (s *Module) login(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if !decode(w, r, &body) {
		return
	}
	name := strings.TrimSpace(body.Username)
	if name == "" || body.Password == "" || len(name) > 256 || len(body.Password) > 1024 {
		badRequest(w, "username and password are required")
		return
	}
	if s.d.Store.InRobotNamespace(r.Context(), name) {
		badRequest(w, "robot accounts sign in with HTTP Basic credentials")
		return
	}
	p, err := s.d.Auth.LoginWithLimits(r, name, body.Password)
	var le *auth.LockoutError
	switch {
	case errors.As(err, &le):
		w.Header().Set("Retry-After", strconv.Itoa(le.Seconds()))
		app.WriteError(w, http.StatusTooManyRequests, "too many failed login attempts")
		return
	case err != nil:
		if !errors.Is(err, auth.ErrInvalidCredentials) && s.d.Log != nil {
			s.d.Log.Warn("login", "user", name, "err", err)
		}
		app.WriteError(w, http.StatusUnauthorized, "invalid credentials")
		return
	case p.Kind != auth.KindUser:
		badRequest(w, "robot accounts sign in with HTTP Basic credentials")
		return
	}
	s.startSession(w, r, p.User)
}

// startSession creates a session, sets the session cookie (auth/cookie.go)
// and answers {token, expires_at, user}. The token in the body is for API
// clients; the web UI relies on the HttpOnly cookie only.
func (s *Module) startSession(w http.ResponseWriter, r *http.Request, u *store.User) {
	_, _ = s.d.Store.DeleteExpiredSessions(r.Context(), time.Now())
	method := methodOf(u)
	tok, exp, err := s.d.Auth.NewSession(r.Context(), u, method, s.d.Auth.ClientIP(r))
	if err != nil {
		s.internal(w, r, err)
		return
	}
	s.replaceCookieSession(w, r, tok, exp)
	act := "login"
	if strings.HasPrefix(method, store.SourceLDAP+":") {
		act = "ldap_login"
	}
	s.audit(r.Context(), u.Username, nil, act, "user:"+u.Username, method)
	w.Header().Set("Cache-Control", "no-store")
	app.WriteJSON(w, http.StatusOK, map[string]any{
		"token": tok, "expires_at": exp,
		"user": loginUser{Name: u.Username, SystemRole: u.SystemRole, IsAdmin: u.IsAdmin},
	})
}

// replaceCookieSession sets the session cookie of a new session; the
// session of a cookie the browser still sent (an earlier sign-in) ends.
func (s *Module) replaceCookieSession(w http.ResponseWriter, r *http.Request, tok string, exp time.Time) {
	if old := auth.SessionCookie(r); old != "" && old != tok {
		_ = s.d.Auth.EndSession(r.Context(), old)
	}
	s.d.Auth.SetSessionCookie(w, r, tok, exp)
}

// logout ends the session of the request (Bearer token and/or cookie) and
// always removes the session cookie from the browser.
func (s *Module) logout(w http.ResponseWriter, r *http.Request) {
	ended := false
	for _, tok := range []string{auth.SessionToken(r), auth.SessionCookie(r)} {
		if tok == "" {
			continue
		}
		if err := s.d.Auth.EndSession(r.Context(), tok); err != nil {
			s.internal(w, r, err)
			return
		}
		ended = true
	}
	s.d.Auth.ClearSessionCookie(w, r)
	if ended {
		s.auditReq(r, "logout", "user:"+principal(r).Name, "")
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

// ---------- CLI secret ----------

// newCLISecret issues a CLI secret. It needs proof that the caller is the
// account owner, not just a holder of a (possibly stolen) session (R13-M4):
// the current password for local and LDAP users, a sign-in within the last
// auth.RecentLoginWindow for OIDC users (who have no password).
func (s *Module) newCLISecret(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	if p.Kind != auth.KindUser {
		deny(w, r)
		return
	}
	var body struct {
		Password string `json:"password"`
	}
	if r.ContentLength != 0 && !decode(w, r, &body) {
		return
	}
	u, err := s.d.Store.GetUser(r.Context(), p.User.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	verified := false
	if body.Password != "" {
		err := s.d.Auth.VerifyPassword(r, u, body.Password)
		var le *auth.LockoutError
		switch {
		case err == nil:
			verified = true
		case errors.As(err, &le):
			w.Header().Set("Retry-After", strconv.Itoa(le.Seconds()))
			app.WriteError(w, http.StatusTooManyRequests, "too many failed login attempts")
			return
		case errors.Is(err, auth.ErrNoPassword):
			// OIDC user: fall through to the recent-login check.
		case errors.Is(err, auth.ErrInvalidCredentials):
			s.auditReq(r, "cli_secret_reauth_failed", "user:"+p.Name, "")
			app.WriteJSON(w, http.StatusForbidden, map[string]string{"error": "current password is incorrect", "code": "password_incorrect"})
			return
		default:
			s.internal(w, r, err)
			return
		}
	}
	if !verified {
		hasPassword := u.PasswordHash != "" || u.Source == store.SourceLDAP
		switch {
		case hasPassword:
			app.WriteJSON(w, http.StatusForbidden, map[string]string{"error": "enter your current password", "code": "password_required"})
			return
		case !p.RecentLogin():
			app.WriteJSON(w, http.StatusForbidden, map[string]string{"error": "sign in again (less than 10 minutes ago) to issue a CLI secret", "code": "reauth_required"})
			return
		}
	}
	secret := randToken(32)
	if err := s.d.Store.SetCLISecret(r.Context(), p.User.ID, auth.HashRobotSecret(secret)); err != nil {
		s.internal(w, r, err)
		return
	}
	s.d.Auth.InvalidateCache()
	s.auditReq(r, "regenerate_cli_secret", "user:"+p.Name, "")
	w.Header().Set("Cache-Control", "no-store")
	app.WriteJSON(w, http.StatusOK, map[string]string{"username": p.Name, "secret": secret})
}

func (s *Module) deleteCLISecret(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	if p.Kind != auth.KindUser {
		deny(w, r)
		return
	}
	if err := s.d.Store.SetCLISecret(r.Context(), p.User.ID, ""); err != nil {
		s.internal(w, r, err)
		return
	}
	s.d.Auth.InvalidateCache()
	s.auditReq(r, "revoke_cli_secret", "user:"+p.Name, "")
	w.WriteHeader(http.StatusNoContent)
}

// targetUser loads the user of an administrator action on /users/{id}/….
func (s *Module) targetUser(w http.ResponseWriter, r *http.Request) *store.User {
	if !requireCap(w, r, auth.CapUsers) {
		return nil
	}
	id, ok := pathID(w, r)
	if !ok {
		return nil
	}
	u, err := s.d.Store.GetUser(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		app.WriteError(w, http.StatusNotFound, "user not found")
		return nil
	}
	if err != nil {
		s.internal(w, r, err)
		return nil
	}
	return u
}

// adminEndSessions ends every web session of a user («Завершить все сессии»).
func (s *Module) adminEndSessions(w http.ResponseWriter, r *http.Request) {
	u := s.targetUser(w, r)
	if u == nil {
		return
	}
	if err := s.d.Store.DeleteUserSessions(r.Context(), u.ID); err != nil {
		s.internal(w, r, err)
		return
	}
	s.d.Auth.InvalidateCache()
	s.auditReq(r, "end_user_sessions", "user:"+u.Username, "")
	w.WriteHeader(http.StatusNoContent)
}

// adminRevokeCLISecret removes a user's CLI secret («Отозвать CLI-секрет»).
func (s *Module) adminRevokeCLISecret(w http.ResponseWriter, r *http.Request) {
	u := s.targetUser(w, r)
	if u == nil {
		return
	}
	if err := s.d.Store.SetCLISecret(r.Context(), u.ID, ""); err != nil {
		s.internal(w, r, err)
		return
	}
	s.d.Auth.InvalidateCache()
	s.auditReq(r, "revoke_cli_secret", "user:"+u.Username, "by administrator")
	w.WriteHeader(http.StatusNoContent)
}

// ---------- OIDC flow ----------

const (
	ssoCookie     = "anchorage_sso"
	ssoCookiePath = "/api/v1/auth/" // the callback and the code exchange
	// legacyCookiePath is the path of the binding cookie before round 14.
	legacyCookiePath = "/api/v1/auth/oidc/"
)

// bindingCookies returns the values of every anchorage_sso cookie the
// browser sent (a cookie of the old path may accompany the current one).
func bindingCookies(r *http.Request) []string {
	var out []string
	for _, c := range r.CookiesNamed(ssoCookie) {
		if len(c.Value) == 43 {
			out = append(out, c.Value)
		}
	}
	return out
}

// boundTo reports whether one of the request's binding cookies hashes to h.
func boundTo(r *http.Request, h string) bool {
	ok := false
	for _, v := range bindingCookies(r) {
		if subtle.ConstantTimeCompare([]byte(bindingHash(v)), []byte(h)) == 1 {
			ok = true
		}
	}
	return ok
}

// ssoFail redirects the browser to the login page with an error code (a
// fixed word, never IdP-provided text).
func ssoFail(w http.ResponseWriter, r *http.Request, code string) {
	redirect(w, "/#/login?sso_error="+url.QueryEscape(code))
}

// redirect answers 302 to a same-origin location verbatim (http.Redirect
// would clean the path of "/#/...").
func redirect(w http.ResponseWriter, loc string) {
	noStore(w)
	w.Header().Set("Location", loc)
	w.WriteHeader(http.StatusFound)
}

func noStore(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
}

// safeNext keeps only an in-app hash route.
func safeNext(next string) string {
	if len(next) > 512 || !strings.HasPrefix(next, "#/") || strings.HasPrefix(next, "#/login") || strings.HasPrefix(next, "#/sso") ||
		strings.ContainsAny(next, "\\\r\n\t ") {
		return ""
	}
	return next
}

func (s *Module) oidcProvider(r *http.Request) (*store.AuthProvider, *Config, error) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		return nil, nil, store.ErrNotFound
	}
	p, err := s.d.Store.GetAuthProvider(r.Context(), id)
	if err != nil {
		return nil, nil, err
	}
	if p.Type != TypeOIDC || !p.Enabled {
		return nil, nil, store.ErrNotFound
	}
	cfg, err := decodeConfig(p, s.d.Secrets)
	if err != nil {
		return nil, nil, err
	}
	return p, cfg, nil
}

func (s *Module) oidcStart(w http.ResponseWriter, r *http.Request) {
	p, cfg, err := s.oidcProvider(r)
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) && s.d.Log != nil {
			s.d.Log.Error("oidc start", "err", err)
		}
		ssoFail(w, r, "provider")
		return
	}
	base := s.externalBase()
	if base == "" {
		if s.d.Log != nil {
			s.d.Log.Error("oidc start: external_url is not configured; the redirect URI is never derived from the Host header", "provider", p.Name)
		}
		ssoFail(w, r, "config")
		return
	}
	browser := randToken(32)
	if vs := bindingCookies(r); len(vs) > 0 {
		browser = vs[0] // keep the binding of sign-ins started in other tabs
	}
	loc, err := s.oidc.begin(r.Context(), p.ID, cfg, RedirectURL(base, p.ID), browser, safeNext(r.URL.Query().Get("next")))
	if err != nil {
		if s.d.Log != nil {
			s.d.Log.Error("oidc start", "provider", p.Name, "err", err)
		}
		ssoFail(w, r, "unavailable")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: ssoCookie, Value: "", Path: legacyCookiePath, MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	http.SetCookie(w, &http.Cookie{Name: ssoCookie, Value: browser, Path: ssoCookiePath, MaxAge: int(pendingTTL / time.Second),
		HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: strings.HasPrefix(base, "https://")})
	noStore(w)
	http.Redirect(w, r, loc, http.StatusFound)
}

func (s *Module) oidcCallback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	base := s.externalBase()
	if base == "" {
		ssoFail(w, r, "config")
		return
	}
	// Check the binding before consuming the state, so a request without
	// the cookie cannot burn the state of the real browser.
	fs, err := s.oidc.seal.open(q.Get("state"))
	if err != nil || !boundTo(r, fs.Binding) || strconv.FormatInt(fs.Provider, 10) != r.PathValue("id") {
		// Forged state, or a callback in another browser than the one that
		// started the sign-in (login CSRF).
		ssoFail(w, r, "state")
		return
	}
	pa := s.oidc.take(q.Get("state"))
	if pa == nil {
		ssoFail(w, r, "state") // expired or replayed
		return
	}
	if q.Get("error") != "" {
		ssoFail(w, r, "denied")
		return
	}
	code := q.Get("code")
	if code == "" || len(code) > 4096 {
		ssoFail(w, r, "state")
		return
	}
	p, cfg, err := s.oidcProvider(r)
	if err != nil {
		ssoFail(w, r, "provider")
		return
	}
	logErr := func(stage string, err error) {
		if s.d.Log != nil {
			s.d.Log.Warn("oidc callback", "provider", p.Name, "stage", stage, "err", err)
		}
	}
	claims, access, disco, err := s.oidc.exchange(r.Context(), cfg, pa, code, RedirectURL(base, p.ID))
	if err != nil {
		logErr("token", err)
		s.audit(r.Context(), "anonymous", nil, "sso_login_failed", "provider:"+p.Name, err.Error())
		ssoFail(w, r, "token")
		return
	}
	id := &identity{Subject: claims.Subject,
		Username:    claimString(claims.Raw, cfg.UsernameClaim),
		Email:       claimString(claims.Raw, cfg.EmailClaim),
		DisplayName: claimString(claims.Raw, cfg.NameClaim)}
	groups, haveGroups := claimGroups(claims.Raw, cfg.GroupsClaim)
	if !haveGroups || id.Username == "" || id.Email == "" {
		// GitLab sends "groups" only in UserInfo; other IdPs may too.
		if ui, err := s.oidc.userinfo(r.Context(), disco, access, claims.Subject); err == nil {
			if id.Username == "" {
				id.Username = claimString(ui, cfg.UsernameClaim)
			}
			if id.Email == "" {
				id.Email = claimString(ui, cfg.EmailClaim)
			}
			if id.DisplayName == "" {
				id.DisplayName = claimString(ui, cfg.NameClaim)
			}
			if !haveGroups {
				groups, _ = claimGroups(ui, cfg.GroupsClaim)
			}
		} else if !haveGroups {
			logErr("userinfo", err)
		}
	}
	id.Groups = groups
	res, err := s.provision(r.Context(), p, cfg, id)
	if err != nil {
		logErr("provision", err)
		s.audit(r.Context(), "anonymous", nil, "sso_login_failed", "provider:"+p.Name, "user "+id.Username+": "+err.Error())
		switch {
		case errors.Is(err, errAccessDenied):
			ssoFail(w, r, "forbidden")
		case errors.Is(err, errUsernameTaken):
			ssoFail(w, r, "conflict")
		case errors.Is(err, errBadUsername):
			ssoFail(w, r, "username")
		default:
			ssoFail(w, r, "internal")
		}
		return
	}
	// A one-time code, not the session token, goes into the URL (R13-L7);
	// the web UI redeems it with POST /api/v1/auth/sso/exchange.
	oneTime := s.grants.add(&grant{userID: res.user.ID, method: methodOf(res.user), binding: pa.Binding, expires: time.Now().Add(grantTTL)}, time.Now())
	s.audit(r.Context(), res.user.Username, nil, "sso_login", "user:"+res.user.Username, "oidc:"+p.Name)
	loc := "/#/sso?code=" + url.QueryEscape(oneTime)
	if pa.Next != "" {
		loc += "&next=" + url.QueryEscape(pa.Next)
	}
	redirect(w, loc)
}

// ssoExchange redeems a one-time code of the OIDC callback for a session.
// The code is single use, lives grantTTL and is accepted only from the
// browser that started the sign-in (binding cookie). The CSRF guard of
// /api/v1 applies (same origin, JSON body).
func (s *Module) ssoExchange(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Code string `json:"code"`
	}
	if !decode(w, r, &body) {
		return
	}
	g := s.grants.take(body.Code, time.Now())
	if g == nil || !boundTo(r, g.binding) {
		noStore(w)
		app.WriteError(w, http.StatusUnauthorized, "invalid or expired sign-in code")
		return
	}
	u, err := s.d.Store.GetUser(r.Context(), g.userID)
	if err != nil || !s.d.Auth.UserActive(r.Context(), u) {
		noStore(w)
		app.WriteError(w, http.StatusUnauthorized, "invalid or expired sign-in code")
		return
	}
	_, _ = s.d.Store.DeleteExpiredSessions(r.Context(), time.Now())
	tok, exp, err := s.d.Auth.NewSession(r.Context(), u, g.method, s.d.Auth.ClientIP(r))
	if err != nil {
		s.internal(w, r, err)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: ssoCookie, Value: "", Path: ssoCookiePath, MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	s.replaceCookieSession(w, r, tok, exp)
	noStore(w)
	app.WriteJSON(w, http.StatusOK, map[string]any{
		"token": tok, "expires_at": exp,
		"user": loginUser{Name: u.Username, SystemRole: u.SystemRole, IsAdmin: u.IsAdmin},
	})
}
