package sso

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"anchorage/internal/app"
	"anchorage/internal/auth"
	"anchorage/internal/store"
)

// providerView is the API form of a provider: secrets are never returned,
// only whether they are set.
type providerView struct {
	ID              int64     `json:"id"`
	Type            string    `json:"type"`
	Preset          string    `json:"preset"`
	Name            string    `json:"name"`
	Enabled         bool      `json:"enabled"`
	Config          Config    `json:"config"`
	ClientSecretSet bool      `json:"client_secret_set"`
	BindPasswordSet bool      `json:"bind_password_set"`
	RedirectURL     string    `json:"redirect_url,omitempty"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

func (s *Module) view(r *http.Request, p *store.AuthProvider) (*providerView, error) {
	var c Config
	if err := json.Unmarshal(p.Config, &c); err != nil {
		return nil, err
	}
	v := &providerView{ID: p.ID, Type: p.Type, Preset: p.Preset, Name: p.Name, Enabled: p.Enabled,
		ClientSecretSet: c.ClientSecret != "", BindPasswordSet: c.BindPassword != "", CreatedAt: p.CreatedAt, UpdatedAt: p.UpdatedAt}
	c.ClientSecret, c.BindPassword = "", ""
	c.applyDefaults(p.Type, p.Preset)
	v.Config = c
	if p.Type == TypeOIDC {
		if base := s.externalBase(); base != "" {
			v.RedirectURL = RedirectURL(base, p.ID)
		}
	}
	return v, nil
}

// providerInput is the body of POST / PUT. On PUT absent fields are kept and
// empty secrets keep the stored ones.
type providerInput struct {
	Type    string  `json:"type"`
	Preset  string  `json:"preset"`
	Name    *string `json:"name"`
	Enabled *bool   `json:"enabled"`
	Config  *Config `json:"config"`
}

func validName(n string) error {
	if n == "" || utf8.RuneCountInString(n) > 64 || strings.ContainsAny(n, "\x00\r\n\t<>") {
		return errors.New("name: от 1 до 64 символов, без переводов строк и угловых скобок")
	}
	return nil
}

func validPreset(typ, preset string) bool {
	switch typ {
	case TypeOIDC:
		return preset == PresetKeycloak || preset == PresetGitLab || preset == PresetGeneric
	case TypeLDAP:
		return preset == PresetLDAP || preset == PresetGeneric
	}
	return false
}

func (s *Module) loadProvider(w http.ResponseWriter, r *http.Request) *store.AuthProvider {
	id, ok := pathID(w, r)
	if !ok {
		return nil
	}
	p, err := s.d.Store.GetAuthProvider(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		app.WriteError(w, http.StatusNotFound, "provider not found")
		return nil
	}
	if err != nil {
		s.internal(w, r, err)
		return nil
	}
	return p
}

func (s *Module) writeView(w http.ResponseWriter, r *http.Request, status int, p *store.AuthProvider) {
	v, err := s.view(r, p)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	app.WriteJSON(w, status, v)
}

func (s *Module) listProviders(w http.ResponseWriter, r *http.Request) {
	if !requireCap(w, r, auth.CapAuthProviders) {
		return
	}
	ps, err := s.d.Store.ListAuthProviders(r.Context())
	if err != nil {
		s.internal(w, r, err)
		return
	}
	out := []*providerView{}
	for _, p := range ps {
		v, err := s.view(r, p)
		if err != nil {
			s.internal(w, r, err)
			return
		}
		out = append(out, v)
	}
	app.WriteJSON(w, http.StatusOK, out)
}

func (s *Module) getProvider(w http.ResponseWriter, r *http.Request) {
	if !requireCap(w, r, auth.CapAuthProviders) {
		return
	}
	if p := s.loadProvider(w, r); p != nil {
		s.writeView(w, r, http.StatusOK, p)
	}
}

// storeConfig validates cfg (plain secrets) and stores it sealed into p.
func (s *Module) storeConfig(p *store.AuthProvider, cfg Config) error {
	cfg.trim()
	if cfg.DefaultRole != "" && !cfg.DefaultRole.Valid() && cfg.DefaultRole != DefaultRoleNone && cfg.DefaultRole != DefaultRoleServer {
		return invalid("default_role: неизвестная системная роль (default — как для новых пользователей, none — не пускать без сопоставления)")
	}
	cfg.stripForType(p.Type)
	cfg.applyDefaults(p.Type, p.Preset)
	if err := cfg.validate(p.Type); err != nil {
		return invalid(err.Error())
	}
	sealed, err := cfg.sealed(s.d.Secrets)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(sealed)
	if err != nil {
		return err
	}
	p.Config = raw
	return nil
}

type invalid string

func (e invalid) Error() string { return string(e) }

func (s *Module) inputErr(w http.ResponseWriter, r *http.Request, err error) {
	var iv invalid
	switch {
	case errors.As(err, &iv):
		badRequest(w, err.Error())
	case errors.Is(err, store.ErrConflict):
		app.WriteError(w, http.StatusConflict, "провайдер с таким именем уже есть")
	default:
		s.internal(w, r, err)
	}
}

func (s *Module) createProvider(w http.ResponseWriter, r *http.Request) {
	if !requireCap(w, r, auth.CapAuthProviders) {
		return
	}
	var in providerInput
	if !decode(w, r, &in) {
		return
	}
	in.Preset = strings.ToLower(strings.TrimSpace(in.Preset))
	in.Type = strings.ToLower(strings.TrimSpace(in.Type))
	if in.Preset == "" {
		in.Preset = PresetGeneric
	}
	if in.Type == "" {
		in.Type = presetType(in.Preset)
	}
	if !validPreset(in.Type, in.Preset) {
		badRequest(w, "type: oidc (preset keycloak, gitlab, generic) или ldap (preset ldap, generic)")
		return
	}
	if in.Name == nil || in.Config == nil {
		badRequest(w, "name и config обязательны")
		return
	}
	name := strings.TrimSpace(*in.Name)
	if err := validName(name); err != nil {
		badRequest(w, err.Error())
		return
	}
	p := &store.AuthProvider{Type: in.Type, Preset: in.Preset, Name: name, Enabled: in.Enabled != nil && *in.Enabled}
	if err := s.storeConfig(p, *in.Config); err != nil {
		s.inputErr(w, r, err)
		return
	}
	if err := s.d.Store.CreateAuthProvider(r.Context(), p); err != nil {
		s.inputErr(w, r, err)
		return
	}
	s.auditReq(r, "create_auth_provider", "auth_provider:"+p.Name, fmt.Sprintf("type=%s preset=%s enabled=%t", p.Type, p.Preset, p.Enabled))
	s.writeView(w, r, http.StatusCreated, p)
}

func (s *Module) updateProvider(w http.ResponseWriter, r *http.Request) {
	if !requireCap(w, r, auth.CapAuthProviders) {
		return
	}
	p := s.loadProvider(w, r)
	if p == nil {
		return
	}
	var in providerInput
	if !decode(w, r, &in) {
		return
	}
	if t := strings.ToLower(strings.TrimSpace(in.Type)); t != "" && t != p.Type {
		badRequest(w, "тип провайдера изменить нельзя — создайте новый")
		return
	}
	before := *p
	var changes []string
	if in.Preset != "" {
		pr := strings.ToLower(strings.TrimSpace(in.Preset))
		if !validPreset(p.Type, pr) {
			badRequest(w, "preset не подходит к типу провайдера")
			return
		}
		if pr != p.Preset {
			p.Preset = pr
			changes = append(changes, "preset")
		}
	}
	if in.Name != nil {
		name := strings.TrimSpace(*in.Name)
		if err := validName(name); err != nil {
			badRequest(w, err.Error())
			return
		}
		if name != p.Name {
			p.Name = name
			changes = append(changes, "name")
		}
	}
	if in.Enabled != nil && *in.Enabled != p.Enabled {
		p.Enabled = *in.Enabled
		changes = append(changes, "enabled")
	}
	if in.Config != nil {
		old, err := decodeConfig(&before, s.d.Secrets)
		if err != nil {
			s.internal(w, r, err)
			return
		}
		cfg := *in.Config
		// A stored secret is kept only while it goes to the same server
		// (R13-INFO): moving issuer_url, the LDAP url or the bind DN
		// elsewhere must not send the old secret to the new address.
		if cfg.ClientSecret == "" && old.ClientSecret != "" && p.Type == TypeOIDC &&
			trimSlash(strings.TrimSpace(cfg.IssuerURL)) != old.IssuerURL {
			badRequest(w, "issuer_url изменён — введите client_secret заново")
			return
		}
		if cfg.BindPassword == "" && old.BindPassword != "" && p.Type == TypeLDAP &&
			(strings.TrimSpace(cfg.URL) != old.URL || strings.TrimSpace(cfg.BindDN) != old.BindDN) {
			badRequest(w, "адрес сервера или bind DN изменён — введите пароль сервисной учётной записи заново")
			return
		}
		if cfg.ClientSecret == "" {
			cfg.ClientSecret = old.ClientSecret
		}
		if cfg.BindPassword == "" {
			cfg.BindPassword = old.BindPassword
		}
		if err := s.storeConfig(p, cfg); err != nil {
			s.inputErr(w, r, err)
			return
		}
		changes = append(changes, "config")
		if in.Config.ClientSecret != "" {
			changes = append(changes, "client_secret")
		}
		if in.Config.BindPassword != "" {
			changes = append(changes, "bind_password")
		}
	}
	if err := s.d.Store.UpdateAuthProvider(r.Context(), p); err != nil {
		s.inputErr(w, r, err)
		return
	}
	// Cached Basic credentials of the provider's users must follow at once
	// (sessions are checked on every request).
	s.d.Auth.InvalidateCache()
	s.auditReq(r, "update_auth_provider", "auth_provider:"+p.Name, strings.Join(changes, ","))
	if p.Enabled != before.Enabled {
		act := "disable_auth_provider"
		if p.Enabled {
			act = "enable_auth_provider"
		}
		s.auditReq(r, act, "auth_provider:"+p.Name, "")
	}
	s.writeView(w, r, http.StatusOK, p)
}

func (s *Module) deleteProvider(w http.ResponseWriter, r *http.Request) {
	if !requireCap(w, r, auth.CapAuthProviders) {
		return
	}
	p := s.loadProvider(w, r)
	if p == nil {
		return
	}
	if err := s.d.Store.DeleteAuthProvider(r.Context(), p.ID); err != nil {
		s.inputErr(w, r, err)
		return
	}
	s.d.Auth.InvalidateCache()
	s.auditReq(r, "delete_auth_provider", "auth_provider:"+p.Name, p.Type)
	w.WriteHeader(http.StatusNoContent)
}

// testProvider checks connectivity: OIDC discovery and JWKS; LDAP service
// bind and optionally the search (and password) of a user.
func (s *Module) testProvider(w http.ResponseWriter, r *http.Request) {
	if !requireCap(w, r, auth.CapAuthProviders) {
		return
	}
	p := s.loadProvider(w, r)
	if p == nil {
		return
	}
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if r.ContentLength != 0 && !decode(w, r, &body) {
		return
	}
	cfg, err := decodeConfig(p, s.d.Secrets)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	var out map[string]any
	switch p.Type {
	case TypeOIDC:
		out, err = s.oidcTest(ctx, cfg)
	case TypeLDAP:
		out, err = s.ldapTest(ctx, cfg, strings.TrimSpace(body.Username), body.Password)
	}
	if err != nil {
		s.auditReq(r, "test_auth_provider", "auth_provider:"+p.Name, "failed")
		app.WriteJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	s.auditReq(r, "test_auth_provider", "auth_provider:"+p.Name, "ok")
	out["ok"] = true
	app.WriteJSON(w, http.StatusOK, out)
}

func (s *Module) oidcTest(ctx context.Context, cfg *Config) (map[string]any, error) {
	d, err := s.oidc.discover(ctx, cfg.IssuerURL, cfg.AllowInsecure, true)
	if err != nil {
		return nil, err
	}
	keys, err := s.oidc.keys(ctx, d.JWKSURI, true)
	if err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, errors.New("jwks: нет ключей подписи RSA / EC")
	}
	return map[string]any{
		"issuer": d.Issuer, "authorization_endpoint": d.AuthorizationEndpoint, "token_endpoint": d.TokenEndpoint,
		"userinfo_endpoint": d.UserinfoEndpoint, "jwks_uri": d.JWKSURI, "signing_keys": len(keys),
		"id_token_signing_algs": d.IDTokenSigningAlgs,
	}, nil
}

// ---------- mappings ----------

func (s *Module) getMappings(w http.ResponseWriter, r *http.Request) {
	if !requireCap(w, r, auth.CapAuthProviders) {
		return
	}
	p := s.loadProvider(w, r)
	if p == nil {
		return
	}
	ms, err := s.d.Store.ListGroupMappings(r.Context(), p.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	app.WriteJSON(w, http.StatusOK, ms)
}

const maxMappings = 500

func (s *Module) putMappings(w http.ResponseWriter, r *http.Request) {
	if !requireCap(w, r, auth.CapAuthProviders) {
		return
	}
	p := s.loadProvider(w, r)
	if p == nil {
		return
	}
	var body struct {
		Mappings []struct {
			ExternalGroup string           `json:"external_group"`
			SystemRole    store.SystemRole `json:"system_role"`
			ProjectID     *int64           `json:"project_id"`
			Project       string           `json:"project"`
			ProjectRole   store.Role       `json:"project_role"`
			// UserGroupID / UserGroup (name): put matching users into this
			// local user group.
			UserGroupID *int64 `json:"user_group_id"`
			UserGroup   string `json:"user_group"`
		} `json:"mappings"`
	}
	if !decode(w, r, &body) {
		return
	}
	defs, err := s.d.Auth.Defs(r.Context())
	if err != nil {
		s.internal(w, r, err)
		return
	}
	caller := auth.FromContext(r.Context())
	if len(body.Mappings) > maxMappings {
		badRequest(w, fmt.Sprintf("не более %d сопоставлений", maxMappings))
		return
	}
	var out []*store.GroupMapping
	var summary []string
	for i, in := range body.Mappings {
		n := i + 1
		g := strings.TrimSpace(in.ExternalGroup)
		if g == "" || utf8.RuneCountInString(g) > 512 || strings.ContainsAny(g, "\x00\r\n") {
			badRequest(w, fmt.Sprintf("строка %d: укажите группу (до 512 символов)", n))
			return
		}
		m := &store.GroupMapping{ExternalGroup: g}
		if in.SystemRole != "" {
			if !defs.SystemRoleExists(in.SystemRole) {
				badRequest(w, fmt.Sprintf("строка %d: неизвестная системная роль", n))
				return
			}
			if !caller.CanGrantSystemRole(defs, in.SystemRole) {
				app.WriteError(w, http.StatusForbidden, fmt.Sprintf("строка %d: роль %s даёт права, которых у вас нет", n, in.SystemRole))
				return
			}
			m.SystemRole = in.SystemRole
		}
		if ug := strings.TrimSpace(in.UserGroup); in.UserGroupID != nil || ug != "" {
			var g *store.UserGroup
			var err error
			if in.UserGroupID != nil {
				g, err = s.d.Store.GetUserGroup(r.Context(), *in.UserGroupID)
			} else {
				g, err = s.d.Store.GetUserGroupByName(r.Context(), ug)
			}
			if errors.Is(err, store.ErrNotFound) {
				badRequest(w, fmt.Sprintf("строка %d: группа пользователей не найдена", n))
				return
			}
			if err != nil {
				s.internal(w, r, err)
				return
			}
			if g.SystemRole != "" && !caller.CanGrantSystemRole(defs, g.SystemRole) {
				app.WriteError(w, http.StatusForbidden, fmt.Sprintf("строка %d: роль группы %s даёт права, которых у вас нет", n, g.Name))
				return
			}
			m.UserGroupID, m.UserGroup = &g.ID, g.Name
		}
		proj := strings.TrimSpace(in.Project)
		if in.ProjectID != nil || proj != "" {
			var pr *store.Project
			var err error
			if in.ProjectID != nil {
				pr, err = s.d.Store.GetProject(r.Context(), *in.ProjectID)
			} else {
				pr, err = s.d.Store.GetProjectByName(r.Context(), proj)
			}
			if errors.Is(err, store.ErrNotFound) {
				badRequest(w, fmt.Sprintf("строка %d: проект не найден", n))
				return
			}
			if err != nil {
				s.internal(w, r, err)
				return
			}
			if !defs.ProjectRoleExists(in.ProjectRole) {
				badRequest(w, fmt.Sprintf("строка %d: укажите роль в проекте", n))
				return
			}
			m.ProjectID, m.Project, m.ProjectRole = &pr.ID, pr.Name, in.ProjectRole
		} else if in.ProjectRole != "" {
			badRequest(w, fmt.Sprintf("строка %d: роль в проекте без проекта", n))
			return
		}
		if m.SystemRole == "" && m.ProjectID == nil && m.UserGroupID == nil {
			badRequest(w, fmt.Sprintf("строка %d: укажите системную роль, проект с ролью и/или группу пользователей", n))
			return
		}
		out = append(out, m)
		desc := g + "->"
		if m.SystemRole != "" {
			desc += string(m.SystemRole)
		}
		if m.ProjectID != nil {
			desc += "+" + m.Project + ":" + string(m.ProjectRole)
		}
		if m.UserGroupID != nil {
			desc += "+group:" + m.UserGroup
		}
		summary = append(summary, desc)
	}
	if err := s.d.Store.ReplaceGroupMappings(r.Context(), p.ID, out); err != nil {
		s.internal(w, r, err)
		return
	}
	sort.Strings(summary)
	detail := strings.Join(summary, "; ")
	if len(detail) > 2000 {
		detail = detail[:2000] + "…"
	}
	s.auditReq(r, "update_auth_mappings", "auth_provider:"+p.Name, detail)
	ms, err := s.d.Store.ListGroupMappings(r.Context(), p.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	app.WriteJSON(w, http.StatusOK, ms)
}

// ---------- public list ----------

func (s *Module) publicProviders(w http.ResponseWriter, r *http.Request) {
	ps, err := s.d.Store.ListAuthProviders(r.Context())
	if err != nil {
		s.internal(w, r, err)
		return
	}
	type pub struct {
		ID       int64  `json:"id"`
		Name     string `json:"name"`
		Type     string `json:"type"`
		Preset   string `json:"preset"`
		LoginURL string `json:"login_url,omitempty"`
	}
	out := []pub{}
	for _, p := range ps {
		if !p.Enabled {
			continue
		}
		v := pub{ID: p.ID, Name: p.Name, Type: p.Type, Preset: p.Preset}
		if p.Type == TypeOIDC {
			v.LoginURL = fmt.Sprintf("/api/v1/auth/oidc/%d/start", p.ID)
		}
		out = append(out, v)
	}
	app.WriteJSON(w, http.StatusOK, out)
}
