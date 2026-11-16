package sso

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"anchorage/internal/secrets"
	"anchorage/internal/store"
)

// Provider types and presets.
const (
	TypeOIDC = "oidc"
	TypeLDAP = "ldap"

	PresetKeycloak = "keycloak"
	PresetGitLab   = "gitlab"
	PresetLDAP     = "ldap"
	PresetGeneric  = "generic"
)

// LDAP group sources.
const (
	GroupsMemberOf = "memberof"
	GroupsSearch   = "search"
	GroupsNone     = "none"
)

// Config is the stored configuration of a provider (auth_providers.config).
// ClientSecret and BindPassword are encrypted at rest (secrets.Box) and never
// returned by the API.
type Config struct {
	// OIDC (Keycloak, GitLab, generic).
	IssuerURL     string `json:"issuer_url,omitempty"`
	ClientID      string `json:"client_id,omitempty"`
	ClientSecret  string `json:"client_secret,omitempty"`
	Scopes        string `json:"scopes,omitempty"`
	UsernameClaim string `json:"username_claim,omitempty"`
	EmailClaim    string `json:"email_claim,omitempty"`
	NameClaim     string `json:"name_claim,omitempty"`
	GroupsClaim   string `json:"groups_claim,omitempty"`

	// LDAP.
	URL                string `json:"url,omitempty"`
	StartTLS           bool   `json:"start_tls,omitempty"`
	InsecureSkipVerify bool   `json:"insecure_skip_verify,omitempty"`
	BindDN             string `json:"bind_dn,omitempty"`
	BindPassword       string `json:"bind_password,omitempty"`
	UserBaseDN         string `json:"user_base_dn,omitempty"`
	UserFilter         string `json:"user_filter,omitempty"`
	UsernameAttr       string `json:"username_attr,omitempty"`
	EmailAttr          string `json:"email_attr,omitempty"`
	DisplayNameAttr    string `json:"display_name_attr,omitempty"`
	GroupSource        string `json:"group_source,omitempty"`
	MemberOfAttr       string `json:"member_of_attr,omitempty"`
	GroupBaseDN        string `json:"group_base_dn,omitempty"`
	GroupFilter        string `json:"group_filter,omitempty"`
	GroupNameAttr      string `json:"group_name_attr,omitempty"`

	// Common: the system role of users no role mapping matches;
	// DefaultRoleNone refuses the sign-in of users no mapping matches,
	// DefaultRoleServer uses the server's default role of new users.
	DefaultRole store.SystemRole `json:"default_role,omitempty"`
	// RequiredGroups: when not empty, only members of at least one of these
	// groups may sign in (R13-M2). Matched like group mappings.
	RequiredGroups []string `json:"required_groups,omitempty"`
	// AllowInsecure accepts http:// issuers and endpoints (OIDC) and plain
	// ldap:// without StartTLS (R13-L8). Off by default.
	AllowInsecure bool `json:"allow_insecure,omitempty"`
}

// DefaultRoleNone as default_role: users that match no group mapping are
// refused instead of getting a role.
const DefaultRoleNone store.SystemRole = "none"

// DefaultRoleServer as default_role: users that match no system-role
// mapping get the server's default role of new users (setting
// default_user_role, «Роль новых пользователей по умолчанию»).
const DefaultRoleServer store.SystemRole = "default"

// maxRequiredGroups bounds required_groups.
const maxRequiredGroups = 100

// DefaultLDAPUserFilter is the default user search filter ({username} is
// replaced by the escaped login name).
const DefaultLDAPUserFilter = "(&(objectClass=person)(uid={username}))"

// applyDefaults fills empty fields with the preset's defaults.
func (c *Config) applyDefaults(typ, preset string) {
	def := func(dst *string, v string) {
		if strings.TrimSpace(*dst) == "" {
			*dst = v
		}
	}
	if !c.DefaultRole.Valid() && c.DefaultRole != DefaultRoleNone && c.DefaultRole != DefaultRoleServer {
		c.DefaultRole = store.SysViewer
	}
	switch typ {
	case TypeOIDC:
		def(&c.Scopes, "openid profile email")
		def(&c.EmailClaim, "email")
		def(&c.NameClaim, "name")
		def(&c.GroupsClaim, "groups")
		if preset == PresetGitLab {
			def(&c.UsernameClaim, "nickname")
		} else {
			def(&c.UsernameClaim, "preferred_username")
		}
	case TypeLDAP:
		def(&c.UserFilter, DefaultLDAPUserFilter)
		def(&c.UsernameAttr, "uid")
		def(&c.EmailAttr, "mail")
		def(&c.DisplayNameAttr, "cn")
		def(&c.GroupSource, GroupsMemberOf)
		def(&c.MemberOfAttr, "memberOf")
		def(&c.GroupFilter, "(member={dn})")
		def(&c.GroupNameAttr, "cn")
	}
}

// trim removes surrounding spaces of every text field.
func (c *Config) trim() {
	for _, p := range []*string{&c.IssuerURL, &c.ClientID, &c.Scopes, &c.UsernameClaim, &c.EmailClaim, &c.NameClaim, &c.GroupsClaim,
		&c.URL, &c.BindDN, &c.UserBaseDN, &c.UserFilter, &c.UsernameAttr, &c.EmailAttr, &c.DisplayNameAttr, &c.GroupSource,
		&c.MemberOfAttr, &c.GroupBaseDN, &c.GroupFilter, &c.GroupNameAttr} {
		*p = strings.TrimSpace(*p)
	}
	c.IssuerURL = trimSlash(c.IssuerURL)
	c.GroupSource = strings.ToLower(c.GroupSource)
	c.DefaultRole = store.SystemRole(strings.ToLower(strings.TrimSpace(string(c.DefaultRole))))
	var groups []string
	seen := map[string]bool{}
	for _, g := range c.RequiredGroups {
		g = strings.TrimSpace(g)
		if g != "" && !seen[g] {
			seen[g] = true
			groups = append(groups, g)
		}
	}
	c.RequiredGroups = groups
}

const maxField = 1024

// validate checks a configuration (secrets in plain text or empty).
func (c *Config) validate(typ string) error {
	for _, s := range []string{c.IssuerURL, c.ClientID, c.ClientSecret, c.Scopes, c.UsernameClaim, c.EmailClaim, c.NameClaim, c.GroupsClaim,
		c.URL, c.BindDN, c.BindPassword, c.UserBaseDN, c.UserFilter, c.UsernameAttr, c.EmailAttr, c.DisplayNameAttr,
		c.MemberOfAttr, c.GroupBaseDN, c.GroupFilter, c.GroupNameAttr} {
		if len(s) > maxField {
			return fmt.Errorf("значение длиннее %d символов", maxField)
		}
		if strings.ContainsAny(s, "\x00\r\n") {
			return errors.New("значения не могут содержать переводы строк")
		}
	}
	if !c.DefaultRole.Valid() && c.DefaultRole != DefaultRoleNone && c.DefaultRole != DefaultRoleServer {
		return errors.New("default_role: неизвестная системная роль (или none — не пускать без сопоставления)")
	}
	if len(c.RequiredGroups) > maxRequiredGroups {
		return fmt.Errorf("required_groups: не более %d групп", maxRequiredGroups)
	}
	for _, g := range c.RequiredGroups {
		if len(g) > 512 || strings.ContainsAny(g, "\x00\r\n") {
			return errors.New("required_groups: группа до 512 символов без переводов строк")
		}
	}
	switch typ {
	case TypeOIDC:
		u, err := url.Parse(c.IssuerURL)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return errors.New("issuer_url: нужен абсолютный URL https без параметров, например https://kc.example.com/realms/main")
		}
		if u.Scheme == "http" && !c.AllowInsecure {
			return errors.New("issuer_url: http:// без TLS небезопасен — используйте https:// или явно включите allow_insecure (только для стендов)")
		}
		if c.ClientID == "" {
			return errors.New("client_id обязателен")
		}
		if !strings.Contains(" "+c.Scopes+" ", " openid ") {
			return errors.New("scopes: должен быть scope openid")
		}
		if c.UsernameClaim == "" || c.GroupsClaim == "" {
			return errors.New("username_claim и groups_claim обязательны")
		}
	case TypeLDAP:
		u, err := url.Parse(c.URL)
		if err != nil || (u.Scheme != "ldap" && u.Scheme != "ldaps") || u.Host == "" {
			return errors.New("url: нужен адрес ldap://host:389 или ldaps://host:636")
		}
		if u.Scheme == "ldaps" && c.StartTLS {
			return errors.New("start_tls не используется вместе с ldaps://")
		}
		if u.Scheme == "ldap" && !c.StartTLS && !c.AllowInsecure {
			return errors.New("url: ldap:// без StartTLS передаёт пароли открытым текстом — используйте ldaps://, включите StartTLS или явно allow_insecure (только для стендов)")
		}
		if c.UserBaseDN == "" {
			return errors.New("user_base_dn обязателен")
		}
		if !strings.Contains(c.UserFilter, "{username}") || !strings.HasPrefix(c.UserFilter, "(") {
			return errors.New("user_filter: LDAP-фильтр в скобках с подстановкой {username}")
		}
		if c.UsernameAttr == "" {
			return errors.New("username_attr обязателен")
		}
		switch c.GroupSource {
		case GroupsMemberOf:
			if c.MemberOfAttr == "" {
				return errors.New("member_of_attr обязателен")
			}
		case GroupsSearch:
			if c.GroupBaseDN == "" || c.GroupNameAttr == "" {
				return errors.New("для поиска групп нужны group_base_dn и group_name_attr")
			}
			if !strings.HasPrefix(c.GroupFilter, "(") || (!strings.Contains(c.GroupFilter, "{dn}") && !strings.Contains(c.GroupFilter, "{username}")) {
				return errors.New("group_filter: LDAP-фильтр с подстановкой {dn} или {username}")
			}
		case GroupsNone:
		default:
			return errors.New("group_source: memberof, search или none")
		}
	}
	return nil
}

// stripForType clears the fields of the other provider type.
func (c *Config) stripForType(typ string) {
	keep := *c
	*c = Config{DefaultRole: keep.DefaultRole, RequiredGroups: keep.RequiredGroups, AllowInsecure: keep.AllowInsecure}
	switch typ {
	case TypeOIDC:
		c.IssuerURL, c.ClientID, c.ClientSecret, c.Scopes = keep.IssuerURL, keep.ClientID, keep.ClientSecret, keep.Scopes
		c.UsernameClaim, c.EmailClaim, c.NameClaim, c.GroupsClaim = keep.UsernameClaim, keep.EmailClaim, keep.NameClaim, keep.GroupsClaim
	case TypeLDAP:
		c.URL, c.StartTLS, c.InsecureSkipVerify, c.BindDN, c.BindPassword = keep.URL, keep.StartTLS, keep.InsecureSkipVerify, keep.BindDN, keep.BindPassword
		c.UserBaseDN, c.UserFilter, c.UsernameAttr, c.EmailAttr, c.DisplayNameAttr = keep.UserBaseDN, keep.UserFilter, keep.UsernameAttr, keep.EmailAttr, keep.DisplayNameAttr
		c.GroupSource, c.MemberOfAttr, c.GroupBaseDN, c.GroupFilter, c.GroupNameAttr = keep.GroupSource, keep.MemberOfAttr, keep.GroupBaseDN, keep.GroupFilter, keep.GroupNameAttr
	}
}

// sealed returns a copy with secrets encrypted.
func (c Config) sealed(box *secrets.Box) (Config, error) {
	if box == nil {
		if c.ClientSecret != "" || c.BindPassword != "" {
			return c, errors.New("secret key is not configured")
		}
		return c, nil
	}
	var err error
	if c.ClientSecret, err = box.Encrypt(c.ClientSecret); err != nil {
		return c, err
	}
	if c.BindPassword, err = box.Encrypt(c.BindPassword); err != nil {
		return c, err
	}
	return c, nil
}

// decodeConfig parses a stored configuration and decrypts its secrets.
func decodeConfig(p *store.AuthProvider, box *secrets.Box) (*Config, error) {
	c := &Config{}
	if err := json.Unmarshal(p.Config, c); err != nil {
		return nil, fmt.Errorf("provider %d: config: %w", p.ID, err)
	}
	if box != nil {
		var err error
		if c.ClientSecret, err = box.Decrypt(c.ClientSecret); err != nil {
			return nil, fmt.Errorf("provider %d: client secret: %w", p.ID, err)
		}
		if c.BindPassword, err = box.Decrypt(c.BindPassword); err != nil {
			return nil, fmt.Errorf("provider %d: bind password: %w", p.ID, err)
		}
	} else if c.ClientSecret != "" || c.BindPassword != "" {
		return nil, errors.New("secret key is not configured")
	}
	c.applyDefaults(p.Type, p.Preset)
	return c, nil
}

// presetType returns the provider type of a preset ("" if unknown).
func presetType(preset string) string {
	switch preset {
	case PresetKeycloak, PresetGitLab, PresetGeneric:
		return TypeOIDC
	case PresetLDAP:
		return TypeLDAP
	}
	return ""
}
