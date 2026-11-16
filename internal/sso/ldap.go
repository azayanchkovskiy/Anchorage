package sso

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
)

// LDAP authentication: bind with the service account, find the user by the
// configured filter (the login name is escaped with ldap.EscapeFilter), bind
// as the user with the given password, then read groups (memberOf attribute
// or a group search).

const ldapTimeout = 10 * time.Second

// errLDAPAuth is a rejected user (unknown, ambiguous or wrong password).
var errLDAPAuth = errors.New("ldap: invalid credentials")

// ldapConn is the part of *ldap.Conn we use (a fake in tests).
type ldapConn interface {
	Bind(username, password string) error
	Search(req *ldap.SearchRequest) (*ldap.SearchResult, error)
	Close() error
}

type ldapDialFunc func(ctx context.Context, cfg *Config) (ldapConn, error)

// dialLDAP connects to cfg.URL (ldaps:// or ldap:// with optional StartTLS).
func dialLDAP(ctx context.Context, cfg *Config) (ldapConn, error) {
	u, err := url.Parse(cfg.URL)
	if err != nil {
		return nil, err
	}
	tc := &tls.Config{ServerName: u.Hostname(), InsecureSkipVerify: cfg.InsecureSkipVerify, MinVersion: tls.VersionTLS12} // #nosec G402 -- opt-in, shown with a warning
	opts := []ldap.DialOpt{ldap.DialWithDialer(&net.Dialer{Timeout: ldapTimeout})}
	if u.Scheme == "ldaps" {
		opts = append(opts, ldap.DialWithTLSConfig(tc))
	}
	c, err := ldap.DialURL(cfg.URL, opts...)
	if err != nil {
		return nil, err
	}
	c.SetTimeout(ldapTimeout)
	if cfg.StartTLS && u.Scheme == "ldap" {
		if err := c.StartTLS(tc); err != nil {
			c.Close()
			return nil, fmt.Errorf("StartTLS: %w", err)
		}
	}
	return c, nil
}

// identity is a user as reported by an identity provider.
type identity struct {
	Subject     string // stable ID at the provider (OIDC sub, LDAP DN)
	Username    string
	Email       string
	DisplayName string
	Groups      []string
}

func (s *Module) ldapDial(ctx context.Context, cfg *Config) (ldapConn, error) {
	if u, err := url.Parse(cfg.URL); err == nil && u.Scheme == "ldap" && !cfg.StartTLS && !cfg.AllowInsecure {
		// Configurations saved before round 14 may still have it (R13-L8).
		return nil, errors.New("ldap:// without StartTLS is refused (enable StartTLS, use ldaps:// or set allow_insecure)")
	}
	if s.dialLDAP != nil {
		return s.dialLDAP(ctx, cfg)
	}
	return dialLDAP(ctx, cfg)
}

// serviceBind binds with the service account (if configured).
func serviceBind(c ldapConn, cfg *Config) error {
	if cfg.BindDN == "" {
		return nil
	}
	if err := c.Bind(cfg.BindDN, cfg.BindPassword); err != nil {
		return fmt.Errorf("bind %s: %w", cfg.BindDN, err)
	}
	return nil
}

// findLDAPUser searches the user entry of username (exactly one match).
func findLDAPUser(c ldapConn, cfg *Config, username string) (*ldap.Entry, error) {
	filter := strings.ReplaceAll(cfg.UserFilter, "{username}", ldap.EscapeFilter(username))
	attrs := []string{cfg.UsernameAttr}
	for _, a := range []string{cfg.EmailAttr, cfg.DisplayNameAttr} {
		if a != "" {
			attrs = append(attrs, a)
		}
	}
	if cfg.GroupSource == GroupsMemberOf {
		attrs = append(attrs, cfg.MemberOfAttr)
	}
	res, err := c.Search(ldap.NewSearchRequest(cfg.UserBaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, int(ldapTimeout/time.Second), false, filter, attrs, nil))
	if err != nil && !ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) {
		return nil, fmt.Errorf("search user: %w", err)
	}
	if res == nil || len(res.Entries) != 1 {
		return nil, errLDAPAuth
	}
	return res.Entries[0], nil
}

// canonDN returns the canonical form of a DN for comparisons: attribute
// types and values lower-cased, spaces around separators dropped.
func canonDN(dn string) (string, bool) {
	p, err := ldap.ParseDN(dn)
	if err != nil || len(p.RDNs) == 0 {
		return "", false
	}
	return canonRDNs(p.RDNs), true
}

func canonRDNs(rdns []*ldap.RelativeDN) string {
	parts := make([]string, len(rdns))
	for i, rdn := range rdns {
		as := make([]string, len(rdn.Attributes))
		for j, a := range rdn.Attributes {
			as[j] = strings.ToLower(strings.TrimSpace(a.Type)) + "=" + ldap.EscapeDN(strings.ToLower(strings.TrimSpace(a.Value)))
		}
		sort.Strings(as)
		parts[i] = strings.Join(as, "+")
	}
	return strings.Join(parts, ",")
}

// dnUnder reports whether dn lies strictly below base (case-insensitive,
// after normalization).
func dnUnder(dn, base string) bool {
	d, err1 := ldap.ParseDN(dn)
	b, err2 := ldap.ParseDN(base)
	if err1 != nil || err2 != nil || len(b.RDNs) == 0 || len(d.RDNs) <= len(b.RDNs) {
		return false
	}
	return canonRDNs(d.RDNs[len(d.RDNs)-len(b.RDNs):]) == canonRDNs(b.RDNs)
}

// ldapGroups returns the user's groups as canonical DNs. The short name (the
// value of the first RDN, CN=devops,OU=... -> devops) is added only for
// groups below group_base_dn (R13-M3): otherwise a look-alike "cn=admins"
// created in any OU would match a mapping for "admins". For a search the
// group name attribute is added likewise.
func ldapGroups(c ldapConn, cfg *Config, entry *ldap.Entry, username string) ([]string, error) {
	var out []string
	addDN := func(dn string) {
		if cd, ok := canonDN(dn); ok {
			out = append(out, cd)
		}
	}
	switch cfg.GroupSource {
	case GroupsMemberOf:
		for _, dn := range entry.GetAttributeValues(cfg.MemberOfAttr) {
			addDN(dn)
			if cfg.GroupBaseDN == "" || !dnUnder(dn, cfg.GroupBaseDN) {
				continue
			}
			if p, err := ldap.ParseDN(dn); err == nil && len(p.RDNs) > 0 && len(p.RDNs[0].Attributes) > 0 {
				out = append(out, p.RDNs[0].Attributes[0].Value)
			}
		}
	case GroupsSearch:
		filter := strings.ReplaceAll(cfg.GroupFilter, "{dn}", ldap.EscapeFilter(entry.DN))
		filter = strings.ReplaceAll(filter, "{username}", ldap.EscapeFilter(username))
		res, err := c.Search(ldap.NewSearchRequest(cfg.GroupBaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 1000, int(ldapTimeout/time.Second), false, filter, []string{cfg.GroupNameAttr}, nil))
		if err != nil && !ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) {
			return nil, fmt.Errorf("search groups: %w", err)
		}
		if res != nil {
			for _, e := range res.Entries {
				addDN(e.DN)
				if v := e.GetAttributeValue(cfg.GroupNameAttr); v != "" && dnUnder(e.DN, cfg.GroupBaseDN) {
					out = append(out, v)
				}
			}
		}
	}
	return out, nil
}

// ldapAuthenticate verifies username/password against the directory.
// errLDAPAuth means the credentials were rejected; other errors are
// connection or configuration problems.
func (s *Module) ldapAuthenticate(ctx context.Context, cfg *Config, username, password string) (*identity, error) {
	if password == "" || username == "" || len(username) > 256 {
		return nil, errLDAPAuth // never an unauthenticated bind
	}
	c, err := s.ldapDial(ctx, cfg)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if err := serviceBind(c, cfg); err != nil {
		return nil, err
	}
	entry, err := findLDAPUser(c, cfg, username)
	if err != nil {
		return nil, err
	}
	if err := c.Bind(entry.DN, password); err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
			return nil, errLDAPAuth
		}
		return nil, fmt.Errorf("bind user: %w", err)
	}
	// Group search with the service account's rights.
	if cfg.GroupSource == GroupsSearch {
		if err := serviceBind(c, cfg); err != nil {
			return nil, err
		}
	}
	groups, err := ldapGroups(c, cfg, entry, username)
	if err != nil {
		return nil, err
	}
	name := entry.GetAttributeValue(cfg.UsernameAttr)
	if name == "" || !strings.EqualFold(name, username) {
		name = username
	}
	id := &identity{Subject: entry.DN, Username: name, Groups: groups}
	if cfg.EmailAttr != "" {
		id.Email = entry.GetAttributeValue(cfg.EmailAttr)
	}
	if cfg.DisplayNameAttr != "" {
		id.DisplayName = entry.GetAttributeValue(cfg.DisplayNameAttr)
	}
	return id, nil
}

// ldapTest checks the service bind and, with username, the user search (and
// the user's password when given).
func (s *Module) ldapTest(ctx context.Context, cfg *Config, username, password string) (map[string]any, error) {
	c, err := s.ldapDial(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("подключение: %w", err)
	}
	defer c.Close()
	if err := serviceBind(c, cfg); err != nil {
		return nil, err
	}
	out := map[string]any{"bind": "ok"}
	if username == "" {
		return out, nil
	}
	entry, err := findLDAPUser(c, cfg, username)
	if errors.Is(err, errLDAPAuth) {
		return nil, fmt.Errorf("пользователь %q не найден фильтром (или найдено несколько записей)", username)
	}
	if err != nil {
		return nil, err
	}
	out["user_dn"] = entry.DN
	out["username"] = entry.GetAttributeValue(cfg.UsernameAttr)
	out["email"] = entry.GetAttributeValue(cfg.EmailAttr)
	out["display_name"] = entry.GetAttributeValue(cfg.DisplayNameAttr)
	if password != "" {
		if err := c.Bind(entry.DN, password); err != nil {
			return nil, fmt.Errorf("пароль пользователя не принят: %w", err)
		}
		out["password"] = "ok"
		if err := serviceBind(c, cfg); err != nil {
			return nil, err
		}
	}
	groups, err := ldapGroups(c, cfg, entry, username)
	if err != nil {
		return nil, err
	}
	if groups == nil {
		groups = []string{}
	}
	out["groups"] = groups
	return out, nil
}
