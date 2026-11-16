package sso

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"anchorage/internal/auth"
	"anchorage/internal/store"
)

// Just-in-time provisioning of external users and group mappings.
//
// A user is linked to a provider by (provider_id, external_id = OIDC sub or
// LDAP DN). The first sign-in creates the user (no password; source = the
// provider type); a username already taken by another account (a local
// user or a user of another provider) is refused, so an identity provider
// can never take over an existing account.
//
// System role: when the provider has at least one mapping with a system
// role, the role is recomputed at every sign-in (auth.MergeRoles of the
// matched mappings, the provider's default role when none matches), so the
// IdP is authoritative. Without system-role mappings the default role is
// set only when the user is created and may be changed by an administrator.
//
// Project memberships: memberships created by mappings carry source 'idp'
// and are added, changed and removed at every sign-in to match the user's
// groups; memberships added by hand are never touched. The same holds for
// memberships of local user groups (mappings with user_group_id): the
// user then gets the group's system role and project memberships.
//
// Default role: the provider's default_role, or with "default" the
// server's default role of new users (setting default_user_role).

var usernameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@-]{1,63}$`)

// errUsernameTaken: the IdP username belongs to another account.
var errUsernameTaken = errors.New("username is taken by another account")

// errBadUsername: the IdP username is not a valid Anchorage username.
var errBadUsername = errors.New("invalid username from identity provider")

// errAccessDenied: the user is in none of the provider's required groups,
// or matches no mapping while default_role is "none" (R13-M2).
var errAccessDenied = errors.New("the user is not allowed to sign in with this provider (required groups / default role none)")

var projectRoleRank = map[store.Role]int{
	store.RoleProjectAdmin: 5, store.RoleMaintainer: 4, store.RoleDeveloper: 3, store.RoleGuest: 2, store.RoleLimitedGuest: 1,
}

// normGroup normalizes a group name for matching: trimmed, without the
// leading "/" of Keycloak full group paths, compared case-insensitively.
// For LDAP a DN (any value with "=") is compared in canonical form
// (canonDN), so spacing and case of the DN do not matter; GitLab group
// paths are compared in full (group/subgroup), never by their last part.
func normGroup(typ, g string) string {
	g = strings.TrimSpace(g)
	if typ == TypeLDAP && strings.Contains(g, "=") {
		if c, ok := canonDN(g); ok {
			return c
		}
	}
	return strings.ToLower(strings.TrimPrefix(g, "/"))
}

// groupSet is the normalized set of a user's groups.
func groupSet(typ string, groups []string) map[string]bool {
	have := map[string]bool{}
	for _, g := range groups {
		have[normGroup(typ, g)] = true
	}
	return have
}

// matchMappings returns the mappings whose external group is among groups.
func matchMappings(typ string, ms []*store.GroupMapping, groups []string) []*store.GroupMapping {
	have := groupSet(typ, groups)
	var out []*store.GroupMapping
	for _, m := range ms {
		if have[normGroup(typ, m.ExternalGroup)] {
			out = append(out, m)
		}
	}
	return out
}

// inRequiredGroups reports whether the user may sign in: required is empty
// or one of the user's groups is in it.
func inRequiredGroups(typ string, required, groups []string) bool {
	if len(required) == 0 {
		return true
	}
	have := groupSet(typ, groups)
	for _, g := range required {
		if have[normGroup(typ, g)] {
			return true
		}
	}
	return false
}

// provisionResult tells what provision changed.
type provisionResult struct {
	user    *store.User
	created bool
}

// provision creates or updates the user of id at provider p and applies the
// group mappings. actor names the sign-in in audit entries.
func (s *Module) provision(ctx context.Context, p *store.AuthProvider, cfg *Config, id *identity) (*provisionResult, error) {
	st := s.d.Store
	if !usernameRe.MatchString(id.Username) || strings.EqualFold(id.Username, "anonymous") {
		return nil, errBadUsername
	}
	if len(id.Email) > 254 {
		id.Email = ""
	}
	if len([]rune(id.DisplayName)) > 128 {
		id.DisplayName = string([]rune(id.DisplayName)[:128])
	}
	mappings, err := st.ListGroupMappings(ctx, p.ID)
	if err != nil {
		return nil, err
	}
	matched := matchMappings(p.Type, mappings, id.Groups)
	roleMapped := false
	for _, m := range mappings {
		if m.SystemRole != "" {
			roleMapped = true
		}
	}
	var roles []store.SystemRole
	want := map[int64]store.Role{}
	wantGroups := map[int64]bool{}
	for _, m := range matched {
		if m.SystemRole != "" {
			roles = append(roles, m.SystemRole)
		}
		if m.ProjectID != nil && m.ProjectRole.Valid() {
			if cur, ok := want[*m.ProjectID]; !ok || projectRoleRank[m.ProjectRole] > projectRoleRank[cur] {
				want[*m.ProjectID] = m.ProjectRole
			}
		}
		if m.UserGroupID != nil {
			wantGroups[*m.UserGroupID] = true
		}
	}
	role := auth.MergeRoles(roles...)
	allowed := inRequiredGroups(p.Type, cfg.RequiredGroups, id.Groups)
	if role == "" {
		switch {
		case cfg.DefaultRole == DefaultRoleServer:
			role = store.SysNoRole
			if set, err := st.OpsSettings(ctx); err == nil && set.DefaultUserRole.Valid() {
				role = set.DefaultUserRole
			}
		case cfg.DefaultRole != DefaultRoleNone:
			role = cfg.DefaultRole
		case len(matched) == 0:
			allowed = false
		default:
			// Only project / user group mappings matched: the rights come
			// from them (no system rights, no Viewer ceiling).
			role = store.SysNoRole
		}
	}

	res := &provisionResult{}
	u, err := st.FindExternalUser(ctx, p.ID, id.Subject)
	if !allowed {
		if err == nil {
			// An existing user left the required groups: end what the
			// earlier sign-ins gave them (sessions, CLI secret).
			_ = st.DeleteUserSessions(ctx, u.ID)
			if u.CLISecretHash != "" {
				_ = st.SetCLISecret(ctx, u.ID, "")
				s.audit(ctx, u.Username, nil, "revoke_cli_secret", "user:"+u.Username, "not in required groups of "+p.Name)
			}
			s.d.Auth.InvalidateCache()
		}
		return nil, errAccessDenied
	}
	switch {
	case errors.Is(err, store.ErrNotFound):
		if st.InRobotNamespace(ctx, id.Username) {
			// Names with the robot prefix are robot logins only.
			return nil, errBadUsername
		}
		if _, err := st.GetUserByName(ctx, id.Username); err == nil {
			return nil, errUsernameTaken
		} else if !errors.Is(err, store.ErrNotFound) {
			return nil, err
		}
		pid := p.ID
		u = &store.User{Username: id.Username, Email: id.Email, DisplayName: id.DisplayName, SystemRole: role,
			Source: p.Type, ProviderID: &pid, ExternalID: id.Subject}
		if err := st.CreateUser(ctx, u); err != nil {
			if errors.Is(err, store.ErrConflict) {
				return nil, errUsernameTaken
			}
			return nil, err
		}
		res.created = true
		s.audit(ctx, id.Username, nil, "create_user", "user:"+u.Username, "jit "+p.Type+":"+p.Name+", system_role="+string(role))
	case err != nil:
		return nil, err
	default:
		old := u.SystemRole
		u.Email, u.DisplayName = id.Email, id.DisplayName
		if roleMapped && role != old && old == store.SysAdmin {
			// Never demote the last administrator through a mapping: the
			// server would be left without anyone able to fix it.
			if n, err := st.CountAdmins(ctx); err != nil {
				return nil, err
			} else if n <= 1 {
				if s.d.Log != nil {
					s.d.Log.Warn("idp role mapping would demote the last administrator; kept admin", "user", u.Username, "provider", p.Name, "mapped_role", role)
				}
				s.audit(ctx, u.Username, nil, "idp_demotion_blocked", "user:"+u.Username, "last administrator kept admin (mapped "+string(role)+", idp "+p.Name+")")
				role = store.SysAdmin
			}
		}
		if roleMapped {
			u.SystemRole = role
			u.IsAdmin = role == store.SysAdmin
		}
		if err := st.UpdateExternalUser(ctx, u); err != nil {
			return nil, err
		}
		if u.SystemRole != old {
			s.audit(ctx, u.Username, nil, "set_system_role", "user:"+u.Username, string(old)+" -> "+string(u.SystemRole)+" (idp "+p.Name+")")
			s.d.Auth.InvalidateCache()
		}
	}
	changes, err := st.SyncIdPMemberships(ctx, u.ID, want)
	if err != nil {
		return nil, err
	}
	for _, c := range changes {
		pid := c.ProjectID
		rsrc := "project:" + c.Project + "/member:" + u.Username
		switch {
		case c.Old == "":
			s.audit(ctx, u.Username, &pid, "add_member", rsrc, string(c.New)+" (idp "+p.Name+")")
		case c.New == "":
			s.audit(ctx, u.Username, &pid, "remove_member", rsrc, string(c.Old)+" (idp "+p.Name+")")
		default:
			s.audit(ctx, u.Username, &pid, "update_member", rsrc, string(c.Old)+" -> "+string(c.New)+" (idp "+p.Name+")")
		}
	}
	gchanges, err := st.SyncIdPUserGroups(ctx, u.ID, wantGroups)
	if err != nil {
		return nil, err
	}
	for _, c := range gchanges {
		rsrc := "user_group:" + c.Group + "/member:" + u.Username
		if c.Added {
			s.audit(ctx, u.Username, nil, "add_group_member", rsrc, "idp "+p.Name)
		} else {
			s.audit(ctx, u.Username, nil, "remove_group_member", rsrc, "idp "+p.Name)
		}
	}
	if len(changes) > 0 || len(gchanges) > 0 {
		s.d.Auth.InvalidateCache()
	}
	fresh, err := st.GetUser(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	res.user = fresh
	return res, nil
}

func (s *Module) audit(ctx context.Context, user string, projectID *int64, action, resource, detail string) {
	s.d.Store.Audit(ctx, store.AuditEntry{Username: user, ProjectID: projectID, Action: action, Resource: resource, Detail: detail})
}

// LDAPLogin implements auth.Service.ExternalLogin: it verifies name/password
// with the enabled LDAP providers (only the user's own provider when
// existing is set) and provisions the user.
func (s *Module) LDAPLogin(ctx context.Context, name, password string, existing *store.User) (*store.User, error) {
	provs, err := s.d.Store.ListAuthProviders(ctx)
	if err != nil {
		return nil, err
	}
	var lastErr error
	for _, p := range provs {
		if p.Type != TypeLDAP || !p.Enabled {
			continue
		}
		if existing != nil && (existing.ProviderID == nil || *existing.ProviderID != p.ID) {
			continue
		}
		cfg, err := decodeConfig(p, s.d.Secrets)
		if err != nil {
			lastErr = err
			continue
		}
		id, err := s.ldapAuthenticate(ctx, cfg, name, password)
		if errors.Is(err, errLDAPAuth) {
			continue
		}
		if err != nil {
			lastErr = err
			if s.d.Log != nil {
				s.d.Log.Warn("ldap login", "provider", p.Name, "err", err)
			}
			continue
		}
		if existing != nil && existing.ExternalID != "" && !strings.EqualFold(existing.ExternalID, id.Subject) {
			// The directory entry for this name changed; refuse rather than
			// hand the account to another entry.
			continue
		}
		r, err := s.provision(ctx, p, cfg, id)
		if err != nil {
			if s.d.Log != nil {
				s.d.Log.Warn("ldap provision", "provider", p.Name, "user", name, "err", err)
			}
			if errors.Is(err, errUsernameTaken) || errors.Is(err, errBadUsername) || errors.Is(err, errAccessDenied) {
				// Another directory may own this name (R13-INFO): try the
				// remaining providers.
				s.audit(ctx, "anonymous", nil, "sso_login_failed", "provider:"+p.Name, "user "+name+": "+err.Error())
				lastErr = err
				continue
			}
			return nil, err
		}
		return r.user, nil
	}
	if lastErr != nil && s.d.Log != nil {
		s.d.Log.Debug("ldap login failed", "user", name, "err", lastErr)
	}
	return nil, auth.ErrInvalidCredentials
}

// methodOf names the sign-in method of a user for sessions and audit.
func methodOf(u *store.User) string {
	if u.Source == "" || u.Source == store.SourceLocal || u.ProviderID == nil {
		return "password"
	}
	return fmt.Sprintf("%s:%d", u.Source, *u.ProviderID)
}
