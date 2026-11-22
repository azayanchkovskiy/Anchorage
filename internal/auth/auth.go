// Package auth authenticates requests (HTTP Basic with user password or
// robot secret; Bearer with robot secret) and authorizes project actions
// using Harbor-style roles and robot-account permissions.
package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"

	"anchorage/internal/store"
)

type Action string

const (
	ActionRead   Action = "read"   // view project, list artifacts, view scan reports
	ActionPull   Action = "pull"   // download images/packages
	ActionPush   Action = "push"   // upload images/packages
	ActionDelete Action = "delete" // delete artifacts/tags
	ActionScan   Action = "scan"   // trigger vulnerability scans
	ActionManage Action = "manage" // edit project settings, members, robots
)

var AllActions = []Action{ActionRead, ActionPull, ActionPush, ActionDelete, ActionScan, ActionManage}

// RoleActions defines what each project role may do (modelled after Harbor).
var RoleActions = map[store.Role][]Action{
	store.RoleProjectAdmin: {ActionRead, ActionPull, ActionPush, ActionDelete, ActionScan, ActionManage},
	store.RoleMaintainer:   {ActionRead, ActionPull, ActionPush, ActionDelete, ActionScan},
	store.RoleDeveloper:    {ActionRead, ActionPull, ActionPush},
	store.RoleGuest:        {ActionRead, ActionPull},
	store.RoleLimitedGuest: {ActionPull},
}

type Kind string

const (
	KindAnonymous Kind = "anonymous"
	KindUser      Kind = "user"
	KindRobot     Kind = "robot"
)

// Principal is the authenticated caller.
type Principal struct {
	Kind    Kind
	Name    string
	User    *store.User  // set for KindUser
	Robot   *store.Robot // set for KindRobot
	IsAdmin bool
	// Role is the user's own system role (see roles.go); empty for robots.
	Role store.SystemRole
	// Roles are the effective system roles (own first, then those of the
	// user's groups) and GroupIDs the user's groups; set by ResolveUser.
	Roles    []store.SystemRole
	GroupIDs []int64
	// caps are the effective capabilities (ResolveUser); nil = those of
	// the built-in own role.
	caps map[Capability]bool
	// TrustedPull is set on an anonymous principal whose client IP is in a
	// trusted-pull network (config access.trusted_pull_networks): it may
	// read and pull from any project, private ones included, without
	// credentials. It never grants push or management.
	TrustedPull bool
	// Session is the ID of the web UI session that authenticated the
	// request (0 for Basic / robot credentials).
	Session int64
	// SessionCreated is when that session was created (the sign-in time).
	SessionCreated time.Time
}

func (p *Principal) Authenticated() bool { return p != nil && p.Kind != KindAnonymous }

var Anonymous = &Principal{Kind: KindAnonymous, Name: "anonymous"}

var ErrInvalidCredentials = errors.New("invalid credentials")

type Service struct {
	Store *store.Store

	// TrustedProxies lists the networks of reverse proxies whose
	// X-Forwarded-For / X-Real-IP headers are believed (see ClientIP). Set
	// it before serving requests; it is read without locking.
	TrustedProxies []netip.Prefix

	// TrustedPullNetworks lists client networks that may read and pull from
	// any project — private ones included — without credentials
	// (config access.trusted_pull_networks). Set it before serving requests;
	// it is read without locking.
	TrustedPullNetworks []netip.Prefix

	mu    sync.Mutex
	cache map[string]cacheEntry // sha256(client IP + authorization header) -> principal

	lim limiter

	// SessionTTL is the sliding lifetime of web UI sessions (default
	// DefaultSessionTTL). Set before serving requests.
	SessionTTL time.Duration
	// ExternalURL is the configured external URL; an https URL makes the
	// session cookie Secure (see cookie.go). Set before serving requests.
	ExternalURL string
	// ExternalLogin, when set, verifies a username/password with an
	// external directory (LDAP) for users unknown locally or linked to a
	// directory (existing). It returns the (provisioned) user or
	// ErrInvalidCredentials.
	ExternalLogin func(ctx context.Context, name, password string, existing *store.User) (*store.User, error)
}

type cacheEntry struct {
	p   *Principal
	exp time.Time
}

func New(s *store.Store) *Service {
	return &Service{Store: s, cache: map[string]cacheEntry{}, lim: newLimiter()}
}

// ---------- secrets ----------

func HashPassword(pw string) (string, error) {
	b, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost)
	return string(b), err
}

func CheckPassword(hash, pw string) bool {
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(pw)) == nil
}

var (
	dummyOnce sync.Once
	dummyHash []byte
)

// dummyCompare spends about as long as a real bcrypt check so that unknown
// usernames cannot be told apart from wrong passwords by response time.
func dummyCompare(pw string) {
	dummyOnce.Do(func() {
		dummyHash, _ = bcrypt.GenerateFromPassword([]byte("anchorage-dummy-password"), bcrypt.DefaultCost)
	})
	_ = bcrypt.CompareHashAndPassword(dummyHash, []byte(pw))
}

// NewRobotSecret returns a random secret and its storage hash.
func NewRobotSecret() (secret, hash string) {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	secret = base64.RawURLEncoding.EncodeToString(b)
	return secret, HashRobotSecret(secret)
}

func HashRobotSecret(secret string) string {
	h := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(h[:])
}

// ---------- authentication ----------

// Authenticate resolves the request's credentials. Missing credentials yield
// Anonymous with nil error; wrong credentials yield ErrInvalidCredentials.
func (s *Service) Authenticate(r *http.Request) (*Principal, error) {
	h := r.Header.Get("Authorization")
	if h == "" {
		return Anonymous, nil
	}
	var name, secret string
	switch {
	case strings.HasPrefix(h, "Basic "):
		var ok bool
		if name, secret, ok = r.BasicAuth(); !ok {
			return nil, ErrInvalidCredentials
		}
	case strings.HasPrefix(h, "Bearer "+SessionPrefix):
		return s.authenticateSession(r, strings.TrimPrefix(h, "Bearer "))
	case strings.HasPrefix(h, "Bearer "):
		// Bearer "<name>:<secret>" base64 or raw (robot secret or user password).
		tok := strings.TrimPrefix(h, "Bearer ")
		if dec, derr := base64.StdEncoding.DecodeString(tok); derr == nil {
			tok = string(dec)
		}
		var ok bool
		if name, secret, ok = strings.Cut(tok, ":"); !ok {
			return nil, ErrInvalidCredentials
		}
	default:
		return nil, ErrInvalidCredentials
	}
	now := s.lim.clock()
	ip := s.ClientIP(r)
	rl := s.resolveRobot(r.Context(), name)
	robot := rl.isRobot()

	// A credential that was verified for this same client IP within the
	// cache TTL is served from the cache even while the client is throttled,
	// so an attacker sharing the victim's IP cannot lock out a session that
	// is already in use. The cache key includes the client IP: a hit proves
	// that this exact credential succeeded from this address recently, so a
	// throttled attacker on a different IP gets no password oracle from it.
	key := sha256.Sum256([]byte(ip + "\x00" + h))
	ck := hex.EncodeToString(key[:])
	s.mu.Lock()
	if e, ok := s.cache[ck]; ok && now.Before(e.exp) {
		if e.p.Kind == KindRobot && !robotActive(e.p.Robot, now) {
			delete(s.cache, ck)
			s.mu.Unlock()
			return nil, ErrInvalidCredentials
		}
		s.mu.Unlock()
		return e.p, nil
	}
	s.mu.Unlock()

	// Throttled users are refused before the (expensive) bcrypt check.
	// Robots are always verified: their secrets are 192-bit random values,
	// so checking them leaks nothing useful and costs one SHA-256.
	wait := s.lim.wait(name, ip, robot, now)
	if wait > 0 && !robot {
		return nil, &LockoutError{RetryAfter: wait}
	}

	p, err := s.login(r.Context(), name, secret, rl)
	if err != nil {
		// The failure that starts (or extends) a block already answers 429
		// with the delay, so clients learn how long to wait.
		// The block is measured from when the failure is known (after
		// the bcrypt check), not from when the request arrived.
		if errors.Is(err, ErrInvalidCredentials) {
			if d := s.lim.fail(name, ip, robot, s.lim.clock()); d > 0 {
				return nil, &LockoutError{RetryAfter: d}
			}
		}
		return nil, err
	}
	s.lim.success(name, ip, robot)
	exp := now.Add(30 * time.Second)
	if p.Kind == KindRobot && p.Robot.ExpiresAt != nil && p.Robot.ExpiresAt.Before(exp) {
		exp = *p.Robot.ExpiresAt
	}
	s.mu.Lock()
	if len(s.cache) > 10000 {
		s.cache = map[string]cacheEntry{}
	}
	s.cache[ck] = cacheEntry{p, exp}
	s.mu.Unlock()
	return p, nil
}

func robotActive(rb *store.Robot, now time.Time) bool {
	return rb != nil && !rb.Disabled && (rb.ExpiresAt == nil || now.Before(*rb.ExpiresAt))
}

// robotLookup is what a login name says about robots: the robot with that
// exact name (nil if none) and whether the name is in the robot namespace
// (current or legacy prefix, store.InRobotNamespace).
type robotLookup struct {
	rb *store.Robot
	ns bool
	// err is a lookup failure other than "not found".
	err error
}

// isRobot: the name is handled as a robot login (not throttled by name).
func (l robotLookup) isRobot() bool { return l.ns || l.rb != nil }

// resolveRobot looks name up among robots. Robot identity never depends on
// parsing the name: a robot is the row with exactly this name, whatever
// template it was created with; users can never hold such a name
// (store.CreateUser / CreateRobot refuse collisions).
func (s *Service) resolveRobot(ctx context.Context, name string) robotLookup {
	l := robotLookup{ns: s.Store.InRobotNamespace(ctx, name)}
	rb, err := s.Store.GetRobotByName(ctx, name)
	switch {
	case err == nil:
		l.rb = rb
	case !errors.Is(err, store.ErrNotFound):
		l.err = err
	}
	return l
}

// Login checks a username/password or robot name/secret pair.
func (s *Service) Login(ctx context.Context, name, secret string) (*Principal, error) {
	return s.login(ctx, name, secret, s.resolveRobot(ctx, name))
}

func (s *Service) login(ctx context.Context, name, secret string, rl robotLookup) (*Principal, error) {
	if rl.err != nil {
		if rl.ns {
			return nil, ErrInvalidCredentials
		}
		return nil, rl.err
	}
	if rb := rl.rb; rb != nil {
		if !robotActive(rb, time.Now()) || subtle.ConstantTimeCompare([]byte(rb.SecretHash), []byte(HashRobotSecret(secret))) != 1 {
			if !rl.ns {
				// A robot outside the namespace (created with an earlier
				// template) answers a wrong secret as slowly as an unknown
				// user would, so the timing does not reveal that it exists.
				dummyCompare(secret)
			}
			return nil, ErrInvalidCredentials
		}
		return &Principal{Kind: KindRobot, Name: rb.Name, Robot: rb}, nil
	}
	if rl.ns {
		// Robot namespace, no such robot: never a user (users cannot take
		// these names), answered as fast as a robot.
		return nil, ErrInvalidCredentials
	}
	u, err := s.Store.GetUserByName(ctx, name)
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			return nil, err
		}
		if s.ExternalLogin != nil && secret != "" {
			// Unknown locally: an enabled LDAP directory may know the user.
			if u, err := s.ExternalLogin(ctx, name, secret, nil); err == nil {
				return s.ResolveUser(ctx, u)
			} else if !errors.Is(err, ErrInvalidCredentials) {
				return nil, err
			}
			dummyCompare(secret) // same cost as a wrong local password
			return nil, ErrInvalidCredentials
		}
		dummyCompare(secret)
		return nil, ErrInvalidCredentials
	}
	if !s.UserActive(ctx, u) {
		// Linked to a deleted or disabled identity provider.
		dummyCompare(secret)
		return nil, ErrInvalidCredentials
	}
	// Per-user CLI secret (SSO users have no password): a 256-bit random
	// value, compared by its SHA-256.
	if u.CLISecretHash != "" && subtle.ConstantTimeCompare([]byte(u.CLISecretHash), []byte(HashRobotSecret(secret))) == 1 {
		return s.ResolveUser(ctx, u)
	}
	if u.PasswordHash == "" {
		if u.Source == store.SourceLDAP && s.ExternalLogin != nil && secret != "" {
			nu, err := s.ExternalLogin(ctx, name, secret, u)
			if err != nil {
				if errors.Is(err, ErrInvalidCredentials) {
					return nil, ErrInvalidCredentials
				}
				return nil, err
			}
			return s.ResolveUser(ctx, nu)
		}
		dummyCompare(secret)
		return nil, ErrInvalidCredentials
	}
	if !CheckPassword(u.PasswordHash, secret) {
		return nil, ErrInvalidCredentials
	}
	return s.ResolveUser(ctx, u)
}

// UserPrincipal builds the principal of a user from its own built-in
// system role only (no database access). Request authentication uses
// ResolveUser, which adds the roles of the user's groups and custom roles.
func UserPrincipal(u *store.User) *Principal {
	return &Principal{Kind: KindUser, Name: u.Username, User: u, IsAdmin: u.IsAdmin || u.SystemRole == store.SysAdmin, Role: u.SystemRole}
}

// UserActive reports whether u may sign in: local users always, users of an
// identity provider only while that provider exists and is enabled.
func (s *Service) UserActive(ctx context.Context, u *store.User) bool {
	if u.Source == "" || u.Source == store.SourceLocal {
		return true
	}
	if u.ProviderID == nil {
		return false
	}
	ok, err := s.Store.ProviderEnabled(ctx, *u.ProviderID)
	return err == nil && ok
}

// InvalidateCache drops cached principals (call after password/robot/role changes).
func (s *Service) InvalidateCache() {
	s.mu.Lock()
	s.cache = map[string]cacheEntry{}
	s.mu.Unlock()
}

// ---------- authorization ----------

// Can reports whether p may perform action on project.
func (s *Service) Can(ctx context.Context, p *Principal, project *store.Project, action Action) bool {
	if p == nil || project == nil {
		return false
	}
	if p.IsAdmin {
		return true
	}
	// System roles: rights in every project (DevOps, InfoSec, ...).
	if p.Kind == KindUser && actionsAllow(p.GlobalActions(), action) {
		return true
	}
	readOnly := action == ActionPull || action == ActionRead
	if project.Public && readOnly {
		return true
	}
	// Trusted-pull networks: an anonymous caller from a trusted client
	// network (access.trusted_pull_networks) may read and pull from any
	// project, private ones included. Never grants push or management.
	if p.TrustedPull && readOnly {
		return true
	}
	// Internal projects (GitLab-style "internal"): every signed-in user may
	// read and pull without membership. Robots keep their own rules: a
	// project robot reaches its own project (plus read/pull on internal
	// package repositories when its project is a service project, see
	// ServiceRobotReadsPackages), a system robot only the projects in its
	// permissions (including "*").
	if project.Internal && readOnly && p.Kind == KindUser {
		return true
	}
	switch p.Kind {
	case KindUser:
		if p.User == nil {
			return false
		}
		// Project roles: the own membership and those of the user's groups.
		grants, err := s.Store.ProjectGrants(ctx, project.ID, p.User.ID)
		if err != nil || len(grants) == 0 {
			return false
		}
		needs := make([]string, len(grants))
		for i, g := range grants {
			needs[i] = string(g.Role)
		}
		defs, err := s.Defs(ctx, needs...)
		if err != nil {
			return false
		}
		ok := false
		for _, g := range grants {
			if defs.RoleAllows(g.Role, action) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
		// Viewer: the project role grants at most read and pull.
		if ceil := p.Ceiling(); ceil != nil && !hasAction(ceil, action) {
			return false
		}
		return true
	case KindRobot:
		// Robots are automation credentials: they may operate on artifacts
		// (read/pull/push/delete/scan) but never administer a project
		// (settings, members, robots, deletion, project audit log).
		if action == ActionManage || hasAction(manageImplies, action) {
			return false
		}
		rb := p.Robot
		if rb.ProjectID != nil && *rb.ProjectID != project.ID {
			// A project robot reaches other projects only to read shared
			// internal package repositories (see ServiceRobotReadsPackages).
			return readOnly && s.ServiceRobotReadsPackages(ctx, rb, project)
		}
		for _, perm := range rb.Permissions {
			if !RobotPermissionMatches(rb, perm, project) {
				continue
			}
			for _, a := range perm.Actions {
				if Action(a) == action {
					return true
				}
			}
		}
	}
	return false
}

// ServiceRobotReadsPackages reports whether project robot rb gets read and
// pull on project although it belongs to another project: rb's own project
// is a service project (kind=service) and project is a shared package
// repository (kind=packages) with internal visibility. This lets a service's
// CI install shared dependencies with its own project robot. It grants only
// read and pull (callers check the action) and never applies to private
// package repositories, to other service projects or to system robots
// (whose reach is given by their permission list).
//
// The robot must itself hold read or pull in its own permission list (R11-6):
// a push-only publisher robot gets nothing outside its project.
func (s *Service) ServiceRobotReadsPackages(ctx context.Context, rb *store.Robot, project *store.Project) bool {
	if !ServiceRobotGrantApplies(rb, project) {
		return false
	}
	own, err := s.Store.GetProject(ctx, *rb.ProjectID)
	return err == nil && ServiceRobotGrant(rb, own, project)
}

// ServiceRobotGrantApplies checks the parts of ServiceRobotReadsPackages
// that need no database access: rb is a project robot of another project
// with read or pull in its own permissions, and project is an internal
// (not public) package repository.
func ServiceRobotGrantApplies(rb *store.Robot, project *store.Project) bool {
	if rb == nil || rb.ProjectID == nil || project == nil || *rb.ProjectID == project.ID {
		return false
	}
	if project.Kind != store.KindPackages || !project.Internal || project.Public {
		return false
	}
	return robotReadsOrPulls(rb)
}

// ServiceRobotGrant is ServiceRobotReadsPackages with the robot's own
// project already loaded (own).
func ServiceRobotGrant(rb *store.Robot, own, project *store.Project) bool {
	return ServiceRobotGrantApplies(rb, project) && own != nil && own.ID == *rb.ProjectID && own.Kind == store.KindService
}

// robotReadsOrPulls reports whether any of rb's own permissions grants read
// or pull.
func robotReadsOrPulls(rb *store.Robot) bool {
	for _, perm := range rb.Permissions {
		for _, a := range perm.Actions {
			if Action(a) == ActionRead || Action(a) == ActionPull {
				return true
			}
		}
	}
	return false
}

// RobotPermissionMatches reports whether perm of robot rb applies to project.
// A permission bound to a project ID only matches that exact project, so it
// does not survive deletion and re-creation of a project with the same name.
func RobotPermissionMatches(rb *store.Robot, perm store.RobotPermission, project *store.Project) bool {
	if perm.Project == "*" {
		return rb.ProjectID == nil
	}
	if perm.Project != project.Name {
		return false
	}
	return perm.ProjectID == 0 || perm.ProjectID == project.ID
}

// ---------- middleware / context ----------

type ctxKey struct{}

func WithPrincipal(ctx context.Context, p *Principal) context.Context {
	return context.WithValue(ctx, ctxKey{}, p)
}

// FromContext returns the request principal (Anonymous if none).
func FromContext(ctx context.Context) *Principal {
	if p, ok := ctx.Value(ctxKey{}).(*Principal); ok {
		return p
	}
	return Anonymous
}

// Middleware authenticates every request. Invalid credentials get 401 with
// a Basic challenge; missing credentials pass through as Anonymous. Without
// an Authorization header, /api/ and /ui/ requests authenticate with the
// session cookie (cookie.go); an unknown or expired cookie is removed and
// the request stays anonymous.
func (s *Service) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, err := s.Authenticate(r)
		if err == nil && p == Anonymous {
			cp, cerr := s.cookiePrincipal(w, r)
			if cerr != nil {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"errors":[{"code":"UNKNOWN","message":"internal error"}],"error":"internal error"}`))
				return
			}
			if cp != nil {
				p = cp
			}
		}
		var le *LockoutError
		if errors.As(err, &le) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Retry-After", strconv.Itoa(le.retryAfterSeconds()))
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"errors":[{"code":"TOOMANYREQUESTS","message":"too many failed login attempts"}],"error":"too many failed login attempts"}`))
			return
		}
		if err != nil {
			// The web UI sends X-Requested-With; skip the Basic challenge so
			// browsers don't pop up their native login dialog.
			if r.Header.Get("X-Requested-With") == "" {
				Challenge(w)
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"errors":[{"code":"UNAUTHORIZED","message":"invalid credentials"}],"error":"invalid credentials"}`))
			return
		}
		// An anonymous caller from a trusted-pull network may read and pull
		// private projects (access.trusted_pull_networks). Never elevate an
		// authenticated principal: the shortcut is for credential-less pulls.
		if p.Kind == KindAnonymous && s.inTrustedPull(r) {
			p = &Principal{Kind: KindAnonymous, Name: "anonymous", TrustedPull: true}
		}
		next.ServeHTTP(w, r.WithContext(WithPrincipal(r.Context(), p)))
	})
}

// Challenge sets the WWW-Authenticate header used by docker/pip/composer/go clients.
func Challenge(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Basic realm="Anchorage"`)
}
