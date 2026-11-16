package store

import (
	"context"
	"strconv"
	"time"

	"anchorage/internal/cache"
)

// Redis cache of the store (optional, see internal/cache).
//
// With a cache set (SetCache) web sessions are written through to Redis
// and read from it first; the database stays their source of truth (the
// session list, «Завершить все сессии», a Redis restart loses nothing).
// With records enabled as well, the hot read paths below are cache-aside:
//
//	namespace  cached reads                                   bumped by
//	users      GetUserCached, GetUserByNameCached (no hashes)  every users write, provider delete
//	projects   GetProject, GetProjectByName, ListProjects,     project create/update/delete/kind,
//	           GroupProjectCounts                              group delete
//	groups     GetGroup, ListGroups                            group create/update/delete
//	members    MemberRole (also "not a member"), ListMembers,  member set/remove, IdP sync, user /
//	           ListOwnProjectIDs, ProjectGrants,               project / provider delete, convert,
//	           UserProjectGrants, ListProjectGroupMembers      user group membership / project group
//	                                                           member changes, group / role delete
//	roles      CustomRoles, GetCustomRole                      custom role create/update/delete
//	user_groups ListUserGroups, UserGroupsOf                   group create/update/delete, group
//	                                                           membership, IdP sync, user / provider
//	                                                           delete, convert, role delete
//	robots     GetRobot, GetRobotByName, ListRobots            robot writes, project delete,
//	                                                           permission normalization
//	settings   OpsSettings                                     SetSetting, SaveOpsSettings
//	providers  ProviderEnabled                                 provider create/update/delete
//	sessions   GetSession                                      every session delete (logout, revoke,
//	                                                           password change, convert, user/provider delete)
//
// Every write invalidates (bumps) its namespaces after its transaction
// committed and before it returns: the defer that does it is registered
// before the transaction begins, so it never runs while a transaction (on
// PostgreSQL: the global advisory lock) is held. Password hashes and CLI
// secret hashes are never cached: GetUser / GetUserByName (logins, password
// checks, profile updates) always read the database. Robot secret hashes
// (SHA-256 of 192-bit random secrets) are cached with the robot; Redis must
// be private to Anchorage (see docs: «Redis: сессии и кэш»).

// Cache namespaces.
const (
	nsUsers     = "users"
	nsProjects  = "projects"
	nsGroups    = "groups"
	nsMembers   = "members"
	nsRobots    = "robots"
	nsSettings  = "settings"
	nsProviders = "providers"
	nsSessions  = "sessions"
	// Flexible roles (access.go): custom role definitions and user groups
	// (list, groups of a user with their system roles).
	nsRoles      = "roles"
	nsUserGroups = "user_groups"
)

// SetCache attaches the Redis cache: sessions always, records when records
// is set. A nil c detaches it. Call before serving requests. Every entry
// cached before is dropped (another version may have run migrations).
func (s *Store) SetCache(ctx context.Context, c *cache.Cache, records bool) {
	s.cache, s.cacheRecords = c, records && c != nil
	c.Flush(ctx)
}

// Cache returns the attached cache (nil without Redis).
func (s *Store) Cache() *cache.Cache { return s.cache }

// records is the cache of records (nil when records are not cached).
func (s *Store) records() *cache.Cache {
	if s.cacheRecords {
		return s.cache
	}
	return nil
}

// invalidate bumps namespaces after a committed write. Use it as
// `defer s.invalidate(ctx, ...)` at the top of a write method, before any
// transaction is opened.
func (s *Store) invalidate(ctx context.Context, ns ...string) {
	if s.cache == nil {
		return
	}
	if !s.cacheRecords {
		// Only sessions are cached.
		keep := ns[:0:0]
		for _, n := range ns {
			if n == nsSessions {
				keep = append(keep, n)
			}
		}
		ns = keep
	}
	s.cache.Invalidate(ctx, ns...)
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

// ---------- users ----------

// cachedUser is the cache form of a user: no password or CLI secret hash
// (CLISecretSet is kept), ExternalID kept although it is not in the API.
type cachedUser struct {
	*User
	ExternalID string `json:"external_id"`
}

func stripUser(u *User) *User {
	c := *u
	c.PasswordHash, c.CLISecretHash = "", ""
	return &c
}

func (s *Store) loadUser(ctx context.Context, key string, fn func() (*User, error)) (*User, error) {
	cu, err := cache.Load(ctx, s.records(), nsUsers, key, 0, func() (cachedUser, error) {
		u, err := fn()
		if err != nil {
			return cachedUser{}, err
		}
		u = stripUser(u)
		return cachedUser{User: u, ExternalID: u.ExternalID}, nil
	})
	if err != nil {
		return nil, err
	}
	if cu.User == nil {
		return nil, ErrNotFound
	}
	cu.User.ExternalID = cu.ExternalID
	return cu.User, nil
}

// GetUserCached returns user id WITHOUT PasswordHash and CLISecretHash
// (CLISecretSet tells whether a CLI secret exists), from the cache when
// possible. Use it to identify users (sessions, profiles); password
// checks and updates of the user row need GetUser.
func (s *Store) GetUserCached(ctx context.Context, id int64) (*User, error) {
	return s.loadUser(ctx, "id:"+itoa(id), func() (*User, error) { return s.GetUser(ctx, id) })
}

// GetUserByNameCached is GetUserByName without hashes, from the cache when
// possible (see GetUserCached).
func (s *Store) GetUserByNameCached(ctx context.Context, name string) (*User, error) {
	return s.loadUser(ctx, "name:"+name, func() (*User, error) { return s.GetUserByName(ctx, name) })
}

// ---------- robots ----------

// cachedRobot keeps the secret hash, which the API form hides.
type cachedRobot struct {
	*Robot
	SecretHash string `json:"secret_hash"`
}

func (s *Store) loadRobot(ctx context.Context, key string, fn func() (*Robot, error)) (*Robot, error) {
	cr, err := cache.Load(ctx, s.records(), nsRobots, key, 0, func() (cachedRobot, error) {
		r, err := fn()
		if err != nil {
			return cachedRobot{}, err
		}
		return cachedRobot{Robot: r, SecretHash: r.SecretHash}, nil
	})
	if err != nil {
		return nil, err
	}
	if cr.Robot == nil {
		return nil, ErrNotFound
	}
	cr.Robot.SecretHash = cr.SecretHash
	return cr.Robot, nil
}

func (s *Store) loadRobots(ctx context.Context, key string, fn func() ([]*Robot, error)) ([]*Robot, error) {
	crs, err := cache.Load(ctx, s.records(), nsRobots, key, 0, func() ([]cachedRobot, error) {
		rs, err := fn()
		if err != nil {
			return nil, err
		}
		out := make([]cachedRobot, len(rs))
		for i, r := range rs {
			out[i] = cachedRobot{Robot: r, SecretHash: r.SecretHash}
		}
		return out, nil
	})
	if err != nil {
		return nil, err
	}
	var out []*Robot
	for _, cr := range crs {
		if cr.Robot != nil {
			cr.Robot.SecretHash = cr.SecretHash
			out = append(out, cr.Robot)
		}
	}
	return out, nil
}

// ---------- sessions ----------

// sessionTTL is how long a session entry may live in Redis: until the
// session's (sliding, capped) expiry; negative = do not cache.
func sessionTTL(ss *Session) time.Duration {
	if d := time.Until(ss.ExpiresAt); d > 0 {
		return d
	}
	return -1
}

func (s *Store) getSessionDB(ctx context.Context, tokenHash string) (*Session, error) {
	ss := &Session{}
	err := s.DB.QueryRowContext(ctx, `SELECT id, user_id, method, ip, created_at, last_used_at, expires_at FROM sessions WHERE token_hash=?`, tokenHash).
		Scan(&ss.ID, &ss.UserID, &ss.Method, &ss.IP, &ss.CreatedAt, &ss.LastUsedAt, &ss.ExpiresAt)
	if err != nil {
		return nil, notFound(err)
	}
	return ss, nil
}

// TouchSessionToken extends the session of tokenHash (sliding expiry) in
// the database and in the cache. ss is the session as last read.
func (s *Store) TouchSessionToken(ctx context.Context, tokenHash string, ss *Session, lastUsed, expires time.Time) error {
	// The snapshot is taken before the update: a revocation committed in
	// between bumps the namespace, so the entry written below is never read.
	snap := s.cache.Snapshot(ctx, nsSessions)
	res, err := s.DB.ExecContext(ctx, `UPDATE sessions SET last_used_at=?, expires_at=? WHERE id=? AND token_hash=?`, lastUsed.UTC(), expires.UTC(), ss.ID, tokenHash)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		if err == nil {
			err = ErrNotFound
		}
		return err
	}
	c := *ss
	c.LastUsedAt, c.ExpiresAt = lastUsed.UTC(), expires.UTC()
	if ttl := sessionTTL(&c); ttl > 0 {
		cache.SetJSON(ctx, s.cache, snap, tokenHash, &c, ttl)
	}
	return nil
}
