package auth

import (
	"context"
	"slices"

	"anchorage/internal/store"
)

// System (global) roles, project roles and effective rights.
//
// Every user has one own system role (users.system_role) and may belong to
// local user groups, each with an optional system role. The effective
// system capabilities are the union of the capabilities of all these roles
// (built-in roles come from SystemRoleCaps, custom roles from the database,
// see store.CustomRole). Effective rights in a project are the union of the
// project actions the capabilities grant everywhere (GlobalActions) and the
// actions of every project role the user holds there: the own membership
// and the memberships of the user's groups (RoleActions for built-in
// roles, custom project roles from the database). The ceiling: unless some
// role grants CapMemberWrite, project roles grant at most read and pull
// (the Viewer role).

// Capability is one system-wide right.
type Capability string

const (
	CapUsers          Capability = "users"           // users, user groups, roles
	CapAuthProviders  Capability = "auth_providers"  // SSO / LDAP providers and group mappings
	CapStorage        Capability = "storage"         // blob storage settings
	CapSettings       Capability = "settings"        // global system settings
	CapGC             Capability = "gc"              // registry garbage collection
	CapAudit          Capability = "audit"           // the whole audit log
	CapSystemRobots   Capability = "system_robots"   // system robot accounts
	CapGroups         Capability = "groups"          // project groups
	CapCreateProjects Capability = "create_projects" // create projects / package repositories
	CapManageProjects Capability = "manage_projects" // settings (proxy, quota), members, robots, deletion of any project
	CapReadAll        Capability = "read_all"        // read and pull in every project, view all vulnerabilities
	CapPushAll        Capability = "push_all"        // push to every project
	CapDeleteAll      Capability = "delete_all"      // delete artifacts in every project
	CapScanAll        Capability = "scan_all"        // scan any artifact
	CapSecurityPolicy Capability = "security_policy" // auto_scan / prevent_vulnerable / severity_threshold of any project
	CapMemberWrite    Capability = "member_write"    // project roles grant push / delete / scan / manage (not only read+pull)
)

// Project actions beyond AllActions (auth.go).
const (
	// ActionPolicy: change the security policy fields (auto_scan,
	// prevent_vulnerable, severity_threshold). Granted by manage and by
	// CapSecurityPolicy. Not a robot permission.
	ActionPolicy Action = "policy"
	// ActionMembers: add, change and remove project members (users and
	// user groups). Implied by manage. Not a robot permission.
	ActionMembers Action = "members"
	// ActionRobots: create, change and delete project robots. Implied by
	// manage. Not a robot permission.
	ActionRobots Action = "robots"
	// ActionSettings: project settings (description, visibility, proxy,
	// quota, group), lifecycle rules, notifications and upstream watches.
	// Implied by manage. Not a robot permission. Deleting the project and
	// reading its audit log need manage itself.
	ActionSettings Action = "settings"
)

// ProjectActions lists every action a project role may grant, in display
// order (custom project roles choose from it).
var ProjectActions = []Action{ActionRead, ActionPull, ActionPush, ActionDelete, ActionScan, ActionPolicy, ActionMembers, ActionRobots, ActionSettings, ActionManage}

// manageImplies are the actions included in ActionManage.
var manageImplies = []Action{ActionPolicy, ActionMembers, ActionRobots, ActionSettings}

// ValidProjectAction reports whether a is in ProjectActions.
func ValidProjectAction(a Action) bool { return slices.Contains(ProjectActions, a) }

// ActionInfo describes a project action for the API and the UI.
type ActionInfo struct {
	ID          Action `json:"id"`
	Title       string `json:"title"`
	Description string `json:"description"`
}

// ProjectActionInfos describes ProjectActions (same order).
var ProjectActionInfos = []ActionInfo{
	{ActionRead, "Чтение", "Просмотр проекта, списка артефактов и отчётов сканирования."},
	{ActionPull, "Pull / скачивание", "docker pull, установка пакетов (pip, composer, go, npm)."},
	{ActionPush, "Push / загрузка", "docker push, публикация пакетов, импорт образов."},
	{ActionDelete, "Удаление", "Удаление артефактов, тегов и репозиториев."},
	{ActionScan, "Сканирование", "Запуск сканирования уязвимостей."},
	{ActionPolicy, "Политика безопасности", "Автосканирование, запрет скачивания уязвимых артефактов, порог важности."},
	{ActionMembers, "Участники", "Добавление, смена роли и исключение участников и групп."},
	{ActionRobots, "Роботы", "Создание, изменение и удаление роботов проекта."},
	{ActionSettings, "Настройки проекта", "Описание, видимость, прокси, квота, группа, правила очистки, уведомления, отслеживание версий."},
	{ActionManage, "Полное управление", "Всё перечисленное, а также удаление проекта и журнал аудита проекта."},
}

// CapabilityInfo describes a capability for the API and the UI.
type CapabilityInfo struct {
	ID          Capability `json:"id"`
	Title       string     `json:"title"`
	Description string     `json:"description"`
}

// Capabilities lists every capability in display order.
var Capabilities = []CapabilityInfo{
	{CapUsers, "Пользователи и роли", "Создание и удаление пользователей, группы пользователей, системные и собственные роли."},
	{CapAuthProviders, "Аутентификация", "Провайдеры входа Keycloak, GitLab, LDAP и сопоставление групп с ролями."},
	{CapStorage, "Хранилище", "Настройки хранилища блобов (файловая система, S3, NFS, SMB)."},
	{CapSettings, "Системные настройки", "Глобальные параметры сервера."},
	{CapGC, "Сборка мусора", "Запуск очистки неиспользуемых блобов реестра."},
	{CapAudit, "Аудит", "Чтение всего журнала аудита, в том числе любого проекта."},
	{CapSystemRobots, "Системные роботы", "Создание и изменение системных robot-аккаунтов."},
	{CapGroups, "Группы проектов", "Создание, переименование и удаление групп проектов."},
	{CapCreateProjects, "Создание проектов", "Создание проектов сервисов и репозиториев пакетов (с учётом настройки projects.creation_restriction)."},
	{CapManageProjects, "Управление всеми проектами", "Настройки любого проекта (прокси, квоты, видимость), участники, роботы проекта, удаление."},
	{CapReadAll, "Чтение всех проектов", "Просмотр и pull во всех проектах, включая приватные; просмотр всех уязвимостей."},
	{CapPushAll, "Push везде", "Загрузка образов и пакетов в любой проект."},
	{CapDeleteAll, "Удаление везде", "Удаление артефактов в любом проекте."},
	{CapScanAll, "Сканирование", "Запуск сканирования любых артефактов."},
	{CapSecurityPolicy, "Политика безопасности", "Изменение политики любого проекта: автосканирование, запрет скачивания уязвимых артефактов, порог важности."},
	{CapMemberWrite, "Права по роли в проекте", "Роль в проекте даёт push, удаление и управление. Без этой возможности роль в проекте даёт только чтение и pull."},
}

// ValidCapability reports whether c is a known capability.
func ValidCapability(c Capability) bool {
	for _, x := range Capabilities {
		if x.ID == c {
			return true
		}
	}
	return false
}

// SystemRoleInfo describes a system role and its capabilities.
type SystemRoleInfo struct {
	ID          store.SystemRole `json:"id"`
	Title       string           `json:"title"`
	Description string           `json:"description"`
	Caps        []Capability     `json:"capabilities"`
}

var devopsCaps = []Capability{CapGC, CapAudit, CapSystemRobots, CapGroups, CapCreateProjects, CapManageProjects,
	CapReadAll, CapPushAll, CapDeleteAll, CapScanAll, CapSecurityPolicy, CapMemberWrite}

var infosecCaps = []Capability{CapAudit, CapReadAll, CapScanAll, CapSecurityPolicy, CapMemberWrite}

// SystemRoleCaps is the single table of built-in system roles (most
// privileged first).
var SystemRoleCaps = []SystemRoleInfo{
	{store.SysAdmin, "Админ", "Полный доступ: пользователи и роли, аутентификация, хранилище, все проекты, сборка мусора, аудит.", allCaps()},
	{store.SysDevSecOps, "DevSecOps", "DevOps и InfoSec вместе: эксплуатация всех проектов и политика безопасности. Без управления пользователями, аутентификацией и хранилищем.",
		unionCaps(devopsCaps, infosecCaps)},
	{store.SysDevOps, "DevOps", "Эксплуатация: создание проектов, групп и репозиториев пакетов; управление всеми проектами (настройки, прокси, квоты, участники, роботы), push/pull/удаление везде, системные роботы, сборка мусора, чтение аудита.",
		devopsCaps},
	{store.SysInfoSec, "InfoSec", "Безопасность: чтение и pull всех проектов, сканирование, просмотр всех уязвимостей, политика безопасности любого проекта, чтение аудита. Без push и удаления (кроме прав по членству в проектах).",
		infosecCaps},
	{store.SysDeveloper, "Developer", "Разработчик: создание проектов (если разрешено настройкой сервера), чтение внутренних и публичных проектов; push — по роли в проекте.",
		[]Capability{CapCreateProjects, CapMemberWrite}},
	{store.SysViewer, "Viewer", "Наблюдатель: только чтение и pull внутренних и публичных проектов и проектов, где он участник. Роль в проекте выше гостя не даёт push: Viewer — потолок прав.",
		nil},
	{store.SysNoRole, "Без системной роли", "Никаких системных прав: нельзя создавать проекты и видеть чужие приватные проекты. Права дают только роли в проектах (свои и групп) и системные роли групп — без потолка Viewer.",
		[]Capability{CapMemberWrite}},
}

func allCaps() []Capability {
	out := make([]Capability, 0, len(Capabilities))
	for _, c := range Capabilities {
		out = append(out, c.ID)
	}
	return out
}

func unionCaps(a, b []Capability) []Capability {
	seen := map[Capability]bool{}
	var out []Capability
	for _, c := range append(append([]Capability{}, a...), b...) {
		if !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	return out
}

var roleCapSet = func() map[store.SystemRole]map[Capability]bool {
	m := map[store.SystemRole]map[Capability]bool{}
	for _, r := range SystemRoleCaps {
		set := map[Capability]bool{}
		for _, c := range r.Caps {
			set[c] = true
		}
		m[r.ID] = set
	}
	return m
}()

// RoleHas reports whether the built-in system role grants capability c.
func RoleHas(role store.SystemRole, c Capability) bool { return roleCapSet[role][c] }

// RoleInfo returns the description of a built-in role (nil if unknown).
func RoleInfo(role store.SystemRole) *SystemRoleInfo {
	for i := range SystemRoleCaps {
		if SystemRoleCaps[i].ID == role {
			return &SystemRoleCaps[i]
		}
	}
	return nil
}

// GlobalActions returns the project actions the built-in role grants in
// every project.
func GlobalActions(role store.SystemRole) []Action {
	return actionsOfCaps(func(c Capability) bool { return RoleHas(role, c) })
}

// actionsOfCaps maps capabilities to the project actions they grant in
// every project.
func actionsOfCaps(has func(Capability) bool) []Action {
	var out []Action
	add := func(c Capability, as ...Action) {
		if has(c) {
			for _, a := range as {
				if !hasAction(out, a) {
					out = append(out, a)
				}
			}
		}
	}
	add(CapReadAll, ActionRead, ActionPull)
	add(CapPushAll, ActionPush)
	add(CapDeleteAll, ActionDelete)
	add(CapScanAll, ActionScan)
	add(CapManageProjects, ActionManage, ActionPolicy, ActionMembers, ActionRobots, ActionSettings)
	add(CapSecurityPolicy, ActionPolicy)
	return out
}

// ActionCeiling returns the actions a project role may grant to a user with
// this built-in system role, or nil when there is no ceiling.
func ActionCeiling(role store.SystemRole) []Action {
	if RoleHas(role, CapMemberWrite) {
		return nil
	}
	return []Action{ActionRead, ActionPull}
}

func hasAction(list []Action, a Action) bool {
	for _, x := range list {
		if x == a {
			return true
		}
	}
	return false
}

// actionsAllow reports whether the action list grants action (manage
// implies policy, members, robots and settings).
func actionsAllow(list []Action, action Action) bool {
	if hasAction(list, action) {
		return true
	}
	return hasAction(manageImplies, action) && hasAction(list, ActionManage)
}

// MergeRoles combines system roles granted by several sources (e.g. IdP
// groups) into one: admin wins; DevOps together with InfoSec becomes
// DevSecOps; otherwise the most privileged built-in role, then the first
// custom role, then «no system role». Empty input gives "". (Effective
// rights of a user with several roles through user groups are the union
// of all of them; this single role is what an IdP mapping stores as the
// user's own role.)
func MergeRoles(roles ...store.SystemRole) store.SystemRole {
	has := map[store.SystemRole]bool{}
	var custom store.SystemRole
	for _, r := range roles {
		if r.Builtin() {
			has[r] = true
		} else if r.Custom() && custom == "" {
			custom = r
		}
	}
	switch {
	case has[store.SysAdmin]:
		return store.SysAdmin
	case has[store.SysDevSecOps], has[store.SysDevOps] && has[store.SysInfoSec]:
		return store.SysDevSecOps
	}
	for _, r := range store.SystemRoles {
		if has[r] && r != store.SysNoRole {
			return r
		}
	}
	if custom != "" {
		return custom
	}
	if has[store.SysNoRole] {
		return store.SysNoRole
	}
	return ""
}

// ---------- role definitions (built-in + custom) ----------

// Defs resolves role identifiers to rights: built-in roles from the tables
// above, custom roles from the database.
type Defs struct {
	sys  map[store.SystemRole]map[Capability]bool
	proj map[store.Role][]Action
	// Custom lists the custom roles (both scopes).
	Custom []*store.CustomRole
}

// BuiltinDefs resolves built-in roles only.
func BuiltinDefs() *Defs {
	d := &Defs{sys: map[store.SystemRole]map[Capability]bool{}, proj: map[store.Role][]Action{}}
	for id, set := range roleCapSet {
		d.sys[id] = set
	}
	for id, as := range RoleActions {
		d.proj[id] = as
	}
	return d
}

// NewDefs resolves built-in roles and the given custom roles. Unknown
// permission names are ignored.
func NewDefs(custom []*store.CustomRole) *Defs {
	d := BuiltinDefs()
	d.Custom = custom
	for _, c := range custom {
		switch c.Scope {
		case store.ScopeSystem:
			set := map[Capability]bool{}
			for _, p := range c.Permissions {
				if ValidCapability(Capability(p)) {
					set[Capability(p)] = true
				}
			}
			d.sys[store.SystemRole(c.ID)] = set
		case store.ScopeProject:
			var as []Action
			for _, p := range c.Permissions {
				if ValidProjectAction(Action(p)) && !hasAction(as, Action(p)) {
					as = append(as, Action(p))
				}
			}
			d.proj[store.Role(c.ID)] = as
		}
	}
	return d
}

// SystemRoleExists reports whether r is a built-in or a defined custom
// system role.
func (d *Defs) SystemRoleExists(r store.SystemRole) bool { _, ok := d.sys[r]; return ok }

// ProjectRoleExists reports whether r is a built-in or a defined custom
// project role.
func (d *Defs) ProjectRoleExists(r store.Role) bool { _, ok := d.proj[r]; return ok }

// CapsOf returns the capabilities of system role r (unknown: none).
func (d *Defs) CapsOf(r store.SystemRole) []Capability {
	var out []Capability
	for _, c := range Capabilities {
		if d.sys[r][c.ID] {
			out = append(out, c.ID)
		}
	}
	return out
}

// Has reports whether system role r grants c.
func (d *Defs) Has(r store.SystemRole, c Capability) bool { return d.sys[r][c] }

// ActionsOf returns the actions of project role r (unknown: none).
func (d *Defs) ActionsOf(r store.Role) []Action { return d.proj[r] }

// RoleAllows reports whether project role r grants action.
func (d *Defs) RoleAllows(r store.Role, action Action) bool { return actionsAllow(d.proj[r], action) }

// Defs returns the role definitions. The database is read only when needs
// names a custom role (built-in roles resolve without a query).
func (s *Service) Defs(ctx context.Context, needs ...string) (*Defs, error) {
	custom := false
	for _, n := range needs {
		if store.IsCustomRoleID(n) {
			custom = true
			break
		}
	}
	if len(needs) > 0 && !custom {
		return BuiltinDefs(), nil
	}
	cs, err := s.Store.CustomRoles(ctx)
	if err != nil {
		return nil, err
	}
	return NewDefs(cs), nil
}

// ---------- principals ----------

// Has reports whether the principal holds capability c (users only; system
// administrators hold every capability). Principals resolved with
// ResolveUser use their effective capabilities (own role ∪ group roles);
// others (UserPrincipal) those of the built-in own role.
func (p *Principal) Has(c Capability) bool {
	if p == nil || p.Kind != KindUser {
		return false
	}
	if p.IsAdmin {
		return true
	}
	if p.caps != nil {
		return p.caps[c]
	}
	return RoleHas(p.Role, c)
}

// ReadsAll reports whether the principal sees every project.
func (p *Principal) ReadsAll() bool { return p != nil && (p.IsAdmin || p.Has(CapReadAll)) }

// Capabilities returns the principal's capabilities (empty for robots and
// anonymous callers).
func (p *Principal) Capabilities() []Capability {
	out := []Capability{}
	for _, c := range Capabilities {
		if p.Has(c.ID) {
			out = append(out, c.ID)
		}
	}
	return out
}

// GlobalActions returns the project actions the principal's capabilities
// grant in every project (administrators: all).
func (p *Principal) GlobalActions() []Action {
	if p == nil || p.Kind != KindUser {
		return []Action{}
	}
	if p.IsAdmin {
		return append([]Action{}, ProjectActions...)
	}
	out := actionsOfCaps(p.Has)
	if out == nil {
		out = []Action{}
	}
	return out
}

// Ceiling returns the actions project roles may grant the principal, or
// nil when there is no ceiling (some role grants CapMemberWrite).
func (p *Principal) Ceiling() []Action {
	if p.Has(CapMemberWrite) {
		return nil
	}
	return []Action{ActionRead, ActionPull}
}

// SetCaps sets the effective capabilities of p (nil: those of the
// built-in own role). ResolveUser sets them; tests and role previews too.
func (p *Principal) SetCaps(set map[Capability]bool) { p.caps = set }

// EffectiveRoles returns the principal's system roles: the own role first,
// then those of its user groups (resolved principals; others: the own role).
func (p *Principal) EffectiveRoles() []store.SystemRole {
	if p.Roles != nil {
		return p.Roles
	}
	if p.Role == "" {
		return []store.SystemRole{}
	}
	return []store.SystemRole{p.Role}
}

// ResolveUser builds the principal of u with its effective rights: the
// own system role and the system roles of u's user groups (custom roles
// resolved from the database).
func (s *Service) ResolveUser(ctx context.Context, u *store.User) (*Principal, error) {
	p := UserPrincipal(u)
	groups, err := s.Store.UserGroupsOf(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	roles := []store.SystemRole{u.SystemRole}
	needs := []string{string(u.SystemRole)}
	p.GroupIDs = []int64{}
	for _, g := range groups {
		p.GroupIDs = append(p.GroupIDs, g.ID)
		if g.SystemRole != "" && !slices.Contains(roles, g.SystemRole) {
			roles = append(roles, g.SystemRole)
			needs = append(needs, string(g.SystemRole))
		}
	}
	defs, err := s.Defs(ctx, needs...)
	if err != nil {
		return nil, err
	}
	p.Roles = roles
	p.caps = map[Capability]bool{}
	for _, r := range roles {
		if r == store.SysAdmin {
			p.IsAdmin = true
		}
		for c, ok := range defs.sys[r] {
			if ok {
				p.caps[c] = true
			}
		}
	}
	return p, nil
}

// CanGrantCaps reports whether p may hand out the capabilities caps (to a
// role it edits, a user or a group): administrators always, others only
// capabilities they hold themselves, so that the users right cannot be
// turned into more rights than its holder has.
func (p *Principal) CanGrantCaps(caps []Capability) bool {
	if p.IsAdmin {
		return true
	}
	for _, c := range caps {
		if !p.Has(c) {
			return false
		}
	}
	return true
}

// CanGrantSystemRole reports whether p may assign system role r: the
// admin role only administrators, others when p holds all its capabilities.
func (p *Principal) CanGrantSystemRole(d *Defs, r store.SystemRole) bool {
	if r == store.SysAdmin {
		return p.IsAdmin
	}
	return p.CanGrantCaps(d.CapsOf(r))
}
