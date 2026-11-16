package ui

import (
	"strings"
	"testing"
)

// accessHelpers is the pure helper block of admin-access.js.
func accessHelpers(t *testing.T) string {
	t.Helper()
	b, err := files.ReadFile("static/admin-access.js")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	start := strings.Index(src, "// ---------- pure helpers")
	end := strings.Index(src, "// ---------- shared bits")
	if start < 0 || end < start {
		t.Fatal("helper block not found in admin-access.js")
	}
	return src[start:end]
}

// The access pages (roles, user groups, user page) follow the DOM rules of
// app.js and are served from the embedded bundle.
func TestAdminAccessScript(t *testing.T) {
	b, err := files.ReadFile("static/admin-access.js")
	if err != nil {
		t.Fatalf("admin-access.js not embedded: %v", err)
	}
	src := string(b)
	for _, bad := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", "DOMParser", "srcdoc", "localStorage"} {
		if strings.Contains(src, bad) {
			t.Errorf("admin-access.js uses %s", bad)
		}
	}
	for _, want := range []string{"'/api/v1/roles/default'", "'/holders'", "'/api/v1/user-groups/'", "'/access'", "?reassign=", "/^\\/admin\\/users\\/(\\d+)$/"} {
		if !strings.Contains(src, want) {
			t.Errorf("admin-access.js lacks %q", want)
		}
	}
	idx, _ := files.ReadFile("static/index.html")
	if !strings.Contains(string(idx), `/ui/static/admin-access.js`) {
		t.Error("index.html does not load admin-access.js")
	}
	app, _ := files.ReadFile("static/app.js")
	for _, want := range []string{"'/group-members'", "system_role: role.value", "path: '/admin/user-groups'", "function projectPerms(", "function roleDefs("} {
		if !strings.Contains(string(app), want) {
			t.Errorf("app.js lacks %q", want)
		}
	}
}

func TestAdminAccessHelpers(t *testing.T) {
	script := accessHelpers(t) + `
const order = ['read', 'pull', 'push', 'delete', 'scan'];
const out = {
  on: togglePerm(['pull'], 'read', true, order),
  off: togglePerm(['read', 'pull', 'push'], 'pull', false, order),
  dup: togglePerm(['push', 'read'], 'read', true, order),
  slug: [roleSlug('Release managers!'), roleSlug('  --A_b  '), roleSlug('Релиз'), roleSlug('x'.repeat(60)).length],
  same: [samePerms(['a', 'b'], ['b', 'a']), samePerms(['a'], ['a', 'b']), samePerms(null, [])],
  usage: [usageText({ users: 2, groups: 1, project_members: 1, project_groups: 2, mappings: 0 }), usageText({}), usageText(null)],
  src: [sourceText({ source: 'own', role: 'viewer', title: 'Viewer' }), sourceText({ source: 'group', group: 'ops', role: 'devops', title: 'DevOps' })],
  grant: [grantText({ source: 'own', title: 'Разработчик' }), grantText({ source: 'group', group: 'team-a', title: 'Гость' }), grantText({ source: 'own', role: 'guest', idp: true })],
  text: [permText('cap', 'gc')[0], permText('act', 'members')[0], permText('cap', 'unknown', { title: 'X', description: 'Y' }).join('|')],
  descr: [roleDescr({ id: 'developer', builtin: true }, 'project'), roleDescr({ id: 'custom:x', description: 'own' }, 'system')],
};
setLang('en');
out.en = [permText('cap', 'member_write')[0], sourceText({ source: 'group', group: 'ops', title: 'DevOps' })];
console.log(JSON.stringify(out));
`
	got := runNode(t, script)
	for _, want := range []string{
		`"on":["read","pull"]`, `"off":["read","push"]`, `"dup":["read","push"]`,
		`"slug":["release-managers","a-b","",48]`,
		`"same":[true,false,true]`,
		`"usage":["пользователей: 2, групп: 1, членств в проектах: 3","",""]`,
		`"src":["своя роль: Viewer","группа «ops»: DevOps"]`,
		`"grant":["Разработчик — участник","Гость — через группу «team-a»","guest — участник (SSO)"]`,
		`"text":["Сборка мусора","Участники","X|Y"]`,
		`"descr":["Чтение, pull и push.","own"]`,
		`"en":["Rights from project roles","group “ops”: DevOps"]`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("helpers output lacks %s:\n%s", want, got)
		}
	}
}

// mappingPayload accepts custom roles and local user groups (SSO mappings
// onto local groups).
func TestMappingPayloadUserGroups(t *testing.T) {
	script := jsDeclsFrom(t, "static/app.js", "shq") + authHelpers(t) + `
console.log(JSON.stringify([
  mappingPayload([{ group: 'ops', userGroup: ' backend ' }]),
  mappingPayload([{ group: 'ops', role: 'custom:release' }, { group: 'qa', project: 'p', projectRole: 'custom:tester' }]),
  mappingPayload([{ group: 'ops', role: 'custom:BAD' }]).error,
  mappingPayload([{ group: 'ops', role: 'no_role' }]),
]));
`
	got := strings.TrimSpace(runNode(t, script))
	want := `[{"mappings":[{"external_group":"ops","user_group":"backend"}]},` +
		`{"mappings":[{"external_group":"ops","system_role":"custom:release"},{"external_group":"qa","project":"p","project_role":"custom:tester"}]},` +
		`"Строка 1: неизвестная роль",{"mappings":[{"external_group":"ops","system_role":"no_role"}]}]`
	if got != want {
		t.Fatalf("mappingPayload:\n got %s\nwant %s", got, want)
	}
}

// projectTabs / projectPerms: the finer project actions of custom roles
// open the members, robots and settings tabs separately.
func TestProjectPermsTabs(t *testing.T) {
	script := jsDecls(t, "projectTabs", "projectPerms") + `
const eq = (a, b, m) => { if (JSON.stringify(a) !== JSON.stringify(b)) { console.log(m + ': ' + JSON.stringify(a)); process.exit(1); } };
const pp = (acts) => projectPerms({ allowed_actions: acts }, { kind: 'user' });
eq(pp(['read', 'manage']), { manage: true, members: true, robots: true, settings: true, policy: true }, 'manage implies all');
eq(pp(['read', 'robots']), { manage: false, members: false, robots: true, settings: false, policy: false }, 'robots only');
eq(projectTabs('service', { robots: true, settings: false }, true), ['images', 'members', 'robots', 'howto'], 'robots tab only');
eq(projectTabs('service', { robots: false, settings: true }, true), ['images', 'members', 'settings', 'howto'], 'settings tab only');
eq(projectPerms({ current_user_role: 'project_admin' }, { is_admin: false }).members, true, 'old server: project admin');
console.log('ok');
`
	if got := strings.TrimSpace(runNode(t, script)); got != "ok" {
		t.Fatal(got)
	}
}
