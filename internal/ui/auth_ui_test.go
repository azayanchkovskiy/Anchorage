package ui

import (
	"os/exec"
	"strings"
	"testing"
)

// The roles / authentication admin pages (admin-auth.js) follow the DOM
// rules of app.js and are served from the embedded bundle.
func TestAdminAuthScript(t *testing.T) {
	b, err := files.ReadFile("static/admin-auth.js")
	if err != nil {
		t.Fatalf("admin-auth.js not embedded: %v", err)
	}
	src := string(b)
	for _, bad := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", "DOMParser", "srcdoc", "localStorage"} {
		if strings.Contains(src, bad) {
			t.Errorf("admin-auth.js uses %s", bad)
		}
	}
	for _, want := range []string{"registerAdminPage({ key: 'auth'", "/api/v1/admin/auth/providers",
		"window.renderSsoButtons", "window.openCliSecret", "window.policySettings", "shq("} {
		if !strings.Contains(src, want) {
			t.Errorf("admin-auth.js lacks %q", want)
		}
	}
	// The roles page lives in admin-access.js (flexible roles).
	acc, err := files.ReadFile("static/admin-access.js")
	if err != nil {
		t.Fatalf("admin-access.js not embedded: %v", err)
	}
	for _, want := range []string{"registerAdminPage({ key: 'roles'", "'/api/v1/roles/'", "registerAdminPage({ key: 'user-groups'"} {
		if !strings.Contains(string(acc), want) {
			t.Errorf("admin-access.js lacks %q", want)
		}
	}
	app, _ := files.ReadFile("static/app.js")
	for _, want := range []string{"'/api/v1/auth/login'", "'/api/v1/auth/logout'", "function viewSso(", "history.replaceState(null, '', '#/sso')", "function hasCap("} {
		if !strings.Contains(string(app), want) {
			t.Errorf("app.js lacks %q", want)
		}
	}
}

func authHelpers(t *testing.T) string {
	t.Helper()
	b, err := files.ReadFile("static/admin-auth.js")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	start := strings.Index(src, "// ---------- pure helpers")
	end := strings.Index(src, "// ---------- shared bits")
	if start < 0 || end < start {
		t.Fatal("helper block not found in admin-auth.js")
	}
	return src[start:end]
}

func TestAdminAuthHelpers(t *testing.T) {
	script := jsDeclsFrom(t, "static/app.js", "shq") + authHelpers(t) + `
const out = {
  ok: mappingPayload([
    { group: ' devops ', role: 'devops', project: '', projectRole: '' },
    { group: '', role: '', project: '', projectRole: '' },
    { group: 'team-a', role: '', project: 'alpha', projectRole: 'developer' },
  ]),
  noGroup: mappingPayload([{ group: '', role: 'viewer' }]).error,
  nothing: mappingPayload([{ group: 'g' }]).error,
  noProjRole: mappingPayload([{ group: 'g', project: 'p', projectRole: '' }]).error,
  badRole: mappingPayload([{ group: 'g', role: 'root' }]).error,
  badges: [providerBadge({ type: 'oidc', preset: 'keycloak' }), providerBadge({ type: 'oidc', preset: 'gitlab' }), providerBadge({ type: 'ldap', preset: 'ldap' }), providerBadge({ type: 'oidc', preset: '__proto__' })],
  gitlab: presetConfig('gitlab').username_claim,
  ldapFilter: presetConfig('ldap').user_filter,
  errs: [ssoErrorText('state') !== '', ssoErrorText('<img>') !== '', ssoErrorText(null)],
};
console.log(JSON.stringify(out));
`
	got := runNode(t, script)
	for _, want := range []string{
		`"ok":{"mappings":[{"external_group":"devops","system_role":"devops"},{"external_group":"team-a","project":"alpha","project_role":"developer"}]}`,
		`"noGroup":"Строка 1: укажите группу"`,
		`"nothing":"Строка 1: выберите системную роль, проект и/или группу пользователей"`,
		`"noProjRole":"Строка 1: выберите роль в проекте"`,
		`"badRole":"Строка 1: неизвестная роль"`,
		`"badges":["OIDC · Keycloak","OIDC · GitLab","LDAP","OIDC"]`,
		`"gitlab":"nickname"`,
		`"ldapFilter":"(&(objectClass=person)(uid={username}))"`,
		`"errs":[true,true,""]`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("helpers output lacks %s:\n%s", want, got)
		}
	}
	// The CLI login command keeps hostile values literal in a POSIX shell.
	cmd := strings.TrimSpace(runNode(t, jsDeclsFrom(t, "static/app.js", "shq")+authHelpers(t)+
		"console.log(cliLoginCommands(\"reg.example:5000\", \"o'brien $(id)\"));\n"))
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh not available")
	}
	parts := strings.SplitN(cmd, "| docker login ", 2)
	if len(parts) != 2 || !strings.HasPrefix(cmd, `echo "$ANCHORAGE_CLI_SECRET" `) {
		t.Fatalf("command: %q", cmd)
	}
	out, err := exec.Command(sh, "-c", "printf '[%s]' "+parts[1]).CombinedOutput()
	if err != nil {
		t.Fatalf("sh: %v %s", err, out)
	}
	if string(out) != "[reg.example:5000][-u][o'brien $(id)][--password-stdin]" {
		t.Fatalf("parsed words: %q (command %q)", out, cmd)
	}
}

// canAct mirrors auth.Can: global actions of the system role and the
// Viewer ceiling.
func TestCanActSystemRoles(t *testing.T) {
	script := jsDecls(t, "const ROLE_ACTIONS", "canAct") + `
const devops = { kind: 'user', global_actions: ['read', 'pull', 'push', 'delete', 'scan', 'manage', 'policy'], projects: [] };
const infosec = { kind: 'user', global_actions: ['read', 'pull', 'scan', 'policy'], projects: [{ project: 'p', role: 'developer' }] };
const viewer = { kind: 'user', global_actions: [], action_ceiling: ['read', 'pull'], projects: [{ project: 'p', role: 'project_admin' }] };
const dev = { kind: 'user', global_actions: [], projects: [{ project: 'p', role: 'project_admin' }] };
console.log(JSON.stringify([
  canAct(devops, 'x', 'manage'), canAct(infosec, 'x', 'push'), canAct(infosec, 'p', 'push'), canAct(infosec, 'x', 'policy'),
  canAct(viewer, 'p', 'push'), canAct(viewer, 'p', 'pull'), canAct(viewer, 'p', 'manage'),
  canAct(dev, 'p', 'policy'), canAct(dev, 'x', 'read'),
]));
`
	if got := strings.TrimSpace(runNode(t, script)); got != "[true,false,true,true,false,true,false,true,false]" {
		t.Fatalf("canAct: %s", got)
	}
}

// Round 14 (R13 SSO findings): one-time code exchange in #/sso, admin
// session / CLI-secret actions, open-registration and bare-group warnings.
func TestAdminAuthRound14(t *testing.T) {
	app, _ := files.ReadFile("static/app.js")
	src := string(app)
	start := strings.Index(src, "async function viewSso(")
	end := strings.Index(src, "function viewAccount(")
	if start < 0 || end < start {
		t.Fatal("viewSso not found")
	}
	sso := src[start:end]
	for _, want := range []string{"'/api/v1/auth/sso/exchange'", "credentials: 'same-origin'", "query.get('code')", "history.replaceState(null, '', '#/sso')"} {
		if !strings.Contains(sso, want) {
			t.Errorf("viewSso lacks %q", want)
		}
	}
	if strings.Contains(sso, "query.get('token')") {
		t.Error("viewSso still accepts a session token from the URL")
	}
	if !strings.Contains(src, "convert_to_local: true") {
		t.Error("users page lacks the conversion of SSO users")
	}
	b, _ := files.ReadFile("static/admin-auth.js")
	acc, _ := files.ReadFile("static/admin-access.js")
	for _, want := range []string{"'/sessions'", "'/cli-secret'", "Завершить все сессии", "Отозвать CLI-секрет", "required_groups", "allow_insecure", "'none'"} {
		if !strings.Contains(string(b)+string(acc), want) {
			t.Errorf("admin-auth.js / admin-access.js lack %q", want)
		}
	}

	script := jsDeclsFrom(t, "static/app.js", "shq") + authHelpers(t) + `
const out = {
  groups: parseGroupList(' a \n\ncn=x,ou=g,dc=c\r\na\n'),
  gitlabCom: openRegistrationWarning('gitlab', { issuer_url: 'https://gitlab.com', required_groups: [], default_role: 'viewer' }) !== '',
  gitlabComRestricted: openRegistrationWarning('gitlab', { issuer_url: 'https://gitlab.com', required_groups: ['org/x'], default_role: 'viewer' }),
  gitlabComNone: openRegistrationWarning('gitlab', { issuer_url: 'https://gitlab.com/', required_groups: [], default_role: 'none' }),
  github: openRegistrationWarning('generic', { issuer_url: 'https://token.actions.github.com', default_role: 'viewer' }) !== '',
  selfHosted: openRegistrationWarning('gitlab', { issuer_url: 'https://gitlab.corp.example', default_role: 'viewer' }),
  evilSuffix: openRegistrationWarning('generic', { issuer_url: 'https://notgitlab.com', default_role: 'viewer' }),
  keycloak: openRegistrationWarning('keycloak', { issuer_url: 'https://kc.corp/realms/a', default_role: 'viewer' }).includes('регистрация'),
  ldapBare: mappingWarnings({ type: 'ldap', config: { group_base_dn: '' } }, [{ group: 'admins', role: 'admin' }, { group: 'cn=a,dc=x', role: 'admin' }, { group: 'devs', role: '' }]).length,
  ldapBase: mappingWarnings({ type: 'ldap', config: { group_base_dn: 'ou=g,dc=x' } }, [{ group: 'admins', role: 'admin' }]).length,
  gitlabBare: mappingWarnings({ type: 'oidc', preset: 'gitlab', config: {} }, [{ group: 'admins', role: 'admin' }, { group: 'org/admins', role: 'admin' }]).length,
  keycloakBare: mappingWarnings({ type: 'oidc', preset: 'keycloak', config: {} }, [{ group: 'admins', role: 'admin' }]).length,
  errs: [ssoErrorText('forbidden') !== ssoErrorText('x'), ssoErrorText('config') !== ssoErrorText('x')],
  reauth: [cliReauthCode('sign in again (less than 10 minutes ago)', 'oidc'), cliReauthCode('enter your current password', 'local'), cliReauthCode('current password is incorrect', 'ldap')],
  proto: presetConfig('__proto__').client_id,
};
console.log(JSON.stringify(out));
`
	got := runNode(t, script)
	for _, want := range []string{
		`"groups":["a","cn=x,ou=g,dc=c"]`,
		`"gitlabCom":true`, `"gitlabComRestricted":""`, `"gitlabComNone":""`, `"github":true`, `"selfHosted":""`, `"evilSuffix":""`, `"keycloak":true`,
		`"ldapBare":1`, `"ldapBase":0`, `"gitlabBare":1`, `"keycloakBare":0`,
		`"errs":[true,true]`,
		`"reauth":["reauth_required","password_required","password_incorrect"]`,
		`"proto":""`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("round 14 helpers lack %s:\n%s", want, got)
		}
	}
}
