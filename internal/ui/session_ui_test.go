package ui

import (
	"regexp"
	"strings"
	"testing"
)

// The web UI keeps the user session in the HttpOnly cookie
// anchorage_session: no token is ever written to sessionStorage or
// localStorage, requests send the cookie (same-origin), and tabs follow each
// other's sign-in / logout through a non-secret localStorage epoch.
func TestUISessionCookieSource(t *testing.T) {
	b, err := files.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	for _, bad := range []string{
		"'Bearer '", `"Bearer "`, // no session token in an Authorization header
		"r.token", "data.token", ".token)", // the login / exchange token is not read
		"credentials: 'omit'",
	} {
		if strings.Contains(src, bad) {
			t.Errorf("app.js still contains %q", bad)
		}
	}
	// Every storage write: only the robot credentials (sessionStorage via
	// saveAuth), tab memory, preferences and the auth epoch.
	writes := regexp.MustCompile(`(localStorage|sessionStorage)\.setItem\(([^,]+),`).FindAllStringSubmatch(src, -1)
	allowed := map[string]bool{
		"localStorage key":                true, // lsSet(key, value): preferences, epoch
		"sessionStorage 'anchorage.auth'": true, // saveAuth: robot Basic only
		"sessionStorage TAB_MEMORY_KEY":   true,
		"localStorage 'anchorage.theme'":  true,
	}
	for _, w := range writes {
		if k := w[1] + " " + strings.TrimSpace(w[2]); !allowed[k] {
			t.Errorf("unexpected storage write %s", k)
		}
	}
	for _, want := range []string{
		"credentials: 'same-origin'",
		"window.addEventListener('storage'",
		"'anchorage.authEpoch'];", // LS_PREFS keeps the epoch through purges
		"const AUTH_EPOCH_KEY = 'anchorage.authEpoch';",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("app.js lacks %q", want)
		}
	}
	// logout ends the server session (and with it the cookie) and tells the
	// other tabs.
	body := regexp.MustCompile(`(?s)\nasync function endSession\(robot\) \{\n(.*?)\n\}\n`).FindStringSubmatch(src)
	if body == nil || !strings.Contains(body[1], "request('POST', '/api/v1/auth/logout')") || !strings.Contains(body[1], "bumpAuthEpoch()") {
		t.Error("logout does not POST /api/v1/auth/logout and bump the auth epoch")
	}
}

// saveAuth / loadAuth keep robot Basic credentials only; user sessions and
// the legacy "Bearer anc_s_…" / user Basic values are dropped.
func TestUIRobotOnlySessionStorage(t *testing.T) {
	runNode(t, `
const m = new Map();
const sessionStorage = { getItem: (k) => (m.has(k) ? m.get(k) : null), setItem: (k, v) => m.set(k, String(v)), removeItem: (k) => m.delete(k) };
const state = { auth: null, me: null, sys: null };
`+jsDecls(t, "encodeCreds", "const ROBOT_LEGACY", "robotTemplate", "inRobotNamespace", "robotAuth", "saveAuth", "loadAuth")+`
const fail = (msg) => { console.log(msg, JSON.stringify([...m])); process.exit(1); };
saveAuth('Bearer anc_s_abcdefghijklmnopqrstuvwxyz0123');
if (m.size || state.auth) fail('bearer stored');
saveAuth('Basic ' + encodeCreds('alice', 'pw'));
if (m.size || state.auth) fail('user password stored');
const robot = 'Basic ' + encodeCreds('robot$ci', 's3cret');
saveAuth(robot);
if (m.get('anchorage.auth') !== 'Robot ' + robot.slice(6) || state.auth !== robot) fail('robot not stored');
if (loadAuth() !== robot) fail('robot not loaded');
// Legacy value (before the "Robot " marker) of a robot$ robot still loads.
m.set('anchorage.auth', robot);
if (loadAuth() !== robot) fail('legacy robot value not loaded');
// Robot name template robot-…: names with the current prefix are robots;
// other Basic credentials only when /me said this is the robot.
state.sys = { robot_name_prefix: 'robot-', robot_name_separator: '-' };
const dash = 'Basic ' + encodeCreds('robot-team-ci', 's3cret');
saveAuth(dash);
if (state.auth !== dash || loadAuth() !== dash) fail('robot- robot not kept');
state.sys = null;
if (loadAuth() !== dash) fail('stored robot dropped after the template changed');
const old = 'Basic ' + encodeCreds('ci.team.x', 's3cret');
saveAuth(old);
if (m.size || state.auth) fail('unknown Basic stored');
state.me = { kind: 'robot', name: 'ci.team.x' };
saveAuth(old);
if (state.auth !== old || loadAuth() !== old) fail('signed-in robot with an earlier template not kept');
state.me = { kind: 'user', name: 'alice' };
saveAuth('Basic ' + encodeCreds('alice', 'pw'));
if (m.size || state.auth) fail('user password stored (me=user)');
state.me = null;
m.set('anchorage.auth', 'Bearer anc_s_abcdefghijklmnopqrstuvwxyz0123');
if (loadAuth() !== null || m.has('anchorage.auth')) fail('legacy bearer kept');
m.set('anchorage.auth', encodeCreds('alice', 'pw'));
if (loadAuth() !== null || m.has('anchorage.auth')) fail('legacy bare basic kept');
saveAuth(null);
if (m.size || state.auth) fail('not cleared');
`)
}
