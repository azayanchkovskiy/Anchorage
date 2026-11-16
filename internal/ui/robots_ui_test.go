package ui

import (
	"strings"
	"testing"
)

// Robot name template helpers: full names per preset (app.js
// robotFullName / robotTemplate / inRobotNamespace) and the settings form
// helpers (admin-settings.js: presets, validation, preview).
func TestRobotNameTemplateHelpers(t *testing.T) {
	src := jsDecls(t, "const ROBOT_LEGACY", "robotTemplate", "robotFullName", "inRobotNamespace") +
		jsDeclsFrom(t, "static/admin-settings.js", "const ROBOT_NAME_PRESETS", "robotPresetKey", "validateRobotTemplate", "robotNamePreview")
	runNode(t, `let state = { sys: null };
`+src+`
const fail = (m) => { console.log(m); process.exit(1); };
const eq = (a, b, msg) => { if (JSON.stringify(a) !== JSON.stringify(b)) fail(msg + ': ' + JSON.stringify(a) + ' != ' + JSON.stringify(b)); };
eq(robotTemplate(), { prefix: 'robot$', separator: '+' }, 'default template');
state.sys = { robot_name_prefix: 'robot-', robot_name_separator: '-' };
eq(robotTemplate(), { prefix: 'robot-', separator: '-' }, 'template from systeminfo');
state.sys = { robot_name_prefix: '', robot_name_separator: 5 };
eq(robotTemplate(), { prefix: 'robot$', separator: '+' }, 'invalid systeminfo falls back');

const want = { harbor: ['robot$builder', 'robot$team+ci'], dash: ['robot-builder', 'robot-team-ci'],
  underscore: ['robot_builder', 'robot_team_ci'], dot: ['robot.builder', 'robot.team.ci'] };
for (const p of ROBOT_NAME_PRESETS) {
  eq([robotFullName(p, '', 'builder'), robotFullName(p, 'team', 'ci')], want[p.key], 'preset ' + p.key);
  eq(robotPresetKey(p.prefix, p.separator), p.key, 'preset key ' + p.key);
  eq(validateRobotTemplate(p.prefix, p.separator).errors, {}, 'preset valid ' + p.key);
  const pv = robotNamePreview(p.prefix, p.separator, 'team');
  eq([pv.system, pv.project, pv.special], [want[p.key][0], want[p.key][1], p.key === 'harbor'], 'preview ' + p.key);
}
eq(robotPresetKey('ci-', '--'), 'custom', 'custom template');
eq(validateRobotTemplate(' ci-', '--').body, { robot_name_prefix: 'ci-', robot_name_separator: '--' }, 'trimmed body');
eq(Object.keys(validateRobotTemplate('', '+').errors), ['robot_name_prefix'], 'empty prefix');
for (const bad of ['robot', 'Robot-', '1robot-', 'ro$bot-', 'robot+', 'r', 'robot ' , 'a'.repeat(32) + '-']) {
  if (!validateRobotTemplate(bad, '-').errors.robot_name_prefix) fail('prefix accepted: ' + bad);
}
for (const bad of ['', '$', '++', '----', 'a', ' ']) {
  if (!validateRobotTemplate('robot-', bad).errors.robot_name_separator) fail('separator accepted: ' + JSON.stringify(bad));
}

state.sys = { robot_name_prefix: 'ci.' };
eq(['robot$x', 'ROBOT$x', 'ci.x', 'CI.team.x', 'alice', 'robot-x', ''].map((n) => inRobotNamespace(n, robotTemplate())),
  [true, true, true, true, false, false, false], 'robot namespace: legacy and current prefix');
`)
	// The creation forms show the live full name (no hard-coded robot$).
	b, _ := files.ReadFile("static/app.js")
	if strings.Contains(string(b), "Полное имя: robot$") || strings.Count(string(b), "robotNameHint(") < 3 {
		t.Error("robot creation forms do not use robotNameHint")
	}
}
