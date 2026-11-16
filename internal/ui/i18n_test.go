package ui

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
)

// i18nScripts are the scripts whose user-visible strings go through t().
var i18nScripts = []string{"static/app.js", "static/admin-auth.js", "static/admin-access.js", "static/admin-storage.js", "static/admin-settings.js", "static/upstream.js"}

// i18nIgnore lists t() literals that need no English entry (none so far;
// language names are shown in their own language and are not wrapped).
var i18nIgnore = []string{}

// Every t('…') / N_('…') literal and every plural(n, 'one', 'few', 'many')
// of the UI scripts has an English entry with the same {placeholders}; the
// dictionary has no stale entries.
func TestI18NCoverage(t *testing.T) {
	srcs := map[string]string{}
	for _, f := range i18nScripts {
		b, err := files.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		srcs[f] = string(b)
	}
	in, _ := json.Marshal(srcs)
	ign, _ := json.Marshal(i18nIgnore)
	out := runNode(t, `
const vm = require('vm');
const srcs = `+string(in)+`;
const ignore = new Set(`+string(ign)+`);
const LIT = /'(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n]|\\.)*"/.source;
const reT = new RegExp('(?<![\\w$.])(?:t|N_)\\(\\s*(' + LIT + ')', 'g');
const reP = new RegExp('(?<![\\w$.])plural\\((?:[^()\'"]|\\([^()]*\\))*?,\\s*(' + LIT + ')\\s*,\\s*(' + LIT + ')\\s*,\\s*(' + LIT + ')\\s*\\)', 'g');
const ev = (s) => vm.runInNewContext(s);
const used = new Map();
for (const [f, src] of Object.entries(srcs)) {
  for (const m of src.matchAll(reT)) used.set(ev(m[1]), f);
  for (const m of src.matchAll(reP)) used.set([ev(m[1]), ev(m[2]), ev(m[3])].join('|'), f);
}
const en = I18N.en;
const own = (k) => Object.prototype.hasOwnProperty.call(en, k);
const ph = (s) => [...s.matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort().join(',');
const bad = [];
for (const [k, f] of used) {
  if (ignore.has(k)) continue;
  if (!own(k)) { bad.push('no English for ' + JSON.stringify(k) + ' (' + f + ')'); continue; }
  const v = en[k];
  if (typeof v !== 'string' || !v) bad.push('empty translation ' + JSON.stringify(k));
  else if (ph(k) !== ph(v)) bad.push('placeholders differ: ' + JSON.stringify(k) + ' -> ' + JSON.stringify(v));
  else if (/[А-Яа-яЁё]/.test(v)) bad.push('Cyrillic in translation: ' + JSON.stringify(v));
  if (k.split('|').length === 3 && v.split('|').length !== 2) bad.push('plural needs "one|other": ' + JSON.stringify(k));
}
for (const k of Object.keys(en)) if (!used.has(k)) bad.push('unused entry ' + JSON.stringify(k));
if (used.size < 1000) bad.push('suspiciously few strings: ' + used.size);
if (bad.length) { console.log(bad.join('\n')); process.exit(1); }
console.log(used.size);
`)
	t.Logf("%s strings translated", strings.TrimSpace(out))

	// No Cyrillic literal outside t() / N_() / plural(): a crude check per
	// line (comments and the two language names excepted).
	for _, f := range i18nScripts {
		for i, line := range strings.Split(srcs[f], "\n") {
			s := strings.TrimSpace(line)
			if strings.HasPrefix(s, "//") || !hasCyrillic(s) {
				continue
			}
			rest := s
			if j := strings.Index(rest, " //"); j >= 0 {
				rest = rest[:j]
			}
			for _, wrapped := range []string{`t\('[^']*'`, `N_\('[^']*'`} {
				rest = regexp.MustCompile(wrapped).ReplaceAllString(rest, "")
			}
			rest = regexp.MustCompile(`plural\([^;]*?'[^']*',\s*'[^']*',\s*'[^']*'\)`).ReplaceAllString(rest, "")
			rest = strings.ReplaceAll(rest, "'Русский'", "")
			if hasCyrillic(rest) {
				t.Errorf("%s:%d: Cyrillic text outside t(): %s", f, i+1, s)
			}
		}
	}
}

func hasCyrillic(s string) bool {
	for _, r := range s {
		if (r >= 'А' && r <= 'я') || r == 'Ё' || r == 'ё' {
			return true
		}
	}
	return false
}

// t(): Russian source when the language is ru or nothing is translated,
// {name} placeholders, plural forms of both languages.
func TestI18NFunctions(t *testing.T) {
	runNode(t, `
const fail = (m) => { console.log(m); process.exit(1); };
const eq = (a, b, msg) => { if (JSON.stringify(a) !== JSON.stringify(b)) fail(msg + ': ' + JSON.stringify(a) + ' != ' + JSON.stringify(b)); };
eq(uiLang(), 'ru', 'default language');
eq(t('Сохранить'), 'Сохранить', 'ru returns the source');
eq(t('Проект {name} удалён', { name: 'svc' }), 'Проект svc удалён', 'ru placeholders');
eq(t('Нет такого ключа {x}', { x: 1 }), 'Нет такого ключа 1', 'untranslated key, placeholders');
eq(t('{a} и {b}', { a: 'A' }), 'A и {b}', 'missing value keeps the placeholder');
eq(t('{a}', { a: 0 }), '0', 'zero is a value');
eq(t('{a}{a}', { a: '$&' }), '$&$&', 'replacement patterns are literal');
eq(t(undefined), undefined, 'non-string passes through');
eq(N_('Сохранить'), 'Сохранить', 'N_ is the identity');
eq([1, 2, 5, 11, 12, 21, 22, 25, 111, 0].map((n) => plural(n, 'день', 'дня', 'дней')),
  ['день', 'дня', 'дней', 'дней', 'дней', 'день', 'дня', 'дней', 'дней', 'дней'], 'Russian plural');
eq(uiLocale(), 'ru-RU', 'ru locale');

eq(setLang('en'), 'en', 'switch to en');
eq(t('Сохранить'), 'Save', 'en translation');
eq(t('Проект {name} удалён', { name: 'svc' }), 'Project svc deleted', 'en placeholders');
eq(t('Нет такого ключа'), 'Нет такого ключа', 'fallback to the source');
eq(t('__proto__'), '__proto__', 'prototype keys are not translations');
eq(t('toString'), 'toString', 'prototype methods are not translations');
eq([0, 1, 2, 5, 21].map((n) => n + ' ' + plural(n, 'проект', 'проекта', 'проектов')),
  ['0 projects', '1 project', '2 projects', '5 projects', '21 projects'], 'English plural');
eq(plural(3, 'нет', 'такой', 'формы'), 'такой', 'untranslated plural falls back to Russian rules');
eq(uiLocale(), 'en-GB', 'en locale');
eq(setLang('de'), 'ru', 'unknown language falls back to ru');
eq(setLang(''), 'ru', 'empty language is ru');
`)
}

// Language resolution: the user's choice, else the system default, else the
// browser; anonymous visitors and robots keep their choice in localStorage.
func TestLanguageResolution(t *testing.T) {
	runNode(t, `
let store = {};
const lsGet = (k, def) => (Object.prototype.hasOwnProperty.call(store, k) ? store[k] : def);
let navigator = { language: 'en-US' };
const state = { me: null, sys: null };
`+jsDecls(t, "const LANG_KEY", "browserLang", "canSaveLang", "langPref", "resolveLang")+`
const fail = (m) => { console.log(m); process.exit(1); };
const eq = (a, b, msg) => { if (a !== b) fail(msg + ': ' + a + ' != ' + b); };
eq(resolveLang(), 'en', 'no server info: browser');
navigator = { language: 'de-DE' };
eq(resolveLang(), 'ru', 'non-English browser: ru');
state.sys = { ui_language: 'en' };
eq(resolveLang(), 'en', 'system default');
store['anchorage.lang'] = 'ru';
eq(resolveLang(), 'ru', 'anonymous choice beats the system default');
store['anchorage.lang'] = 'xx';
eq(resolveLang(), 'en', 'invalid stored choice is ignored');
state.me = { kind: 'user', language: '' };
store['anchorage.lang'] = 'ru';
eq(resolveLang(), 'en', 'a user with "" follows the system, not localStorage');
state.me.language = 'ru';
eq(resolveLang(), 'ru', 'user preference');
state.me = { kind: 'robot' };
eq(resolveLang(), 'ru', 'robots use localStorage');
eq(canSaveLang(), false, 'robots cannot save on the server');
`)
	b, _ := files.ReadFile("static/app.js")
	src := string(b)
	for _, want := range []string{"api('PUT', '/api/v1/me/language', { language: pref })", "lsSet(LANG_KEY, pref)", "await route();", "'anchorage.lang'", "role: 'menuitemradio'"} {
		if !strings.Contains(src, want) {
			t.Errorf("app.js lacks %q", want)
		}
	}
	idx, _ := files.ReadFile("static/index.html")
	for _, id := range []string{`id="skip"`, `id="sidebar"`, `id="brand"`, `id="sb-close"`, `id="sb-filter"`, `id="sb-nav"`, `id="sb-toggle"`} {
		if !strings.Contains(string(idx), id) {
			t.Errorf("index.html lacks %s (translated by translateShell)", id)
		}
	}
	st, _ := files.ReadFile("static/admin-settings.js")
	if !strings.Contains(string(st), "ui_language: langSel.value") {
		t.Error("the settings page does not save ui_language")
	}
}

// CSS generated text (content: "...") is not translated: keep it free of Russian.
func TestNoCyrillicInCSSContent(t *testing.T) {
	b, err := files.ReadFile("static/app.css")
	if err != nil {
		t.Fatal(err)
	}
	if m := regexp.MustCompile(`content:\s*"[^"]*[а-яА-ЯёЁ][^"]*"`).Find(b); m != nil {
		t.Errorf("app.css has Russian text in content: %s (move it into the markup via t())", m)
	}
}
