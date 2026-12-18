// Anchorage web UI. Vanilla JS, no build step, no external resources.
// Security: every piece of server or user data is inserted with textContent /
// createElement / setAttribute only — never parsed as HTML. The markdown
// renderer below builds DOM nodes directly for the same reason.
'use strict';

// Actions a robot can be granted. "manage" (project administration) is
// reserved for users; the server rejects it for robots.
const ACTIONS = ['read', 'pull', 'push', 'delete', 'scan'];
const ACTION_LABELS = {
  read: N_('чтение'), pull: N_('pull / скачивание'), push: N_('push / загрузка'),
  delete: N_('удаление'), scan: N_('сканирование'), manage: N_('управление'),
};
const ROLES = ['project_admin', 'maintainer', 'developer', 'guest', 'limited_guest'];
const ROLE_LABELS = {
  project_admin: N_('Администратор проекта'), maintainer: N_('Мейнтейнер'), developer: N_('Разработчик'),
  guest: N_('Гость'), limited_guest: N_('Ограниченный гость'),
};
// System (global) roles, see GET /api/v1/roles and admin-auth.js.
const SYSTEM_ROLE_TITLES = {
  admin: N_('Админ'), devsecops: 'DevSecOps', devops: 'DevOps', infosec: 'InfoSec', developer: 'Developer', viewer: 'Viewer',
  no_role: N_('Без системной роли'),
};
// Role definitions (GET /api/v1/roles: built-in and custom system and
// project roles), loaded on demand and cached in state.roleDefs; pages that
// change roles call roleDefs(true).
async function roleDefs(force) {
  if (!state.roleDefs || force) state.roleDefs = await api('GET', '/api/v1/roles');
  return state.roleDefs;
}
// Titles of roles: built-in ones translated, custom ones as named by the
// administrator (from the loaded definitions), else the identifier.
function systemRoleTitle(id) {
  if (!id) return t('нет');
  if (SYSTEM_ROLE_TITLES[id]) return t(SYSTEM_ROLE_TITLES[id]);
  const d = state.roleDefs && (state.roleDefs.roles || []).find((r) => r.id === id);
  return d ? d.title : id;
}
function projectRoleTitle(id) {
  if (ROLE_LABELS[id]) return t(ROLE_LABELS[id]);
  const d = state.roleDefs && (state.roleDefs.project_roles || []).find((r) => r.id === id);
  return d ? d.title : id;
}
// projectRoleIds: built-in project roles first, then custom ones.
function projectRoleIds(defs) {
  const custom = ((defs && defs.project_roles) || []).filter((r) => !r.builtin).map((r) => r.id);
  return ROLES.concat(custom);
}
const FORMATS = { docker: 'Docker', pypi: 'PyPI', composer: 'Composer', go: 'Go', npm: 'npm' };
const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'];
// Package ecosystems (sidebar "Пакеты", the canvases under #/packages/<id>).
// The server list (GET /api/v1/ecosystems) supplies counts; this fixed list
// keeps the order and lets the UI work when that call fails.
const ECOSYSTEMS = [
  { id: 'php', title: 'PHP · Composer', format: 'composer' },
  { id: 'go', title: 'Go', format: 'go' },
  { id: 'python', title: 'Python · PyPI', format: 'pypi' },
  { id: 'node', title: 'Node.js · npm', format: 'npm' },
  { id: 'terraform', title: 'Terraform', format: 'terraform' },
];
// Framework markers of npm packages (filter chips on the Node.js canvas).
const FRAMEWORKS = { vue: 'Vue' };
const NPMJS = 'https://registry.npmjs.org';
const GOPROXY_DEFAULT = 'https://proxy.golang.org';
const PACKAGIST = 'https://repo.packagist.org';
// Repository URLs for well-known Composer upstream hosts; any other allowed
// host is suggested as https://<host>.
const PROXY_URLS = {
  'repo.packagist.org': PACKAGIST,
  'mirrors.tencent.com': 'https://mirrors.tencent.com/composer',
};
const MOBILE_MQ = '(max-width: 899px)';

const state = {
  // Users sign in with a server-side session kept in the HttpOnly cookie
  // anchorage_session (POST /api/v1/auth/login or SSO): every tab shares
  // it, it survives a browser restart within the session lifetime, and the
  // script never sees the token. auth is set only for robot accounts:
  // "Basic …" kept in sessionStorage of the tab (robots get no session).
  auth: null,
  me: null,
  // true when GET /api/v1/me failed for another reason than 401 (server
  // unreachable): the sign-in state is unknown, do not send to #/login.
  meUnknown: false,
  sys: null,
  projects: null, // null = not loaded / failed
  groups: [],
  groupsError: null, // set when /api/v1/groups failed: group fields are then read-only
  ecosystems: null, // GET /api/v1/ecosystems, or null when not loaded / failed
  navError: null,
  docs: null, // [{slug,title,file}] or null
  docsError: null,
  docCache: new Map(),
  roleDefs: null, // GET /api/v1/roles (roleDefs())
  route: { path: '/', query: new URLSearchParams(), anchor: '', projectName: null },
};

// ---------- small storage helpers (all guarded: storage may be unavailable) ----------

function lsGet(key, def) {
  try { const v = localStorage.getItem(key); return v === null ? def : v; } catch (e) { return def; }
}
function lsSet(key, value) {
  try { localStorage.setItem(key, value); } catch (e) { /* ignore */ }
}

// localStorage keeps UI preferences only (they hold no project or user
// names: group ids, section keys, a flag) and the sign-in epoch
// (AUTH_EPOCH_KEY: a counter, no secret). Anything else under "anchorage."
// (e.g. the per-project "anchorage.tab.<name>" keys of older versions) is
// removed at startup and on logout, so a shared machine does not reveal which
// projects the previous user opened (R8-5). No credential or token is ever
// written to localStorage.
const AUTH_EPOCH_KEY = 'anchorage.authEpoch';
const LS_PREFS = ['anchorage.sidebar.collapsed', 'anchorage.sidebar.sections', 'anchorage.sidebar.hidden', 'anchorage.theme', 'anchorage.lang', 'anchorage.pkgView', 'anchorage.statsRange', 'anchorage.authEpoch'];

// ---------- language (i18n.js): user preference > system default > browser ----------
// Signed-in users keep the choice on the server (GET /api/v1/me language,
// PUT /api/v1/me/language; '' follows the system default); anonymous
// visitors and robots in localStorage.
const LANG_KEY = 'anchorage.lang';
const LANG_CHOICES = [['', N_('Системный')], ['ru', 'Русский'], ['en', 'English']];
function browserLang() {
  try { return /^en\b/i.test(navigator.language || '') ? 'en' : 'ru'; } catch (e) { return 'ru'; }
}
function canSaveLang() { return !!state.me && state.me.kind === 'user'; }
function langPref() {
  if (canSaveLang()) return LANGS.includes(state.me.language) ? state.me.language : '';
  const v = lsGet(LANG_KEY, '');
  return LANGS.includes(v) ? v : '';
}
function resolveLang() {
  const pref = langPref();
  if (pref) return pref;
  const sys = state.sys && state.sys.ui_language;
  if (LANGS.includes(sys)) return sys;
  return browserLang();
}
// translateShell sets the texts of the static page shell (index.html).
function translateShell() {
  const set = (id, attr, text) => { const el = document.getElementById(id); if (el) { if (attr) el.setAttribute(attr, text); else el.textContent = text; } };
  set('skip', null, t('Перейти к содержимому'));
  set('sidebar', 'aria-label', t('Боковая панель'));
  set('brand', 'title', t('Обзор (g p)'));
  set('sb-close', 'aria-label', t('Закрыть меню'));
  set('sb-filter', 'placeholder', t('Найти проект…'));
  set('sb-filter', 'aria-label', t('Найти проект или репозиторий (клавиша /)'));
  set('sb-nav', 'aria-label', t('Разделы'));
  set('sb-toggle', 'title', t('Боковая панель'));
  if (document.getElementById('sb-toggle') && document.getElementById('shell')) syncToggle();
  applyTheme(themePref());
}
// syncLang applies the resolved language; reports whether it changed.
function syncLang() {
  const before = uiLang();
  setLang(resolveLang());
  translateShell();
  if (before === uiLang()) return false;
  // Documentation titles come from the server in the UI language.
  if (state.docs) { state.docs = null; loadDocs(true); }
  return true;
}
// docsLangQuery: the documentation endpoints serve English with ?lang=en
// (Russian otherwise).
function docsLangQuery() { return uiLang() === 'en' ? '?lang=en' : ''; }

// chooseLang stores the preference ('' = system) and re-renders the
// sidebar, the user box and the current page without a reload.
async function chooseLang(pref) {
  if (canSaveLang()) {
    const r = await attempt(() => api('PUT', '/api/v1/me/language', { language: pref }));
    if (r === undefined) return;
    state.me.language = pref;
  } else {
    lsSet(LANG_KEY, pref);
  }
  syncLang();
  renderUserbox();
  renderSidebar();
  await route();
}
function langLabel(code) {
  const c = LANG_CHOICES.find(([k]) => k === code);
  return c ? t(c[1]) : code;
}

// ---------- theme: system (follows the OS) / light / dark ----------
const THEMES = [
  { id: 'system', label: N_('Системная'), icon: '◐' },
  { id: 'light', label: N_('Светлая'), icon: '☀' },
  { id: 'dark', label: N_('Тёмная'), icon: '☾' },
];
function themePref() {
  let v = 'system';
  try { v = localStorage.getItem('anchorage.theme') || 'system'; } catch (e) { /* storage blocked */ }
  return THEMES.some((x) => x.id === v) ? v : 'system';
}
function applyTheme(id) {
  const root = document.documentElement;
  if (id === 'light' || id === 'dark') root.setAttribute('data-theme', id);
  else root.removeAttribute('data-theme');
  const cur = THEMES.find((x) => x.id === id) || THEMES[0];
  const btn = document.getElementById('theme-toggle');
  if (btn) {
    const next = THEMES[(THEMES.indexOf(cur) + 1) % THEMES.length];
    btn.textContent = cur.icon;
    btn.setAttribute('aria-label', t('Тема: {theme}. Переключить на «{next}»', { theme: t(cur.label), next: t(next.label) }));
    btn.title = t('Тема: {theme}', { theme: t(cur.label) });
  }
}
function cycleTheme() {
  const cur = THEMES.findIndex((x) => x.id === themePref());
  const next = THEMES[(cur + 1) % THEMES.length].id;
  try { localStorage.setItem('anchorage.theme', next); } catch (e) { /* not persisted */ }
  applyTheme(next);
}
applyTheme(themePref());
document.addEventListener('DOMContentLoaded', () => {
  applyTheme(themePref());
  const btn = document.getElementById('theme-toggle');
  if (btn) btn.addEventListener('click', cycleTheme);
});
function purgeLocalStorage(storage) {
  try {
    const drop = [];
    for (let i = 0; i < storage.length; i++) {
      const k = storage.key(i);
      if (k && k.startsWith('anchorage.') && !LS_PREFS.includes(k)) drop.push(k);
    }
    drop.forEach((k) => storage.removeItem(k));
  } catch (e) { /* storage unavailable */ }
}

// Last opened tab per project: sessionStorage (gone with the browser tab),
// one bounded object, cleared on logout.
const TAB_MEMORY_KEY = 'anchorage.tabs';
const TAB_MEMORY_MAX = 50;
function tabMemory() {
  try {
    const o = JSON.parse(sessionStorage.getItem(TAB_MEMORY_KEY) || '{}');
    return o && typeof o === 'object' && !Array.isArray(o) ? o : {};
  } catch (e) { return {}; }
}
function rememberTab(project, tab) {
  const o = tabMemory();
  delete o[project];
  if (tab) o[project] = tab;
  const keys = Object.keys(o);
  for (const k of keys.slice(0, Math.max(0, keys.length - TAB_MEMORY_MAX))) delete o[k];
  try { sessionStorage.setItem(TAB_MEMORY_KEY, JSON.stringify(o)); } catch (e) { /* ignore */ }
}
function rememberedTab(project) {
  const v = tabMemory()[project];
  return typeof v === 'string' ? v : '';
}
function forgetProjectData() {
  try { sessionStorage.removeItem(TAB_MEMORY_KEY); } catch (e) { /* ignore */ }
  try { purgeLocalStorage(localStorage); } catch (e) { /* ignore */ }
}
try { purgeLocalStorage(localStorage); } catch (e) { /* ignore */ }

// ---------- shell quoting (R8-1) ----------

// shq quotes one word for a POSIX shell: everything between single quotes is
// literal, an embedded ' becomes '\''. Every value interpolated into a
// copyable command goes through it.
function shq(s) {
  return "'" + String(s).replaceAll("'", "'\\''") + "'";
}

// ---------- permissions (R8-4) ----------

const ROLE_ACTIONS = {
  project_admin: ['read', 'pull', 'push', 'delete', 'scan', 'manage'],
  maintainer: ['read', 'pull', 'push', 'delete', 'scan'],
  developer: ['read', 'pull', 'push'],
  guest: ['read', 'pull'],
  limited_guest: ['pull'],
};
const NO_RIGHTS = N_('Недостаточно прав');

// canAct mirrors auth.Can for the UI: system admins do everything, users act
// by their project role (from the project view or /api/v1/me), robots by
// their explicit permissions. Internal-project non-members are read-only.
// The server still enforces every action; this only avoids dead buttons.
function canAct(me, project, action, role) {
  if (!me) return false;
  if (me.is_admin) return true;
  // System role: actions granted in every project (DevOps, InfoSec, …).
  if ((me.global_actions || []).includes(action)) return true;
  if (me.kind === 'robot') {
    const perms = (me.robot && me.robot.permissions) || [];
    // "*" matches only for system robots (auth.RobotPermissionMatches).
    const system = !!me.robot && me.robot.project_id == null && me.robot.level !== 'project';
    return perms.some((pp) => (pp.project === project || (pp.project === '*' && system)) && (pp.actions || []).includes(action));
  }
  // Every project role of the user there: own membership and groups
  // (GET /api/v1/me projects[].roles); custom roles from state.roleDefs.
  const entry = (me.projects || []).find((x) => x.project === project) || {};
  const roles = role ? [role] : (entry.roles || (entry.role ? [entry.role] : []));
  // Viewer: a project role grants at most read and pull (action_ceiling).
  if (me.action_ceiling && !me.action_ceiling.includes(action)) return false;
  const defs = typeof state !== 'undefined' && state.roleDefs;
  return roles.some((r) => {
    const d = !ROLE_ACTIONS[r] && defs && (defs.project_roles || []).find((x) => x.id === r);
    const acts = ROLE_ACTIONS[r] || (d && d.actions) || [];
    return acts.includes(action) || (['policy', 'members', 'robots', 'settings'].includes(action) && acts.includes('manage'));
  });
}

// guardAction makes a control inert (but still focusable, with a tooltip)
// when the user lacks the right; returns the control.
function guardAction(btn, allowed) {
  if (allowed) return btn;
  btn.setAttribute('aria-disabled', 'true');
  btn.title = t(NO_RIGHTS);
  btn.setAttribute('aria-description', t(NO_RIGHTS));
  btn.addEventListener('click', (ev) => { ev.preventDefault(); ev.stopImmediatePropagation(); toast(t(NO_RIGHTS), true); }, true);
  return btn;
}

// ---------- DOM helpers ----------

function h(tag, props, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v);
    else if (k === 'value') el.value = v;
    else if (k === 'checked' || k === 'disabled' || k === 'selected') el[k] = !!v;
    else el.setAttribute(k, v === true ? '' : String(v));
  }
  append(el, children);
  return el;
}
function append(el, ...children) {
  for (const c of children.flat(Infinity)) {
    if (c === null || c === undefined || c === false) continue;
    el.appendChild(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}
function clear(el) { while (el.firstChild) el.removeChild(el.firstChild); return el; }
function $(id) { return document.getElementById(id); }
let uidSeq = 0;
function uid(prefix) { uidSeq += 1; return (prefix || 'f') + '-' + uidSeq; }
function reducedMotion() { return window.matchMedia('(prefers-reduced-motion: reduce)').matches; }
function isMobile() { return window.matchMedia(MOBILE_MQ).matches; }

function toast(msg, isErr, ms) {
  const box = $('toast');
  box.textContent = msg;
  box.className = 'toast' + (isErr ? ' err' : '');
  box.setAttribute('role', isErr ? 'alert' : 'status');
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => box.classList.add('hidden'), ms || (isErr ? 7000 : 3000));
}

function fmtBytes(n) {
  n = Number(n) || 0;
  const u = [t('Б'), t('КиБ'), t('МиБ'), t('ГиБ'), t('ТиБ')];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return (i === 0 ? n : n.toFixed(1)) + ' ' + u[i];
}
function fmtDate(s) {
  if (!s) return '—';
  const d = new Date(s);
  return isNaN(d) ? String(s) : d.toLocaleString(uiLocale());
}
function fmtDay(s) {
  if (!s) return '—';
  const d = new Date(s);
  return isNaN(d) ? String(s) : d.toLocaleDateString(uiLocale());
}
function shortDigest(s) {
  s = String(s || '');
  return s.startsWith('sha256:') ? s.slice(0, 19) : s;
}
function badge(text, cls) { return h('span', { class: 'badge ' + (cls || '') }, text); }

// Project kind: "service" (images + its own packages) or "packages" (a shared
// package repository). Older servers do not send the field: treat as service.
function kindOf(p) { return p && p.kind === 'packages' ? 'packages' : 'service'; }
// Visibility: public (anonymous read/pull) > internal (every signed-in user)
// > private (members only).
const VISIBILITY = {
  private: { label: N_('приватный'), title: N_('Приватный'), hint: N_('Только участники проекта и роботы с правами.') },
  internal: { label: N_('внутренний'), title: N_('Внутренний (все сотрудники)'), hint: N_('Все вошедшие пользователи могут читать и скачивать. Загрузка — по ролям.') },
  public: { label: N_('публичный'), title: N_('Публичный'), hint: N_('Чтение и скачивание без авторизации, в том числе из интернета, если сервер доступен извне.') },
};
function visibilityOf(p) { return p && p.public ? 'public' : p && p.internal ? 'internal' : 'private'; }
function visibilityBadge(p) {
  const v = visibilityOf(p);
  return h('span', { class: 'badge vis-' + v, title: t(VISIBILITY[v].hint) }, t(VISIBILITY[v].label));
}
// Per-format artifact counts from the project view (counts.by_format), or
// null when the server does not report them.
function formatCounts(p) {
  const c = p && p.counts && p.counts.by_format;
  return c && typeof c === 'object' ? c : null;
}
function countOf(p, key) {
  const c = p && p.counts;
  return c && Number.isFinite(Number(c[key])) ? Number(c[key]) : null;
}
function nArtifacts(n) { return n + ' ' + plural(n, 'артефакт', 'артефакта', 'артефактов'); }
function nImages(n) { return n + ' ' + plural(n, 'образ', 'образа', 'образов'); }
function nPackages(n) { return n + ' ' + plural(n, 'пакет', 'пакета', 'пакетов'); }
function sevBadge(sev, count) {
  const s = String(sev || 'UNKNOWN').toUpperCase();
  return badge(count !== undefined ? s + ': ' + count : s, 'sev-' + s);
}
// Format chip: colour is always paired with the text label.
function chip(format) {
  const known = Object.prototype.hasOwnProperty.call(FORMATS, format);
  return h('span', { class: 'chip' + (known ? ' fmt-' + format : '') }, known ? FORMATS[format] : String(format || '?'));
}
// Chips for the formats a project actually holds, with counts.
function formatChips(p, only) {
  const c = formatCounts(p);
  if (!c) return [];
  return Object.keys(FORMATS).filter((f) => (!only || only.includes(f)) && Number(c[f]) > 0)
    .map((f) => h('span', { class: 'chip fmt-' + f, title: FORMATS[f] + ': ' + c[f] }, FORMATS[f], h('span', { class: 'n' }, String(c[f]))));
}

// ---------- CVE circles ----------

// CVE_SEVERITIES: the fixed circle order with the full name and the letter
// shown inside each circle and in the legend (meaning never rests on colour
// or a tooltip alone).
const CVE_SEVERITIES = [['CRITICAL', 'Critical', 'C'], ['HIGH', 'High', 'H'], ['MEDIUM', 'Medium', 'M'], ['LOW', 'Low', 'L'], ['UNKNOWN', 'Unknown', '?']];

// cveCount: the text inside a seal — the exact count up to 9999, above
// that in whole thousands / millions rounded down ("12k", "54k", "3M"), so
// a seal never holds more than four characters. The full number stays in
// the title and in the accessible name of the group (cveModel text).
function cveCount(n) {
  const x = Math.max(0, Math.floor(Number(n) || 0));
  if (x <= 9999) return String(x);
  if (x < 1e6) return Math.floor(x / 1000) + 'k';
  if (x < 1e9) return Math.floor(x / 1e6) + 'M';
  return '1B+';
}
// sealSize: the size step of a seal by the length of its text — 2 (one or
// two characters: the round seal), 3 or 4 (a wider oval seal and smaller
// digits, see .cve.s3 / .cve.s4 in app.css).
function sealSize(text) {
  const l = String(text).length;
  return l <= 2 ? 2 : l === 3 ? 3 : 4;
}

// cveModel describes how a scan result ({status, summary, error}|null) is
// shown: state none | pending | error | clean | found | unknown, and for
// "found" one circle per severity — Critical, High, Medium, Low always (a
// zero is shown muted, so the four slots stay scannable), Unknown only when
// > 0. A status the UI does not know (a newer server) is "unknown" whatever
// its summary says: only a finished ("success") scan has findings. Pure, so
// the node test can check it.
function cveModel(scan) {
  if (!scan || typeof scan !== 'object' || !scan.status) return { state: 'none', text: t('не сканировался'), circles: [] };
  if (scan.status === 'pending' || scan.status === 'running') return { state: 'pending', text: t('сканируется…'), circles: [] };
  if (scan.status === 'error') return { state: 'error', text: t('ошибка сканирования'), title: scan.error ? String(scan.error) : '', circles: [] };
  if (scan.status !== 'success') return { state: 'unknown', text: t('статус сканирования неизвестен'), title: t('Статус: {status}', { status: String(scan.status) }), circles: [] };
  const sum = scan.summary && typeof scan.summary === 'object' ? scan.summary : {};
  const n = (k) => Math.max(0, Math.floor(Number(sum[k]) || 0));
  const sevs = CVE_SEVERITIES.filter(([sev]) => sev !== 'UNKNOWN' || n('UNKNOWN') > 0);
  const circles = sevs.map(([sev, label, letter]) => {
    const shown = cveCount(n(sev));
    return { sev, label, letter, count: n(sev), shown, size: sealSize(shown), muted: n(sev) === 0, title: label + ': ' + n(sev) };
  });
  const total = circles.reduce((s, c) => s + c.count, 0);
  if (!total) return { state: 'clean', text: t('0 уязвимостей'), circles: [] };
  return {
    state: 'found', total, circles,
    text: t('Уязвимости: {list}', { list: circles.map((c) => c.label + ' ' + c.count).join(', ') }),
  };
}

// cveLegend: "C · H · M · L" in the circle colours with the full names on
// hover. In a table header pass hidden: the circles carry their own text
// alternative, so screen readers need not hear the legend in every column
// name; elsewhere the full names are read out.
function cveLegend(opts) {
  opts = opts || {};
  const items = CVE_SEVERITIES.slice(0, 4).map(([sev, label, letter]) => h('span', { class: 'lg sev-' + sev, title: label, 'aria-hidden': 'true' }, letter));
  return h('span', { class: 'cve-legend', title: t('C — Critical, H — High, M — Medium, L — Low'), 'aria-hidden': opts.hidden ? 'true' : null },
    items, opts.hidden ? null : h('span', { class: 'sr-only' }, t('Уровни: C — Critical, H — High, M — Medium, L — Low')));
}

// cveCircles renders cveModel. opts: onOpen (click opens the vulnerability
// list), href (a link instead). Not scanned: only the badge — the scan
// action lives in the row's actions, never next to the badge as well.
function cveCircles(scan, opts) {
  opts = opts || {};
  const m = cveModel(scan);
  switch (m.state) {
    case 'none': return h('span', { class: 'cve-state' }, badge(m.text, 'cve-none'));
    case 'pending': return h('span', { class: 'cve-state muted small' }, m.text);
    case 'error': return h('span', { class: 'cve-state' }, h('span', { class: 'badge off', title: m.title || null }, m.text));
    case 'clean': return h('span', { class: 'cve-state' }, badge('✓ ' + m.text, 'ok cve-clean'));
    case 'unknown': return h('span', { class: 'cve-state' }, h('span', { class: 'badge cve-none', title: m.title || null }, m.text));
    default: break;
  }
  const dots = m.circles.map((c) => h('span', {
    class: 'cve sev-' + c.sev + (c.muted ? ' zero' : '') + ' s' + c.size, title: c.title,
  }, c.shown));  // number only; the level is in the color, the title and the C·H·M·L legend
  if (opts.onOpen) {
    return h('button', { type: 'button', class: 'cves', title: m.text + t(' — открыть список'), 'aria-label': m.text + t('. Открыть список уязвимостей'), onclick: opts.onOpen }, dots);
  }
  if (opts.href) return h('a', { class: 'cves', href: opts.href, title: m.text + t(' — подробнее'), 'aria-label': m.text + t('. Подробнее') }, dots);
  return h('span', { class: 'cves', role: 'img', 'aria-label': m.text, title: m.text }, dots);
}

// ---------- vulnerability scores (CVSS) ----------

// scoreSeverity: the CVSS v3 band of a score (>= 9 Critical, >= 7 High,
// >= 4 Medium, > 0 Low, 0 None).
function scoreSeverity(n) {
  const x = Number(n);
  if (!Number.isFinite(x)) return 'UNKNOWN';
  if (x >= 9) return 'CRITICAL';
  if (x >= 7) return 'HIGH';
  if (x >= 4) return 'MEDIUM';
  if (x > 0) return 'LOW';
  return 'NONE';
}
// vulnScore: display model of a vulnerability's score. score_source
// "severity" means the scanner had no CVSS and the server estimated the
// score from the level: shown as "≈ 7.0".
function vulnScore(v) {
  const raw = v ? v.score : null;
  const n = raw === null || raw === undefined || raw === '' ? NaN : Number(raw);
  if (!Number.isFinite(n)) return { value: null, text: '—', sev: '', approx: false, title: t('Балл неизвестен') };
  const approx = !!v && v.score_source === 'severity';
  return { value: n, text: (approx ? '≈ ' : '') + n.toFixed(1), sev: scoreSeverity(n), approx, title: approx ? t('оценка по уровню, CVSS нет') : 'CVSS ' + n.toFixed(1) };
}
const SEV_RANK = { CRITICAL: 5, HIGH: 4, MEDIUM: 3, LOW: 2, UNKNOWN: 1 };
// sortVulns: by score (highest first; no score last), then severity, then id.
function sortVulns(list) {
  const sc = (v) => { const s = vulnScore(v).value; return s === null ? -1 : s; };
  const rank = (v) => SEV_RANK[String((v && v.severity) || '').toUpperCase()] || 0;
  return (Array.isArray(list) ? list : []).slice().sort((a, b) => sc(b) - sc(a) || rank(b) - rank(a) || String(a.id || '').localeCompare(String(b.id || '')));
}
function scoreBadge(v) {
  const m = vulnScore(v);
  return h('span', { class: 'score' + (m.sev ? ' sev-' + m.sev : '') + (m.approx ? ' approx' : ''), title: m.title }, m.text);
}
// maxScore: "макс. 9.8" next to the CVE circles when the scan has a score.
function maxScore(scan) {
  const n = scan && scan.max_score !== null && scan.max_score !== undefined && scan.max_score !== '' ? Number(scan.max_score) : NaN;
  if (!Number.isFinite(n) || n <= 0) return null;
  return h('span', { class: 'max-score sev-' + scoreSeverity(n), title: t('Максимальный балл CVSS среди найденных уязвимостей') }, t('макс. ') + n.toFixed(1));
}

// copyText writes text to the clipboard; true on success. A failure is
// reported in the toast (the text stays visible for manual selection).
async function copyText(text) {
  try {
    await navigator.clipboard.writeText(String(text));
    return true;
  } catch (e) {
    toast(t('Не удалось скопировать — выделите текст вручную'), true);
    return false;
  }
}
// copyButton: the one copy control of the UI — an icon button with the Seal
// copy glyph, never a text button. label is the translated accessible name
// saying what is copied («Копировать команду docker pull для …»), also the
// tooltip. text is the value or a function returning it at click time. After
// a copy the glyph turns into a check and the toast (a live region,
// role=status) says «Скопировано» for COPY_FEEDBACK_MS. 28×28 on desktop,
// a 44×44 hit area on touch screens (app.css, button.copy-btn).
const COPY_FEEDBACK_MS = 1500;
function copyButton(text, label, cls) {
  const name = label || t('Копировать');
  const btn = h('button', { type: 'button', class: 'copy-btn' + (cls ? ' ' + cls : ''), title: name, 'aria-label': name }, icon('copy'));
  btn.addEventListener('click', async (ev) => {
    ev.stopPropagation();
    if (!(await copyText(typeof text === 'function' ? text() : text))) return;
    toast(t('Скопировано'), false, COPY_FEEDBACK_MS);
    btn.classList.add('done');
    btn.replaceChildren(icon('check'));
    clearTimeout(btn.copyTimer);
    btn.copyTimer = setTimeout(() => { btn.classList.remove('done'); btn.replaceChildren(icon('copy')); }, COPY_FEEDBACK_MS);
  });
  return btn;
}
// codeBlock: a code snippet with its copy button in the top-right corner.
function codeBlock(text, lang) {
  return h('div', { class: 'code-block' },
    lang ? h('span', { class: 'lang' }, lang) : null,
    h('pre', {}, h('code', {}, text)),
    copyButton(text, lang ? t('Копировать фрагмент {lang}', { lang }) : t('Копировать фрагмент'), 'cb-copy'));
}

// ---------- API ----------

const NET_TITLE = N_('Сервер недоступен');
const NET_TEXT = N_('Сервер недоступен. Проверьте, что Anchorage запущен и доступен по сети, затем повторите попытку.');

function humanStatus(status, retryAfter) {
  switch (status) {
    case 0: return t(NET_TEXT);
    case 400: return t('Проверьте введённые данные');
    case 401: return t('Требуется вход в систему');
    case 403: return t('Недостаточно прав для этого действия');
    case 404: return t('Не найдено или нет доступа');
    case 409: return t('Конфликт: такой объект уже существует или действие нарушает ограничения');
    case 412: return t('Действие заблокировано политикой безопасности проекта');
    case 413: return t('Превышена квота проекта');
    case 415: return t('Сервер не принял формат запроса');
    case 429: {
      const s = parseInt(retryAfter, 10);
      return t('Слишком много неудачных попыток входа') + (s > 0 ? t('. Повторите через {n} {unit}', { n: s, unit: plural(s, 'секунду', 'секунды', 'секунд') }) : t('. Повторите позже'));
    }
    case 501: return t('Функция не подключена на этом сервере');
    case 502: case 503: case 504: return t(NET_TEXT);
    default: return status >= 500 ? t('Внутренняя ошибка сервера') : t('Ошибка {status}', { status });
  }
}

class ApiError extends Error {
  constructor(status, msg, detail) {
    super(msg);
    this.status = status;
    this.detail = detail || '';
  }
  get network() { return this.status === 0 || this.status === 502 || this.status === 503 || this.status === 504; }
}
function errText(e) {
  if (!(e instanceof ApiError)) return String((e && e.message) || e);
  return e.message + (e.detail && !e.network ? ' (' + e.detail + ')' : '');
}

async function request(method, path, body, accept) {
  const headers = { 'X-Requested-With': 'XMLHttpRequest', Accept: accept || 'application/json' };
  if (state.auth) headers.Authorization = state.auth;
  // same-origin: the browser sends the HttpOnly session cookie.
  const opts = { method, headers, credentials: 'same-origin', cache: 'no-store' };
  if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
    opts.body = JSON.stringify(body);
  }
  try {
    return await fetch(path, opts);
  } catch (e) {
    throw new ApiError(0, t(NET_TEXT));
  }
}

async function apiRaw(method, path, body) {
  const generation = sessionGeneration;
  const resp = await request(method, path, body);
  let text = '';
  try { text = await resp.text(); } catch (e) { throw new ApiError(0, t(NET_TEXT)); }
  let data = null;
  if (text) { try { data = JSON.parse(text); } catch (e) { data = null; } }
  if (!resp.ok) {
    const detail = (data && data.error) || (data && data.errors && data.errors[0] && data.errors[0].message) || '';
    if (generation === sessionGeneration && resp.status === 401 && (state.me || state.auth) && path !== '/api/v1/me') {
      toast(t('Сеанс завершён — войдите снова'), true);
      logout();
    }
    throw new ApiError(resp.status, humanStatus(resp.status, resp.headers.get('Retry-After')), detail);
  }
  return data;
}

// cloneData returns an independent copy so coalesced callers never share (and
// mutate) one object. structuredClone where available, JSON otherwise.
function cloneData(d) {
  if (d === null || typeof d !== 'object') return d;
  try { return typeof structuredClone === 'function' ? structuredClone(d) : JSON.parse(JSON.stringify(d)); } catch (e) { return d; }
}

// inflightGets coalesces concurrent identical GETs: several views opening at
// once (sidebar + page) share one network request instead of each firing its
// own. The entry is dropped as soon as the request settles, so a later
// navigation always re-fetches — this is request coalescing, not a cache, so
// no response is ever served stale.
const inflightGets = new Map();
let sessionGeneration = 0;

function nextSession() {
  inflightGets.clear();
  return ++sessionGeneration;
}

function resetNavigation() {
  ++renderSeq;
  clear($('app'));
  state.projects = null;
  state.groups = [];
  state.ecosystems = null;
  state.groupsError = state.navError = null;
  renderSidebar();
}

async function api(method, path, body) {
  if (method !== 'GET' || body !== undefined) return apiRaw(method, path, body);
  const pending = inflightGets.get(path);
  if (pending) return cloneData(await pending);
  const pr = apiRaw(method, path, body);
  inflightGets.set(path, pr);
  try {
    return await pr;
  } finally {
    if (inflightGets.get(path) === pr) inflightGets.delete(path);
  }
}

async function fetchText(path) {
  const resp = await request('GET', path, undefined, 'text/markdown, text/plain');
  let text = '';
  try { text = await resp.text(); } catch (e) { throw new ApiError(0, t(NET_TEXT)); }
  if (!resp.ok) throw new ApiError(resp.status, humanStatus(resp.status));
  return text;
}

function encodeCreds(user, pass) {
  const bytes = new TextEncoder().encode(user + ':' + pass);
  let bin = '';
  bytes.forEach((b) => { bin += String.fromCharCode(b); });
  return btoa(bin);
}
// robotAuth accepts only "Basic <base64 name:secret>" of a robot: a name in
// the robot namespace (inRobotNamespace) or the robot signed in right now
// (GET /api/v1/me said kind=robot; robots created with an earlier template).
function robotAuth(v) {
  if (typeof v !== 'string' || !v.startsWith('Basic ')) return null;
  try {
    const name = atob(v.slice(6)).split(':')[0];
    const me = state.me;
    return inRobotNamespace(name, robotTemplate()) || (me && me.kind === 'robot' && me.name === name) ? v : null;
  } catch (e) { return null; }
}
// saveAuth keeps robot Basic credentials in sessionStorage of the tab (users
// have the session cookie; nothing else is stored). The stored value is
// "Robot <base64>": the scheme marks it as checked by robotAuth, whatever the
// robot name template is when the tab reloads.
function saveAuth(v) {
  v = robotAuth(v);
  state.auth = v;
  try {
    if (v) sessionStorage.setItem('anchorage.auth', 'Robot ' + v.slice(6));
    else sessionStorage.removeItem('anchorage.auth');
  } catch (e) { /* storage unavailable */ }
}
function loadAuth() {
  let v = null;
  try { v = sessionStorage.getItem('anchorage.auth'); } catch (e) { return null; }
  // Older versions kept user sessions ("Bearer anc_s_…") and user
  // passwords here: drop everything but robot credentials.
  const ok = typeof v === 'string' && /^Robot [A-Za-z0-9+/=]+$/.test(v) ? 'Basic ' + v.slice(6) : robotAuth(v);
  if (v && !ok) { try { sessionStorage.removeItem('anchorage.auth'); } catch (e) { /* ignore */ } }
  return ok;
}

// Cross-tab sign-in sync: a sign-in or logout bumps AUTH_EPOCH_KEY (a
// counter, no secret); other tabs get a "storage" event and re-check
// GET /api/v1/me (the cookie is shared), following a logout or a new user.
function bumpAuthEpoch() {
  lsSet(AUTH_EPOCH_KEY, String(Date.now()) + '.' + Math.floor(Math.random() * 1e6));
}
async function onAuthEpoch() {
  if (state.auth) return; // a robot tab keeps its own credentials
  const generation = nextSession();
  const before = state.me ? state.me.name : null;
  let me = null;
  try { me = await api('GET', '/api/v1/me'); } catch (e) {
    if (generation !== sessionGeneration) return;
    if (e.status !== 401) {
      state.me = null;
      state.meUnknown = true;
      resetNavigation();
      renderUserbox();
      makeCtx().render(errorState(e, retryAll));
      return;
    }
  }
  if (generation !== sessionGeneration) return;
  const after = me ? me.name : null;
  state.me = me;
  state.meUnknown = false;
  if (!me || before !== after) forgetProjectData();
  resetNavigation();
  renderUserbox();
  if (me && location.hash.startsWith('#/login')) {
    const next = parseHash().query.get('next');
    const target = next && /^#\/[^#\s\\]*$/.test(next) && !next.startsWith('#/login') ? next : '#/';
    await preloadNav(target);
    if (generation === sessionGeneration) location.hash = target;
    return;
  }
  await preloadNav(location.hash);
  if (generation === sessionGeneration) await route();
}
// hasCap reports whether the signed-in user holds a system capability
// (GET /api/v1/me capabilities; administrators hold all).
function hasCap(c) {
  const me = state.me;
  return !!me && me.kind === 'user' && (!!me.is_admin || (me.capabilities || []).includes(c));
}

function logout() {
  nextSession();
  const robot = !!state.auth;
  saveAuth(null);
  forgetProjectData();
  state.me = null;
  resetNavigation();
  renderUserbox();
  return endSession(robot);
}
async function endSession(robot) {
  const generation = sessionGeneration;
  if (robot) {
    // Only this tab's robot credentials go; a user session of the browser
    // (cookie) may take over.
    await loadSession();
  } else {
    // End the server-side session and drop the cookie before anything else
    // is loaded, then tell the other tabs.
    await request('POST', '/api/v1/auth/logout').catch(() => null);
    bumpAuthEpoch();
  }
  if (generation !== sessionGeneration) return;
  window.addEventListener('hashchange', route);
  const target = state.me ? '#/' : '#/login';
  if (!state.me) loadNav();
  if (location.hash === target) await route();
  else location.hash = target;
}

// Run an async action with an error toast; returns the result or undefined.
async function attempt(fn, okMsg) {
  try {
    const r = await fn();
    if (okMsg) toast(okMsg);
    return r === undefined ? null : r;
  } catch (e) {
    toast(errText(e), true);
    return undefined;
  }
}

// Form submit with inline feedback: the error is shown next to the button
// (role=alert) instead of a toast, the button says what is happening while
// the request runs, and success is confirmed with a toast.
function formErrorBox() { return h('div', { class: 'inline-error', role: 'alert' }); }
async function submitInline(btn, errBox, fn, okMsg, busyLabel) {
  errBox.textContent = '';
  const label = btn.textContent;
  btn.disabled = true;
  btn.setAttribute('aria-busy', 'true');
  if (busyLabel) btn.textContent = busyLabel;
  try {
    const r = await fn();
    if (okMsg) toast(okMsg);
    return r === undefined ? null : r;
  } catch (e) {
    errBox.textContent = e && e.inlineText ? e.inlineText : errText(e);
    return undefined;
  } finally {
    btn.disabled = false;
    btn.removeAttribute('aria-busy');
    btn.textContent = label;
  }
}

function canCreateProjects() {
  if (!state.me || state.me.kind !== 'user') return false;
  if (state.me.is_admin || hasCap('manage_projects')) return true;
  if (state.me.capabilities && !hasCap('create_projects')) return false; // Viewer, InfoSec
  return !(state.sys && state.sys.project_creation_restriction === 'admin_only');
}
function externalURL() {
  const u = (state.sys && state.sys.external_url) || location.origin;
  return u.replace(/\/+$/, '');
}
function registryHost() {
  try { return new URL(externalURL()).host; } catch (e) { return location.host; }
}

// ---------- data loading ----------

async function preloadNav(hash) {
  const { path } = parseHash(hash);
  if (!gated() && (path === '/packages' || path === '/packages/repos')) return;
  if (!gated() && (path === '/search' || /^\/projects\/[^/]+\/packages$/.test(path) || /^\/packages\/(php|go|python|node|terraform)$/.test(path))) {
    await loadProjectNav(null, true);
    return;
  }
  if (path !== '/' || gated()) await loadNav();
}

async function loadNav() {
  await loadProjectNav();
}

async function loadProjectNav(ctx, deferCounts = false) {
  const generation = sessionGeneration;
  const current = () => generation === sessionGeneration && (!ctx || ctx.alive());
  applyGate();
  if (gated()) {
    state.projects = [];
    state.groups = [];
    state.ecosystems = null;
    renderSidebar();
    return;
  }
  // Signed in after the login window: the full system information.
  if (state.me && state.sys && state.sys.limited) {
    try {
      const sys = await api('GET', '/api/v1/systeminfo');
      if (current()) state.sys = sys;
    } catch (e) { /* keep the limited one */ }
    if (!current()) return;
    renderVersion();
  }
  const [pr, gr, er] = await Promise.allSettled([api('GET', '/api/v1/projects'), api('GET', '/api/v1/groups'), ctx || deferCounts ? null : api('GET', '/api/v1/ecosystems')]);
  if (!current()) return;
  if (!ctx && !deferCounts) state.ecosystems = er.status === 'fulfilled' && Array.isArray(er.value) ? er.value : null;
  if (pr.status === 'fulfilled') {
    state.projects = Array.isArray(pr.value) ? pr.value : [];
    state.navError = null;
  } else {
    state.projects = null;
    state.navError = pr.reason;
  }
  state.groups = gr.status === 'fulfilled' && Array.isArray(gr.value) ? gr.value : [];
  state.groupsError = gr.status === 'fulfilled' ? null : (gr.reason || new Error('groups'));
  renderSidebar();
}

async function loadDocs(force, ctx) {
  if (gated()) return [];
  if (state.docs && !force) return state.docs;
  const generation = sessionGeneration;
  const lang = docsLangQuery();
  const current = () => generation === sessionGeneration && lang === docsLangQuery() && (!ctx || ctx.alive());
  try {
    const list = await api('GET', '/ui/docs' + lang);
    if (!current()) return [];
    state.docs = Array.isArray(list) ? list : [];
    state.docsError = null;
  } catch (e) {
    if (!current()) return [];
    state.docsError = e;
    if (!state.docs) state.docs = null;
  }
  if (ctx) {
    const list = $('sbs-docs');
    if (list && state.docs?.some((d) => d.slug === DOCS_ABOUT) && !list.querySelector('a[href="#/docs/' + DOCS_ABOUT + '"]')) {
      list.append(sbItem('#/docs/' + DOCS_ABOUT, t('О проекте'), false, { icon: iconSvg(BRAND_SMALL, 'ic') }));
    }
  } else renderSidebar();
  return state.docs;
}

async function loadSession() {
  const generation = sessionGeneration;
  const sys = await api('GET', '/api/v1/systeminfo').catch(() => null);
  if (generation !== sessionGeneration) return;
  state.sys = sys;
  renderVersion();
  // The session cookie (or a robot's Basic credentials) is sent
  // automatically; 401 means not signed in.
  if (!state.me) {
    try {
      const me = await api('GET', '/api/v1/me');
      if (generation !== sessionGeneration) return;
      state.me = me;
      state.meUnknown = false;
    } catch (e) {
      if (generation !== sessionGeneration) return;
      // Only drop saved credentials when the server actually rejected them.
      if (e.status === 401) saveAuth(null);
      state.me = null;
      state.meUnknown = e.status !== 401 && e.status !== 403;
    }
  }
  renderUserbox();
}

async function retryAll() {
  const main = $('app');
  clear(main).append(h('p', { class: 'loading' }, t('Подключение к серверу…')));
  const generation = sessionGeneration;
  await loadSession();
  if (generation !== sessionGeneration) return;
  const overview = parseHash().path === '/';
  if (overview) {
    state.docs = null;
    state.docsError = null;
  }
  await Promise.all([preloadNav(location.hash), overview ? null : loadDocs(true)]);
  if (generation === sessionGeneration) await route();
}

function serviceProjects() { return (state.projects || []).filter((p) => kindOf(p) === 'service'); }
function packageRepos() {
  return (state.projects || []).filter((p) => kindOf(p) === 'packages').sort((a, b) => a.name.localeCompare(b.name));
}

// ecosystemList merges the fixed ecosystem list with the server's counts
// (packages / versions / vulnerable are null when unknown). Only ids of the
// fixed list are used, so a server value never becomes a route or a class.
function ecosystemList(server) {
  const byId = new Map((Array.isArray(server) ? server : []).filter((e) => e && typeof e.id === 'string').map((e) => [e.id, e]));
  const num = (v) => (Number.isFinite(Number(v)) && v !== null && v !== '' ? Number(v) : null);
  return ECOSYSTEMS.map((e) => {
    const s = byId.get(e.id) || {};
    return {
      id: e.id, title: e.title, format: e.format,
      packages: num(s.packages), versions: num(s.versions), vulnerable: num(s.vulnerable),
    };
  });
}
function ecosystemById(id) { return ecosystemList(state.ecosystems).find((e) => e.id === id) || null; }
function ecosystemHref(id) { return '#/packages/' + encodeURIComponent(id); }
// pkgPath encodes a package name for a URL path segment by segment: Composer
// ("vendor/pkg") and Go ("example.com/mod/v2") names contain '/'.
function pkgPath(name) { return String(name).split('/').map(encodeURIComponent).join('/'); }
function packageHref(eco, name) { return ecosystemHref(eco) + '/' + pkgPath(name); }

// Package list view: 'list' («Строки») or 'grid' («Плитки»). ?view= in the
// URL wins (shareable links), then the viewer's last choice (localStorage,
// PKG_VIEW_KEY), else the rows. pkgViewParam is what the URL carries: the
// rows stay out of it unless the viewer's own default is the tiles. Pure, so
// the node test can check them.
const PKG_VIEW_KEY = 'anchorage.pkgView';
const PKG_VIEWS = ['list', 'grid'];
function pkgViewFrom(queryView, stored) {
  if (PKG_VIEWS.includes(queryView)) return queryView;
  if (PKG_VIEWS.includes(stored)) return stored;
  return 'list';
}
function pkgViewParam(view, stored) {
  return view === 'grid' || stored === 'grid' ? pkgViewFrom(view, 'list') : '';
}
function pkgView(query) { return pkgViewFrom(query ? query.get('view') : null, lsGet(PKG_VIEW_KEY, '')); }

// setHashParam sets (or with '' drops) one query parameter of the current
// hash route without a navigation.
function setHashParam(key, value) {
  const raw = location.hash || '#/';
  const qi = raw.indexOf('?');
  const qs = new URLSearchParams(qi >= 0 ? raw.slice(qi + 1) : '');
  if (value) qs.set(key, value); else qs.delete(key);
  const s = qs.toString();
  history.replaceState(null, '', (qi >= 0 ? raw.slice(0, qi) : raw) + (s ? '?' + s : ''));
}

// pkgViewToggle: the «Строки» / «Плитки» segmented control (two toggle
// buttons, aria-pressed; ←/→ move between them). The choice is remembered
// for this viewer; onChange(view) redraws the list.
function pkgViewToggle(current, onChange) {
  const opts = [['list', t('Строки'), t('Показать списком')], ['grid', t('Плитки'), t('Показать плитками')]];
  const btns = opts.map(([v, label, title]) => h('button', {
    type: 'button', class: 'vt-opt', 'data-view': v, 'aria-pressed': v === current ? 'true' : 'false', title,
  }, h('span', { class: 'vi vi-' + v, 'aria-hidden': 'true' }, h('i'), h('i'), h('i'), h('i')), h('span', { class: 'vt-l' }, label)));
  for (const b of btns) {
    b.addEventListener('click', () => {
      if (b.getAttribute('aria-pressed') === 'true') return;
      for (const x of btns) x.setAttribute('aria-pressed', x === b ? 'true' : 'false');
      lsSet(PKG_VIEW_KEY, b.dataset.view);
      onChange(b.dataset.view);
    });
    b.addEventListener('keydown', (ev) => {
      if (ev.key !== 'ArrowLeft' && ev.key !== 'ArrowRight') return;
      ev.preventDefault();
      const other = btns[(btns.indexOf(b) + 1) % btns.length];
      other.focus();
      other.click();
    });
  }
  return h('div', { class: 'view-toggle', role: 'group', 'aria-label': t('Вид списка') },
    h('span', { class: 'vt-k', 'aria-hidden': 'true' }, t('Вид')), btns);
}

// Groups the visible projects: [{key, group|null, projects}] sorted by name,
// "Без группы" last.
function groupedProjects(projects) {
  const byId = new Map();
  for (const g of state.groups) byId.set(g.id, { key: 'g' + g.id, group: g, projects: [] });
  const none = { key: 'none', group: null, projects: [] };
  for (const p of projects || []) {
    const gid = p.group_id;
    if (gid !== null && gid !== undefined) {
      if (!byId.has(gid)) byId.set(gid, { key: 'g' + gid, group: { id: gid, name: p.group_name || t('Группа {id}', { id: gid }), description: '' }, projects: [] });
      byId.get(gid).projects.push(p);
    } else {
      none.projects.push(p);
    }
  }
  const out = [...byId.values()].sort((a, b) => a.group.name.localeCompare(b.group.name, 'ru'));
  out.push(none);
  for (const b of out) b.projects.sort((x, y) => x.name.localeCompare(y.name));
  return out;
}

// ---------- shell: sidebar, drawer, user menu ----------

const shell = {
  collapsed: new Set(), // collapsed project groups
  sections: {}, // section key -> true (open) / false (closed), as chosen by the user
  filter: '',
  lastFocus: null,
};
try {
  const arr = JSON.parse(lsGet('anchorage.sidebar.collapsed', '[]'));
  if (Array.isArray(arr)) arr.forEach((k) => shell.collapsed.add(String(k)));
} catch (e) { /* ignore */ }
try {
  const obj = JSON.parse(lsGet('anchorage.sidebar.sections', '{}'));
  if (obj && typeof obj === 'object') {
    for (const [k, v] of Object.entries(obj)) if (typeof v === 'boolean') shell.sections[k] = v;
  }
} catch (e) { /* ignore */ }

function saveCollapsed() { lsSet('anchorage.sidebar.collapsed', JSON.stringify([...shell.collapsed])); }
function saveSections() { lsSet('anchorage.sidebar.sections', JSON.stringify(shell.sections)); }

// The accessible name is set explicitly (it starts with the visible label),
// so assistive tech never sees an unnamed link even if it does not descend
// into the nested spans.
function sbItem(href, label, active, extra) {
  extra = extra || {};
  const hasCount = extra.count !== undefined;
  const aria = [label];
  if (hasCount) aria.push(String(extra.count));
  if (extra.ariaExtra) aria.push(extra.ariaExtra);
  return h('li', {}, h('a', {
    class: 'sb-item' + (extra.nested ? ' nested' : '') + (extra.sub ? ' sub' : '') + (extra.meta ? ' two-line' : '') + (active ? ' active' : ''),
    href, 'aria-current': active ? 'page' : null, title: extra.title,
    'aria-label': aria.join(', '),
  }, extra.icon ? (typeof extra.icon === 'string' ? icon(extra.icon) : extra.icon) : null,
  extra.fmt ? h('span', { class: 'eco-dot fmt-' + extra.fmt, 'aria-hidden': 'true' }) : null,
  h('span', { class: 'label' }, label, extra.meta ? h('span', { class: 'sb-meta', 'aria-hidden': 'true' }, extra.meta) : null),
  hasCount ? h('span', { class: 'count', 'aria-hidden': 'true' }, String(extra.count)) : null));
}

const SB_SECTION_ICONS = { projects: 'projects', packages: 'package' };
function sbSection(title, list, tools, key) {
  return h('div', { class: 'sb-section', 'data-sec': key || null },
    h('div', { class: 'sb-title' }, SB_SECTION_ICONS[key] ? icon(SB_SECTION_ICONS[key]) : null, h('span', {}, title), h('span', { class: 'spacer' }), tools || null),
    list);
}

// Collapsible top-level section (disclosure button). Open state: forced open
// while the current route is inside the section or the filter is active;
// otherwise the user's last choice (localStorage), else the default.
function sbDisclosure(key, title, list, inside, defOpen) {
  const chosen = shell.sections[key];
  const open = inside || (chosen === undefined ? defOpen : chosen);
  const listId = 'sbs-' + key;
  list.id = listId;
  const btn = h('button', {
    type: 'button', class: 'sb-title sb-disclosure', 'aria-expanded': open ? 'true' : 'false', 'aria-controls': listId,
  }, h('span', { class: 'chev', 'aria-hidden': 'true' }, open ? '▾' : '▸'), h('span', {}, title));
  btn.addEventListener('click', () => {
    const now = btn.getAttribute('aria-expanded') !== 'true';
    btn.setAttribute('aria-expanded', now ? 'true' : 'false');
    btn.firstChild.textContent = now ? '▾' : '▸';
    shell.sections[key] = now;
    saveSections();
  });
  return h('div', { class: 'sb-section' }, btn, list);
}

// loginRequired: the server lets only signed-in users into the panel
// (ui.anonymous_browse off — the default; the anonymous systeminfo says
// so). Unknown (server unreachable): not gated, the error page shows.
function loginRequired() {
  return !!state.sys && state.sys.anonymous_browse === false;
}
// gated: nobody is signed in and the panel needs a login — only the login
// window is shown (no sidebar, no panel data is requested).
function gated() { return !state.me && loginRequired(); }
function applyGate() { document.body.classList.toggle('gated', gated()); }

// renderVersion: the server version at the bottom of the sidebar.
function renderVersion() {
  const el = $('sb-version');
  if (!el) return;
  const v = state.sys && typeof state.sys.version === 'string' ? state.sys.version : '';
  el.textContent = v ? 'Anchorage ' + v : '';
  el.title = v ? t('Версия сервера: {v}', { v }) : '';
  el.classList.toggle('hidden', !v);
}

function renderSidebar() {
  const nav = $('sb-nav');
  if (!nav) return;
  const r = state.route;
  const path = r.path;
  const keepScroll = nav.scrollTop;
  clear(nav);

  nav.append(h('div', { class: 'sb-section' }, h('ul', { class: 'sb-list' },
    sbItem('#/', t('Обзор'), path === '/', { icon: 'overview' }),
    sbItem('#/search', t('Поиск артефактов'), path === '/search', { icon: 'search' }))));

  const f = shell.filter.trim().toLowerCase();
  const loadingRow = () => {
    if (state.navError) {
      return h('li', { class: 'sb-empty' }, state.navError.network ? t('Сервер недоступен.') : t('Не удалось загрузить проекты.'), ' ',
        h('button', { type: 'button', class: 'link', onclick: () => retryAll() }, t('Повторить')));
    }
    return h('li', { class: 'sb-empty' }, t('Загрузка…'));
  };

  // Service projects, grouped (two levels: group -> project).
  const projList = h('ul', { class: 'sb-list' });
  if (state.projects === null) {
    projList.append(loadingRow());
  } else {
    const blocks = groupedProjects(serviceProjects());
    const hasGroups = blocks.some((b) => b.group && b.projects.length);
    let shown = 0;
    for (const b of blocks) {
      const groupMatch = f && b.group && b.group.name.toLowerCase().includes(f);
      const items = b.projects.filter((p) => !f || groupMatch || p.name.toLowerCase().includes(f));
      if (!items.length) continue;
      shown += items.length;
      const allRows = items.map((p) => sbItem('#/projects/' + encodeURIComponent(p.name), p.name, r.projectName === p.name,
        { nested: hasGroups, title: p.name + ' (' + t(VISIBILITY[visibilityOf(p)].label) + ')' }));
      const rows = f ? allRows : limitRows('proj:' + b.key, allRows, items.findIndex((p) => p.name === r.projectName));
      if (!hasGroups) { append(projList, rows); continue; }
      const containsCurrent = items.some((p) => p.name === r.projectName);
      const expanded = !!f || containsCurrent || !shell.collapsed.has(b.key);
      const listId = 'sbg-' + b.key;
      const gname = b.group ? b.group.name : t('Без группы');
      const btn = h('button', {
        type: 'button', class: 'sb-group', 'aria-expanded': expanded ? 'true' : 'false', 'aria-controls': listId,
        title: b.group && b.group.description ? b.group.description : null,
        'aria-label': t('Группа {name}, {n} {unit}', { name: gname, n: items.length, unit: plural(items.length, 'проект', 'проекта', 'проектов') }),
      }, h('span', { class: 'chev', 'aria-hidden': 'true' }, expanded ? '▾' : '▸'),
      h('span', { class: 'label' }, gname),
      h('span', { class: 'count', 'aria-hidden': 'true' }, String(items.length)));
      btn.addEventListener('click', () => {
        const open = btn.getAttribute('aria-expanded') === 'true';
        btn.setAttribute('aria-expanded', open ? 'false' : 'true');
        btn.firstChild.textContent = open ? '▸' : '▾';
        if (open) shell.collapsed.add(b.key); else shell.collapsed.delete(b.key);
        saveCollapsed();
      });
      projList.append(h('li', {}, btn, h('ul', { class: 'sb-list', id: listId, 'aria-label': gname }, rows)));
    }
    if (!shown) projList.append(h('li', { class: 'sb-empty' }, f ? t('Ничего не найдено') : t('Проектов пока нет')));
  }
  const createBtn = (kind, label) => (canCreateProjects()
    ? h('a', { class: 'btn sm ghost sb-add', href: '#/new-project' + (kind === 'packages' ? '?kind=packages' : ''), title: label, 'aria-label': label }, '+')
    : null);
  nav.append(sbSection(t('Проекты'), projList, createBtn('service', t('Создать проект сервиса')), 'projects'));

  // Packages: the three ecosystems (canvases) with package counts, then a
  // compact sub-item for the package repositories. While the filter is
  // active, matching package repositories are listed under it.
  const inRepos = path === '/packages/repos' || (r.projectName !== null && packageRepos().some((p) => p.name === r.projectName));
  const pkgList = h('ul', { class: 'sb-list' });
  for (const e of ecosystemList(state.ecosystems)) {
    const href = ecosystemHref(e.id);
    const active = path === '/packages/' + e.id || path.startsWith('/packages/' + e.id + '/');
    pkgList.append(sbItem(href, e.title, active, {
      count: e.packages !== null ? e.packages : undefined, fmt: e.format,
      title: e.packages !== null ? e.title + ': ' + nPackages(e.packages) : e.title,
    }));
  }
  const repoCount = state.projects === null ? undefined : packageRepos().length;
  pkgList.append(sbItem('#/packages/repos', t('Репозитории пакетов'), inRepos, {
    count: repoCount, sub: true, title: t('Репозитории пакетов: где хранятся пакеты и кто может их загружать'),
  }));
  if (f && state.projects !== null) {
    const repos = packageRepos().filter((p) => p.name.toLowerCase().includes(f));
    append(pkgList, limitRows('repos:' + f, repos.map((p) => sbItem('#/projects/' + encodeURIComponent(p.name), p.name, r.projectName === p.name, {
      nested: true, title: p.description || p.name, ariaExtra: t('репозиторий пакетов'),
    })), repos.findIndex((p) => p.name === r.projectName)));
  }
  const pkgTools = [
    h('a', { class: 'sb-link', href: '#/packages', title: t('Все пакеты: экосистемы и репозитории'), 'aria-current': path === '/packages' ? 'page' : null }, t('Все')),
    createBtn('packages', t('Создать репозиторий пакетов')),
  ];
  nav.append(sbSection(t('Пакеты'), pkgList, pkgTools, 'packages'));

  // Documentation — always available, also for anonymous users; collapsed by
  // default outside the docs.
  const inDocs = path === '/docs' || path.startsWith('/docs/');
  const inAbout = path === '/docs/' + DOCS_ABOUT;
  const docList = h('ul', { class: 'sb-list' },
    sbItem('#/docs', t('Инструкции'), inDocs && !inAbout, { icon: 'docs' }),
    (state.docs || []).some((d) => d.slug === DOCS_ABOUT) ? sbItem('#/docs/' + DOCS_ABOUT, t('О проекте'), inAbout, { icon: iconSvg(BRAND_SMALL, 'ic') }) : null);
  nav.append(sbDisclosure('docs', t('Документация'), docList, inDocs, false));

  // Administration: each item needs its capability (system role).
  const hubItem = (key) => {
    const tabs = state.me ? hubTabs(key) : [];
    return tabs.length ? sbItem('#' + tabs[0].path, t(HUBS[key].title), hubOf(path) === key, { icon: key === 'access' ? 'users' : 'settings' }) : null;
  };
  const inHub = (pg) => Object.values(HUBS).some((hb) => hb.tabs.some((tb) => tb.path === '/admin/' + pg.key));
  const adminItems = [
    hasCap('gc') ? sbItem('#/admin/system', t('Обзор системы'), path === '/admin/system', { icon: 'scan' }) : null,
    hubItem('access'),
    hubItem('settings'),
    hasCap('audit') ? sbItem('#/admin/audit', t('Аудит'), path === '/admin/audit', { icon: 'audit' }) : null,
    ADMIN_PAGES.filter((pg) => !inHub(pg) && (pg.cap ? hasCap(pg.cap) : !!(state.me && state.me.is_admin)))
      .map((pg) => sbItem('#/admin/' + pg.key, t(pg.title), path === '/admin/' + pg.key, { icon: pg.key === 'storage' ? 'storage' : 'settings' })),
  ].flat().filter(Boolean);
  if (adminItems.length) {
    nav.append(sbDisclosure('admin', t('Администрирование'), h('ul', { class: 'sb-list' }, adminItems), path.startsWith('/admin/'), true));
  }
  nav.scrollTop = keepScroll;
}

function closeUserMenu() {
  const m = $('user-menu');
  if (m) {
    m.classList.add('hidden');
    const b = $('user-menu-btn');
    if (b) b.setAttribute('aria-expanded', 'false');
  }
}

// langSelect: the language switch for visitors without a user menu.
function langSelect() {
  const sel = h('select', { class: 'lang-select', 'aria-label': t('Язык интерфейса') },
    LANG_CHOICES.map(([k]) => h('option', { value: k, selected: k === langPref() }, langLabel(k))));
  sel.addEventListener('change', () => chooseLang(sel.value));
  return sel;
}
// langMenuItems: «Язык: Системный / Русский / English» in the user menu.
function langMenuItems() {
  const cur = langPref();
  return [h('div', { class: 'menu-label', role: 'presentation' }, t('Язык')),
    LANG_CHOICES.map(([k]) => h('button', {
      type: 'button', class: 'menu-item', role: 'menuitemradio', 'aria-checked': k === cur ? 'true' : 'false',
      lang: k || null, onclick: () => { closeUserMenu(); chooseLang(k); },
    }, h('span', { class: 'mark', 'aria-hidden': 'true' }, k === cur ? '✓' : ''), langLabel(k)))];
}

function renderUserbox() {
  syncLang();
  applyGate();
  const ub = clear($('userbox'));
  if (!state.me) {
    ub.append(langSelect(), h('a', { class: 'btn sm', href: '#/login' }, t('Войти')));
    return;
  }
  const me = state.me;
  const kind = me.kind === 'robot' ? t('Робот') : me.is_admin ? t('Системный администратор') : (t(SYSTEM_ROLE_TITLES[me.system_role]) || t('Пользователь'));
  const menu = h('div', { class: 'menu hidden', id: 'user-menu', role: 'menu' },
    h('div', { class: 'who' }, h('b', {}, me.name), kind),
    h('a', { class: 'menu-item', role: 'menuitem', href: '#/account' }, t('Мой профиль')),
    h('a', { class: 'menu-item', role: 'menuitem', href: '#/docs' }, t('Документация')),
    h('button', { type: 'button', class: 'menu-item', role: 'menuitem', onclick: () => { closeUserMenu(); showShortcuts(); } }, t('Горячие клавиши')),
    me.kind === 'user' && typeof openCliSecret === 'function'
      ? h('button', { type: 'button', class: 'menu-item', role: 'menuitem', onclick: () => { closeUserMenu(); openCliSecret(); } }, t('CLI-секрет')) : null,
    langMenuItems(),
    h('div', { class: 'menu-sep', role: 'separator' }),
    h('button', { type: 'button', class: 'menu-item', role: 'menuitem', onclick: () => { closeUserMenu(); logout(); } }, t('Выйти')));
  const btn = h('button', {
    type: 'button', class: 'ghost', id: 'user-menu-btn', 'aria-haspopup': 'menu', 'aria-expanded': 'false', 'aria-controls': 'user-menu',
  }, h('span', {}, me.name), h('span', { 'aria-hidden': 'true' }, '▾'));
  btn.addEventListener('click', (ev) => {
    ev.stopPropagation();
    const open = menu.classList.contains('hidden');
    menu.classList.toggle('hidden', !open);
    btn.setAttribute('aria-expanded', open ? 'true' : 'false');
    if (open) { const first = menu.querySelector('.menu-item'); if (first) first.focus(); }
  });
  menu.addEventListener('keydown', (ev) => {
    if (ev.key === 'Escape') { closeUserMenu(); btn.focus(); }
  });
  ub.append(h('div', { class: 'menu-wrap' }, btn, menu));
}

// Sidebar visibility: on desktop the toggle hides/shows the docked sidebar
// (remembered); below 900px it opens an overlay drawer.
function syncToggle() {
  const tg = $('sb-toggle');
  const sh = $('shell');
  if (isMobile()) {
    const open = sh.classList.contains('sb-open');
    tg.setAttribute('aria-expanded', open ? 'true' : 'false');
    tg.setAttribute('aria-label', open ? t('Закрыть меню') : t('Открыть меню'));
  } else {
    const hidden = sh.classList.contains('sb-hidden');
    tg.setAttribute('aria-expanded', hidden ? 'false' : 'true');
    tg.setAttribute('aria-label', hidden ? t('Показать боковую панель') : t('Скрыть боковую панель'));
  }
}
function openDrawer() {
  shell.lastFocus = document.activeElement;
  $('shell').classList.add('sb-open');
  $('backdrop').classList.remove('hidden');
  syncToggle();
  setTimeout(() => $('sb-filter').focus(), 0);
}
function closeDrawer(restoreFocus) {
  const sh = $('shell');
  if (!sh.classList.contains('sb-open')) return;
  sh.classList.remove('sb-open');
  $('backdrop').classList.add('hidden');
  syncToggle();
  if (restoreFocus) $('sb-toggle').focus();
}
function toggleSidebar() {
  const sh = $('shell');
  if (isMobile()) {
    if (sh.classList.contains('sb-open')) closeDrawer(true); else openDrawer();
  } else {
    sh.classList.toggle('sb-hidden');
    lsSet('anchorage.sidebar.hidden', sh.classList.contains('sb-hidden') ? '1' : '0');
    syncToggle();
  }
}

function focusables(root) {
  return [...root.querySelectorAll('a[href], button:not([disabled]), input:not([disabled]), select, textarea, [tabindex]:not([tabindex="-1"])')]
    .filter((el) => el.offsetParent !== null);
}

function setupShell() {
  const sh = $('shell');
  if (lsGet('anchorage.sidebar.hidden', '0') === '1') sh.classList.add('sb-hidden');
  syncToggle();
  $('sb-toggle').addEventListener('click', toggleSidebar);
  $('sb-close').addEventListener('click', () => closeDrawer(true));
  $('backdrop').addEventListener('click', () => closeDrawer(true));
  window.matchMedia(MOBILE_MQ).addEventListener('change', () => { closeDrawer(false); syncToggle(); });

  $('brand').addEventListener('click', (ev) => {
    ev.preventDefault();
    closeDrawer(false);
    if (location.hash === '#/' || location.hash === '') retryAll(); else location.hash = '#/';
  });
  $('skip').addEventListener('click', (ev) => { ev.preventDefault(); $('app').focus(); });

  const filter = $('sb-filter');
  filter.addEventListener('input', () => { shell.filter = filter.value; renderSidebar(); });
  filter.addEventListener('keydown', (ev) => {
    if (ev.key === 'Enter') {
      // First project or package repository that matches the filter.
      const first = $('sb-nav').querySelector('.sb-section[data-sec="projects"] .sb-item, .sb-section[data-sec="packages"] .sb-item.nested');
      if (first && shell.filter.trim()) { ev.preventDefault(); location.hash = first.getAttribute('href'); filter.blur(); }
    } else if (ev.key === 'Escape') {
      if (filter.value) { filter.value = ''; shell.filter = ''; renderSidebar(); } else filter.blur();
      ev.stopPropagation();
    }
  });

  // Two-key shortcuts: "g p" overview (projects), "g d" docs, "g s" search.
  let gPending = 0;
  const GO = { p: '#/', d: '#/docs', s: '#/search' };
  document.addEventListener('keydown', (ev) => {
    const tgt = ev.target;
    const typing = tgt && (tgt.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(tgt.tagName));
    const plain = !typing && !ev.ctrlKey && !ev.metaKey && !ev.altKey && !document.querySelector('dialog[open]');
    if (plain && gPending && Date.now() - gPending < 1200 && GO[ev.key]) {
      ev.preventDefault();
      gPending = 0;
      closeDrawer(false);
      location.hash = GO[ev.key];
      return;
    }
    gPending = plain && ev.key === 'g' ? Date.now() : 0;
    if (ev.key === '?' && plain) { ev.preventDefault(); showShortcuts(); return; }
    if (ev.key === '/' && plain) {
      ev.preventDefault();
      if (isMobile()) openDrawer();
      else if (sh.classList.contains('sb-hidden')) toggleSidebar();
      filter.focus();
      filter.select();
      return;
    }
    if (ev.key === 'Escape') {
      closeUserMenu();
      if (sh.classList.contains('sb-open')) closeDrawer(true);
    }
    // Keep keyboard focus inside the open drawer.
    if (ev.key === 'Tab' && sh.classList.contains('sb-open') && isMobile()) {
      const items = focusables($('sidebar'));
      if (!items.length) return;
      const first = items[0];
      const last = items[items.length - 1];
      if (!$('sidebar').contains(document.activeElement)) { ev.preventDefault(); first.focus(); } else if (ev.shiftKey && document.activeElement === first) { ev.preventDefault(); last.focus(); } else if (!ev.shiftKey && document.activeElement === last) { ev.preventDefault(); first.focus(); }
    }
  });
  document.addEventListener('click', (ev) => {
    const wrap = document.querySelector('.menu-wrap');
    if (wrap && !wrap.contains(ev.target)) closeUserMenu();
  });
}

// ---------- dialogs (replace window.confirm / prompt) ----------

// openDialog renders a modal <dialog>. fields: [{key,label,type,value,required,placeholder,hint,maxlength,pattern}].
// onSubmit(values) may throw / return false to keep the dialog open.
function openDialog(opts) {
  return new Promise((resolve) => {
    const dlg = h('dialog', { 'aria-labelledby': 'dlg-title' });
    const err = h('div', { class: 'inline-error', role: 'alert' });
    const inputs = {};
    const fieldEls = (opts.fields || []).map((f) => {
      const id = uid('dlg');
      const input = f.type === 'textarea'
        ? h('textarea', { id, maxlength: f.maxlength, placeholder: f.placeholder })
        : h('input', {
          id, type: f.type || 'text', required: f.required, placeholder: f.placeholder, maxlength: f.maxlength,
          pattern: f.pattern, autocomplete: f.autocomplete || 'off', spellcheck: 'false',
        });
      input.value = f.value || '';
      inputs[f.key] = input;
      return h('div', {}, h('label', { for: id }, f.label), input, f.hint ? h('p', { class: 'hint' }, f.hint) : null);
    });
    const ok = h('button', { type: 'submit', class: opts.danger ? 'danger solid' : 'primary' }, opts.okLabel || 'OK');
    const cancel = h('button', { type: 'button' }, opts.cancelLabel || t('Отмена'));
    let result;
    const form = h('form', { method: 'dialog' },
      h('h2', { id: 'dlg-title' }, opts.title),
      opts.text ? (Array.isArray(opts.text) ? opts.text.map((x) => h('p', {}, x)) : h('p', {}, opts.text)) : null,
      fieldEls, err,
      h('div', { class: 'form-actions' }, opts.noCancel ? null : cancel, ok));
    form.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      err.textContent = '';
      const values = {};
      for (const [k, el] of Object.entries(inputs)) values[k] = el.value;
      if (opts.onSubmit) {
        ok.disabled = true;
        try {
          const r = await opts.onSubmit(values);
          if (r === false) { ok.disabled = false; return; }
          result = r === undefined ? values : r;
        } catch (e) {
          err.textContent = errText(e);
          ok.disabled = false;
          return;
        }
      } else {
        result = Object.keys(inputs).length ? values : true;
      }
      dlg.close('ok');
    });
    cancel.addEventListener('click', () => dlg.close('cancel'));
    dlg.addEventListener('close', () => {
      dlg.remove();
      resolve(dlg.returnValue === 'ok' ? result : null);
    });
    dlg.append(form);
    document.body.append(dlg);
    if (typeof dlg.showModal === 'function') dlg.showModal(); else dlg.setAttribute('open', '');
    const firstInput = fieldEls.length ? Object.values(inputs)[0] : (opts.danger ? cancel : ok);
    firstInput.focus();
  });
}
function showShortcuts() {
  return openDialog({
    title: t('Горячие клавиши'),
    text: [
      t('/ — перейти к поиску проекта в боковом меню'),
      t('g, затем p — открыть «Обзор»'),
      t('g, затем d — открыть документацию'),
      t('g, затем s — открыть поиск артефактов'),
      t('? — показать этот список'),
      t('Esc — закрыть диалог или меню'),
    ],
    okLabel: t('Понятно'),
    noCancel: true,
  });
}
function confirmDialog(title, text, okLabel, danger) {
  return openDialog({ title, text, okLabel: okLabel || t('Подтвердить'), danger }).then((r) => !!r);
}

// ---------- page scaffolding & states ----------

let renderSeq = 0;
function makeCtx() {
  const seq = ++renderSeq;
  return {
    alive: () => seq === renderSeq,
    render: (...children) => {
      if (seq !== renderSeq) return null;
      const app = clear($('app'));
      append(app, children);
      return app;
    },
  };
}

function setTitle(s) { document.title = (s ? s + ' — ' : '') + 'Anchorage'; }

// pageHead({crumbs:[[label, href?]], title, badges, sub, actions})
function pageHead(o) {
  setTitle(o.docTitle || (typeof o.title === 'string' ? o.title : ''));
  const crumbs = (o.crumbs || []).length
    ? h('nav', { 'aria-label': t('Навигационная цепочка') }, h('ol', { class: 'crumbs' }, o.crumbs.map(([label, href]) =>
      h('li', {}, href ? h('a', { href }, label) : h('span', { 'aria-current': 'page' }, label)))))
    : null;
  return h('div', { class: 'page-head' },
    h('div', { class: 'titles' }, crumbs, h('h1', {}, o.title, o.badges || null), o.sub ? h('p', { class: 'sub' }, o.sub) : null),
    o.actions && o.actions.length ? h('div', { class: 'actions' }, o.actions) : null);
}

function stateBox(o) {
  return h('div', { class: 'state' + (o.kind ? ' ' + o.kind : ''), role: o.kind === 'error' ? 'alert' : null },
    o.icon ? h('div', { class: 'icon', 'aria-hidden': 'true' }, o.icon) : null,
    h('h2', {}, o.title),
    o.text ? (Array.isArray(o.text) ? o.text.map((x) => h('p', {}, x)) : h('p', {}, o.text)) : null,
    o.detail ? h('p', { class: 'detail' }, o.detail) : null,
    o.actions && o.actions.length ? h('div', { class: 'row' }, o.actions) : null);
}

function loginLink() {
  const next = location.hash && location.hash !== '#/login' ? '?next=' + encodeURIComponent(location.hash) : '';
  return '#/login' + next;
}

// errorState maps an error to a clear, non-technical message with a way out.
function errorState(e, retry) {
  const retryBtn = h('button', { type: 'button', class: 'primary', onclick: () => (retry ? retry() : retryAll()) }, t('Повторить'));
  const home = h('a', { class: 'btn', href: '#/' }, t('На главную'));
  if (!(e instanceof ApiError)) {
    return stateBox({ kind: 'error', icon: '⚠', title: t('Что-то пошло не так'), text: t('Не удалось показать страницу.'), detail: String((e && e.message) || e), actions: [retryBtn, home] });
  }
  if (e.network) {
    return stateBox({
      kind: 'error', icon: '⚠', title: t(NET_TITLE),
      text: [t('Не удалось связаться с Anchorage. Проверьте, что сервер запущен и доступен по сети.'), t('Когда сервер снова заработает, нажмите «Повторить» — страница загрузится без перезагрузки браузера.')],
      actions: [retryBtn, h('a', { class: 'btn', href: '#/docs' }, t('Документация'))],
    });
  }
  switch (e.status) {
    case 401:
      return stateBox({ icon: '🔒', title: t('Требуется вход'), text: t('Войдите, чтобы открыть эту страницу.'), actions: [h('a', { class: 'btn primary', href: loginLink() }, t('Войти')), home] });
    case 403:
      return stateBox({ icon: '🔒', title: t('Недостаточно прав'), text: t('У вашей учётной записи нет доступа к этому разделу. Обратитесь к администратору проекта или системы.'), actions: [home] });
    case 404:
      return stateBox({ icon: '?', title: t('Не найдено'), text: t('Такой страницы или объекта нет, либо у вас нет к нему доступа.'), actions: [home] });
    case 429:
      return stateBox({ kind: 'error', icon: '⏱', title: t('Слишком много попыток'), text: e.message, actions: [retryBtn] });
    default:
      return stateBox({ kind: 'error', icon: '⚠', title: t('Не удалось загрузить данные'), text: e.message, detail: e.detail, actions: [retryBtn, home] });
  }
}

// Loading placeholder: rendered synchronously (so it appears well within
// 150 ms), static — no animation — and announced once to screen readers.
function loading(text, lines) {
  const n = lines || 4;
  const bars = [];
  for (let i = 0; i < n; i++) bars.push(h('span', { class: 'sk-bar', style: 'width:' + (92 - (i % 3) * 18) + '%' }));
  return h('div', { class: 'skeleton', role: 'status', 'aria-live': 'polite' },
    h('span', { class: 'sr-only' }, text || t('Загрузка…')), h('div', { 'aria-hidden': 'true' }, bars));
}

// ---------- router ----------

// Extra admin pages live in their own files (admin-*.js, loaded after this
// one) and plug in here: registerAdminPage({key, title, fn}) adds the route
// #/admin/<key> and a sidebar item under «Администрирование».
// One-line descriptions for the documentation cards (file names are not shown).
const DOC_HINTS = {
  guide: N_('Понятия, роли, быстрый старт'),
  clients: N_('docker, pip, composer, go и CI'),
  api: N_('Эндпоинты и примеры запросов'),
  scanning: N_('Сканеры, баллы, блокировка'),
  storage: N_('S3, SMB, NFS и миграция'),
  about: N_('Что сделано и что планируется'),
};

// Hubs: one sidebar item that opens a page with tabs. Each tab is an existing
// route; the tab bar is injected under the page head (see route()).
const HUBS = {
  access: {
    title: N_('Доступ'), aria: N_('Разделы доступа'),
    tabs: [
      { path: '/admin/users', title: N_('Пользователи'), cap: 'users' },
      { path: '/admin/user-groups', title: N_('Группы пользователей'), cap: 'users' },
      { path: '/admin/robots', title: N_('Системные роботы'), cap: 'system_robots' },
      { path: '/admin/groups', title: N_('Группы проектов'), cap: 'groups' },
      { path: '/admin/roles', title: N_('Роли'), cap: 'users' },
      { path: '/admin/auth', title: N_('Аутентификация'), cap: 'auth_providers' },
    ],
  },
  settings: {
    title: N_('Настройки'), aria: N_('Разделы настроек'),
    tabs: [
      { path: '/admin/settings', title: N_('Текущие значения'), admin: true },
      { path: '/admin/storage', title: N_('Хранилище'), admin: true },
      { path: '/admin/limits', title: N_('Лимиты и квоты'), admin: true },
      { path: '/admin/notifications', title: N_('Уведомления'), admin: true },
    ],
  },
};
function hubTabAllowed(tb) {
  if (!state.me) return false;
  if (tb.path.startsWith('/admin/') && tb.path !== '/admin/users' && tb.path !== '/admin/robots' && tb.path !== '/admin/groups'
    && !routes.some((r) => r.re.test(tb.path))) return false; // page not registered (script missing)
  return tb.cap ? hasCap(tb.cap) : !!state.me.is_admin;
}
function hubTabs(key) { return HUBS[key].tabs.filter(hubTabAllowed); }
function hubOf(path) {
  for (const [key, hub] of Object.entries(HUBS)) {
    if (hub.tabs.some((tb) => tb.path === path || hubDetailOf(path) === tb.path)) return key;
  }
  return null;
}
// hubDetailOf: the list page of a detail page (#/admin/users/7 → /admin/users).
function hubDetailOf(path) {
  const m = /^(\/admin\/(?:users|user-groups))\/\d+$/.exec(path);
  return m ? m[1] : null;
}
function hubTabBar(key, path) {
  const tabs = hubTabs(key);
  if (tabs.length < 2) return null;
  const cur = hubDetailOf(path) || path;
  return h('nav', { class: 'tabs hub-tabs', 'aria-label': t(HUBS[key].aria) }, tabs.map((tb) => h('a', {
    href: '#' + tb.path, class: tb.path === cur ? 'active' : '', 'aria-current': tb.path === cur ? 'page' : null,
  }, t(tb.title))));
}
// Documentation: «Инструкции» = every page except «О проекте», shown as tabs.
const DOCS_ABOUT = 'about';
function docsTabBar(path) {
  const docs = (state.docs || []).filter((d) => d.slug !== DOCS_ABOUT);
  if (!docs.length) return null;
  return h('nav', { class: 'tabs hub-tabs', 'aria-label': t('Инструкции') },
    docs.map((d) => {
      const href = '/docs/' + d.slug;
      return h('a', { href: '#' + href, class: path === href ? 'active' : '', 'aria-current': path === href ? 'page' : null }, d.title);
    }));
}

// Long sidebar lists show at most SB_LIMIT rows; the rest behind «Ещё N».
const SB_LIMIT = 5;
const sbExpanded = new Set();
function limitRows(key, rows, activeIndex) {
  if (rows.length <= SB_LIMIT || sbExpanded.has(key)) return rows;
  const shown = rows.slice(0, SB_LIMIT);
  // Keep the current item visible even when it is past the limit.
  if (activeIndex >= SB_LIMIT) shown.push(rows[activeIndex]);
  const rest = rows.length - shown.length;
  const more = h('li', {}, h('button', {
    type: 'button', class: 'sb-more', 'aria-label': t('Показать ещё {n}', { n: rest }),
    onclick: () => { sbExpanded.add(key); renderSidebar(); },
  }, t('Ещё {n}', { n: rest }) + ' ▾'));
  return [...shown, more];
}

const ADMIN_PAGES = [];
// registerProjectSettingsSection({key, render(project, kind) → Element|null|Promise})
// adds a panel to a project's «Настройки» tab, above the danger zone.
const PROJECT_SETTINGS_SECTIONS = [];
function registerProjectSettingsSection(sec) {
  if (sec && typeof sec.render === 'function') PROJECT_SETTINGS_SECTIONS.push(sec);
}
function registerAdminPage(page) {
  if (!page || !/^[a-z0-9-]+$/.test(page.key) || typeof page.fn !== 'function') return;
  ADMIN_PAGES.push(page);
  routes.push({ re: new RegExp('^/admin/' + page.key + '$'), fn: page.fn, admin: true, cap: page.cap });
}

const routes = [
  { re: /^\/$/, fn: viewOverview, pub: true },
  { re: /^\/login$/, fn: viewLogin, pub: true, open: true },
  { re: /^\/sso$/, fn: viewSso, pub: true, open: true },
  { re: /^\/projects$/, fn: () => { location.replace('#/'); }, pub: true },
  { re: /^\/new-project$/, fn: viewNewProject },
  { re: /^\/projects\/([^/]+)(?:\/(\w+))?$/, fn: viewProject, pub: true },
  { re: /^\/projects\/([^/]+)\/images\/(.+)$/, fn: viewImageRepo, pub: true },
  { re: /^\/search$/, fn: viewSearch, pub: true },
  { re: /^\/packages$/, fn: viewPackagesHub, pub: true },
  { re: /^\/packages\/repos$/, fn: viewPackageRepos, pub: true },
  { re: /^\/packages\/([a-z]+)$/, fn: viewEcosystem, pub: true },
  { re: /^\/packages\/([a-z]+)\/(.+)$/, fn: viewPackage, pub: true },
  { re: /^\/docs$/, fn: viewDocsIndex, pub: true },
  { re: /^\/docs\/([^/]+)$/, fn: viewDoc, pub: true },
  { re: /^\/account$/, fn: viewAccount },
  { re: /^\/admin\/system$/, fn: viewSystem, admin: true, cap: 'gc' },
  { re: /^\/admin\/users$/, fn: viewUsers, admin: true, cap: 'users' },
  { re: /^\/admin\/groups$/, fn: viewGroups, admin: true, cap: 'groups' },
  { re: /^\/admin\/robots$/, fn: viewSystemRobots, admin: true, cap: 'system_robots' },
  { re: /^\/admin\/audit$/, fn: viewAudit, admin: true, cap: 'audit' },
];

function parseHash(hash = location.hash) {
  let raw = (hash || '#/').slice(1);
  let anchor = '';
  const ai = raw.indexOf('#');
  if (ai >= 0) { anchor = raw.slice(ai + 1); raw = raw.slice(0, ai); }
  const qi = raw.indexOf('?');
  const path = (qi >= 0 ? raw.slice(0, qi) : raw) || '/';
  const query = new URLSearchParams(qi >= 0 ? raw.slice(qi + 1) : '');
  return { path, query, anchor };
}

let lastPath = null;
async function route() {
  closeUserMenu();
  closeDrawer(false);
  const { path, query, anchor } = parseHash();
  const pm = path.match(/^\/projects\/([^/]+)/);
  let projectName = null;
  if (pm) { try { projectName = decodeURIComponent(pm[1]); } catch (e) { projectName = pm[1]; } }
  state.route = { path, query, anchor, projectName };
  renderSidebar();
  if (path !== lastPath && !anchor) window.scrollTo(0, 0);
  // A modal dialog belongs to the page that opened it: Back / a link inside
  // it must not leave it floating over the next page.
  if (path !== lastPath) document.querySelectorAll('dialog[open]').forEach((d) => d.close());
  lastPath = path;

  const ctx = makeCtx();
  // Hub pages (Доступ, Настройки, Инструкции): the tab bar goes right under
  // the page head of whatever the tab's own view renders.
  const hubKey = hubOf(path);
  const isDocTab = (path === '/docs' || path.startsWith('/docs/')) && path !== '/docs/' + DOCS_ABOUT;
  if (hubKey || isDocTab) {
    const plain = ctx.render;
    ctx.render = (first, ...rest) => plain(first, hubKey ? hubTabBar(hubKey, path) : docsTabBar(path), ...rest);
  }
  const r = routes.find((x) => x.re.test(path));
  if (!r) { location.replace('#/'); return; }
  if (!state.me && (!r.pub || (loginRequired() && !r.open))) {
    if (state.meUnknown) {
      // The session could not be verified (server unreachable).
      ctx.render(pageHead({ title: 'Anchorage' }), errorState(new ApiError(0, t(NET_TEXT))));
      return;
    }
    location.replace(loginLink());
    return;
  }
  if (r.admin && !(r.cap ? hasCap(r.cap) : state.me.is_admin)) {
    ctx.render(pageHead({ title: t('Администрирование') }), errorState(new ApiError(403, humanStatus(403))));
    return;
  }
  if ((pm || path === '/search') && state.ecosystems === null && inflightGets.has('/api/v1/ecosystems')) refreshEcosystems(ctx);
  if (path !== '/' && !path.startsWith('/docs') && !state.docs && !state.docsError) loadDocs(false, ctx);
  const params = path.match(r.re).slice(1).map((x) => {
    if (x === undefined) return undefined;
    try { return decodeURIComponent(x); } catch (e) { return x; }
  });
  try {
    await r.fn(ctx, ...params);
    if (ctx.alive() && (path === '/search' || pm) && state.ecosystems === null && !inflightGets.has('/api/v1/ecosystems')) refreshEcosystems(ctx);
  } catch (e) {
    ctx.render(errorState(e));
  }
}

// ---------- login / account ----------

function viewLogin(ctx) {
  const next = state.route.query.get('next');
  const safeNext = next && /^#\/[^#\s\\]*$/.test(next) && !next.startsWith('#/login') ? next : '#/';
  const uId = uid('login');
  const pId = uid('login');
  const user = h('input', { id: uId, type: 'text', autocomplete: 'username', required: true, autocapitalize: 'off', spellcheck: 'false' });
  const pass = h('input', { id: pId, type: 'password', autocomplete: 'current-password', required: true });
  const err = h('div', { class: 'inline-error', role: 'alert' });
  const submit = h('button', { class: 'primary', type: 'submit' }, t('Войти'));
  const form = h('form', {
    class: 'panel login',
    onsubmit: async (ev) => {
      ev.preventDefault();
      err.textContent = '';
      submit.disabled = true;
      const generation = nextSession();
      const prev = state.auth;
      const name = user.value.trim();
      // Robot accounts keep HTTP Basic in this tab (no server-side session).
      const robotLogin = () => { state.auth = 'Basic ' + encodeCreds(name, pass.value); };
      try {
        if (inRobotNamespace(name, robotTemplate())) {
          robotLogin();
        } else {
          // The answer sets the HttpOnly session cookie; its token field
          // (for API clients) is not used.
          state.auth = null;
          try {
            await api('POST', '/api/v1/auth/login', { username: name, password: pass.value });
          } catch (e) {
            // 400: a robot (e.g. named with an earlier name template).
            if (generation !== sessionGeneration || e.status !== 400) throw e;
            robotLogin();
          }
        }
        if (generation !== sessionGeneration) return;
        const me = await api('GET', '/api/v1/me');
        if (generation !== sessionGeneration) return;
        state.me = me;
        state.meUnknown = false;
        saveAuth(state.auth);
        if (!state.auth) bumpAuthEpoch();
        resetNavigation();
        renderUserbox();
        await preloadNav(safeNext);
        if (generation === sessionGeneration) location.hash = safeNext;
      } catch (e) {
        if (generation !== sessionGeneration) return;
        nextSession();
        state.auth = prev;
        err.textContent = e.status === 401 ? t('Неверное имя пользователя или пароль') : errText(e);
      } finally {
        submit.disabled = false;
      }
    },
  },
  h('h1', { style: 'margin-bottom:4px' }, t('Авторизация')),
  h('p', { class: 'muted', style: 'margin:0 0 8px' }, t('Пользователь или robot-аккаунт.')),
  h('label', { for: uId }, t('Имя пользователя или робота')), user,
  h('label', { for: pId }, t('Пароль или секрет')), pass,
  err,
  h('div', { class: 'form-actions' }, submit, loginRequired() ? null : [h('span', { class: 'spacer' }), h('a', { class: 'btn', href: '#/' }, t('Публичные проекты'))]));
  // "Войти через Keycloak / GitLab" buttons (admin-auth.js).
  const ssoBox = h('div', { class: 'sso-box' });
  if (typeof renderSsoButtons === 'function') renderSsoButtons(ssoBox, safeNext, state.route.query.get('sso_error'));
  form.append(ssoBox);
  setTitle(t('Вход'));
  // The logo above the login window (the sidebar brand is hidden while
  // signed out with a login required).
  const logo = h('div', { class: 'login-logo', 'aria-hidden': 'true' },
    brandMark(true), h('span', { class: 'brand-name' }, 'Anchorage'));
  ctx.render(h('div', { class: 'login-wrap' }, logo, form));
  user.focus();
}

// #/sso?code=…&next=…: the OIDC callback hands over a one-time code (60 s,
// single use) in the URL fragment; it is removed from the address bar and
// history at once and redeemed with POST /api/v1/auth/sso/exchange. That
// request carries the HttpOnly binding cookie (anchorage_sso) of the browser
// that started the sign-in, so a crafted #/sso link cannot log someone into
// another account (login CSRF).
async function viewSso(ctx) {
  const code = state.route.query.get('code') || '';
  const next = state.route.query.get('next');
  const safeNext = next && /^#\/[^#\s\\]*$/.test(next) && !next.startsWith('#/login') && !next.startsWith('#/sso') ? next : '#/';
  history.replaceState(null, '', '#/sso');
  if (!/^[A-Za-z0-9_-]{40,100}$/.test(code)) { location.replace('#/login?sso_error=state'); return; }
  ctx.render(pageHead({ title: t('Вход') }), loading(t('Вход…')));
  // The answer sets the HttpOnly session cookie (its token field is for API
  // clients and is not used here).
  const generation = nextSession();
  let ok = false;
  try {
    const resp = await fetch('/api/v1/auth/sso/exchange', {
      method: 'POST', credentials: 'same-origin', cache: 'no-store',
      headers: { 'X-Requested-With': 'XMLHttpRequest', Accept: 'application/json', 'Content-Type': 'application/json' },
      body: JSON.stringify({ code }),
    });
    ok = resp.ok;
  } catch (e) { ok = false; }
  if (generation !== sessionGeneration) return;
  if (!ok) { location.replace('#/login?sso_error=state'); return; }
  saveAuth(null); // a robot signed in in this tab gives way to the user
  try {
    const me = await api('GET', '/api/v1/me');
    if (generation !== sessionGeneration) return;
    state.me = me;
    state.meUnknown = false;
    bumpAuthEpoch();
    resetNavigation();
    renderUserbox();
    await preloadNav(safeNext);
    if (generation === sessionGeneration) location.replace(safeNext);
  } catch (e) {
    ctx.render(pageHead({ title: t('Вход') }), errorState(e));
  }
}

function viewAccount(ctx) {
  const me = state.me;
  const projects = me.projects || [];
  const out = [pageHead({ title: t('Мой профиль'), sub: me.kind === 'robot' ? t('Robot-аккаунт') : me.is_admin ? t('Системный администратор') : t('Пользователь') })];
  out.push(h('div', { class: 'panel' },
    h('dl', { class: 'kv' },
      h('dt', {}, t('Учётная запись')), h('dd', {}, h('b', {}, me.name)),
      me.system_role ? [h('dt', {}, t('Системная роль')), h('dd', {}, t(SYSTEM_ROLE_TITLES[me.system_role]) || me.system_role)] : null,
      me.user && me.user.email ? [h('dt', {}, 'E-mail'), h('dd', {}, me.user.email)] : null),
    h('h2', {}, t('Мои проекты')),
    projects.length === 0 ? h('p', { class: 'muted' }, t('Нет членства в проектах.'))
      : h('ul', {}, projects.map((p) => h('li', {}, h('a', { href: '#/projects/' + encodeURIComponent(p.project) }, p.project),
        ' — ', t(ROLE_LABELS[p.role]) || p.role)))));
  // SSO / LDAP users have no local password.
  if (me.kind === 'user' && (!me.user || !me.user.source || me.user.source === 'local')) {
    const ids = [uid('pw'), uid('pw'), uid('pw')];
    const oldp = h('input', { id: ids[0], type: 'password', autocomplete: 'current-password', required: true });
    const newp = h('input', { id: ids[1], type: 'password', autocomplete: 'new-password', required: true, minlength: 8 });
    const newp2 = h('input', { id: ids[2], type: 'password', autocomplete: 'new-password', required: true, minlength: 8 });
    const pwErr = formErrorBox();
    out.push(h('form', {
      class: 'panel narrow',
      onsubmit: async (ev) => {
        ev.preventDefault();
        const btn = ev.currentTarget.querySelector('button[type=submit]');
        if (newp.value !== newp2.value) { pwErr.textContent = t('Новые пароли не совпадают'); newp2.focus(); return; }
        const ok = await submitInline(btn, pwErr, () => api('POST', '/api/v1/me/password', { old_password: oldp.value, new_password: newp.value }), t('Пароль изменён'), t('Сохранение…'));
        if (ok !== undefined) {
          oldp.value = newp.value = newp2.value = '';
        }
      },
    }, h('h2', {}, t('Смена пароля')),
    h('p', { class: 'hint' }, t('Не менее 8 символов, минимум одна буква и одна цифра.')),
    h('label', { for: ids[0] }, t('Текущий пароль')), oldp, h('label', { for: ids[1] }, t('Новый пароль')), newp,
    h('label', { for: ids[2] }, t('Повторите новый пароль')), newp2, pwErr,
    h('div', { class: 'form-actions' }, h('button', { class: 'primary', type: 'submit' }, t('Сменить пароль')))));
  }
  ctx.render(out);
}

// ---------- overview ----------

// sectionHead: a titled section with the double rule and optional actions.
function sectionHead(title, sub, actions) {
  return h('div', { class: 'section-head' },
    h('h2', {}, title), sub ? h('span', { class: 'muted small' }, sub) : null,
    h('span', { class: 'spacer' }), actions && actions.length ? actions : null);
}

function projectCard(p) {
  // Service projects: images only; package repositories: package formats.
  const svc = kindOf(p) === 'service';
  const imgs = countOf(p, 'images');
  const pkgs = countOf(p, 'packages');
  const total = svc ? (imgs !== null ? imgs : 0) : Number(p.artifact_count) || 0;
  const chips = formatChips(p, svc ? ['docker'] : PACKAGE_FORMATS);
  const parts = [];
  if (svc) parts.push(nImages(imgs !== null ? imgs : 0));
  else parts.push(pkgs !== null ? nPackages(pkgs) : nArtifacts(total));
  return h('a', { class: 'card', href: '#/projects/' + encodeURIComponent(p.name) },
    h('div', { class: 'card-title' }, h('span', { class: 'name' }, p.name), visibilityBadge(p)),
    p.description ? h('p', { class: 'desc' }, p.description) : null,
    h('div', { class: 'chips' }, chips.length ? chips : h('span', { class: 'small muted' }, total ? '' : t('Пока пусто'))),
    h('div', { class: 'stats' },
      h('span', {}, parts.join(' · ')),
      h('span', {}, fmtBytes(p.usage_bytes) + (p.effective_quota_bytes > 0 ? t(' из ') + fmtBytes(p.effective_quota_bytes) : '')),
      p.current_user_role ? h('span', {}, t(ROLE_LABELS[p.current_user_role]) || p.current_user_role) : null));
}

// ---------- overview statistics (GET /api/v1/stats/overview) ----------
//
// «Статистика» on top of the overview for signed-in users: downloads,
// uploads, requests, unfinished image uploads and errors over the last
// 24 hours / 7 days / 30 days, each with a sparkline (inline SVG built with
// createElementNS) and the change against the previous period when the
// server has that period's data. The range is remembered (STATS_RANGE_KEY).
// statsRangeFrom, statsDelta, statsDeltaLabel, sparkPaths and statsSeries
// are pure, so the node test can check them.
const STATS_RANGE_KEY = 'anchorage.statsRange';
const STATS_RANGES = ['day', 'week', 'month'];
function statsRangeFrom(stored) { return STATS_RANGES.includes(stored) ? stored : 'day'; }

// statsDelta compares a total with the previous period: null without a
// previous value; pct null when the previous value was 0 and now is not.
function statsDelta(cur, prev) {
  if (prev === null || prev === undefined) return null;
  const c = Number(cur) || 0;
  const p = Number(prev) || 0;
  if (p === 0) return c === 0 ? { dir: 'flat', pct: 0 } : { dir: 'up', pct: null };
  const pct = Math.round(((c - p) / p) * 100);
  return { dir: pct > 0 ? 'up' : pct < 0 ? 'down' : 'flat', pct };
}
function statsDeltaLabel(d) {
  if (!d) return '';
  if (d.pct === null) return '▲ ' + t('новое');
  if (d.dir === 'flat') return '= 0 %';
  return (d.dir === 'up' ? '▲ ' : '▼ ') + Math.abs(d.pct) + ' %';
}

// sparkPaths returns the SVG path data of a sparkline of values in a
// w×h box ({line, area}; '' for no values). The highest value touches the
// top (pad), zero lies on the bottom line.
function sparkPaths(values, w, ht, pad) {
  const vs = (values || []).map((v) => Math.max(0, Number(v) || 0));
  if (!vs.length) return { line: '', area: '' };
  const p = pad === undefined ? 2 : pad;
  const max = Math.max(...vs);
  const r = (x) => Math.round(x * 10) / 10;
  const y = (v) => r(ht - p - (max > 0 ? (v / max) * (ht - 2 * p) : 0));
  const pts = vs.length === 1 ? [[0, y(vs[0])], [w, y(vs[0])]] : vs.map((v, i) => [r((i / (vs.length - 1)) * w), y(v)]);
  const line = pts.map((q, i) => (i ? 'L' : 'M') + q[0] + ' ' + q[1]).join(' ');
  return { line, area: line + ' L' + w + ' ' + ht + ' L0 ' + ht + ' Z' };
}

// statsSeries picks the sparkline values of a metric for the range:
// 24 hourly values for the day, the last 7 or all 30 daily ones otherwise.
function statsSeries(ov, range, metric) {
  if (!ov) return [];
  if (range === 'day') return (ov.hourly && ov.hourly.data && ov.hourly.data[metric]) || [];
  const d = (ov.daily && ov.daily.data && ov.daily.data[metric]) || [];
  return range === 'week' ? d.slice(-7) : d;
}

function fmtCount(n) { return (Number(n) || 0).toLocaleString(uiLocale()); }

const SVG_NS = 'http://www.w3.org/2000/svg';
function svgEl(tag, attrs) {
  const el = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs || {})) el.setAttribute(k, String(v));
  return el;
}

// ---------- Seal icons and the brand mark ----------
// ICONS: the Seal icon set on a 24 grid as [tag, attributes] lists, built
// with createElementNS (no markup strings). Class "d" marks the secondary
// shape, filled at 16% in app.css (.ic .d). Stroke 1.6, round caps / joins.
const ICONS = {
  overview: [['rect',{class:'d',x:'3.5',y:'4',width:'17',height:'16',rx:'1.5'}],['path',{d:'M7 15l3-3 3 2 4-5'}]],
  projects: [['path',{class:'d',d:'M3.5 7.5h17v11a1.5 1.5 0 01-1.5 1.5H5a1.5 1.5 0 01-1.5-1.5z'}],['path',{d:'M8 7.5v-2a1 1 0 011-1h6a1 1 0 011 1v2M3.5 12h17'}]],
  images: [['path',{class:'d',d:'M3.5 6.5a1 1 0 011-1h4.5l2 2h8.5a1 1 0 011 1v10a1 1 0 01-1 1h-15a1 1 0 01-1-1z'}],['path',{d:'M15 7.5v6l1.5-1 1.5 1v-6'}]],
  package: [['rect',{class:'d',x:'4',y:'7',width:'16',height:'13',rx:'1.5'}],['path',{d:'M4 11h16M12 7v13M9 4l3 3 3-3'}]],
  scan: [['path',{class:'d',d:'M12 3l7.5 3v5.5c0 4.5-3.2 7.8-7.5 9.5-4.3-1.7-7.5-5-7.5-9.5V6z'}],['path',{d:'M9 12l2 2 4-4'}]],
  robot: [['rect',{class:'d',x:'5.5',y:'7',width:'13',height:'11',rx:'2'}],['path',{d:'M12 7V4M10.5 4h3M9.5 11.5v1M14.5 11.5v1M9.5 15.5h5'}]],
  users: [['circle',{class:'d',cx:'9',cy:'8.5',r:'3.2'}],['path',{class:'d',d:'M3.5 19.5c.6-3.3 2.8-5 5.5-5s4.9 1.7 5.5 5z'}],['path',{d:'M15.5 5.6a3 3 0 010 5.8M17 14.8c1.9.6 3.1 2.2 3.5 4.7'}]],
  settings: [['circle',{class:'d',cx:'12',cy:'12',r:'6.5'}],['circle',{cx:'12',cy:'12',r:'2.5'}],['path',{d:'M12 2.5v3M12 18.5v3M2.5 12h3M18.5 12h3M5.3 5.3l2.1 2.1M16.6 16.6l2.1 2.1M5.3 18.7l2.1-2.1M16.6 7.4l2.1-2.1'}]],
  audit: [['path',{class:'d',d:'M7 3.5h10a2 2 0 012 2v13a2 2 0 01-2 2H7a2 2 0 01-2-2v-13a2 2 0 012-2z'}],['path',{d:'M8.5 8h7M8.5 11.5h7M8.5 15h4'}],['circle',{cx:'16',cy:'16',r:'1.6'}]],
  storage: [['rect',{class:'d',x:'4',y:'3.5',width:'16',height:'17',rx:'1.5'}],['path',{d:'M4 9.5h16M4 15h16M10 6.5h4M10 12h4M10 17.5h4'}]],
  docs: [['path',{class:'d',d:'M4 5.5c2.5-1 5.5-1 8 .5v14c-2.5-1.5-5.5-1.5-8-.5z'}],['path',{class:'d',d:'M20 5.5c-2.5-1-5.5-1-8 .5v14c2.5-1.5 5.5-1.5 8-.5z'}]],
  search: [['circle',{class:'d',cx:'10.5',cy:'10.5',r:'6'}],['path',{d:'M15 15l5.5 5.5'}]],
  copy: [['rect',{class:'d',x:'8.5',y:'8.5',width:'11',height:'11',rx:'1.5'}],['path',{d:'M15.5 8.5V6A1.5 1.5 0 0014 4.5H6A1.5 1.5 0 004.5 6v8A1.5 1.5 0 006 15.5h2.5'}]],
  check: [['path',{d:'M5 12.5l4.5 4.5L19 7.5'}]],
};
// sealPath: path data of a scalloped circle (a wax seal edge): n lobes of
// amplitude amp around radius r, 8 points per lobe. Also used for the CVE seal mask in app.css,
// favicon.svg and docs/assets/logo*.svg (same parameters).
function sealPath(cx, cy, r, n, amp) {
  let d = '';
  for (let i = 0; i <= n * 8; i++) {
    const a = (i / (n * 8)) * Math.PI * 2;
    const rr = r + amp * Math.cos(a * n);
    d += (i ? 'L' : 'M') + (cx + rr * Math.sin(a)).toFixed(2) + ' ' + (cy - rr * Math.cos(a)).toFixed(2);
  }
  return d + 'Z';
}
function iconSvg(parts, cls) {
  const svg = svgEl('svg', {
    class: cls, viewBox: '0 0 24 24', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.6',
    'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'aria-hidden': 'true', focusable: 'false',
  });
  for (const [tag, attrs] of parts) svg.appendChild(svgEl(tag, attrs));
  return svg;
}
// icon: a decorative (aria-hidden) icon of the set; the text next to it
// carries the meaning.
function icon(name, cls) { return iconSvg(ICONS[name] || [], 'ic' + (cls ? ' ' + cls : '')); }
// The brand: an anchor on a wax seal. The small mark (<= 32px) is a smooth
// disc, the large one (login, empty states) has the scalloped seal edge.
const BRAND_SMALL = [['circle', { class: 'd', cx: '12', cy: '12', r: '10' }], ['circle', { cx: '12', cy: '6.8', r: '1.7' }],
  ['path', { d: 'M12 8.5v9.7M8.8 10.8h6.4M6.6 14c.4 2.8 2.6 4.2 5.4 4.2s5-1.4 5.4-4.2' }]];
const BRAND_LARGE = [['circle', { cx: '12', cy: '7', r: '1.6' }], ['path', { d: 'M12 8.6v9.4M9.2 10.6h5.6M7 14c.4 2.6 2.4 4 5 4s4.6-1.4 5-4' }]];
function brandMark(large) {
  return large ? iconSvg([['path', { class: 'd', d: sealPath(12, 12, 10.2, 14, 0.7) }], ...BRAND_LARGE], 'brand-mark large')
    : iconSvg(BRAND_SMALL, 'brand-mark');
}

function sparkline(values) {
  const W = 120;
  const H = 32;
  const { line, area } = sparkPaths(values, W, H);
  const svg = svgEl('svg', { class: 'spark', viewBox: '0 0 ' + W + ' ' + H, preserveAspectRatio: 'none', 'aria-hidden': 'true', focusable: 'false' });
  if (line) {
    svg.appendChild(svgEl('line', { class: 'spark-base', x1: 0, y1: H - 0.5, x2: W, y2: H - 0.5, 'vector-effect': 'non-scaling-stroke' }));
    svg.appendChild(svgEl('path', { class: 'spark-area', d: area }));
    svg.appendChild(svgEl('path', { class: 'spark-line', d: line, 'vector-effect': 'non-scaling-stroke' }));
    const end = line.slice(line.lastIndexOf(' L') + 2).split(' ');
    if (end.length === 2) svg.appendChild(svgEl('path', { class: 'spark-end', d: 'M' + end[0] + ' ' + end[1] + 'h0', 'vector-effect': 'non-scaling-stroke' }));
  }
  return svg;
}

const STATS_RANGE_LABELS = { day: N_('Сутки'), week: N_('Неделя'), month: N_('Месяц') };
const STATS_RANGE_HINTS = { day: N_('за последние 24 часа'), week: N_('за последние 7 дней'), month: N_('за последние 30 дней') };

// statsTile: label, value, sub-lines, change against the previous period
// (badUp: growth is bad, e.g. errors; neutral: neither direction is
// coloured) and the sparkline.
function statsTile(o) {
  const d = statsDelta(o.value, o.prev);
  const good = d && d.dir !== 'flat' && !o.neutral ? ((d.dir === 'up') !== !!o.badUp) : null;
  return h('div', { class: 'stat st-tile' },
    h('div', { class: 'k' }, o.label),
    h('div', { class: 'st-main' },
      h('div', { class: 'v' }, fmtCount(o.value)),
      d ? h('span', { class: 'st-delta' + (good === true ? ' good' : good === false ? ' bad' : ''), title: t('По сравнению с предыдущим периодом') },
        statsDeltaLabel(d)) : null),
    (o.subs || []).filter(Boolean).map((s) => h('div', { class: 'st-sub' }, s)),
    sparkline(o.series));
}

function statsTiles(ov, range) {
  const w = (ov.windows && ov.windows[range]) || { totals: {} };
  const cur = w.totals || {};
  const prev = w.previous || null;
  const pv = (k) => (prev ? prev[k] : null);
  const tiles = [
    statsTile({ label: t('Скачивания'), value: cur.downloads, prev: pv('downloads'), series: statsSeries(ov, range, 'downloads'),
      subs: [fmtBytes(cur.download_bytes)] }),
    statsTile({ label: t('Загрузки'), value: cur.uploads, prev: pv('uploads'), series: statsSeries(ov, range, 'uploads'),
      subs: [fmtBytes(cur.upload_bytes), t('образов: {images} · пакетов: {packages}', { images: fmtCount(cur.images_pushed), packages: fmtCount(cur.packages_published) })] }),
  ];
  if (ov.requests) {
    tiles.push(statsTile({ label: t('Запросы'), value: cur.requests, prev: pv('requests'), neutral: true, series: statsSeries(ov, range, 'requests') }));
  }
  tiles.push(statsTile({ label: t('Недогруженные образы'), value: cur.incomplete_uploads, prev: pv('incomplete_uploads'), badUp: true,
    series: statsSeries(ov, range, 'incomplete_uploads'),
    subs: [t('сейчас открыто загрузок: {n}', { n: fmtCount(ov.incomplete_uploads_open) }),
      ov.incomplete_uploads_stale ? t('из них без активности больше часа: {n}', { n: fmtCount(ov.incomplete_uploads_stale) }) : null] }));
  if (ov.requests) {
    tiles.push(statsTile({ label: t('Ошибки'), value: cur.errors, prev: pv('errors'), badUp: true, series: statsSeries(ov, range, 'errors'),
      subs: [t('отказы (4xx): {n}', { n: fmtCount(cur.rejected) })] }));
  }
  return h('div', { class: 'st-tiles' }, tiles);
}

// statsRangeToggle: «Сутки / Неделя / Месяц» (toggle buttons, aria-pressed,
// ←/→ move between them).
function statsRangeToggle(current, onChange) {
  const btns = STATS_RANGES.map((r) => h('button', { type: 'button', class: 'vt-opt', 'data-range': r, 'aria-pressed': r === current ? 'true' : 'false' },
    t(STATS_RANGE_LABELS[r])));
  for (const b of btns) {
    b.addEventListener('click', () => {
      if (b.getAttribute('aria-pressed') === 'true') return;
      for (const x of btns) x.setAttribute('aria-pressed', x === b ? 'true' : 'false');
      lsSet(STATS_RANGE_KEY, b.dataset.range);
      onChange(b.dataset.range);
    });
    b.addEventListener('keydown', (ev) => {
      if (ev.key !== 'ArrowLeft' && ev.key !== 'ArrowRight') return;
      ev.preventDefault();
      const i = btns.indexOf(b);
      const next = btns[(i + (ev.key === 'ArrowRight' ? 1 : btns.length - 1)) % btns.length];
      next.focus();
      next.click();
    });
  }
  return h('div', { class: 'view-toggle', role: 'group', 'aria-label': t('Период статистики') }, btns);
}

// statsSection renders the section at once (a placeholder) and fills it
// when the statistics arrive; a failure stays inside the section.
function statsSection(ctx) {
  const sec = h('section', { class: 'ov-section st-section', 'aria-labelledby': 'ov-stats' });
  let range = statsRangeFrom(lsGet(STATS_RANGE_KEY, ''));
  let ov = null;
  const sub = h('span', { class: 'muted small' });
  const body = h('div', { class: 'st-body' }, loading(t('Загрузка статистики…'), 2));
  const draw = () => {
    if (!ov) return;
    sub.textContent = t(STATS_RANGE_HINTS[range]) + ' · ' + (ov.scope === 'global' ? t('все проекты') : t('доступные вам проекты'));
    clear(body);
    if (!ov.collecting_since) {
      body.append(h('div', { class: 'panel small notice' },
        t('Статистика ещё не собрана: счётчики записываются раз в полминуты, данные появятся после первых скачиваний и загрузок.')));
      return;
    }
    body.append(statsTiles(ov, range));
    const w = ov.windows && ov.windows[range];
    if (w && !w.previous) {
      const days = { day: 1, week: 7, month: 30 }[range];
      body.append(h('p', { class: 'muted small st-note' }, (ov.retention_hours || 0) < 2 * days * 24
        ? t('Сравнения с предыдущим периодом нет: статистика хранится {n} дн.', { n: Math.floor((ov.retention_hours || 0) / 24) })
        : t('Сравнения с предыдущим периодом пока нет: статистика собирается с {date}.', { date: fmtDate(ov.collecting_since) })));
    }
  };
  const head = h('div', { class: 'section-head' }, h('h2', { id: 'ov-stats' }, t('Статистика')), sub, h('span', { class: 'spacer' }),
    statsRangeToggle(range, (r) => { range = r; draw(); }));
  sec.append(head, body);
  const load = async () => {
    try {
      ov = await api('GET', '/api/v1/stats/overview');
    } catch (e) {
      if (!ctx.alive()) return;
      clear(body).append(h('p', { class: 'inline-error', role: 'alert' }, t('Не удалось загрузить статистику: {msg}', { msg: e.message || String(e) }), ' ',
        h('button', { type: 'button', class: 'sm', onclick: () => { clear(body).append(loading(t('Загрузка статистики…'), 2)); load(); } }, t('Повторить'))));
      return;
    }
    if (ctx.alive()) draw();
  };
  load();
  return sec;
}

// ---------- overview integrations (GET /api/v1/stats/integrations) ----------
//
// «Интеграции» on the overview: the notification channels (Telegram, Slack,
// Bitrix24, webhook) with their delivery health over the last 8 hours. A card
// turns to the wax-red danger state when a delivery failed in that window, and
// shows the failure count and the last error. Global channels are shown to
// administrators (who manage the global notifications); project channels for
// the projects you may read. The whole section is removed when there are no
// integrations to show. Type names are brand names and are not translated.
const INTEGRATION_TYPE_LABELS = { telegram: 'Telegram', slack: 'Slack', bitrix24: 'Bitrix24', webhook: 'Webhook' };

function integrationCard(it) {
  const failing = Number(it.failures) > 0;
  const scope = it.scope === 'global' ? badge(t('Глобальная'), 'kind') : badge(it.project || t('Проект'), 'kind');
  let status;
  if (failing) {
    status = h('div', { class: 'int-status bad', role: 'status' }, t('Сбои доставки за 8 ч: {n}', { n: fmtCount(it.failures) }));
  } else if (!it.enabled) {
    status = h('div', { class: 'int-status' }, t('выключен'));
  } else {
    status = h('div', { class: 'int-status' }, t('Доставка без сбоев'));
  }
  const parts = [
    h('div', { class: 'card-title' }, h('span', { class: 'name' }, it.name), scope),
    h('div', { class: 'int-type' }, INTEGRATION_TYPE_LABELS[it.type] || it.type),
    status,
  ];
  if (failing && it.last_error) {
    parts.push(h('div', { class: 'int-err', title: it.last_error + (it.last_error_at ? ' · ' + fmtDate(it.last_error_at) : '') },
      t('Последняя ошибка: {msg}', { msg: it.last_error })));
  }
  return h('div', { class: 'card int-card' + (failing ? ' failing' : '') }, parts);
}

// integrationsSection renders a placeholder and fills it when the integrations
// arrive; when there are none it removes itself, and a failure stays inside.
function integrationsSection(ctx) {
  const sec = h('section', { class: 'ov-section', 'aria-labelledby': 'ov-int' });
  const body = h('div', { class: 'int-body' }, loading(t('Загрузка интеграций…'), 1));
  const head = sectionHead(t('Интеграции'), t('Каналы уведомлений и их доставка за последние 8 часов.'));
  head.firstChild.id = 'ov-int';
  sec.append(head, body);
  const load = async () => {
    let res;
    try {
      res = await api('GET', '/api/v1/stats/integrations');
    } catch (e) {
      if (!ctx.alive()) return;
      clear(body).append(h('p', { class: 'inline-error', role: 'alert' },
        t('Не удалось загрузить интеграции: {msg}', { msg: e.message || String(e) }), ' ',
        h('button', { type: 'button', class: 'sm', onclick: () => { clear(body).append(loading(t('Загрузка интеграций…'), 1)); load(); } }, t('Повторить'))));
      return;
    }
    if (!ctx.alive()) return;
    const list = (res && res.integrations) || [];
    if (!list.length) { sec.remove(); return; }
    clear(body).append(h('div', { class: 'int-tiles' }, list.map(integrationCard)));
  };
  load();
  return sec;
}

function updateEcosystemCounts(entries) {
  const nav = $('sb-nav');
  if (!nav) return;
  for (const e of entries) {
    const link = nav.querySelector('a[href="' + ecosystemHref(e.id) + '"]');
    if (!link) continue;
    const count = link.querySelector('.count');
    if (e.packages === null) {
      link.title = e.title;
      link.setAttribute('aria-label', e.title);
      count?.remove();
    } else {
      link.title = e.title + ': ' + nPackages(e.packages);
      link.setAttribute('aria-label', e.title + ', ' + e.packages);
      if (count) count.textContent = String(e.packages);
      else link.append(h('span', { class: 'count', 'aria-hidden': 'true' }, String(e.packages)));
    }
  }
}

async function loadOverviewEcosystems(ctx, panel) {
  const generation = sessionGeneration;
  const current = () => generation === sessionGeneration && ctx.alive();
  const load = async () => {
    if (!current()) return;
    panel.dataset.overviewPackages = 'loading';
    clear(panel).append(h('p', { class: 'muted', role: 'status' }, t('Загружаем статистику пакетов')));
    const list = await api('GET', '/api/v1/ecosystems').catch(() => null);
    if (!current()) return;
    if (!Array.isArray(list)) {
      panel.dataset.overviewPackages = 'error';
      clear(panel).append(h('p', { class: 'inline-error', role: 'alert' },
        t('Не удалось загрузить статистику'), ' ',
        h('button', { type: 'button', class: 'sm', onclick: load }, t('Повторить'))));
      return;
    }
    state.ecosystems = list;
    const entries = ecosystemList(list);
    clear(panel).append(ecoTiles(entries));
    panel.dataset.overviewPackages = list.length ? 'ready' : 'empty';
    updateEcosystemCounts(entries);
  };
  await load();
}

async function viewOverview(ctx) {
  setTitle(t('Обзор'));
  ctx.render(pageHead({ title: t('Обзор') }), loading());
  const generation = sessionGeneration;
  state.ecosystems = null;
  const panel = h('div', {});
  const projects = loadProjectNav(ctx);
  if (!state.docsError) loadDocs(false, ctx);
  loadOverviewEcosystems(ctx, panel);
  await projects;
  if (generation !== sessionGeneration || !ctx.alive()) return;
  const canCreate = canCreateProjects();
  const headActions = [];
  if (!state.me) headActions.push(h('a', { class: 'btn primary', href: '#/login' }, t('Войти')));
  if (state.projects === null) {
    ctx.render(pageHead({ title: t('Обзор'), actions: headActions }), errorState(state.navError || new ApiError(0, t(NET_TEXT)), retryAll));
    return;
  }
  const all = state.projects;
  const services = serviceProjects();
  const repos = packageRepos();
  const totalArtifacts = all.reduce((s, p) => s + (Number(p.artifact_count) || 0), 0);
  const totalBytes = all.reduce((s, p) => s + (Number(p.usage_bytes) || 0), 0);
  const out = [pageHead({ title: t('Обзор'), sub: t('Образы и пакеты всех проектов, к которым у вас есть доступ.'), actions: headActions })];
  if (!state.me) {
    out.push(h('div', { class: 'panel small notice' }, t('Вы не вошли в систему и видите только публичные проекты. '),
      h('a', { href: '#/login' }, t('Войдите')), t(', чтобы увидеть свои и внутренние проекты, или откройте '), h('a', { href: '#/docs' }, t('документацию')), '.'));
  }
  if (state.me) out.push(statsSection(ctx));
  if (state.me) out.push(integrationsSection(ctx));
  if (!all.length) {
    const acts = [];
    if (canCreate) {
      acts.push(h('a', { class: 'btn primary', href: '#/new-project' }, t('Создать проект сервиса')));
      acts.push(h('a', { class: 'btn', href: '#/new-project?kind=packages' }, t('Создать репозиторий пакетов')));
    }
    acts.push(h('a', { class: 'btn', href: '#/docs' }, t('Читать руководство')));
    out.push(stateBox({
      icon: brandMark(true),
      title: state.me ? t('Пока нет проектов') : t('Нет публичных проектов'),
      text: [t('Проект сервиса хранит Docker-образы одного сервиса. Пакеты PHP, Go и Python держите в репозиториях пакетов — их видно в разделе «Пакеты» по языкам.')],
      actions: acts,
    }));
    out.push(panel);
    ctx.render(out);
    return;
  }
  out.push(h('div', { class: 'stat-row' },
    h('div', { class: 'stat' }, h('div', { class: 'v' }, String(services.length)), h('div', { class: 'k' }, plural(services.length, 'Проект сервиса', 'Проекта сервисов', 'Проектов сервисов'))),
    h('div', { class: 'stat' }, h('div', { class: 'v' }, String(repos.length)), h('div', { class: 'k' }, plural(repos.length, 'Репозиторий пакетов', 'Репозитория пакетов', 'Репозиториев пакетов'))),
    h('div', { class: 'stat' }, h('div', { class: 'v' }, String(totalArtifacts)), h('div', { class: 'k' }, plural(totalArtifacts, 'Артефакт', 'Артефакта', 'Артефактов'))),
    h('div', { class: 'stat' }, h('div', { class: 'v' }, fmtBytes(totalBytes)), h('div', { class: 'k' }, t('Занято в хранилище')))));

  // Service projects, by group.
  const blocks = groupedProjects(services).filter((b) => b.projects.length);
  const hasGroups = blocks.some((b) => b.group);
  const svcSub = services.length + ' ' + plural(services.length, 'проект', 'проекта', 'проектов') +
    (hasGroups ? t(' в ') + blocks.filter((b) => b.group).length + ' ' + plural(blocks.filter((b) => b.group).length, 'группе', 'группах', 'группах') : '');
  const svc = h('section', { class: 'ov-section', 'aria-labelledby': 'ov-svc' });
  const svcHead = sectionHead(t('Проекты сервисов'), services.length ? svcSub : null,
    canCreate ? [h('a', { class: 'btn sm', href: '#/new-project' }, t('+ Проект сервиса'))] : null);
  svcHead.firstChild.id = 'ov-svc';
  svc.append(svcHead);
  if (!services.length) {
    svc.append(stateBox({
      title: t('Проектов сервисов пока нет'),
      text: t('Проект сервиса — место для Docker-образов одного сервиса со своими участниками и роботами.'),
      actions: canCreate ? [h('a', { class: 'btn primary', href: '#/new-project' }, t('Создать проект сервиса'))] : [],
    }));
  }
  for (const b of blocks) {
    const title = b.group ? b.group.name : t('Без группы');
    svc.append(h('div', { class: 'group-block', id: 'grp-' + b.key, role: 'group', 'aria-label': title },
      hasGroups ? h('div', { class: 'group-head' }, h('h3', {}, title),
        h('span', { class: 'muted' }, b.projects.length + ' ' + plural(b.projects.length, 'проект', 'проекта', 'проектов')),
        b.group && b.group.description ? h('span', { class: 'muted' }, '· ' + b.group.description) : null) : null,
      h('div', { class: 'grid' }, b.projects.map(projectCard))));
  }
  out.push(svc);

  // Packages by language: one tile per ecosystem, linking to its canvas.
  const pk = h('section', { class: 'ov-section', 'aria-labelledby': 'ov-pkg' });
  const pkHead = sectionHead(t('Пакеты по языкам'), null,
    [h('a', { class: 'btn sm ghost', href: '#/packages/repos' }, t('Репозитории пакетов') + (repos.length ? ' · ' + repos.length : ''))]);
  pkHead.firstChild.id = 'ov-pkg';
  pk.append(pkHead, panel);
  out.push(pk);
  ctx.render(out);
  const focusGroup = state.route.query.get('group');
  if (focusGroup) {
    const el = $('grp-' + (focusGroup === 'none' ? 'none' : 'g' + focusGroup));
    if (el) el.scrollIntoView({ block: 'start', behavior: reducedMotion() ? 'auto' : 'smooth' });
  }
}

// ---------- project create / edit fields ----------

// groupSelect lists the visible groups. When currentName is given and the
// current group is not in the list (e.g. the list failed to load), it is
// added so the select still shows the real value.
function groupSelect(id, selected, currentName) {
  const has = selected !== null && selected !== undefined && selected !== '';
  const opts = [...state.groups].sort((a, b) => a.name.localeCompare(b.name, 'ru'));
  if (has && currentName !== undefined && !opts.some((g) => String(g.id) === String(selected))) {
    opts.unshift({ id: selected, name: currentName || t('Группа {id}', { id: selected }) });
  }
  const sel = h('select', { id }, h('option', { value: '' }, t('Без группы')),
    opts.map((g) => h('option', { value: String(g.id), selected: String(g.id) === String(selected) }, g.name)));
  if (!has) sel.value = '';
  return sel;
}
function groupValue(sel) { return sel.value === '' ? null : Number(sel.value); }

// groupControl wraps the group select of the create / settings forms.
// value() returns undefined when group_id must not be sent: the group list
// failed to load (the field is then disabled with a warning) or, when
// editing, the user did not change the selection. JSON.stringify drops
// undefined fields, so the server keeps the current group.
function groupControl(id, current, currentName, creating) {
  const sel = groupSelect(id, current, creating ? undefined : currentName);
  const failed = !!state.groupsError;
  let warn = null;
  if (failed) {
    const warnId = id + '-warn';
    sel.disabled = true;
    sel.setAttribute('aria-describedby', warnId);
    warn = h('p', { class: 'inline-error', id: warnId, role: 'status' },
      t('Не удалось загрузить список групп, поэтому группу сейчас изменить нельзя — она останется прежней. Обновите страницу, чтобы попробовать снова.'));
  }
  const initial = sel.value;
  return {
    sel, warn,
    value: () => {
      if (failed) return undefined;
      if (creating) return sel.value === '' ? undefined : groupValue(sel);
      return sel.value === initial ? undefined : groupValue(sel);
    },
  };
}

// Allowed upstream hosts (composer_proxy.allowed_hosts) from systeminfo.
function proxyHosts() {
  const list = state.sys && Array.isArray(state.sys.composer_proxy_allowed_hosts) ? state.sys.composer_proxy_allowed_hosts : null;
  return list && list.length ? list.map(String) : ['repo.packagist.org'];
}
function proxyURLFor(host) { return PROXY_URLS[host] || 'https://' + host; }

function proxyField(value) {
  const id = uid('proxy');
  const hintId = id + '-hint';
  const hosts = proxyHosts();
  const anyHost = hosts.includes('*');
  const urls = hosts.filter((x) => x !== '*').map(proxyURLFor);
  const input = h('input', { id, type: 'url', value: value || '', placeholder: urls[0] || PACKAGIST, 'aria-describedby': hintId, spellcheck: 'false', autocomplete: 'off' });
  const suggestions = urls.length ? h('div', { class: 'row', role: 'group', 'aria-label': t('Подставить адрес репозитория'), style: 'flex-wrap:wrap;gap:6px;margin-top:6px' },
    urls.map((u) => h('button', { type: 'button', class: 'sm', 'aria-label': t('Подставить {url}', { url: u }), onclick: () => { input.value = u; input.focus(); } }, u))) : null;
  const el = h('div', {},
    h('label', { for: id }, t('Прокси Packagist (Composer)')),
    input, suggestions,
    h('p', { class: 'hint', id: hintId }, t('Если пакета нет в проекте, Anchorage запросит его у этого репозитория по https и сохранит копию. '),
      anyHost ? t('Сервер разрешает любой публичный хост. ') : t('Разрешённые хосты (настройка сервера composer_proxy.allowed_hosts): ') + hosts.join(', ') + '. ',
      t('Оставьте поле пустым, чтобы отключить проксирование.')));
  return { el, input };
}

// npmProxyField: the npm upstream registry of a project (npm_proxy_url),
// hosts from npm_proxy.allowed_hosts (systeminfo).
function npmProxyField(value) {
  const id = uid('npmproxy');
  const hintId = id + '-hint';
  const list = state.sys && Array.isArray(state.sys.npm_proxy_allowed_hosts) ? state.sys.npm_proxy_allowed_hosts.map(String) : ['registry.npmjs.org'];
  const anyHost = list.includes('*');
  const urls = list.filter((x) => x !== '*').map((x) => 'https://' + x);
  const input = h('input', { id, type: 'url', value: value || '', placeholder: urls[0] || NPMJS, 'aria-describedby': hintId, spellcheck: 'false', autocomplete: 'off' });
  const suggestions = urls.length ? h('div', { class: 'row', role: 'group', 'aria-label': t('Подставить адрес репозитория'), style: 'flex-wrap:wrap;gap:6px;margin-top:6px' },
    urls.map((u) => h('button', { type: 'button', class: 'sm', 'aria-label': t('Подставить {url}', { url: u }), onclick: () => { input.value = u; input.focus(); } }, u))) : null;
  const el = h('div', {},
    h('label', { for: id }, t('Прокси npm (Node.js)')),
    input, suggestions,
    h('p', { class: 'hint', id: hintId }, t('Пакеты npm, которых нет в проекте, Anchorage запросит у этого реестра по https и сохранит копию. Имена и scope, опубликованные в проекте, никогда не запрашиваются извне. '),
      anyHost ? t('Сервер разрешает любой публичный хост. ') : t('Разрешённые хосты (настройка сервера npm_proxy.allowed_hosts): ') + list.join(', ') + '. ',
      t('Оставьте поле пустым, чтобы отключить проксирование.')));
  return { el, input };
}

// dockerProxyField: the pull-through cache of a service project — a
// checkbox (off by default) and the upstream registry
// (imports.allowed_registries, Docker Hub first).
function dockerProxyField(value, project) {
  const id = uid('dproxy');
  const hintId = id + '-hint';
  const all = state.sys && Array.isArray(state.sys.import_allowed_registries) ? state.sys.import_allowed_registries.map(String) : ['docker.io'];
  const regs = ['docker.io'].concat(all.filter((x) => x !== '*' && x !== 'docker.io' && x !== 'registry-1.docker.io' && x !== 'index.docker.io'));
  if (value && !regs.includes(value)) regs.push(value);
  const check = h('input', { id, type: 'checkbox', checked: !!value, 'aria-describedby': hintId });
  const sel = h('select', { 'aria-label': t('Реестр-источник') },
    regs.map((r) => h('option', { value: r, selected: r === (value || 'docker.io') }, r === 'docker.io' ? 'Docker Hub (docker.io)' : r)));
  const sync = () => { sel.disabled = !check.checked; };
  check.addEventListener('change', sync);
  sync();
  const el = h('div', {},
    h('label', { class: 'check' }, check, t('Загружать из внешнего реестра образы, которых нет в проекте')),
    h('div', { class: 'form-grid' }, h('div', {}, sel)),
    h('p', { class: 'hint', id: hintId },
      t('При docker pull отсутствующего образа (например, '), h('code', {}, (location.host || 'registry') + '/' + project + '/nginx:1.27'), t(') Anchorage импортирует его из реестра и отдаёт клиенту; дальше образ хранится в проекте: квота, сканирование, очистка. Официальные образы Docker Hub — по короткому имени (nginx = library/nginx). Импорт запускают только пользователи и роботы с правом pull, анонимные запросы — нет. Скачанный тег больше не сверяется с источником; для свежих версий включите слежение за версиями. Из многоплатформенных образов берутся linux/amd64 и linux/arm64.')));
  return { el, value: () => (check.checked ? sel.value : '') };
}

// goProxyField: the Go module proxy mode of a project (go_proxy_url): a
// checkbox (off by default) and the upstream URL, hosts from
// go_proxy.allowed_hosts (systeminfo). value() is "" when disabled.
function goProxyField(value) {
  const id = uid('goproxy');
  const hintId = id + '-hint';
  const list = state.sys && Array.isArray(state.sys.go_proxy_allowed_hosts) ? state.sys.go_proxy_allowed_hosts.map(String) : ['proxy.golang.org'];
  const anyHost = list.includes('*');
  const urls = list.filter((x) => x !== '*').map((x) => 'https://' + x);
  const def = urls.includes(GOPROXY_DEFAULT) || anyHost ? GOPROXY_DEFAULT : (urls[0] || GOPROXY_DEFAULT);
  const on = h('input', { type: 'checkbox', checked: !!value, 'aria-describedby': hintId });
  const input = h('input', { id, type: 'url', value: value || def, placeholder: def, 'aria-describedby': hintId, spellcheck: 'false', autocomplete: 'off' });
  const suggestions = urls.length > 1 ? h('div', { class: 'row', role: 'group', 'aria-label': t('Подставить адрес репозитория'), style: 'flex-wrap:wrap;gap:6px;margin-top:6px' },
    urls.map((u) => h('button', { type: 'button', class: 'sm', 'aria-label': t('Подставить {url}', { url: u }), onclick: () => { input.value = u; input.focus(); } }, u))) : null;
  const urlBox = h('div', {}, h('label', { for: id }, t('Адрес вышестоящего прокси модулей Go')), input, suggestions);
  const sync = () => { urlBox.hidden = !on.checked; input.disabled = !on.checked; };
  on.addEventListener('change', sync);
  sync();
  const el = h('div', {},
    h('label', { class: 'check' }, on, t('Прокси модулей Go')),
    urlBox,
    h('p', { class: 'hint', id: hintId }, t('Модули Go, которых нет в проекте, Anchorage запросит у этого прокси по https, проверит и сохранит копию. Модули, загруженные в проект (и пути под ними), никогда не запрашиваются извне. Контрольные суммы проверяет сама команда go через GOSUMDB. '),
      anyHost ? t('Сервер разрешает любой публичный хост. ') : t('Разрешённые хосты (настройка сервера go_proxy.allowed_hosts): ') + list.join(', ') + '. ',
      t('По умолчанию выключено.')));
  return { el, value: () => (on.checked ? input.value.trim() : '') };
}

// visibilityControl: Приватный / Внутренний / Публичный as a radio group.
// The hint under the group always describes the selected option.
function visibilityControl(initial) {
  const name = uid('vis');
  const hintId = name + '-hint';
  const hint = h('p', { class: 'hint', id: hintId });
  const radios = {};
  const opts = Object.keys(VISIBILITY).map((v) => {
    radios[v] = h('input', { type: 'radio', name, value: v, checked: v === initial, 'aria-describedby': hintId });
    return h('label', { class: 'seg-opt' }, radios[v], h('span', {}, t(VISIBILITY[v].title)));
  });
  const ctl = {
    touched: false,
    value: () => Object.keys(radios).find((v) => radios[v].checked) || 'private',
    set: (v) => { if (radios[v]) radios[v].checked = true; sync(); },
  };
  function sync() { hint.textContent = t(VISIBILITY[ctl.value()].hint); }
  for (const r of Object.values(radios)) r.addEventListener('change', () => { ctl.touched = true; sync(); });
  sync();
  ctl.el = h('fieldset', { class: 'seg-field' }, h('legend', {}, t('Видимость')), h('div', { class: 'seg' }, opts), hint);
  ctl.body = () => ({ public: ctl.value() === 'public', internal: ctl.value() === 'internal' });
  return ctl;
}

const KIND_INFO = {
  service: {
    title: N_('Проект сервиса'),
    text: N_('Docker-образы одного сервиса. Участники, роботы и правила безопасности — свои у каждого проекта. Пакеты хранятся в репозиториях пакетов.'),
  },
  packages: {
    title: N_('Репозиторий пакетов'),
    text: N_('Общие пакеты PyPI, Composer, Go и npm, одинаковые для большинства сборок. Хранятся один раз и подключаются в любой сервис. Docker-образы сюда не загружаются.'),
  },
};

// kindChoice: two radio "cards" with a short explanation each.
function kindChoice(initial, onChange) {
  const name = uid('kind');
  const radios = {};
  const cards = Object.keys(KIND_INFO).map((k) => {
    const textId = name + '-' + k;
    radios[k] = h('input', { type: 'radio', name, value: k, checked: k === initial, 'aria-describedby': textId });
    radios[k].addEventListener('change', () => onChange && onChange(k));
    return h('label', { class: 'kind-card' }, radios[k],
      h('span', { class: 'kind-body' }, h('span', { class: 'kind-title' }, t(KIND_INFO[k].title)),
        h('span', { class: 'kind-text', id: textId }, t(KIND_INFO[k].text))));
  });
  return {
    el: h('fieldset', { class: 'kind-field' }, h('legend', {}, t('Что вы создаёте?')), h('div', { class: 'kind-grid' }, cards)),
    value: () => (radios.packages.checked ? 'packages' : 'service'),
    radios,
  };
}

async function viewNewProject(ctx) {
  const crumbs = [[t('Обзор'), '#/'], [t('Создание')]];
  if (!canCreateProjects()) {
    ctx.render(pageHead({ title: t('Создание проекта'), crumbs }),
      stateBox({ icon: '🔒', title: t('Создание проектов ограничено'), text: t('На этом сервере проекты и репозитории создают только администраторы.'), actions: [h('a', { class: 'btn', href: '#/' }, t('На главную'))] }));
    return;
  }
  if (!state.groups.length) await loadNav();
  if (!ctx.alive()) return;
  const startKind = state.route.query.get('kind') === 'packages' ? 'packages' : 'service';
  const ids = { name: uid('np'), desc: uid('np'), group: uid('np') };
  const name = h('input', { id: ids.name, type: 'text', placeholder: startKind === 'packages' ? 'shared-python' : 'billing-api', pattern: '[a-z0-9]+([._\\-][a-z0-9]+)*', minlength: 2, maxlength: 63, required: true, autocomplete: 'off', spellcheck: 'false', 'aria-describedby': ids.name + '-h' });
  const desc = h('input', { id: ids.desc, type: 'text', placeholder: t('Необязательно') });
  const qg = state.route.query.get('group');
  const groupCtl = groupControl(ids.group, qg && qg !== 'none' ? qg : '', undefined, true);
  const vis = visibilityControl(startKind === 'packages' ? 'internal' : 'private');
  const auto = h('input', { type: 'checkbox', checked: true });
  const proxy = proxyField('');
  const npmProxy = npmProxyField('');
  const err = formErrorBox();
  const submit = h('button', { class: 'primary', type: 'submit' }, t('Создать'));
  const groupBox = h('div', {}, h('label', { for: ids.group }, t('Группа')), groupCtl.sel, groupCtl.warn,
    groupCtl.warn ? null : h('p', { class: 'hint' }, state.groups.length ? t('Группа влияет только на расположение проекта в списках.') : t('Групп пока нет — администратор может создать их в разделе «Администрирование → Группы».')));
  // Composer proxy: prominent for package repositories, tucked away for services.
  const proxyOpen = h('div', { class: 'proxy-box' }, proxy.el);
  const proxyDetails = h('details', { class: 'more' }, h('summary', {}, t('Дополнительно: прокси Packagist и npm')));
  const proxySlot = h('div', {});
  let kindNow = startKind;
  function applyKind(k) {
    kindNow = k;
    submit.textContent = k === 'packages' ? t('Создать репозиторий') : t('Создать проект');
    groupBox.classList.toggle('hidden', k === 'packages');
    if (!vis.touched) vis.set(k === 'packages' ? 'internal' : 'private');
    clear(proxySlot);
    if (k === 'packages') { proxyOpen.append(proxy.el, npmProxy.el); proxySlot.append(proxyOpen); } else { proxyDetails.append(proxy.el, npmProxy.el); proxySlot.append(proxyDetails); }
    name.placeholder = k === 'packages' ? 'shared-python' : 'billing-api';
    setTitle(k === 'packages' ? t('Новый репозиторий пакетов') : t('Новый проект сервиса'));
    const h1 = document.querySelector('.page-head h1');
    if (h1) h1.textContent = k === 'packages' ? t('Новый репозиторий пакетов') : t('Новый проект сервиса');
  }
  const kind = kindChoice(startKind, applyKind);
  const form = h('form', {
    class: 'panel narrow',
    onsubmit: async (ev) => {
      ev.preventDefault();
      const body = Object.assign({
        name: name.value.trim(), description: desc.value, kind: kindNow, auto_scan: auto.checked,
        group_id: kindNow === 'packages' ? undefined : groupCtl.value(),
      }, vis.body());
      if (proxy.input.value.trim()) body.composer_proxy_url = proxy.input.value.trim();
      if (npmProxy.input.value.trim()) body.npm_proxy_url = npmProxy.input.value.trim();
      const p = await submitInline(submit, err, async () => {
        try {
          return await api('POST', '/api/v1/projects', body);
        } catch (e) {
          if (e.status === 409) e.inlineText = t('Имя «{name}» уже занято — выберите другое.', { name: body.name });
          throw e;
        }
      }, kindNow === 'packages' ? t('Репозиторий пакетов создан') : t('Проект создан'), t('Создание…'));
      if (p) { await loadNav(); location.hash = '#/projects/' + encodeURIComponent(p.name); }
    },
  },
  kind.el,
  h('label', { for: ids.name }, t('Имя')), name,
  h('p', { class: 'hint', id: ids.name + '-h' }, t('2–63 символа: строчные латинские буквы и цифры, разделители . _ - . Имя нельзя изменить позже — оно входит в адреса репозиториев.')),
  h('label', { for: ids.desc }, t('Описание')), desc,
  groupBox,
  vis.el,
  h('label', { class: 'check' }, auto, t('Автоматически сканировать артефакты при загрузке')),
  proxySlot,
  err,
  h('div', { class: 'form-actions' }, submit, h('a', { class: 'btn', href: '#/' }, t('Отмена'))));
  ctx.render(pageHead({ title: startKind === 'packages' ? t('Новый репозиторий пакетов') : t('Новый проект сервиса'), crumbs }), form);
  applyKind(startKind);
  name.focus();
}

// ---------- project page ----------

const TAB_LABELS = {
  images: N_('Образы'), packages: N_('Пакеты'), members: N_('Участники'), robots: N_('Роботы'), settings: N_('Настройки'), howto: N_('Как подключиться'),
};
const TAB_ICONS = { images: 'images', packages: 'package', members: 'users', robots: 'robot', settings: 'settings', howto: 'docs' };

// projectTabs lists the tabs of a project page in display order. Service
// projects show images, and packages only when they actually hold some
// (packages normally live in package repositories and are browsed by
// ecosystem under #/packages, but a service may keep private ones — R11-9:
// they must stay visible and deletable); package repositories have no images
// tab; members need a signed-in user; robots and settings need the manage
// right. packages is counts.packages (null / undefined when unknown).
// canManage is true (manage: robots and settings) or {robots, settings}
// (finer project actions of custom roles).
function projectTabs(kind, canManage, loggedIn, packages) {
  const tabs = kind === 'packages' ? ['packages'] : ['images'];
  if (kind !== 'packages' && Number(packages) > 0) tabs.push('packages');
  if (loggedIn) tabs.push('members');
  const can = canManage && typeof canManage === 'object' ? canManage : { robots: !!canManage, settings: !!canManage };
  if (can.robots) tabs.push('robots');
  if (can.settings) tabs.push('settings');
  tabs.push('howto');
  return tabs;
}
// projectPerms: what the caller may do on the project tabs, from
// allowed_actions (manage implies members, robots and settings).
function projectPerms(p, me) {
  const acts = Array.isArray(p.allowed_actions) ? p.allowed_actions : null;
  if (!acts) {
    const all = !!(me && (me.is_admin || p.current_user_role === 'project_admin'));
    return { manage: all, members: all, robots: all, settings: all, policy: all };
  }
  const manage = acts.includes('manage');
  const has = (a) => manage || acts.includes(a);
  return { manage, members: has('members'), robots: has('robots'), settings: has('settings'), policy: has('policy') };
}

function defaultTab(p, visible) {
  const remembered = rememberedTab(p.name);
  if (remembered && visible.includes(remembered)) return remembered;
  return kindOf(p) === 'packages' ? 'packages' : 'images';
}

function projectCrumbs(p, name) {
  if (p && kindOf(p) === 'packages') return [[t('Пакеты'), '#/packages'], [t('Репозитории'), '#/packages/repos'], [name]];
  const crumbs = [[t('Проекты'), '#/']];
  if (p && p.group_id !== null && p.group_id !== undefined) crumbs.push([p.group_name || t('Группа'), '#/?group=' + p.group_id]);
  else if (p && state.groups.length) crumbs.push([t('Без группы'), '#/?group=none']);
  crumbs.push([name]);
  return crumbs;
}

// viewImageRepo: #/projects/{p}/images/{repo...} — the images of one
// repository, under the project's «Образы» tab.
function viewImageRepo(ctx, name, repo) { return viewProject(ctx, name, 'images', repo); }

async function viewProject(ctx, name, tab, repo) {
  ctx.render(pageHead({ title: name, crumbs: projectCrumbs(null, name) }), loading());
  let p;
  try {
    p = await api('GET', '/api/v1/projects/' + encodeURIComponent(name));
  } catch (e) {
    ctx.render(pageHead({ title: name, crumbs: projectCrumbs(null, name) }), errorState(e));
    return;
  }
  // Custom project roles: canAct needs their actions.
  if (state.me && !state.roleDefs && (state.me.projects || []).some((x) => (x.roles || [x.role]).some((r) => String(r).startsWith('custom:')))) {
    await roleDefs().catch(() => null);
  }
  if (!ctx.alive()) return;
  // allowed_actions (server): project roles (own and of groups) ∪ system
  // roles (DevOps, InfoSec…).
  const perms = projectPerms(p, state.me);
  const kind = kindOf(p);
  const visible = projectTabs(kind, { robots: perms.robots, settings: perms.settings }, !!state.me, countOf(p, 'packages'));
  // Security policy only (InfoSec): the settings tab with the policy form.
  if (!perms.settings && perms.policy && !visible.includes('settings')) visible.splice(visible.indexOf('howto'), 0, 'settings');
  if (!visible.includes('images')) repo = undefined;
  if (!tab || !visible.includes(tab)) {
    // No tab (or an old / unavailable one, e.g. "artifacts"): open the last
    // used tab of this project, keeping the URL in sync.
    const dt = defaultTab(p, visible);
    history.replaceState(null, '', '#/projects/' + encodeURIComponent(p.name) + '/' + dt);
    tab = dt;
  }
  rememberTab(p.name, tab);
  // The «Образы» tab lists repositories (older servers: top-level images).
  const nImg = countOf(p, 'repositories') ?? countOf(p, 'images');
  const counts = kind === 'packages' ? { packages: countOf(p, 'packages') }
    : visible.includes('packages') ? { images: nImg, packages: countOf(p, 'packages') } : { images: nImg };
  const tabs = h('nav', { class: 'tabs', 'aria-label': t('Разделы проекта') }, visible.map((id) => {
    const n = counts[id];
    return h('a', {
      href: '#/projects/' + encodeURIComponent(name) + '/' + id, class: id === tab ? 'active' : '', 'aria-current': id === tab ? 'page' : null,
      'aria-label': n !== undefined && n !== null ? t(TAB_LABELS[id]) + ', ' + n : null,
    }, icon(TAB_ICONS[id]), t(TAB_LABELS[id]), n !== undefined && n !== null ? h('span', { class: 'tab-n', 'aria-hidden': 'true' }, String(n)) : null);
  }));
  const body = h('div', {});
  const parts = [];
  if (kind === 'service' && counts.images !== null) parts.push(nImages(counts.images));
  if (counts.packages !== undefined && counts.packages !== null) parts.push(nPackages(counts.packages));
  if (!parts.length) parts.push(kind === 'service' ? nImages(0) : nArtifacts(Number(p.artifact_count) || 0));
  const meta = parts.join(' · ') + ' · ' + fmtBytes(p.usage_bytes) + (p.effective_quota_bytes > 0 ? t(' из ') + fmtBytes(p.effective_quota_bytes) : '') + t(' · создан ') + fmtDate(p.created_at);
  ctx.render(
    pageHead({
      title: p.name, docTitle: p.name + ' · ' + (repo || t(TAB_LABELS[tab])), crumbs: projectCrumbs(p, p.name),
      badges: [badge(kind === 'packages' ? t('репозиторий пакетов') : t('проект сервиса'), 'kind'), visibilityBadge(p),
        p.current_user_role ? badge(t(ROLE_LABELS[p.current_user_role]) || p.current_user_role) : null],
      sub: p.description || null,
    }),
    h('p', { class: 'small muted page-meta' }, meta),
    tabs, body);
  const fn = {
    images: (pp, b) => (repo ? tabImageRepo(pp, b, repo) : tabImages(pp, b)), packages: (pp, b) => tabArtifacts(pp, b, 'packages'),
    members: tabMembers, robots: tabRobots, settings: tabSettings, howto: tabHowto,
  }[tab];
  // Each tab gets the right it needs: members → members, robots → robots,
  // settings → settings (false: the policy form only).
  const canTab = { members: perms.members, robots: perms.robots, settings: perms.settings }[tab];
  try {
    await fn(p, body, canTab === undefined ? perms.manage : canTab);
  } catch (e) {
    append(clear(body), errorState(e, () => route()));
  }
}

// ---------- artifacts ----------

function formatSelect() {
  return h('select', { 'aria-label': t('Формат') }, h('option', { value: '' }, t('Все форматы')), Object.entries(FORMATS).map(([k, v]) => h('option', { value: k }, v)));
}

const PACKAGE_FORMATS = ['pypi', 'composer', 'go', 'npm'];

// Filter chips (toggle buttons) per package format, with counts when the
// server reports them. onPick('') = all formats.
function formatFilterChips(p, current, onPick) {
  const c = formatCounts(p);
  const total = countOf(p, 'packages');
  const fmts = PACKAGE_FORMATS.filter((f) => !c || Number(c[f]) > 0 || f === current);
  const mk = (value, label, n) => {
    const b = h('button', {
      type: 'button', class: 'fchip' + (value ? ' fmt-' + value : ''), 'aria-pressed': value === current ? 'true' : 'false',
      'aria-label': n !== null && n !== undefined ? label + ', ' + n : label,
    }, label, n !== null && n !== undefined ? h('span', { class: 'n', 'aria-hidden': 'true' }, String(n)) : null);
    b.addEventListener('click', () => onPick(value));
    return b;
  };
  if (c && fmts.length <= 1 && !current) return null; // nothing to filter
  return h('div', { class: 'fchips', role: 'group', 'aria-label': t('Формат') },
    mk('', t('Все'), total), fmts.map((f) => mk(f, FORMATS[f], c ? Number(c[f]) || 0 : null)));
}

function projectRepoURL(fmt, projectName) { return externalURL() + '/repository/' + fmt + '/' + projectName; }

// tabArtifacts: the «Пакеты» tab (package versions of every format; images
// have their own tab, tabImages).
async function tabArtifacts(p, body, category) {
  const q = h('input', { type: 'search', placeholder: t('Найти пакет…'), 'aria-label': t('Поиск пакета по имени') });
  const list = h('div', { 'aria-live': 'polite' });
  let fmt = '';
  let page = 1;
  const pageSize = 100;
  const sort = { key: null, dir: 'asc' };
  // «Строки» (the table) or «Плитки»; switching redraws the loaded page.
  let view = pkgView(state.route.query);
  let shown = null;
  let viewEl = null;
  const drawView = (items) => (view === 'grid' ? artifactCards(items, { project: p })
    : artifactTable(items, load, { project: p, hideFormat: new Set(items.map((a) => a.format)).size <= 1, sort }));
  const viewToggle = pkgViewToggle(view, (v) => {
    view = v;
    setHashParam('view', pkgViewParam(view, lsGet(PKG_VIEW_KEY, '')));
    if (viewEl && viewEl.isConnected && shown) { const n = drawView(shown); viewEl.replaceWith(n); viewEl = n; }
  });
  const chipsBox = h('div', {});
  function drawChips() {
    const el = formatFilterChips(p, fmt, (v) => { fmt = v; page = 1; drawChips(); load(); });
    clear(chipsBox);
    if (el) chipsBox.append(el);
  }
  let request = 0;
  async function load() {
    if (!body.isConnected) return;
    const current = ++request;
    clear(list).append(loading(t('Загрузка пакетов…')));
    const qs = new URLSearchParams({ category, page: String(page), page_size: String(pageSize) });
    if (fmt) qs.set('format', fmt);
    if (q.value.trim()) qs.set('q', q.value.trim());
    let res;
    try {
      res = await api('GET', '/api/v1/projects/' + encodeURIComponent(p.name) + '/artifacts?' + qs);
    } catch (e) {
      if (current === request) clear(list).append(errorState(e, load));
      return;
    }
    if (current !== request) return;
    clear(list);
    // Defensive: a server that ignores "category" returns every format.
    const items = (res.items || []).filter((a) => a.format !== 'docker');
    if (!items.length) {
      list.append(emptyArtifacts(p, category, !!(q.value.trim() || fmt), () => { q.value = ''; fmt = ''; page = 1; drawChips(); load(); }));
      return;
    }
    // A single-format list (one ecosystem's repository) needs no "Формат"
    // column: it would repeat the same chip on every row.
    shown = items;
    viewEl = drawView(items);
    append(list, viewEl, pager(page, Math.ceil(res.total / pageSize), res.total, (n) => { page = n; load(); }));
  }
  let timer;
  q.addEventListener('input', () => { request++; clearTimeout(timer); timer = setTimeout(() => { page = 1; load(); }, 300); });
  drawChips();
  append(body, h('div', { class: 'toolbar' }, q, chipsBox, viewToggle, h('span', { class: 'spacer' }), state.me ? scanAllButton(p) : null), list);
  setHashParam('view', pkgViewParam(view, lsGet(PKG_VIEW_KEY, '')));
  await load();
}

// pager: «← Назад · Страница N из M · всего T · Вперёд →» (null for one page);
// go(n) loads page n.
function pager(page, pages, total, go) {
  if (!(pages > 1)) return null;
  return h('div', { class: 'row pager' },
    h('button', { type: 'button', class: 'sm', disabled: page <= 1, onclick: () => go(page - 1) }, t('← Назад')),
    h('span', { class: 'muted small' }, t('Страница {page} из {pages} · всего {total}', { page, pages, total })),
    h('button', { type: 'button', class: 'sm', disabled: page >= pages, onclick: () => go(page + 1) }, t('Вперёд →')));
}

// scanAllButton: «Сканировать всё» — queues every image of the project.
function scanAllButton(p) {
  const btn = h('button', {
    type: 'button', class: 'sm',
    onclick: async () => {
      const r = await attempt(() => api('POST', '/api/v1/projects/' + encodeURIComponent(p.name) + '/scan'));
      if (r) toast(t('Поставлено в очередь сканирования: ') + (r.queued ?? 0));
    },
  }, t('Сканировать всё'));
  guardAction(btn, canAct(state.me, p.name, 'scan', p.current_user_role));
  return btn;
}

// Empty states invite the next action: the exact command to publish the
// first artifact, plus a link to the full instructions.
function emptyArtifacts(p, category, filtered, reset) {
  if (filtered) {
    return stateBox({ title: t('Ничего не найдено'), text: t('Измените строку поиска или формат.'), actions: [h('button', { type: 'button', onclick: reset }, t('Сбросить фильтр'))] });
  }
  const howto = h('a', { class: 'btn', href: '#/projects/' + encodeURIComponent(p.name) + '/howto' }, t('Как подключиться'));
  if (category === 'images') {
    const host = registryHost();
    return h('div', { class: 'state' },
      h('h2', {}, t('Образов пока нет')),
      h('p', {}, t('Загрузите первый образ — после входа в реестр выполните:')),
      h('div', { class: 'state-code' }, codeBlock('docker tag myimage:latest ' + shq(host + '/' + p.name + '/myimage:latest') + '\ndocker push ' + shq(host + '/' + p.name + '/myimage:latest'), 'shell')),
      h('div', { class: 'row' }, howto));
  }
  const repos = packageRepos().filter((r) => r.name !== p.name);
  const text = kindOf(p) === 'packages'
    ? t('Загрузите пакеты PyPI, Composer или Go — команды для twine, curl и GOPROXY есть на вкладке «Как подключиться».')
    : t('Собственные пакеты сервиса можно хранить здесь. Общие зависимости, одинаковые для многих сборок, лучше держать в репозитории пакетов.');
  return h('div', { class: 'state' },
    h('h2', {}, t('Пакетов пока нет')), h('p', {}, text),
    kindOf(p) === 'service' && repos.length ? h('p', { class: 'small' }, t('Общие репозитории: '),
      repos.slice(0, 5).map((r, i) => [i ? ', ' : '', h('a', { href: '#/projects/' + encodeURIComponent(r.name) }, r.name)])) : null,
    h('div', { class: 'row' }, howto));
}

// ---------- images: repositories (level 1) and one repository (level 2) ----------
//
// The «Образы» tab lists the docker repositories of a project (one row per
// image name, like a folder: GET /api/v1/projects/{p}/repositories); a
// repository opens #/projects/{p}/images/{repo...} with one row per image
// (each tag group) of that repository. The pure helpers are checked by the
// node test.

const REPO_SORTS = { updated: N_('Недавно собранные'), name: N_('По имени'), size: N_('По размеру') };
const REPO_PAGE_SIZE = 50;
const REPO_IMAGES_PAGE_SIZE = 100;

// imageRepoHref: the page of one repository (its name keeps its '/');
// query: an optional URLSearchParams / string (artifact=<id>, digest=…).
function imageRepoHref(project, repo, query) {
  const qs = query ? String(query) : '';
  return '#/projects/' + encodeURIComponent(project) + '/images/' + String(repo).split('/').map(encodeURIComponent).join('/') + (qs ? '?' + qs : '');
}
// repoSortParam: a known sort of the repository list, else "updated"
// (the most recently built images first).
function repoSortParam(v) {
  return Object.prototype.hasOwnProperty.call(REPO_SORTS, v) ? v : 'updated';
}
// repoPullCommand: "docker pull 'host/project/repo:tag'" for the latest image
// of a repository — its tag ("latest" preferred, else the first valid one),
// else its digest; '' when a value is not a valid reference (R8-1: names
// never reach a pasted command unchecked). Self-contained for the test.
function repoPullCommand(host, project, repo, latest) {
  const shq = (s) => "'" + String(s).replaceAll("'", "'\\''") + "'";
  const repoRE = /^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*(?:\/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*$/;
  const tagRE = /^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$/;
  const digestRE = /^[a-z0-9]+(?:[.+_-][a-z0-9]+)*:[a-fA-F0-9]{32,}$/;
  const str = (v) => (typeof v === 'string' ? v : '');
  if (!/^[A-Za-z0-9.[\]:-]+$/.test(str(host)) || !/^[A-Za-z0-9._-]+$/.test(str(project)) || !repoRE.test(str(repo))) return '';
  const ref = host + '/' + project + '/' + repo;
  const tags = latest && Array.isArray(latest.tags) ? latest.tags.filter((tg) => typeof tg === 'string' && tagRE.test(tg)) : [];
  if (tags.length) return 'docker pull ' + shq(ref + ':' + (tags.includes('latest') ? 'latest' : tags[0]));
  const dg = latest ? str(latest.digest) : '';
  return digestRE.test(dg) ? 'docker pull ' + shq(ref + '@' + dg) : '';
}
// nPlatforms: "6 платформ".
function nPlatforms(n) { return n + ' ' + plural(n, 'платформа', 'платформы', 'платформ'); }
// imagePlatformSummary: the compact platform text of an image row — an
// index: {label: "6 платформ", list: [...]}; a single image: its own
// platform; nothing known: null.
function imagePlatformSummary(meta) {
  const list = imagePlatforms(meta);
  if (list.length) return { label: nPlatforms(list.length), list };
  const own = meta && typeof meta === 'object' ? platformLabel(meta) : '—';
  return own !== '—' ? { label: own, list: [own] } : null;
}

// pushedBy: the uploader under a date (clipped, full name in the title).
function pushedBy(name) {
  return h('div', { class: 'clip muted', title: name ? t('Загрузил: {name}', { name }) : null }, name || '—');
}

function folderIcon() { return icon('images', 'folder-ico'); }

// pullLine: the pull command of a repository with a copy button.
function pullLine(cmd, repo) {
  if (!cmd) return null;
  return h('div', { class: 'pull-line' }, h('code', { class: 'mono', title: cmd }, cmd),
    copyButton(cmd, t('Копировать команду docker pull для {name}', { name: repo })));
}

// repoMaxScore: "макс. 9.8" — the highest score over the repository's images.
function repoMaxScore(v) {
  const n = v === null || v === undefined || v === '' ? NaN : Number(v);
  if (!Number.isFinite(n) || n <= 0) return null;
  return h('span', { class: 'max-score sev-' + scoreSeverity(n), title: t('Максимальный балл CVSS по всем образам репозитория') }, t('макс. ') + n.toFixed(1));
}

// tabImages: level 1, the repositories of a project.
async function tabImages(p, body) {
  const query = state.route.query;
  // Old links (package canvases): ?repo=<repository>&digest=<digest>.
  if (query.get('repo')) {
    const qs = new URLSearchParams();
    if (query.get('digest')) qs.set('digest', query.get('digest'));
    location.replace(imageRepoHref(p.name, query.get('repo'), qs));
    return;
  }
  const q = h('input', { type: 'search', placeholder: t('Найти образ…'), 'aria-label': t('Поиск образа по имени'), value: query.get('q') || '' });
  const sortSel = h('select', { 'aria-label': t('Сортировка') },
    Object.entries(REPO_SORTS).map(([k, label]) => h('option', { value: k }, t(label))));
  sortSel.value = repoSortParam(query.get('sort'));
  const list = h('div', { 'aria-live': 'polite' });
  let page = 1;
  const host = registryHost();
  async function load() {
    clear(list).append(loading(t('Загрузка образов…')));
    const qs = new URLSearchParams({ sort: sortSel.value, page: String(page), per_page: String(REPO_PAGE_SIZE) });
    if (q.value.trim()) qs.set('q', q.value.trim());
    let res;
    try {
      res = await api('GET', '/api/v1/projects/' + encodeURIComponent(p.name) + '/repositories?' + qs);
    } catch (e) {
      clear(list).append(errorState(e, load));
      return;
    }
    clear(list);
    const items = Array.isArray(res.items) ? res.items : [];
    if (!items.length) {
      list.append(emptyArtifacts(p, 'images', !!q.value.trim(), () => { q.value = ''; setHashParam('q', ''); page = 1; load(); }));
      return;
    }
    append(list, repoTable(items, p, host, load),
      pager(page, Math.ceil((Number(res.total) || 0) / REPO_PAGE_SIZE), res.total, (n) => { page = n; load(); }));
  }
  let timer;
  q.addEventListener('input', () => {
    clearTimeout(timer);
    timer = setTimeout(() => { setHashParam('q', q.value.trim()); page = 1; load(); }, 300);
  });
  sortSel.addEventListener('change', () => { setHashParam('sort', sortSel.value === 'name' ? '' : sortSel.value); page = 1; load(); });
  append(body, h('div', { class: 'toolbar' }, q, sortSel, h('span', { class: 'spacer' }),
    state.me ? importImageButton(p, load) : null, state.me ? scanAllButton(p) : null), list);
  await load();
}

// repoTable: one row per repository (stacked rows on narrow screens).
function repoTable(items, p, host, reload) {
  const cols = [t('Образ'), t('Образы и теги'), t('Размер'), t('Уязвимости'), t('Обновлён')];
  const mayDelete = canAct(state.me, p.name, 'delete', p.current_user_role);
  const rows = items.map((r) => {
    const latest = r.latest || null;
    const href = imageRepoHref(p.name, r.name);
    const tag = latest && Array.isArray(latest.tags) && latest.tags.length ? (latest.tags.includes('latest') ? 'latest' : latest.tags[0]) : '';
    const scanHref = latest && latest.artifact_id ? imageRepoHref(p.name, r.name, 'artifact=' + latest.artifact_id) : href;
    const delBtn = h('button', {
      type: 'button', class: 'sm danger', 'aria-label': t('Удалить репозиторий {name}', { name: r.name }),
      onclick: async () => {
        const ok = await confirmDialog(t('Удалить репозиторий?'), [p.name + '/' + r.name,
          t('Все образы ({n}) и теги ({tags}) репозитория будут удалены; сборки, которые скачивают эти образы, перестанут работать. Действие необратимо.', { n: r.artifact_count, tags: r.tag_count })],
        t('Удалить навсегда'), true);
        if (!ok) return;
        const res = await attempt(() => api('DELETE', '/api/v1/projects/' + encodeURIComponent(p.name) + '/repositories/' + String(r.name).split('/').map(encodeURIComponent).join('/')),
          t('Удалено: ') + r.name);
        if (res !== undefined) reload();
      },
    }, t('Удалить'));
    guardAction(delBtn, mayDelete);
    return h('tr', {},
      h('td', { class: 'repo-name', 'data-label': cols[0] },
        h('a', { class: 'repo-link', href }, folderIcon(), h('span', {}, r.name)),
        pullLine(repoPullCommand(host, p.name, r.name, latest), r.name)),
      h('td', { class: 'meta num', 'data-label': cols[1] }, h('div', {}, nImages(Number(r.artifact_count) || 0)),
        h('div', {}, (Number(r.tag_count) || 0) + ' ' + plural(Number(r.tag_count) || 0, 'тег', 'тега', 'тегов'))),
      h('td', { class: 'meta num', 'data-label': cols[2], title: t('Сумма размеров образов репозитория (общие слои считаются в каждом образе)') }, fmtBytes(r.size)),
      h('td', { class: 'cve-cell wrap', 'data-label': cols[3] },
        h('div', { class: 'cve-line' }, cveCircles(latest ? latest.scan : null, { href: scanHref }), repoMaxScore(r.max_score)),
        tag ? h('div', { class: 'muted small' }, t('последний: {tag}', { tag })) : null),
      h('td', { class: 'meta', 'data-label': cols[4] }, h('div', {}, fmtDate(r.updated_at)), pushedBy(r.pushed_by)),
      h('td', { class: 'actions' }, state.me ? delBtn : null));
  });
  return h('div', { class: 'table-wrap' }, h('table', { class: 'repos stack-sm' },
    h('thead', {}, h('tr', {}, cols.map((c, i) => h('th', { scope: 'col' }, c, i === 3 ? [' ', cveLegend({ hidden: true })] : null)),
      h('th', { class: 'actions' }, h('span', { class: 'sr-only' }, t('Действия'))))),
    h('tbody', {}, rows)));
}

// tabImageRepo: level 2, the images of one repository.
async function tabImageRepo(p, body, repo) {
  const query = state.route.query;
  const base = '/api/v1/projects/' + encodeURIComponent(p.name);
  const levelHref = '#/projects/' + encodeURIComponent(p.name) + '/images';
  const head = h('div', { class: 'repo-head' });
  const tagQ = h('input', { type: 'search', placeholder: t('Найти тег…'), 'aria-label': t('Поиск образа по тегу'), value: query.get('tag') || '' });
  const onlyTagged = h('input', { type: 'checkbox', checked: query.get('tagged') === '1' });
  const list = h('div', { 'aria-live': 'polite' });
  const watchSlot = h('span', { class: 'toolbar-slot' });
  let page = 1;
  // Links from search / the repository list open one image: ?artifact=<id>
  // (or ?digest=<digest>), once, on the first load.
  let focus = query.get('artifact') || query.get('digest') ? { id: query.get('artifact') || '', digest: query.get('digest') || '' } : null;
  append(body,
    h('nav', { class: 'repo-crumbs', 'aria-label': t('Путь к образу') }, h('ol', { class: 'crumbs' },
      h('li', {}, h('a', { href: '#/projects/' + encodeURIComponent(p.name) }, p.name)),
      h('li', {}, h('a', { href: levelHref }, t('Образы'))),
      h('li', {}, h('span', { 'aria-current': 'page' }, repo)))),
    head, watchStrip(p, repo, watchSlot),
    h('div', { class: 'toolbar' }, tagQ, h('label', { class: 'check' }, onlyTagged, t('Только с тегами')),
      h('span', { class: 'spacer' }), watchSlot, state.me ? scanAllButton(p) : null),
    list);
  api('GET', base + '/repositories/' + String(repo).split('/').map(encodeURIComponent).join('/')).then((r) => {
    clear(head).append(
      h('h2', { class: 'repo-title' }, folderIcon(), h('span', {}, repo)),
      h('p', { class: 'small muted' }, [nImages(Number(r.artifact_count) || 0), (Number(r.tag_count) || 0) + ' ' + plural(Number(r.tag_count) || 0, 'тег', 'тега', 'тегов'), fmtBytes(r.size)].join(' · ')));
    const cmd = repoPullCommand(registryHost(), p.name, repo, r.latest);
    if (cmd) head.append(codeBlock((p.public ? '' : 'docker login ' + shq(registryHost()) + '\n') + cmd, 'shell'));
  }).catch(() => { clear(head).append(h('h2', { class: 'repo-title' }, folderIcon(), h('span', {}, repo))); });
  async function load() {
    clear(list).append(loading(t('Загрузка образов…')));
    const qs = new URLSearchParams({ category: 'images', format: 'docker', repository: repo, page: String(page), page_size: String(REPO_IMAGES_PAGE_SIZE) });
    if (tagQ.value.trim()) qs.set('tag', tagQ.value.trim());
    if (onlyTagged.checked) qs.set('tagged', '1');
    let res;
    try {
      res = await api('GET', base + '/artifacts?' + qs);
    } catch (e) {
      clear(list).append(errorState(e, load));
      return;
    }
    clear(list);
    const items = (res.items || []).filter((a) => a.format === 'docker' && a.name === repo);
    if (!items.length) {
      list.append(tagQ.value.trim() || onlyTagged.checked
        ? stateBox({ title: t('Ничего не найдено'), text: t('Измените строку поиска или фильтр.'), actions: [h('button', { type: 'button', onclick: () => { tagQ.value = ''; onlyTagged.checked = false; page = 1; load(); } }, t('Сбросить фильтр'))] })
        : stateBox({ title: t('Образов нет'), text: t('В репозитории {name} не осталось образов.', { name: repo }), actions: [h('a', { class: 'btn', href: levelHref }, t('Все образы проекта'))] }));
      return;
    }
    append(list, imageTable(items, load, p), pager(page, Math.ceil((Number(res.total) || 0) / REPO_IMAGES_PAGE_SIZE), res.total, (n) => { page = n; load(); }));
    if (focus) {
      const want = focus;
      focus = null;
      const btns = [...list.querySelectorAll('button.expander')];
      // A platform digest (package inventories come from platform scans)
      // opens the index that lists it.
      const parent = want.digest ? items.find((x) => x.metadata && Array.isArray(x.metadata.manifests) &&
        x.metadata.manifests.some((d) => d && d.digest === want.digest)) : null;
      const btn = btns.find((b) => (want.id && b.dataset.id === want.id) || (want.digest && b.dataset.version === want.digest)) ||
        (parent ? btns.find((b) => b.dataset.id === String(parent.id)) : null);
      if (btn) {
        btn.click();
        btn.focus({ preventScroll: true });
        btn.scrollIntoView({ block: 'center', behavior: reducedMotion() ? 'auto' : 'smooth' });
      }
    }
  }
  let timer;
  tagQ.addEventListener('input', () => {
    clearTimeout(timer);
    timer = setTimeout(() => { setHashParam('tag', tagQ.value.trim()); page = 1; load(); }, 300);
  });
  onlyTagged.addEventListener('change', () => { setHashParam('tagged', onlyTagged.checked ? '1' : ''); page = 1; load(); });
  await load();
}

// imageTable: one row per image of a repository; a row expands into the
// image detail (platforms, layers, auxiliary manifests, how to pull).
function imageTable(items, reload, p) {
  const cols = [t('Теги'), 'Digest', t('Размер'), t('Платформы'), t('Уязвимости'), t('Загружен')];
  const tbody = h('tbody', {});
  for (const a of items) tbody.append(...imageRows(a, reload, p, cols));
  return h('div', { class: 'table-wrap' }, h('table', { class: 'images stack-sm' },
    h('thead', {}, h('tr', {}, cols.map((c, i) => h('th', { scope: 'col', class: i === 2 ? 'num' : null }, c, i === 4 ? [' ', cveLegend({ hidden: true })] : null)),
      h('th', { class: 'actions' }, h('span', { class: 'sr-only' }, t('Действия'))))),
    tbody));
}

function imageRows(a, reload, p, cols) {
  const detail = h('tr', { class: 'detail hidden' }, h('td', { colspan: cols.length + 1, class: 'detail-cell' }));
  detail.id = 'image-detail-' + a.id + '-' + (++artifactRowSeq);
  const tags = Array.isArray(a.tags) ? a.tags : [];
  const ref = a.name + (tags.length ? ':' + tags[0] : '@' + shortDigest(a.version));
  const chev = h('span', { class: 'chev', 'aria-hidden': 'true' }, '▸');
  const expander = h('button', {
    type: 'button', class: 'link expander', 'aria-expanded': 'false', 'aria-controls': detail.id,
    'aria-label': t('Подробнее об образе {ref}', { ref }), 'data-id': String(a.id), 'data-version': a.version,
  }, chev, h('span', { class: 'chips tags' }, tags.length ? tags.map((tg) => badge(tg, 'tag')) : badge(t('без тега'), 'untagged')));
  const toggle = async () => {
    const open = !detail.classList.contains('hidden');
    detail.classList.toggle('hidden', open);
    expander.setAttribute('aria-expanded', open ? 'false' : 'true');
    chev.textContent = open ? '▸' : '▾';
    if (!open) await renderArtifactDetail(a, detail.firstChild, p);
  };
  expander.addEventListener('click', toggle);
  const openVulns = async () => {
    if (detail.classList.contains('hidden')) await toggle();
    const hd = detail.querySelector('.vuln-h');
    if (hd) { hd.scrollIntoView({ block: 'start', behavior: reducedMotion() ? 'auto' : 'smooth' }); hd.focus({ preventScroll: true }); }
  };
  const role = p.current_user_role;
  const mayScan = canAct(state.me, p.name, 'scan', role);
  const scanBtn = h('button', {
    type: 'button', class: 'sm', 'aria-label': t('Сканировать {name}', { name: ref }),
    onclick: async () => {
      const r = await attempt(() => api('POST', '/api/v1/artifacts/' + a.id + '/scan'), t('Сканирование запущено'));
      if (r !== undefined) { detail.classList.add('hidden'); setTimeout(toggle, 1500); }
    },
  }, t('Сканировать'));
  const delBtn = h('button', {
    type: 'button', class: 'sm danger', 'aria-label': t('Удалить {name}', { name: ref }),
    onclick: async () => {
      const text = [a.name + '@' + shortDigest(a.version),
        t('Манифест и теги') + (tags.length ? ' (' + tags.join(', ') + ')' : '') + t(' будут удалены; сборки, которые скачивают этот образ, перестанут работать. Действие необратимо.')];
      const ok = await confirmDialog(t('Удалить образ?'), text, t('Удалить навсегда'), true);
      if (!ok) return;
      const r = await attempt(() => api('DELETE', '/api/v1/artifacts/' + a.id), t('Удалено: ') + ref);
      if (r !== undefined) reload();
    },
  }, t('Удалить'));
  guardAction(scanBtn, mayScan);
  guardAction(delBtn, canAct(state.me, p.name, 'delete', role));
  const plat = imagePlatformSummary(a.metadata);
  const platEl = !plat ? h('span', { class: 'muted' }, '—')
    : plat.list.length > 1 ? h('span', { class: 'badge plat plat-sum', title: plat.list.join(', '), 'aria-label': t('Платформы: {list}', { list: plat.list.join(', ') }) }, plat.label)
      : badge(plat.label, 'plat');
  const cves = a.scan === undefined ? h('span', { class: 'muted' }, '—') : cveCircles(a.scan, { onOpen: openVulns });
  const row = h('tr', {},
    h('td', { class: 'img-tags', 'data-label': cols[0] }, expander),
    h('td', { 'data-label': cols[1] }, digestCell(a.digest || a.version)),
    h('td', { class: 'meta num', 'data-label': cols[2], title: plat && plat.list.length > 1 ? t('Сумма платформ образа') : null }, fmtBytes(imageSize(a))),
    h('td', { 'data-label': cols[3] }, platEl),
    h('td', { class: 'cve-cell wrap', 'data-label': cols[4] }, h('div', { class: 'cve-line' }, cves, a.scan ? maxScore(a.scan) : null)),
    h('td', { class: 'meta', 'data-label': cols[5] }, h('div', {}, fmtDate(a.updated_at)), pushedBy(a.pushed_by)),
    h('td', { class: 'actions' }, state.me ? scanBtn : null, state.me ? delBtn : null));
  return [row, detail];
}

// sortArtifacts returns a sorted copy; ties keep a stable order by id.
function sortArtifacts(items, key, dir) {
  const getters = {
    name: (a) => String(a.name || ''),
    version: (a) => String(a.version || ''),
    // Images: an index weighs its platforms (total_size), not its manifest.
    size: (a) => Number(a.total_size ?? a.size) || 0,
    pushed: (a) => Date.parse(a.updated_at || a.created_at || '') || 0,
  };
  const val = getters[key];
  if (!val) return items.slice();
  const cmp = (x, y) => {
    const a = val(x);
    const b = val(y);
    return typeof a === 'number' ? a - b : a.localeCompare(b, 'ru', { numeric: true, sensitivity: 'base' });
  };
  return items.slice().sort((x, y) => (dir === 'desc' ? -cmp(x, y) : cmp(x, y)) || (Number(x.id) || 0) - (Number(y.id) || 0));
}

// artifactTable renders a sortable table (client-side, current page).
// opts: {showProject, hideFormat, project, sort: {key, dir} (kept by caller)}.
function artifactTable(items, reload, opts) {
  opts = opts || {};
  const sort = opts.sort || { key: null, dir: 'asc' };
  const wrap = h('div', { class: 'table-wrap' });
  const cols = [
    opts.showProject ? { label: t('Проект') } : null,
    opts.hideFormat ? null : { label: t('Формат') },
    { label: t('Имя'), key: 'name' },
    { label: t('Версия / теги'), key: 'version' },
    { label: t('Размер'), key: 'size' },
    { label: t('Уязвимости'), legend: true },
    { label: t('Загрузил') },
    { label: t('Загружен'), key: 'pushed' },
    { label: t('Действия'), sr: true },
  ].filter(Boolean);
  function draw() {
    const rows = sortArtifacts(items, sort.key, sort.dir);
    const tbody = h('tbody', {});
    for (const a of rows) tbody.append(...artifactRows(a, reload, opts, cols.length));
    const head = h('tr', {}, cols.map((c) => {
      if (c.sr) return h('th', { class: 'actions' }, h('span', { class: 'sr-only' }, c.label));
      if (!c.key) return h('th', { scope: 'col' }, c.label, c.legend ? [' ', cveLegend({ hidden: true })] : null);
      const active = sort.key === c.key;
      const btn = h('button', { type: 'button', class: 'sort' }, c.label,
        h('span', { class: 'sort-ind', 'aria-hidden': 'true' }, active ? (sort.dir === 'asc' ? '▲' : '▼') : '↕'));
      btn.addEventListener('click', () => {
        if (sort.key === c.key) sort.dir = sort.dir === 'asc' ? 'desc' : 'asc';
        else { sort.key = c.key; sort.dir = c.key === 'pushed' || c.key === 'size' ? 'desc' : 'asc'; }
        draw();
        const again = wrap.querySelector('th[data-key="' + c.key + '"] button');
        if (again) again.focus();
      });
      return h('th', { scope: 'col', 'data-key': c.key, 'aria-sort': active ? (sort.dir === 'asc' ? 'ascending' : 'descending') : 'none' }, btn);
    }));
    clear(wrap).append(h('table', {}, h('thead', {}, head), tbody));
  }
  draw();
  return wrap;
}

let artifactRowSeq = 0;
function artifactRows(a, reload, opts, ncols) {
  const detail = h('tr', { class: 'detail hidden' }, h('td', { colspan: ncols, class: 'detail-cell' }));
  const version = a.format === 'docker' ? h('span', { class: 'mono', title: a.version }, shortDigest(a.version)) : h('span', { class: 'mono' }, a.version);
  const tags = (a.tags || []).map((tg) => badge(tg, 'tag'));
  // A multi-arch image lists its platforms (from the index metadata).
  const plats = a.format === 'docker' ? imagePlatforms(a.metadata) : [];
  // The name is the disclosure control for the detail row (how to fetch,
  // files, vulnerabilities).
  const chev = h('span', { class: 'chev', 'aria-hidden': 'true' }, '▸');
  detail.id = 'artifact-detail-' + a.id + '-' + (++artifactRowSeq);
  const nameBtn = h('button', {
    type: 'button', class: 'link expander', 'aria-expanded': 'false', 'aria-controls': detail.id, title: t('Подробнее и как скачать'),
    'data-name': a.name, 'data-version': a.version,
  }, chev, a.name);
  const toggle = async () => {
    const open = !detail.classList.contains('hidden');
    detail.classList.toggle('hidden', open);
    nameBtn.setAttribute('aria-expanded', open ? 'false' : 'true');
    chev.textContent = open ? '▸' : '▾';
    if (!open) await renderArtifactDetail(a, detail.firstChild, opts.project);
  };
  // The CVE circles open the detail and bring its vulnerability list into view.
  const openVulns = async () => {
    if (detail.classList.contains('hidden')) await toggle();
    const hd = detail.querySelector('.vuln-h');
    if (hd) { hd.scrollIntoView({ block: 'start', behavior: reducedMotion() ? 'auto' : 'smooth' }); hd.focus({ preventScroll: true }); }
  };
  nameBtn.addEventListener('click', toggle);
  const scanBtn = h('button', {
    type: 'button', class: 'sm',
    onclick: async () => {
      const r = await attempt(() => api('POST', '/api/v1/artifacts/' + a.id + '/scan'), t('Сканирование запущено'));
      if (r !== undefined) { detail.classList.add('hidden'); setTimeout(toggle, 1500); }
    },
  }, t('Сканировать'));
  const label = a.name + (a.format === 'docker' ? '@' + shortDigest(a.version) : ' ' + a.version);
  const delBtn = h('button', {
    type: 'button', class: 'sm danger', 'aria-label': t('Удалить {name}', { name: label }),
    onclick: async () => {
      const text = [label, a.format === 'docker'
        ? t('Манифест и теги') + (tags.length ? ' (' + (a.tags || []).join(', ') + ')' : '') + t(' будут удалены; сборки, которые скачивают этот образ, перестанут работать. Действие необратимо.')
        : t('Файлы версии будут удалены из хранилища; установка этой версии перестанет работать. Действие необратимо.')];
      const ok = await confirmDialog(a.format === 'docker' ? t('Удалить образ?') : t('Удалить версию пакета?'), text, t('Удалить навсегда'), true);
      if (!ok) return;
      const r = await attempt(() => api('DELETE', '/api/v1/artifacts/' + a.id), t('Удалено: ') + label);
      if (r !== undefined) reload();
    },
  }, t('Удалить'));
  const role = opts.project && opts.project.name === a.project ? opts.project.current_user_role : undefined;
  // Older servers do not send "scan" in list items: show a dash, not "not scanned".
  const cves = a.scan === undefined ? h('span', { class: 'muted' }, '—') : cveCircles(a.scan, { onOpen: openVulns });
  guardAction(scanBtn, canAct(state.me, a.project, 'scan', role));
  guardAction(delBtn, canAct(state.me, a.project, 'delete', role));
  const row = h('tr', {},
    opts.showProject ? h('td', {}, h('a', { href: '#/projects/' + encodeURIComponent(a.project) }, a.project)) : null,
    opts.hideFormat ? null : h('td', {}, chip(a.format)),
    h('td', {}, nameBtn),
    h('td', {}, version, tags.length ? h('div', { class: 'chips tags' }, tags) : null,
      plats.length ? h('div', { class: 'chips plats', 'aria-label': t('Платформы: {list}', { list: plats.join(', ') }) },
        plats.slice(0, 4).map((x) => badge(x, 'plat')), plats.length > 4 ? badge('+' + (plats.length - 4), 'plat') : null) : null),
    h('td', { class: 'meta num', title: plats.length ? t('Сумма платформ образа') : null }, fmtBytes(imageSize(a))),
    h('td', { class: 'cve-cell' }, cves, a.scan ? maxScore(a.scan) : null),
    h('td', { class: 'meta' }, h('span', { class: 'clip', title: a.pushed_by || '' }, a.pushed_by || '—')),
    h('td', { class: 'meta' }, fmtDate(a.updated_at)),
    h('td', { class: 'actions' }, state.me ? scanBtn : null, state.me ? delBtn : null));
  return [row, detail];
}

// installSnippets returns [{label, text}] — the command(s) to fetch exactly
// this artifact, built from the server's external URL. Non-public projects
// get a credentials placeholder.
//
// R8-1: names and versions may come from an upstream proxy (e.g. a Packagist
// branch "dev-x'$(…)'"), so every interpolated value is shell-quoted, and a
// snippet whose values contain control characters or anything outside a
// conservative per-format allowlist is not rendered at all ({label, error}
// instead of text) — the command must stay harmless even when pasted into
// something that does not honour quoting. The helpers are local so that the
// function is self-contained (the regression test evaluates it alone).
function installSnippets(a, proj) {
  const shq = (s) => "'" + String(s).replaceAll("'", "'\\''") + "'";
  const CTRL = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/;
  const REFUSED = t('команда не показана: недопустимые символы в имени/версии');
  const ok = (re, ...vals) => vals.every((v) => typeof v === 'string' && v !== '' && !CTRL.test(v) && re.test(v));
  const ext = externalURL();
  const host = registryHost();
  const hostOnly = host.split(':')[0];
  const isHTTP = ext.startsWith('http:');
  const isPublic = !!(proj && proj.public);
  const user = state.me ? state.me.name : 'USER';
  const project = String(a.project || '');
  const name = String(a.name || '');
  const version = String(a.version || '');
  // Values the server controls (host, user, project) are quoted too; a
  // control character anywhere refuses the snippet.
  const common = [ext, host, user, project].every((v) => !CTRL.test(v)) && /^[A-Za-z0-9._-]+$/.test(project);
  const refuse = (label) => [{ label, text: null, error: REFUSED }];
  const repo = (fmt) => ext + '/repository/' + fmt + '/' + project;
  const withCreds = (url) => (isPublic ? url : url.replace(/^(https?:\/\/)/, '$1' + encodeURIComponent(user) + t(':ПАРОЛЬ@')));
  const login = isPublic ? '' : 'docker login ' + shq(host) + ' -u ' + shq(user) + '\n';
  switch (a.format) {
    case 'docker': {
      const repoRE = /^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*(?:\/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*$/;
      const tagRE = /^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$/;
      const digestRE = /^[a-z0-9]+(?:[.+_-][a-z0-9]+)*:[a-fA-F0-9]{32,}$/;
      const ref = host + '/' + project + '/' + name;
      const digest = String(a.digest || a.version || '');
      if (!common || !ok(repoRE, name) || !ok(digestRE, digest) || !/^[A-Za-z0-9.[\]:-]+$/.test(host)) return refuse('docker');
      const out = [];
      const tag = (a.tags || []).find((tg) => ok(tagRE, tg));
      if (tag) out.push({ label: t('По тегу'), text: login + 'docker pull ' + shq(ref + ':' + tag) });
      out.push({ label: t('По digest (неизменяемо)'), text: (tag ? '' : login) + 'docker pull ' + shq(ref + '@' + digest) });
      return out;
    }
    case 'pypi': {
      // PEP 508 name, PEP 440 version (public + local part).
      if (!common || !ok(/^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$/, name) || !ok(/^[A-Za-z0-9._+!-]+$/, version)) return refuse('pip');
      return [{
        label: 'pip',
        text: 'pip install --index-url ' + shq(withCreds(repo('pypi')) + '/simple/') + (isHTTP ? ' --trusted-host ' + shq(hostOnly) : '') + ' ' + shq(name + '==' + version),
      }];
    }
    case 'composer': {
      const re = /^[A-Za-z0-9._/+-]+$/;
      if (!common || !ok(re, name, version)) return refuse('Composer');
      return [{
        label: 'Composer',
        text: 'composer config ' + shq('repositories.' + project) + ' composer ' + shq(repo('composer')) + (isHTTP ? '\ncomposer config secure-http false' : '') +
          (isPublic ? '' : '\ncomposer config ' + shq('http-basic.' + hostOnly) + ' ' + shq(user) + t(' ПАРОЛЬ')) +
          '\ncomposer require ' + shq(name + ':' + version),
      }];
    }
    case 'go': {
      if (!common || !ok(/^[A-Za-z0-9._~/+-]+$/, name) || !ok(/^v[A-Za-z0-9._+-]+$/, version)) return refuse('Go');
      return [{
        label: 'Go',
        text: 'GOPROXY=' + shq(withCreds(repo('go')) + ',https://proxy.golang.org,direct') + ' \\\nGONOSUMDB=' + shq(name) + (isHTTP ? ' GOINSECURE=' + shq(host) : '') + ' \\\ngo get ' + shq(name + '@' + version),
      }];
    }
    case 'npm': {
      // npm name (optionally @scope/), strict semver version.
      if (!common || !ok(/^(?:@[a-z0-9~][a-z0-9._~-]*\/)?[A-Za-z0-9~][A-Za-z0-9._~-]*$/, name) || !ok(/^[0-9A-Za-z.+-]+$/, version)) return refuse('npm');
      const reg = repo('npm') + '/';
      const auth = isPublic ? '' : 'npm config set ' + shq(reg.replace(/^https?:/, '') + ':_auth') + ' "$(printf %s ' + shq(user + t(':ПАРОЛЬ')) + ' | base64)"\n';
      return [
        { label: 'npm', text: auth + 'npm install ' + shq(name + '@' + version) + ' --registry=' + shq(reg) },
        { label: 'pnpm', text: auth + 'pnpm add ' + shq(name + '@' + version) + ' --registry=' + shq(reg) },
      ];
    }
    default:
      return [];
  }
}

async function renderArtifactDetail(a, cell, proj) {
  clear(cell).append(loading(t('Загрузка сведений…'), 3));
  let full = a;
  let vulns = null;
  let vulnErr = null;
  const [fr, vr] = await Promise.allSettled([api('GET', '/api/v1/artifacts/' + a.id), api('GET', '/api/v1/artifacts/' + a.id + '/vulnerabilities')]);
  if (fr.status === 'fulfilled' && fr.value) full = fr.value;
  if (vr.status === 'fulfilled') vulns = vr.value; else vulnErr = vr.reason;
  const project = proj || (state.projects || []).find((x) => x.name === a.project) || null;
  clear(cell);
  const snippets = installSnippets(Object.assign({}, a, full, { project: a.project, tags: full.tags || a.tags }), project);
  const left = h('div', { class: 'detail-main' });
  if (snippets.length) {
    append(left, h('h3', {}, t('Как скачать')),
      project && !project.public ? h('p', { class: 'hint' }, t('Вместо ПАРОЛЬ подставьте пароль или секрет робота с правом pull.')) : null,
      snippets.map((s) => (s.error ? h('p', { class: 'inline-error' }, s.label + ': ' + s.error) : codeBlock(s.text, s.label))));
  }
  const isImage = full.format === 'docker' || a.format === 'docker';
  const platform = isImage && (full.os || full.architecture) ? platformLabel(full) : '';
  const side = h('div', { class: 'detail-side' }, h('h3', {}, t('Сведения')), h('dl', { class: 'kv' },
    full.digest ? [h('dt', {}, 'Digest'), h('dd', { class: 'mono' }, full.digest)] : null,
    full.media_type ? [h('dt', {}, 'Media type'), h('dd', { class: 'mono' }, full.media_type)] : null,
    platform ? [h('dt', {}, t('Платформа')), h('dd', { class: 'mono' }, platform)] : null,
    [h('dt', {}, t('Размер')), h('dd', {}, fmtBytes(isImage ? imageSize(full) : full.size))],
    isImage && full.config ? [h('dt', {}, 'Config'), h('dd', {}, digestCell(full.config))] : null,
    isImage && full.created ? [h('dt', {}, t('Собран')), h('dd', {}, fmtDate(full.created))] : null,
    [h('dt', {}, t('Загрузил')), h('dd', {}, full.pushed_by || '—')],
    [h('dt', {}, t('Создан')), h('dd', {}, fmtDate(full.created_at))]));
  cell.append(h('div', { class: 'detail-grid' }, left, side));
  if (isImage) {
    const role = project && project.name === a.project ? project.current_user_role : undefined;
    const mayScan = !!state.me && canAct(state.me, a.project, 'scan', role);
    append(cell, imageStructure(full, mayScan, () => setTimeout(() => renderArtifactDetail(a, cell, proj), 1500)));
  }
  if (full.files && full.files.length) {
    cell.append(h('h3', {}, t('Файлы')), h('div', { class: 'table-wrap' }, h('table', { class: 'vulns' },
      h('thead', {}, h('tr', {}, h('th', {}, t('Файл')), h('th', {}, t('Размер')), h('th', {}, 'SHA-256'))),
      h('tbody', {}, full.files.map((f) => h('tr', {}, h('td', { class: 'mono' }, f.filename), h('td', {}, fmtBytes(f.size)),
        h('td', { class: 'mono' }, f.sha256)))))));
  }
  cell.append(h('h3', { class: 'vuln-h', tabindex: '-1' }, t('Уязвимости')));
  if (vulnErr) { cell.append(h('p', { class: 'muted small' }, errText(vulnErr))); return; }
  const rep = vulns && vulns.report;
  if (!rep) { cell.append(h('p', { class: 'muted small' }, t('Артефакт ещё не сканировался.'))); return; }
  const status = { pending: t('в очереди'), running: t('выполняется'), success: t('завершено'), error: t('ошибка') }[rep.status] || rep.status;
  cell.append(h('p', { class: 'small' }, t('Последнее сканирование: '), badge(status, rep.status === 'success' ? 'ok' : rep.status === 'error' ? 'off' : ''),
    ' ', rep.scanner || '', ' · ', fmtDate(rep.finished_at || rep.created_at),
    rep.error ? h('span', { class: 'inline-error', style: 'display:block' }, rep.error) : null));
  const src = rep.status === 'success' ? rep : vulns.last_success;
  if (src && src.summary) {
    const sums = SEVERITIES.filter((s) => src.summary[s]).map((s) => sevBadge(s, src.summary[s]));
    cell.append(h('div', { class: 'chips' }, sums.length ? sums : badge(t('уязвимостей не найдено'), 'ok')));
  }
  const list = sortVulns((vulns && vulns.vulnerabilities) || []);
  if (list.length) {
    cell.append(h('div', { class: 'table-wrap', style: 'margin-top:8px' }, h('table', { class: 'vulns' },
      h('thead', {}, h('tr', {}, h('th', {}, t('Важность')), h('th', { class: 'num', 'aria-sort': 'descending' }, t('Балл')), h('th', {}, 'ID'), h('th', {}, t('Пакет')), h('th', {}, t('Версия')),
        h('th', {}, t('Исправлено в')), h('th', {}, t('Описание')))),
      h('tbody', {}, list.map((v) => h('tr', {},
        h('td', {}, sevBadge(v.severity)),
        h('td', { class: 'num' }, scoreBadge(v)),
        h('td', { class: 'mono' }, safeLink(v.url, v.id)),
        h('td', {}, v.package || ''), h('td', { class: 'mono' }, v.installed_version || ''),
        h('td', { class: 'mono' }, v.fixed_version || '—'), h('td', { class: 'small' }, v.title || '')))))));
  }
}

// ---------- image structure (multi-arch indexes, layers) ----------
//
// The image list shows top-level images only; a multi-arch index carries its
// platforms (GET /api/v1/artifacts/{id}: platforms, layers, attestations).
// The pure helpers below are checked by the node test.

// isAttestationDesc: an index entry that is not a platform image (BuildKit
// attestations: the vnd.docker.reference.type annotation, platform
// unknown/unknown).
function isAttestationDesc(d) {
  if (!d || typeof d !== 'object') return false;
  const an = d.annotations && typeof d.annotations === 'object' ? d.annotations : {};
  if (an['vnd.docker.reference.type']) return true;
  const p = d.platform;
  return !!p && typeof p === 'object' && p.os === 'unknown' && p.architecture === 'unknown';
}
// platformLabel: "linux/arm64/v8" from {os, architecture, variant}.
function platformLabel(p) {
  if (!p || typeof p !== 'object') return '—';
  const parts = [p.os, p.architecture, p.variant].filter((x) => typeof x === 'string' && x !== '');
  return parts.length ? parts.join('/') : '—';
}
// imagePlatforms: the platform labels of an index from its list metadata
// (attestation entries skipped); [] for a single-platform image.
function imagePlatforms(meta) {
  const ms = meta && typeof meta === 'object' && Array.isArray(meta.manifests) ? meta.manifests : [];
  return ms.filter((d) => d && typeof d === 'object' && !isAttestationDesc(d)).map((d) => platformLabel(d.platform));
}
// imageSize: an index weighs its manifest plus its platforms (total_size from
// the server); anything else (and older servers) its own size.
function imageSize(a) {
  const v = a ? a.total_size : undefined;
  const n = v === undefined || v === null || v === '' ? NaN : Number(v);
  return Number.isFinite(n) && n >= 0 ? n : Math.max(0, Number(a && a.size) || 0);
}
// layerType: the short name of a layer media type ("tar+gzip", "tar.zstd",
// "in-toto", "foreign tar.gzip"); the last path part when unknown.
function layerType(mt) {
  const s = String(mt || '');
  if (!s) return '—';
  if (s === 'application/vnd.in-toto+json') return 'in-toto';
  const m = s.match(/\.(?:image\.layer\.(nondistributable\.)?v1|image\.rootfs\.(foreign\.)?diff)\.(.+)$/);
  if (m) return (m[1] || m[2] ? t('внешний') + ' ' : '') + m[3];
  return s.split('/').pop().replace(/^vnd\./, '');
}
// layersTotal: the summed size of layers (bad sizes count as 0).
function layersTotal(layers) {
  return (Array.isArray(layers) ? layers : []).reduce((n, l) => n + Math.max(0, Number(l && l.size) || 0), 0);
}
// attestationSummary: "provenance, SBOM" — the distinct kinds of an image's
// auxiliary manifests, in order of appearance.
function attestationSummary(list) {
  const names = { provenance: 'provenance', sbom: 'SBOM', signature: t('подпись'), attestation: t('аттестация') };
  const seen = [];
  for (const at of Array.isArray(list) ? list : []) {
    if (!at || typeof at !== 'object') continue;
    const kinds = Array.isArray(at.types) && at.types.length ? at.types : [at.type || 'attestation'];
    for (const k of kinds) {
      const name = Object.prototype.hasOwnProperty.call(names, k) ? names[k] : names.attestation;
      if (!seen.includes(name)) seen.push(name);
    }
  }
  return seen.join(', ');
}

// digestCell: the short digest (full one in the title) and a copy button.
function digestCell(dg) {
  dg = String(dg || '');
  return h('span', { class: 'dg' }, h('span', { class: 'mono', title: dg }, shortDigest(dg)),
    copyButton(dg, t('Копировать digest {digest}', { digest: shortDigest(dg) })));
}

// imgDisclosure: a collapsed-by-default disclosure button for panel (an
// element with an id, hidden until opened); build() fills target on the
// first opening.
let imgSeq = 0;
function imgDisclosure(label, panel, target, build) {
  panel.id = panel.id || 'img-disc-' + (++imgSeq);
  panel.hidden = true;
  const chev = h('span', { class: 'chev', 'aria-hidden': 'true' }, '▸');
  const btn = h('button', { type: 'button', class: 'disclosure', 'aria-expanded': 'false', 'aria-controls': panel.id }, label, ' ', chev);
  let built = false;
  btn.addEventListener('click', () => {
    const open = btn.getAttribute('aria-expanded') !== 'true';
    btn.setAttribute('aria-expanded', open ? 'true' : 'false');
    chev.textContent = open ? '▾' : '▸';
    if (open && !built) { built = true; append(target, build()); }
    panel.hidden = !open;
  });
  return btn;
}

// layersTable: index, short digest with copy, size and type of each layer,
// with the total.
function layersTable(layers) {
  const list = Array.isArray(layers) ? layers : [];
  return h('div', { class: 'table-wrap' }, h('table', { class: 'vulns layers' },
    h('thead', {}, h('tr', {}, h('th', { class: 'num' }, '#'), h('th', {}, 'Digest'), h('th', { class: 'num' }, t('Размер')), h('th', {}, t('Тип')))),
    h('tbody', {}, list.map((l, i) => h('tr', {},
      h('td', { class: 'num' }, String(i + 1)),
      h('td', {}, digestCell(l.digest)),
      h('td', { class: 'num' }, fmtBytes(l.size)),
      h('td', { class: 'mono small', title: l.media_type || '' }, layerType(l.media_type))))),
    h('tfoot', {}, h('tr', {}, h('td', {}), h('th', { scope: 'row' }, t('Итого: {n}', { n: list.length })),
      h('td', { class: 'num' }, fmtBytes(layersTotal(list))), h('td', {})))));
}

// imageStructure renders the platforms of an index (each with a «Слои»
// disclosure and its own scan), the layers of a single image, and the
// auxiliary manifests (attestations, signatures) behind a disclosure.
// onScanned is called after a platform scan was started.
function imageStructure(full, mayScan, onScanned) {
  const out = [];
  const plats = Array.isArray(full.platforms) ? full.platforms : [];
  if (plats.length) {
    out.push(h('h3', {}, t('Платформы')));
    const tbody = h('tbody', {});
    for (const p of plats) {
      const layers = Array.isArray(p.layers) ? p.layers : [];
      const td = h('td', { colspan: 5, class: 'layers-cell' });
      const lrow = h('tr', { class: 'layers-row' }, td);
      const lbtn = layers.length ? imgDisclosure(t('Слои ({n})', { n: layers.length }), lrow, td, () => layersTable(layers)) : null;
      const scanBtn = p.artifact_id && mayScan ? h('button', {
        type: 'button', class: 'sm', 'aria-label': t('Сканировать {platform}', { platform: platformLabel(p) }),
        onclick: async () => {
          const r = await attempt(() => api('POST', '/api/v1/artifacts/' + p.artifact_id + '/scan'), t('Сканирование запущено'));
          if (r !== undefined && onScanned) onScanned();
        },
      }, t('Сканировать')) : null;
      const cves = p.artifact_id ? cveCircles(p.scan || null)
        : h('span', { class: 'muted small' }, t('манифест не загружен'));
      tbody.append(h('tr', {},
        h('th', { scope: 'row', class: 'mono' }, platformLabel(p)),
        h('td', {}, digestCell(p.digest)),
        h('td', { class: 'num' }, fmtBytes(p.size)),
        h('td', { class: 'cve-cell' }, cves, p.scan ? maxScore(p.scan) : null),
        h('td', { class: 'actions' }, lbtn, scanBtn)));
      if (lbtn) tbody.append(lrow);
    }
    out.push(h('div', { class: 'table-wrap' }, h('table', { class: 'vulns platforms' },
      h('thead', {}, h('tr', {}, h('th', {}, t('Платформа')), h('th', {}, 'Digest'), h('th', { class: 'num' }, t('Размер')),
        h('th', {}, t('Уязвимости'), ' ', cveLegend({ hidden: true })), h('th', { class: 'actions' }, h('span', { class: 'sr-only' }, t('Действия'))))),
      tbody)));
  } else if (Array.isArray(full.layers) && full.layers.length) {
    const panel = h('div', { class: 'layers-panel' });
    out.push(h('div', { class: 'img-layers' },
      imgDisclosure(t('Слои ({n})', { n: full.layers.length }) + ' · ' + fmtBytes(layersTotal(full.layers)), panel, panel, () => layersTable(full.layers)), panel));
  }
  const atts = Array.isArray(full.attestations) ? full.attestations : [];
  if (atts.length) {
    const panel = h('div', { class: 'aux-panel' });
    const kinds = { provenance: 'provenance', sbom: 'SBOM', signature: t('подпись'), attestation: t('аттестация') };
    const kindOfAtt = (at) => attestationSummary([at]) || kinds.attestation;
    out.push(h('div', { class: 'img-aux small' },
      h('span', { class: 'muted' }, t('Служебные манифесты: {list}', { list: attestationSummary(atts) })), ' ',
      imgDisclosure(t('служебные манифесты ({n})', { n: atts.length }), panel, panel, () => h('ul', { class: 'aux-list' }, atts.map((at) => h('li', {},
        h('span', { class: 'badge' }, kindOfAtt(at)), ' ', digestCell(at.digest),
        at.for_digest ? h('span', { class: 'muted' }, ' ' + t('для {digest}', { digest: shortDigest(at.for_digest) })) : null)))),
      panel));
  }
  return out;
}

function safeLink(url, text) {
  if (url && /^https?:\/\//i.test(url)) return h('a', { href: url, target: '_blank', rel: 'noopener noreferrer' }, text || url);
  return text || '';
}

// ---------- members ----------

async function tabMembers(p, body, canManage) {
  const base = '/api/v1/projects/' + encodeURIComponent(p.name) + '/members';
  const gbase = '/api/v1/projects/' + encodeURIComponent(p.name) + '/group-members';
  const [members, groups, defs] = await Promise.all([api('GET', base), api('GET', gbase).catch(() => []), roleDefs().catch(() => null)]);
  const reload = () => { clear(body); tabMembers(p, body, canManage).catch((e) => body.append(errorState(e))); };
  const roleIds = projectRoleIds(defs);
  const roleSelect = (value, label) => {
    const ids = roleIds.includes(value) || !value ? roleIds : roleIds.concat([value]);
    return h('select', { 'aria-label': label }, ids.map((r) => h('option', { value: r, selected: r === value }, projectRoleTitle(r))));
  };
  const removeBtn = (what, onDo) => (canManage ? h('button', { type: 'button', class: 'sm danger', onclick: onDo }, what) : null);
  const rows = members.map((m) => {
    const sel = roleSelect(m.role, t('Роль {user}', { user: m.username }));
    sel.disabled = !canManage;
    sel.addEventListener('change', async () => {
      const r = await attempt(() => api('PUT', base + '/' + m.user_id, { role: sel.value }), t('Роль изменена'));
      if (r === undefined) sel.value = m.role; else m.role = sel.value;
    });
    return h('tr', {}, h('td', {}, m.username, m.source === 'idp' ? [' ', badge('SSO', 'kind')] : null), h('td', {}, sel),
      h('td', { class: 'actions' }, removeBtn(t('Исключить'), async () => {
        if (!await confirmDialog(t('Исключить участника?'), t('Пользователь {user} потеряет доступ к проекту {project}.', { user: m.username, project: p.name }), t('Исключить'), true)) return;
        if (await attempt(() => api('DELETE', base + '/' + m.user_id), t('Участник удалён')) !== undefined) reload();
      })));
  });
  append(body, members.length ? h('div', { class: 'table-wrap' }, h('table', {},
    h('thead', {}, h('tr', {}, h('th', {}, t('Пользователь')), h('th', {}, t('Роль')), h('th', {}, h('span', { class: 'sr-only' }, t('Действия'))))),
    h('tbody', {}, rows))) : stateBox({ title: t('Участников пока нет'), text: canManage ? t('Добавьте коллег ниже и выберите роль: разработчик может загружать, гость — только читать и скачивать.') : t('Участников добавляет администратор проекта.') }));
  if (canManage) {
    const uidUser = uid('mem');
    const user = h('input', { id: uidUser, type: 'text', placeholder: t('имя пользователя'), required: true, autocomplete: 'off' });
    const role = roleSelect('developer', t('Роль нового участника'));
    const addErr = formErrorBox();
    const addBtn = h('button', { class: 'primary', type: 'submit' }, t('Добавить'));
    append(body, h('form', {
      class: 'panel', style: 'margin-top:16px',
      onsubmit: async (ev) => {
        ev.preventDefault();
        const name = user.value.trim();
        const r = await submitInline(addBtn, addErr, async () => {
          try { return await api('POST', base, { username: name, role: role.value }); } catch (e) {
            if (e.status === 409) e.inlineText = t('{name} уже участник проекта — измените роль в таблице выше.', { name });
            if (e.status === 404 || e.status === 400) e.inlineText = e.status === 404 ? t('Пользователь «{name}» не найден. Проверьте логин.', { name }) : e.message;
            throw e;
          }
        }, t('Участник {name} добавлен', { name }), t('Добавление…'));
        if (r !== undefined) reload();
      },
    }, h('h3', {}, t('Добавить участника')), h('label', { for: uidUser, class: 'sr-only' }, t('Имя пользователя')),
    h('div', { class: 'row' }, user, role, addBtn), addErr));
  }

  // User groups as members: every member of the group gets the role.
  const groupRows = groups.map((g) => {
    const sel = roleSelect(g.role, t('Роль группы {group}', { group: g.group }));
    sel.disabled = !canManage;
    sel.addEventListener('change', async () => {
      const r = await attempt(() => api('PUT', gbase + '/' + g.group_id, { role: sel.value }), t('Роль изменена'));
      if (r === undefined) sel.value = g.role; else g.role = sel.value;
    });
    return h('tr', {},
      h('td', {}, hasCap('users') ? h('a', { href: '#/admin/user-groups/' + g.group_id }, g.group) : g.group),
      h('td', { class: 'meta' }, String(g.member_count ?? 0)), h('td', {}, sel),
      h('td', { class: 'actions' }, removeBtn(t('Исключить'), async () => {
        if (!await confirmDialog(t('Исключить группу?'), t('Участники группы {group} потеряют роль в проекте {project} (их собственные роли останутся).', { group: g.group, project: p.name }), t('Исключить'), true)) return;
        if (await attempt(() => api('DELETE', gbase + '/' + g.group_id), t('Группа исключена')) !== undefined) reload();
      })));
  });
  const gsec = h('div', { class: 'panel', style: 'margin-top:16px' }, h('h2', {}, t('Группы пользователей')),
    h('p', { class: 'hint' }, t('Роль группы получают все её участники. Если у пользователя несколько ролей в проекте (своя и групп), права складываются.')),
    groups.length ? h('div', { class: 'table-wrap' }, h('table', {},
      h('thead', {}, h('tr', {}, h('th', {}, t('Группа')), h('th', {}, t('Участников')), h('th', {}, t('Роль')), h('th', {}, h('span', { class: 'sr-only' }, t('Действия'))))),
      h('tbody', {}, groupRows))) : h('p', { class: 'muted small' }, t('Групп в проекте нет.')));
  if (canManage) {
    const gid = uid('mem');
    const listId = uid('mem');
    const gname = h('input', { id: gid, type: 'text', placeholder: t('название группы'), required: true, autocomplete: 'off', list: listId });
    const known = h('datalist', { id: listId });
    api('GET', '/api/v1/user-groups').then((all) => {
      for (const g of all || []) if (!groups.some((x) => x.group_id === g.id)) known.append(h('option', { value: g.name }));
    }).catch(() => {});
    const grole = roleSelect('developer', t('Роль группы'));
    const gErr = formErrorBox();
    const gBtn = h('button', { class: 'primary', type: 'submit' }, t('Добавить группу'));
    append(gsec, h('form', {
      onsubmit: async (ev) => {
        ev.preventDefault();
        const name = gname.value.trim();
        const r = await submitInline(gBtn, gErr, async () => {
          try { return await api('POST', gbase, { group: name, role: grole.value }); } catch (e) {
            if (e.status === 409) e.inlineText = t('Группа {name} уже в проекте — измените роль в таблице.', { name });
            if (e.status === 404) e.inlineText = t('Группа «{name}» не найдена.', { name });
            throw e;
          }
        }, t('Группа {name} добавлена', { name }), t('Добавление…'));
        if (r !== undefined) reload();
      },
    }, h('label', { for: gid, class: 'sr-only' }, t('Группа пользователей')), known,
    h('div', { class: 'row' }, gname, grole, gBtn), gErr));
  }
  append(body, gsec);
  append(body, h('div', { class: 'panel small muted', style: 'margin-top:16px' },
    h('b', {}, t('Права ролей. ')),
    t('Администратор — всё, включая настройки, участников и роботов; мейнтейнер — чтение, pull, push, удаление, сканирование; '),
    t('разработчик — чтение, pull, push; гость — чтение и pull; ограниченный гость — только pull.'),
    ' ', t('Собственные роли настраиваются в разделе «Доступ → Роли».')));
}

// ---------- robots ----------

// Robot name template (systeminfo robot_name_prefix / robot_name_separator;
// Harbor's robot$<project>+<name> by default). Names are built, never parsed.
const ROBOT_LEGACY = {
  prefix: 'robot$', separator: '+',
};
function robotTemplate() {
  const s = (typeof state !== 'undefined' && state.sys) || {};
  const str = (v, def) => (typeof v === 'string' && v ? v : def);
  return { prefix: str(s.robot_name_prefix, ROBOT_LEGACY.prefix), separator: str(s.robot_name_separator, ROBOT_LEGACY.separator) };
}
// robotFullName: the login of robot name in project ('' = system robot).
function robotFullName(tmpl, project, name) {
  return tmpl.prefix + (project ? project + tmpl.separator : '') + name;
}
// inRobotNamespace: name starts (ASCII case ignored) with the legacy or the
// current robot prefix — a robot login, never a user.
function inRobotNamespace(name, tmpl) {
  const n = String(name || '').toLowerCase();
  return n.startsWith(ROBOT_LEGACY.prefix) || (!!tmpl && !!tmpl.prefix && n.startsWith(tmpl.prefix.toLowerCase()));
}
// robotNameCell: a robot's full name with a copy button (CI variables).
function robotNameCell(name) {
  return h('div', { class: 'copy-line mono robot-name' }, h('span', {}, name), copyButton(name, t('Копировать имя {name}', { name })));
}
// robotNameHint: the live full name of the robot being created + copy button.
function robotNameHint(project, input) {
  const code = h('code', { class: 'mono', 'aria-live': 'polite' });
  const full = () => robotFullName(robotTemplate(), project, input.value.trim() || t('имя'));
  const draw = () => { code.textContent = full(); };
  input.addEventListener('input', draw);
  draw();
  return h('p', { class: 'hint copy-hint' }, t('Полное имя (логин): '), h('span', { class: 'copy-line' }, code, copyButton(full, t('Копировать имя'))));
}

// secretValue: a one-time value (login, secret) with its copy button inside
// the field, on the right.
function secretValue(value, label) {
  return h('div', { class: 'value-box' }, h('div', { class: 'value' }, value), copyButton(value, label));
}
function secretPanel(res) {
  return h('div', { class: 'panel secret', role: 'status' },
    h('h3', {}, t('Секрет робота {name}', { name: res.name })),
    h('p', {}, h('b', {}, t('Сохраните секрет сейчас — повторно он показан не будет.'))),
    secretValue(res.name, t('Копировать имя {name}', { name: res.name })),
    secretValue(res.secret, t('Копировать секрет')),
    h('p', { class: 'small muted' }, t('Срок действия: ') + (res.expires_at ? fmtDate(res.expires_at) : t('бессрочно'))),
    codeBlock('docker login ' + shq(registryHost()) + ' -u ' + shq(res.name) + ' -p ' + shq(res.secret), 'shell'));
}

function permCheckboxes(selected) {
  const boxes = {};
  const grid = h('div', { class: 'perm-grid' }, ACTIONS.map((a) => {
    boxes[a] = h('input', { type: 'checkbox', checked: selected.includes(a) });
    return h('label', { class: 'check' }, boxes[a], t(ACTION_LABELS[a]));
  }));
  return { grid, values: () => ACTIONS.filter((a) => boxes[a].checked) };
}

// opts.mixed: the admin list of all robots — system robots and project robots
// (marked «проектный», managed on the project's «Роботы» tab).
function robotsTable(robots, basePath, onChange, editPerms, opts) {
  opts = opts || {};
  if (!robots.length) return stateBox({ icon: '🤖', title: t('Роботов пока нет'), text: t('Robot-аккаунт — учётная запись для CI/CD и серверов: секрет вместо личного пароля и только нужные права.') });
  const rows = robots.map((rb) => {
    const status = rb.disabled ? badge(t('отключён'), 'off') : rb.expired ? badge(t('истёк'), 'off') : badge(t('активен'), 'ok');
    const perms = rb.permissions.map((p) => h('div', { class: 'small' }, h('b', {}, p.project === '*' ? t('все проекты') : p.project), ': ',
      p.actions.map((a) => t(ACTION_LABELS[a]) || a).join(', ')));
    const isProject = opts.mixed && rb.level === 'project' && rb.project;
    const kindCell = opts.mixed ? h('td', { 'data-label': t('Тип') }, isProject
      ? [badge(t('проектный'), 'kind'), ' ', h('a', { href: '#/projects/' + encodeURIComponent(rb.project) + '/robots', title: t('Проект {name}', { name: rb.project }) }, rb.project)]
      : badge(t('системный'), 'kind')) : null;
    if (isProject) {
      return h('tr', {},
        h('td', { class: 'rb-name' }, robotNameCell(rb.name), rb.description ? h('div', { class: 'small muted' }, rb.description) : null),
        kindCell,
        h('td', { 'data-label': t('Права') }, perms),
        h('td', { 'data-label': t('Статус') }, status),
        h('td', { class: 'meta', 'data-label': t('Истекает') }, rb.expires_at ? fmtDate(rb.expires_at) : t('бессрочно')),
        h('td', { class: 'actions' }, h('a', { class: 'btn sm', href: '#/projects/' + encodeURIComponent(rb.project) + '/robots' }, t('Открыть в проекте'))));
    }
    return h('tr', {},
      h('td', { class: 'rb-name' }, robotNameCell(rb.name), rb.description ? h('div', { class: 'small muted' }, rb.description) : null),
      kindCell,
      h('td', { 'data-label': t('Права') }, perms),
      h('td', { 'data-label': t('Статус') }, status),
      h('td', { class: 'meta', 'data-label': t('Истекает') }, rb.expires_at ? fmtDate(rb.expires_at) : t('бессрочно')),
      h('td', { class: 'actions' },
        editPerms ? h('button', { type: 'button', class: 'sm', onclick: () => editPerms(rb) }, t('Права')) : null,
        h('button', {
          type: 'button', class: 'sm',
          onclick: async () => {
            if (!await confirmDialog(t('Сгенерировать новый секрет?'), t('Старый секрет робота {name} сразу перестанет работать — обновите его в CI.', { name: rb.name }), t('Сгенерировать'))) return;
            const res = await attempt(() => api('POST', basePath + '/' + rb.id + '/refresh'));
            if (res) onChange(res);
          },
        }, t('Новый секрет')),
        h('button', {
          type: 'button', class: 'sm',
          onclick: async () => {
            if (await attempt(() => api('PUT', basePath + '/' + rb.id, { disabled: !rb.disabled }), rb.disabled ? t('Робот включён') : t('Робот отключён')) !== undefined) onChange();
          },
        }, rb.disabled ? t('Включить') : t('Отключить')),
        h('button', {
          type: 'button', class: 'sm danger',
          onclick: async () => {
            if (!await confirmDialog(t('Удалить робота?'), t('Робот {name} будет удалён, его секрет перестанет работать.', { name: rb.name }), t('Удалить'), true)) return;
            if (await attempt(() => api('DELETE', basePath + '/' + rb.id), t('Робот удалён')) !== undefined) onChange();
          },
        }, t('Удалить'))));
  });
  // stack-sm: on a narrow screen every robot is a card (name, details, then
  // the actions on their own line) instead of a table wider than the screen.
  return h('div', { class: 'table-wrap' }, h('table', { class: 'stack-sm robots' },
    h('thead', {}, h('tr', {}, h('th', {}, t('Имя')), opts.mixed ? h('th', {}, t('Тип')) : null, h('th', {}, t('Права')), h('th', {}, t('Статус')), h('th', {}, t('Истекает')), h('th', {}, h('span', { class: 'sr-only' }, t('Действия'))))),
    h('tbody', {}, rows)));
}

function durationSelect(id) {
  return h('select', { id },
    h('option', { value: '30' }, t('30 дней')), h('option', { value: '7' }, t('7 дней')), h('option', { value: '90' }, t('90 дней')),
    h('option', { value: '365' }, t('1 год')), h('option', { value: '-1' }, t('Бессрочно')));
}

async function tabRobots(p, body) {
  const base = '/api/v1/projects/' + encodeURIComponent(p.name) + '/robots';
  const secretBox = h('div', {});
  const listBox = h('div', {});
  async function reload(secretRes) {
    if (secretRes) clear(secretBox).append(secretPanel(secretRes));
    const robots = await api('GET', base);
    clear(listBox).append(robotsTable(robots, base, (res) => reload(res).catch((e) => toast(errText(e), true)), editPerms));
  }
  function editPerms(rb) {
    const cur = (rb.permissions[0] && rb.permissions[0].actions) || [];
    const pc = permCheckboxes(cur);
    const form = h('form', {
      class: 'panel',
      onsubmit: async (ev) => {
        ev.preventDefault();
        if (await attempt(() => api('PUT', base + '/' + rb.id, { permissions: [{ project: p.name, actions: pc.values() }] }), t('Права обновлены')) !== undefined) {
          clear(secretBox);
          reload();
        }
      },
    }, h('h3', {}, t('Права робота {name}', { name: rb.name })), pc.grid,
    h('div', { class: 'form-actions' }, h('button', { class: 'primary', type: 'submit' }, t('Сохранить')),
      h('button', { type: 'button', onclick: () => clear(secretBox) }, t('Отмена'))));
    clear(secretBox).append(form);
    secretBox.scrollIntoView({ block: 'nearest' });
  }
  const ids = [uid('rb'), uid('rb'), uid('rb')];
  const name = h('input', { id: ids[0], type: 'text', placeholder: 'ci', required: true, autocomplete: 'off' });
  const desc = h('input', { id: ids[1], type: 'text', placeholder: t('Например: GitLab CI') });
  const dur = durationSelect(ids[2]);
  const pc = permCheckboxes(['read', 'pull']);
  const rbErr = formErrorBox();
  const rbBtn = h('button', { class: 'primary', type: 'submit' }, t('Создать робота'));
  const form = h('form', {
    class: 'panel', style: 'margin-top:16px',
    onsubmit: async (ev) => {
      ev.preventDefault();
      const res = await submitInline(rbBtn, rbErr, () => api('POST', base, {
        name: name.value.trim(), description: desc.value, duration_days: Number(dur.value),
        permissions: [{ project: p.name, actions: pc.values() }],
      }), t('Робот создан — сохраните секрет'), t('Создание…'));
      if (res) { name.value = ''; desc.value = ''; reload(res); }
    },
  }, h('h3', {}, t('Новый робот')),
  h('div', { class: 'form-grid' },
    h('div', {}, h('label', { for: ids[0] }, t('Имя')), name, robotNameHint(p.name, name)),
    h('div', {}, h('label', { for: ids[1] }, t('Описание')), desc),
    h('div', {}, h('label', { for: ids[2] }, t('Срок действия')), dur)),
  h('label', {}, t('Права в проекте')), pc.grid, rbErr,
  h('div', { class: 'form-actions' }, rbBtn));
  append(body, secretBox, listBox, form);
  await reload();
}

async function viewSystemRobots(ctx) {
  const base = '/api/v1/robots';
  ctx.render(pageHead({ title: t('Системные роботы'), crumbs: [[t('Администрирование')], [t('Системные роботы')]] }), loading());
  const projects = await api('GET', '/api/v1/projects');
  const secretBox = h('div', {});
  const listBox = h('div', {});
  async function reload(secretRes) {
    if (secretRes) clear(secretBox).append(secretPanel(secretRes));
    const robots = await api('GET', base + '?scope=all');
    clear(listBox).append(robotsTable(robots, base, (res) => reload(res).catch((e) => toast(errText(e), true)), editPerms, { mixed: true }));
  }
  function permRows(initial) {
    const box = h('div', {});
    const rows = [];
    function addRow(project, actions) {
      const sel = h('select', { 'aria-label': t('Проект') }, h('option', { value: '*' }, t('Все проекты (*)')),
        projects.map((p) => h('option', { value: p.name, selected: p.name === project }, p.name)));
      if (project === '*') sel.value = '*';
      const pc = permCheckboxes(actions);
      const row = { sel, pc };
      const el = h('div', { class: 'panel' }, h('div', { class: 'row' }, h('b', {}, t('Проект:')), sel, h('span', { class: 'spacer' }),
        h('button', { type: 'button', class: 'sm danger', onclick: () => { rows.splice(rows.indexOf(row), 1); el.remove(); } }, t('Убрать'))), pc.grid);
      rows.push(row);
      box.append(el);
    }
    (initial.length ? initial : [{ project: '*', actions: ['read', 'pull'] }]).forEach((p) => addRow(p.project, p.actions));
    return {
      el: h('div', {}, box, h('button', { type: 'button', class: 'sm', onclick: () => addRow('*', ['read', 'pull']) }, t('+ Добавить проект'))),
      values: () => rows.map((r) => ({ project: r.sel.value, actions: r.pc.values() })).filter((p) => p.actions.length),
    };
  }
  function editPerms(rb) {
    const pr = permRows(rb.permissions);
    clear(secretBox).append(h('form', {
      class: 'panel',
      onsubmit: async (ev) => {
        ev.preventDefault();
        if (await attempt(() => api('PUT', base + '/' + rb.id, { permissions: pr.values() }), t('Права обновлены')) !== undefined) {
          clear(secretBox);
          reload();
        }
      },
    }, h('h3', {}, t('Права робота {name}', { name: rb.name })), pr.el,
    h('div', { class: 'form-actions' }, h('button', { class: 'primary', type: 'submit' }, t('Сохранить')),
      h('button', { type: 'button', onclick: () => clear(secretBox) }, t('Отмена')))));
    secretBox.scrollIntoView({ block: 'nearest' });
  }
  const ids = [uid('srb'), uid('srb'), uid('srb')];
  const name = h('input', { id: ids[0], type: 'text', placeholder: 'builder', required: true, autocomplete: 'off' });
  const desc = h('input', { id: ids[1], type: 'text', placeholder: t('Описание') });
  const dur = durationSelect(ids[2]);
  let pr = permRows([]);
  const prBox = h('div', {}, pr.el);
  const srbErr = formErrorBox();
  const srbBtn = h('button', { class: 'primary', type: 'submit' }, t('Создать робота'));
  const form = h('form', {
    class: 'panel', style: 'margin-top:16px',
    onsubmit: async (ev) => {
      ev.preventDefault();
      const res = await submitInline(srbBtn, srbErr, () => api('POST', base, {
        name: name.value.trim(), description: desc.value, duration_days: Number(dur.value), permissions: pr.values(),
      }), t('Робот создан — сохраните секрет'), t('Создание…'));
      if (res) {
        name.value = ''; desc.value = '';
        pr = permRows([]);
        clear(prBox).append(pr.el);
        reload(res);
      }
    },
  }, h('h3', {}, t('Новый системный робот')),
  h('div', { class: 'form-grid' },
    h('div', {}, h('label', { for: ids[0] }, t('Имя')), name, robotNameHint('', name)),
    h('div', {}, h('label', { for: ids[1] }, t('Описание')), desc),
    h('div', {}, h('label', { for: ids[2] }, t('Срок действия')), dur)),
  h('label', {}, t('Права')), prBox, srbErr,
  h('div', { class: 'form-actions' }, srbBtn));
  ctx.render(pageHead({
    title: t('Системные роботы'), crumbs: [[t('Администрирование')], [t('Системные роботы')]],
    sub: t('Сервисные учётные записи с правами на несколько или все проекты (CI/CD, репликация, сканеры).'),
  }), secretBox, listBox, form);
  await reload();
}

// ---------- settings ----------

async function tabSettings(p, body, canManage) {
  if (canManage === false && typeof policySettings === 'function') { await policySettings(p, body); return; }
  await loadNav();
  const ids = { desc: uid('st'), group: uid('st'), sev: uid('st'), quota: uid('st'), kind: uid('st') };
  const kind = kindOf(p);
  const images = countOf(p, 'images');
  const desc = h('input', { id: ids.desc, type: 'text', value: p.description });
  const groupCtl = groupControl(ids.group, p.group_id, p.group_name, false);
  const vis = visibilityControl(visibilityOf(p));
  const kindSel = h('select', { id: ids.kind, 'aria-describedby': ids.kind + '-h' },
    h('option', { value: 'service', selected: kind === 'service' }, t(KIND_INFO.service.title)),
    h('option', { value: 'packages', selected: kind === 'packages', disabled: kind === 'service' && images > 0 }, t(KIND_INFO.packages.title) + (kind === 'service' && images > 0 ? t(' — недоступно: есть образы') : '')));
  const kindHint = h('p', { class: 'hint', id: ids.kind + '-h' }, t(KIND_INFO[kind].text));
  kindSel.addEventListener('change', () => { kindHint.textContent = t(KIND_INFO[kindSel.value].text); });
  const auto = h('input', { type: 'checkbox', checked: p.auto_scan });
  const prevent = h('input', { type: 'checkbox', checked: p.prevent_vulnerable });
  const sev = h('select', { id: ids.sev }, ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'].map((s) => h('option', { value: s, selected: s === p.severity_threshold }, s)));
  // Quota: the default (projects.default_quota_bytes, 0 in quota_bytes),
  // an explicit size in GiB, or unlimited (-1).
  const defQuota = state.sys && state.sys.default_project_quota_bytes;
  const quotaMode = h('select', { id: ids.quota },
    h('option', { value: 'default', selected: !p.quota_bytes }, t('По умолчанию') + ' (' + (defQuota > 0 ? fmtBytes(defQuota) : t('без ограничений')) + ')'),
    h('option', { value: 'custom', selected: p.quota_bytes > 0 }, t('Своя')),
    h('option', { value: 'unlimited', selected: p.quota_bytes < 0 }, t('Без ограничений')));
  const quota = h('input', { type: 'number', min: 0.01, step: 'any', 'aria-label': t('Квота, ГиБ'),
    value: String(+((p.quota_bytes > 0 ? p.quota_bytes : (defQuota > 0 ? defQuota : 100 * 1073741824)) / 1073741824).toFixed(2)) });
  const syncQuota = () => { quota.hidden = quotaMode.value !== 'custom'; };
  quotaMode.addEventListener('change', syncQuota);
  syncQuota();
  const proxy = proxyField(p.composer_proxy_url || '');
  const npmProxy = npmProxyField(p.npm_proxy_url || '');
  const dockerProxy = kind === 'service' ? dockerProxyField(p.docker_proxy_registry || '', p.name) : null;
  const goProxy = goProxyField(p.go_proxy_url || '');
  const err = formErrorBox();
  const save = h('button', { class: 'primary', type: 'submit' }, t('Сохранить'));
  append(body, h('form', {
    class: 'panel',
    onsubmit: async (ev) => {
      ev.preventDefault();
      const q = quotaMode.value === 'unlimited' ? -1 : quotaMode.value === 'custom' ? Math.round(Number(quota.value || 0) * 1073741824) : 0;
      const payload = Object.assign({
        description: desc.value, auto_scan: auto.checked, prevent_vulnerable: prevent.checked,
        severity_threshold: sev.value, quota_bytes: q, composer_proxy_url: proxy.input.value.trim(),
        npm_proxy_url: npmProxy.input.value.trim(),
        docker_proxy_registry: dockerProxy ? dockerProxy.value() : undefined,
        go_proxy_url: goProxy.value(),
        group_id: kindSel.value === 'packages' ? undefined : groupCtl.value(),
      }, vis.body());
      if (kindSel.value !== kind) payload.kind = kindSel.value;
      const r = await submitInline(save, err, async () => {
        try {
          return await api('PUT', '/api/v1/projects/' + encodeURIComponent(p.name), payload);
        } catch (e) {
          if (e.status === 409 && payload.kind === 'packages') {
            e.inlineText = t('Нельзя сделать репозиторием пакетов: в проекте есть Docker-образы. Удалите образы на вкладке «Образы» или создайте отдельный репозиторий пакетов.');
          }
          throw e;
        }
      }, t('Настройки сохранены'), t('Сохранение…'));
      if (r) {
        Object.assign(p, r);
        await loadNav();
        route(); // refresh header, tabs and breadcrumbs
      }
    },
  },
  h('h2', {}, t('Основные')),
  h('div', { class: 'form-grid' },
    h('div', {}, h('label', { for: ids.desc }, t('Описание')), desc),
    kind === 'service' ? h('div', {}, h('label', { for: ids.group }, t('Группа')), groupCtl.sel, groupCtl.warn) : null,
    h('div', {}, h('label', { for: ids.kind }, t('Тип')), kindSel, kindHint)),
  vis.el,
  h('h2', {}, t('Безопасность')),
  h('label', { class: 'check' }, auto, t('Автоматически сканировать артефакты при загрузке')),
  h('label', { class: 'check' }, prevent, t('Запрещать скачивание артефактов с уязвимостями')),
  h('div', { class: 'form-grid' },
    h('div', {}, h('label', { for: ids.sev }, t('Порог важности уязвимостей')), sev),
    h('div', {}, h('label', { for: ids.quota }, t('Квота')), quotaMode, quota,
      h('p', { class: 'hint' }, t('Своя — размер в ГиБ. Занято: ') + fmtBytes(p.usage_bytes)))),
  h('h2', {}, 'Composer'),
  proxy.el,
  dockerProxy ? h('h2', {}, t('Docker: прокси внешнего реестра')) : null,
  dockerProxy ? dockerProxy.el : null,
  h('h2', {}, 'npm'),
  npmProxy.el,
  h('h2', {}, 'Go'),
  goProxy.el,
  err,
  h('div', { class: 'form-actions' }, save)));

  // Extra settings sections (lifecycle, notifications, ...) from admin-*.js.
  for (const sec of PROJECT_SETTINGS_SECTIONS) {
    try { const el = await sec.render(p, kind); if (el) append(body, el); } catch (e) { /* section failed: keep the page usable */ }
  }

  // Deleting the project and its audit log need manage itself (a custom
  // role with the settings right only does not get them).
  if (!projectPerms(p, state.me).manage) return;
  const what = kind === 'packages' ? t('репозиторий пакетов') : t('проект');
  append(body, h('div', { class: 'panel danger-zone' }, h('h2', {}, t('Опасная зона')),
    h('p', { class: 'muted small' }, (kind === 'packages' ? t('Удаление репозитория удалит все его артефакты, участников и роботов. Сборки, которые скачивают отсюда образы и пакеты, перестанут работать. Действие необратимо.') : t('Удаление проекта удалит все его артефакты, участников и роботов. Сборки, которые скачивают отсюда образы и пакеты, перестанут работать. Действие необратимо.'))),
    h('button', {
      type: 'button', class: 'danger',
      onclick: async () => {
        const res = await openDialog({
          title: t('Удалить {what} {name}?', { what, name: p.name }),
          text: [
            t('Будут удалены {artifacts}, участники и роботы. Восстановить их нельзя.', { artifacts: nArtifacts(Number(p.artifact_count) || 0) }),
            t('Для подтверждения введите имя: {name}', { name: p.name }),
          ],
          fields: [{ key: 'name', label: t('Имя'), required: true, placeholder: p.name }],
          okLabel: t('Удалить навсегда'), danger: true,
          onSubmit: async (v) => {
            if (v.name.trim() !== p.name) throw new Error(t('Имя не совпадает — проверьте написание'));
            await api('DELETE', '/api/v1/projects/' + encodeURIComponent(p.name));
            return true;
          },
        });
        if (res) { toast(kind === 'packages' ? t('Репозиторий {name} удалён', { name: p.name }) : t('Проект {name} удалён', { name: p.name })); rememberTab(p.name, ''); await loadNav(); location.hash = '#/'; }
      },
    }, kind === 'packages' ? t('Удалить репозиторий') : t('Удалить проект'))));

  try {
    const entries = await api('GET', '/api/v1/audit?project=' + encodeURIComponent(p.name) + '&limit=50');
    append(body, h('h2', {}, t('Последние события')), auditTable(entries));
  } catch (e) { /* no access */ }
}

// ---------- how to connect ----------

// npmHowto: the «Как подключиться» snippets of an npm registry (registry
// URL with a trailing slash). Credentials go into .npmrc as _auth
// (base64 "user:password", Basic) scoped to the registry URL.
function npmHowto(p, reg, user, isHTTP) {
  const nerf = reg.replace(/^https?:/, '');
  const authLine = nerf + ':_auth=${ANCHORAGE_NPM_AUTH}';
  return [
    p.npm_proxy_url ? { note: t('Включён прокси {url}: пакеты npm, которых здесь нет, Anchorage загрузит оттуда и сохранит копию. Имена и scope, опубликованные здесь, извне не запрашиваются.', { url: p.npm_proxy_url }) } : null,
    t('# учётные данные (секрет робота для CI) — в переменной окружения') + "\nexport ANCHORAGE_NPM_AUTH=$(printf %s " + shq(user + t(':ПАРОЛЬ')) + ' | base64)',
    t('# .npmrc в корне проекта: весь реестр через Anchorage') + '\nregistry=' + reg + '\n' + authLine,
    t('# .npmrc: только свой scope через Anchorage, остальное — с registry.npmjs.org') + '\n@company:registry=' + reg + '\n' + authLine,
    'npm install\nnpm publish --registry=' + shq(reg),
    t('# вход логином и паролем (записывает токен в ~/.npmrc)') + '\nnpm login --auth-type=legacy --registry=' + shq(reg),
    'npm dist-tag add mypackage@1.0.0 stable --registry=' + shq(reg) + '\nnpm audit --registry=' + shq(reg),
    t('# yarn v1 и pnpm читают тот же .npmrc') + '\nyarn install\npnpm install',
    t('# yarn berry (2+): .yarnrc.yml') + '\nnpmRegistryServer: "' + reg + '"\nnpmAlwaysAuth: true\nnpmAuthIdent: "${ANCHORAGE_NPM_IDENT}"' +
      (isHTTP ? '\nunsafeHttpWhitelist:\n  - "' + reg.replace(/^https?:\/\//, '').split(/[/:]/)[0] + '"' : '') +
      t('\n# ANCHORAGE_NPM_IDENT="ЛОГИН:ПАРОЛЬ"; для одного scope — npmScopes.company.npmRegistryServer'),
  ];
}

function docBySource(file) {
  return (state.docs || []).find((d) => (d.file || '').toLowerCase() === file.toLowerCase());
}

async function tabHowto(p, body) {
  if (!state.docs) await loadDocs();
  const ext = externalURL();
  const host = registryHost();
  const isHTTP = ext.startsWith('http:');
  const user = state.me ? state.me.name : 'USER';
  const repo = (fmt) => projectRepoURL(fmt, p.name);
  const withCreds = (url) => url.replace(/^(https?:\/\/)/, '$1' + encodeURIComponent(user) + t(':ПАРОЛЬ@'));
  const sections = [];
  if (kindOf(p) !== 'packages') {
    sections.push(['docker', 'Docker / OCI', [
      isHTTP ? { note: t('Сервер работает по HTTP: добавьте "{host}" в "insecure-registries" файла /etc/docker/daemon.json.', { host }) } : null,
      'docker login ' + shq(host) + ' -u ' + shq(user),
      'docker tag myimage:latest ' + shq(host + '/' + p.name + '/myimage:latest') + '\ndocker push ' + shq(host + '/' + p.name + '/myimage:latest'),
      'docker pull ' + shq(host + '/' + p.name + '/myimage:latest'),
    ]]);
  }
  // Package clients only for package repositories: service projects hold
  // images; their dependencies come from the shared repositories listed below.
  if (kindOf(p) === 'packages') sections.push(
    ['pypi', 'Python (pip / twine)', [
      'pip install --index-url ' + shq(withCreds(repo('pypi')) + '/simple/') + (isHTTP ? ' --trusted-host ' + shq(host.split(':')[0]) : '') + ' mypackage',
      '# ~/.pip/pip.conf\n[global]\nindex-url = ' + withCreds(repo('pypi')) + '/simple/' + (isHTTP ? '\ntrusted-host = ' + host.split(':')[0] : ''),
      'twine upload --repository-url ' + shq(repo('pypi') + '/') + ' -u ' + shq(user) + t(' -p ПАРОЛЬ dist/*'),
    ]],
    ['composer', 'PHP (Composer)', [
      p.composer_proxy_url ? { note: t('Включён прокси {url}: пакеты, которых здесь нет, Anchorage загрузит оттуда и сохранит копию.', { url: p.composer_proxy_url }) } : null,
      'composer config ' + shq('repositories.' + p.name) + ' composer ' + shq(repo('composer')) + (isHTTP ? '\ncomposer config secure-http false' : ''),
      'composer config ' + shq('http-basic.' + host.split(':')[0]) + ' ' + shq(user) + t(' ПАРОЛЬ'),
      'composer require vendor/package',
      t('# загрузка пакета (zip с composer.json)') + '\ncurl -u ' + shq(user + t(':ПАРОЛЬ')) + ' -X PUT --data-binary @package.zip ' + shq(repo('composer') + '/upload?version=1.0.0'),
    ]],
    ['go', 'Go (GOPROXY)', [
      p.go_proxy_url ? { note: t('Включён прокси {url}: модули Go, которых здесь нет, Anchorage загрузит оттуда и сохранит копию; в GOPROXY достаточно указать только Anchorage. Модули, загруженные сюда, извне не запрашиваются.', { url: p.go_proxy_url }) } : null,
      'export GOPROXY=' + shq(withCreds(repo('go')) + ',https://proxy.golang.org,direct') + "\nexport GONOSUMDB='example.com/*'" + (isHTTP ? '\nexport GOINSECURE=' + shq(host) : ''),
      'go get example.com/mymodule@v1.0.0',
      t('# загрузка модуля (zip в формате go mod)') + '\ncurl -u ' + shq(user + t(':ПАРОЛЬ')) + ' -X PUT --data-binary @v1.0.0.zip ' + shq(repo('go') + '/example.com/mymodule/@v/v1.0.0.zip'),
    ]],
    ['npm', 'Node.js (npm / yarn / pnpm)', npmHowto(p, repo('npm') + '/', user, isHTTP)]);
  const guide = docBySource('CLIENTS.md');
  const vis = visibilityOf(p);
  append(body, h('div', { class: 'panel small notice' },
    vis === 'public' ? t('Проект публичный: скачивание работает без пароля. ')
      : vis === 'internal' ? t('Проект внутренний: скачивать может любой вошедший сотрудник — подставьте свой логин и пароль. ')
        : t('Проект приватный: нужен логин участника. '),
    t('Для CI используйте секрет робота (вкладка «Роботы») вместо личного пароля. Адрес сервера: '), h('code', {}, ext), '.',
    guide ? [t(' Подробная инструкция: '), h('a', { href: '#/docs/' + encodeURIComponent(guide.slug) }, guide.title), '.'] : null));
  if (kindOf(p) === 'service') {
    const repos = packageRepos();
    if (repos.length) {
      append(body, h('div', { class: 'panel small' }, h('h3', {}, t('Общие репозитории пакетов')),
        h('p', { class: 'muted' }, t('Пакеты (PHP, Go, Python, Node.js) хранятся в общих репозиториях пакетов. Подключите нужный репозиторий в CI — команды на его вкладке «Как подключиться». Где какой пакет используется, видно в разделе '),
          h('a', { href: '#/packages' }, t('Пакеты')), '.'),
        h('ul', { class: 'plain' }, repos.map((r) => h('li', {}, h('a', { href: '#/projects/' + encodeURIComponent(r.name) + '/howto' }, r.name), ' ',
          visibilityBadge(r), ' ', formatChips(r, PACKAGE_FORMATS))))));
    }
  }
  for (const [fmt, title, snippets] of sections) {
    append(body, h('section', { class: 'panel' }, h('h3', { class: 'row', style: 'gap:8px' }, chip(fmt), title),
      snippets.filter(Boolean).map((s) => (typeof s === 'object' ? h('p', { class: 'small muted' }, s.note) : codeBlock(s)))));
  }
}

// ---------- packages: ecosystems, canvases, package pages ----------

// scanInfo turns a version's scan ({status, summary}|null) and the server's
// "vulnerable" flag into a badge label and class. Vulnerable always wins and
// lists the counts, so the crimson colour is never the only signal.
function scanInfo(scan, vulnerable) {
  const sum = scan && scan.summary && typeof scan.summary === 'object' ? scan.summary : {};
  const parts = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'].filter((k) => Number(sum[k]) > 0).map((k) => k + ' ' + Number(sum[k]));
  if (vulnerable || parts.length) return { cls: 'vuln', label: t('уязвим') + (parts.length ? ': ' + parts.join(' · ') : ''), vulnerable: true };
  if (!scan || !scan.status) return { cls: '', label: t('не сканирован'), vulnerable: false };
  switch (scan.status) {
    case 'success': return { cls: 'ok', label: t('уязвимостей нет'), vulnerable: false };
    case 'pending': case 'running': return { cls: '', label: t('сканируется'), vulnerable: false };
    case 'error': return { cls: 'warn', label: t('ошибка сканирования'), vulnerable: false };
    default: return { cls: '', label: String(scan.status), vulnerable: false };
  }
}

// useVersion normalizes one version a consumer uses: a plain string (older
// servers) or {version, version_normalized, outdated}. outdated is true /
// false only when the server said so, null = unknown: versions are compared
// by each ecosystem's rules on the server (v1.2.3 = 1.2.3, 1.0 = 1.0.0), never
// as strings here (R11-5).
function useVersion(v) {
  if (v && typeof v === 'object') {
    return {
      version: v.version === undefined || v.version === null ? '' : String(v.version),
      normalized: typeof v.version_normalized === 'string' ? v.version_normalized : '',
      outdated: typeof v.outdated === 'boolean' ? v.outdated : null,
    };
  }
  return { version: v === undefined || v === null ? '' : String(v), normalized: '', outdated: null };
}

// pkgUses normalizes a used_by object: projects and images, each with
// outdated = true / false from the server's flag, or null (unknown — no mark)
// when the server sent none. A project without its own flag is outdated when
// the server flagged every version it uses, current when it cleared any.
function pkgUses(usedBy) {
  const u = usedBy && typeof usedBy === 'object' ? usedBy : {};
  const flag = (x) => (typeof x === 'boolean' ? x : null);
  const projects = (Array.isArray(u.projects) ? u.projects : []).filter((p) => p && p.name).map((p) => {
    const vers = (Array.isArray(p.versions) ? p.versions : []).map(useVersion).filter((v) => v.version);
    let outdated = flag(p.outdated);
    if (outdated === null && vers.some((v) => v.outdated === false)) outdated = false;
    else if (outdated === null && vers.length && vers.every((v) => v.outdated === true)) outdated = true;
    return { name: String(p.name), kind: p.kind, versions: vers.map((v) => v.version), outdated };
  });
  const images = (Array.isArray(u.images) ? u.images : []).filter((im) => im && im.project && im.repository).map((im) => ({
    project: String(im.project), repository: String(im.repository), digest: im.digest ? String(im.digest) : '',
    tags: (Array.isArray(im.tags) ? im.tags : []).map(String), version: im.version ? String(im.version) : '',
    normalized: typeof im.version_normalized === 'string' ? im.version_normalized : '',
    outdated: im.version ? flag(im.outdated) : null,
  }));
  return { projects, images, outdated: images.filter((im) => im.outdated === true).length + projects.filter((p) => p.outdated === true).length };
}

// pkgVersionUsers counts the images and projects that use version v: the
// same string, or the same server-normalized form when both sides have one
// (vn = the artifact's version_normalized, if the server sent it).
function pkgVersionUsers(usedBy, v, vn) {
  const u = usedBy && typeof usedBy === 'object' ? usedBy : {};
  const n = typeof vn === 'string' && vn ? vn : '';
  const same = (x) => x.version === v || (!!n && x.normalized === n);
  const imgs = (Array.isArray(u.images) ? u.images : []).filter((im) => im && typeof im === 'object' && same(useVersion(im))).length;
  const projs = (Array.isArray(u.projects) ? u.projects : []).filter((p) => p && Array.isArray(p.versions) && p.versions.map(useVersion).some(same)).length;
  return imgs + projs;
}

// pkgPrerelease returns the newer pre-release / dev version the server
// reports beside the stable "latest" (latest_any: a version object or a
// string), or '' when there is none.
function pkgPrerelease(item) {
  const la = item && item.latest_any;
  const v = la && typeof la === 'object' ? la.version : la;
  if (v === undefined || v === null || v === '' || typeof v === 'object') return '';
  const lv = item.latest && item.latest.version !== undefined && item.latest.version !== null ? String(item.latest.version) : '';
  return String(v) === lv ? '' : String(v);
}

// pkgOlder groups the versions below the latest for the collapsed
// "Ещё N версий" list: [{version, pushed_at, size, project, used}] in server
// order (newest first), plus "hidden" = versions the list call did not
// return (the package page shows them all).
function pkgOlder(item) {
  const latest = item && item.latest ? String(item.latest.version) : '';
  const list = (item && Array.isArray(item.older) ? item.older : []).filter((v) => v && v.version && String(v.version) !== latest)
    .map((v) => ({ version: String(v.version), pushed_at: v.pushed_at, size: v.size, project: v.project, scan: v.scan, used: pkgVersionUsers(item.used_by, String(v.version), v.version_normalized) }));
  const total = Math.max(list.length, (Number(item && item.versions_count) || 0) - (latest ? 1 : 0));
  return { list, total, hidden: total - list.length };
}

function imageHref(im) {
  return imageRepoHref(im.project, im.repository, im.digest ? new URLSearchParams({ digest: im.digest }) : '');
}

function scanBadge(scan, vulnerable) {
  const si = scanInfo(scan, vulnerable);
  return badge(si.label, 'scan ' + si.cls);
}

// groupImageUses: the images that contain a package, one entry per image
// repository (project/repository) in first-seen order: {project, repository,
// images, versions (distinct package versions), outdated (any build is)}.
// A package used by 100 builds of one image is one chip, not 100.
function groupImageUses(images) {
  const groups = new Map();
  for (const im of Array.isArray(images) ? images : []) {
    if (!im || typeof im !== 'object') continue;
    const key = String(im.project) + '/' + String(im.repository);
    let g = groups.get(key);
    if (!g) {
      g = { project: String(im.project), repository: String(im.repository), images: [], versions: [], outdated: false };
      groups.set(key, g);
    }
    g.images.push(im);
    if (im.version && !g.versions.includes(String(im.version))) g.versions.push(String(im.version));
    if (im.outdated === true) g.outdated = true;
  }
  return [...groups.values()];
}
const USAGE_CHIPS = 10;
// nBuilds: "3 сборки".
function nBuilds(n) { return n + ' ' + plural(n, 'сборка', 'сборки', 'сборок'); }

// usageBlock: "Используется в:" with project and image chips (text always
// carries the meaning; the warning style only repeats it).
function usageBlock(item) {
  const u = pkgUses(item.used_by);
  const repos = Array.isArray(item.repositories) ? item.repositories.map(String) : [];
  const wrap = h('div', { class: 'usage' }, h('span', { class: 'usage-k' }, t('Используется в:')));
  if (!u.projects.length && !u.images.length) {
    const how = repos.length ? '#/projects/' + encodeURIComponent(repos[0]) + '/howto' : '#/packages/repos';
    wrap.append(h('span', { class: 'usage-empty' }, t('Пока нигде не используется — подключите репозиторий в CI (см. '), h('a', { href: how }, t('«Как подключиться»')), ')'));
    return wrap;
  }
  const chips = h('ul', { class: 'uchips' });
  for (const p of u.projects) {
    chips.append(h('li', {}, h('a', {
      class: 'uchip' + (p.outdated === true ? ' outdated' : ''), href: '#/projects/' + encodeURIComponent(p.name),
      title: p.outdated === true ? t('Проект использует не последнюю версию') : null,
    }, h('span', { class: 'uk' }, t('проект')), h('span', { class: 'un' }, p.name),
    p.versions.length ? h('span', { class: 'uv' }, p.versions.join(', ')) : null,
    p.outdated === true ? h('span', { class: 'uo' }, t('устаревшая версия')) : null)));
  }
  for (const g of groupImageUses(u.images)) {
    const one = g.images.length === 1 ? g.images[0] : null;
    const name = g.project + '/' + g.repository;
    const builds = g.images.length > 1 ? nBuilds(g.images.length) : '';
    chips.append(h('li', {}, h('a', {
      class: 'uchip img' + (g.outdated ? ' outdated' : ''), href: one ? imageHref(one) : imageRepoHref(g.project, g.repository),
      title: t('Открыть образ {image}', { image: name }) + (builds ? ' (' + builds + ')' : '') + (g.outdated ? t(' — содержит не последнюю версию пакета') : ''),
    }, h('span', { class: 'uk' }, t('образ')), h('span', { class: 'un' }, name),
    g.versions.length ? h('span', { class: 'uv' }, g.versions.join(', ')) : null,
    builds ? h('span', { class: 'ucount' }, builds) : null,
    g.outdated ? h('span', { class: 'uo' }, t('устаревшая версия')) : null)));
  }
  // Many consumers: the first USAGE_CHIPS chips, the rest behind «Ещё N».
  const all = [...chips.children];
  if (all.length > USAGE_CHIPS) {
    const rest = all.slice(USAGE_CHIPS);
    rest.forEach((li) => li.classList.add('hidden'));
    const more = h('button', { type: 'button', class: 'sm' }, t('Ещё {n}', { n: rest.length }));
    more.addEventListener('click', () => { rest.forEach((li) => li.classList.remove('hidden')); more.remove(); });
    chips.append(h('li', {}, more));
  }
  wrap.append(chips);
  return wrap;
}

function repoChips(item) {
  const repos = Array.isArray(item.repositories) ? item.repositories.map(String) : [];
  return repos.map((r) => h('a', { class: 'rchip', href: '#/projects/' + encodeURIComponent(r), title: t('Репозиторий пакетов {name}', { name: r }) },
    h('span', { class: 'rchip-l' }, t('репозиторий')), r));
}

// fwBadges: framework markers of a package (npm: «Vue»); only known ids.
function fwBadges(item) {
  const list = item && Array.isArray(item.frameworks) ? item.frameworks : [];
  return list.filter((f) => Object.prototype.hasOwnProperty.call(FRAMEWORKS, f)).map((f) => badge(FRAMEWORKS[f], 'fw fw-' + f));
}

let pkgSeq = 0;
function pkgCard(eco, item) {
  const latest = item.latest || {};
  const lv = latest.version ? String(latest.version) : '';
  const si = scanInfo(latest.scan, item.vulnerable);
  const older = pkgOlder(item);
  const card = h('article', { class: 'pkg-card' + (si.vulnerable ? ' vulnerable' : ''), 'aria-label': item.name + (si.vulnerable ? t(', уязвим') : '') });
  const head = h('div', { class: 'pkg-head' },
    h('h3', { class: 'pkg-name' }, h('a', { href: packageHref(eco.id, item.name) }, item.name)),
    fwBadges(item),
    lv ? h('span', { class: 'pkg-ver mono' }, lv) : null);
  const pre = pkgPrerelease(item);
  const meta = h('div', { class: 'pkg-meta' },
    pre ? h('span', { class: 'pkg-pre' }, t('есть пре-релиз '), h('span', { class: 'mono' }, pre)) : null,
    h('span', {}, fmtDate(latest.pushed_at)), h('span', {}, fmtBytes(latest.size)),
    latest.scan === undefined ? scanBadge(null, item.vulnerable) : cveCircles(latest.scan, { href: lv ? packageHref(eco.id, item.name) + '?v=' + encodeURIComponent(lv) : packageHref(eco.id, item.name) }));
  card.append(head, meta);
  const repos = repoChips(item);
  if (repos.length) card.append(h('div', { class: 'pkg-repos' }, repos));
  card.append(usageBlock(item));
  if (older.total > 0) {
    const id = 'pkg-older-' + (++pkgSeq);
    const body = h('div', { class: 'older', id, hidden: true });
    const btn = h('button', { type: 'button', class: 'disclosure', 'aria-expanded': 'false', 'aria-controls': id },
      t('Ещё {n} {unit}', { n: older.total, unit: plural(older.total, 'версия', 'версии', 'версий') }), h('span', { class: 'chev', 'aria-hidden': 'true' }, '▸'));
    let requested = false;
    async function showVersions() {
      if (requested) return;
      requested = true;
      if (older.list.length) return drawOlder(older);
      clear(body).append(loading(t('Загрузка пакета…')));
      try {
        const detail = await api('GET', '/api/v1/ecosystems/' + encodeURIComponent(eco.id) + '/packages/' + pkgPath(item.name));
        if (body.isConnected) drawOlder(pkgOlder(detail));
      } catch (e) {
        requested = false;
        if (body.isConnected) clear(body).append(errorState(e, showVersions));
      }
    }
    function drawOlder(older) {
      clear(body);
      if (older.list.length) {
        body.append(h('ul', { class: 'older-l' }, older.list.map((v) => h('li', {},
          h('span', { class: 'ov mono' }, v.version),
          h('span', { class: 'om' }, fmtDay(v.pushed_at) + ' · ' + fmtBytes(v.size) + ' · ' +
            (v.used ? v.used + ' ' + plural(v.used, 'использование', 'использования', 'использований') : t('не используется'))),
          v.scan === undefined ? null : cveCircles(v.scan, { href: packageHref(eco.id, item.name) + '?v=' + encodeURIComponent(v.version) })))));
      }
      if (older.hidden > 0) body.append(h('p', { class: 'small' }, h('a', { href: packageHref(eco.id, item.name) }, t('Все версии ({n})', { n: older.total + 1 }) + ' →')));
    }
    btn.addEventListener('click', () => {
      const open = btn.getAttribute('aria-expanded') !== 'true';
      btn.setAttribute('aria-expanded', open ? 'true' : 'false');
      btn.lastChild.textContent = open ? '▾' : '▸';
      body.hidden = !open;
      if (open) showVersions();
    });
    card.append(h('div', { class: 'pkg-older' }, btn, body));
  }
  return card;
}

// pkgRowsTable: the «Строки» view of an ecosystem canvas — one row per
// package with the same facts as pkgCard (latest version, versions,
// repository, usage, size, date, CVE circles); the name opens the package.
function pkgRowsTable(eco, items) {
  const head = h('tr', {},
    [t('Пакет'), t('Версия'), t('Версий'), t('Репозиторий'), t('Используется'), t('Размер'), t('Загружен')].map((l) => h('th', { scope: 'col' }, l)),
    h('th', { scope: 'col' }, t('Уязвимости'), ' ', cveLegend({ hidden: true })));
  const rows = items.map((it) => {
    const latest = it.latest || {};
    const lv = latest.version ? String(latest.version) : '';
    const si = scanInfo(latest.scan, it.vulnerable);
    const href = packageHref(eco.id, it.name);
    const u = pkgUses(it.used_by);
    const used = u.projects.length + u.images.length;
    const repos = Array.isArray(it.repositories) ? it.repositories.map(String) : [];
    const versions = pkgOlder(it).total + (lv ? 1 : 0);
    const pre = pkgPrerelease(it);
    return h('tr', { class: si.vulnerable ? 'vuln-row' : null },
      h('td', { class: 'pkg-row-name' }, h('a', { href, 'aria-label': si.vulnerable ? it.name + t(', уязвим') : null }, it.name), fwBadges(it).length ? [' ', fwBadges(it)] : null,
        pre ? h('div', { class: 'pkg-pre' }, t('есть пре-релиз '), h('span', { class: 'mono' }, pre)) : null),
      h('td', {}, lv ? h('span', { class: 'mono pkg-ver' }, lv) : '—'),
      h('td', { class: 'num' }, versions ? String(versions) : '—'),
      h('td', {}, repos.length ? [h('a', { href: '#/projects/' + encodeURIComponent(repos[0]) }, repos[0]),
        repos.length > 1 ? h('span', { class: 'muted', title: repos.slice(1).join(', ') }, ' +' + (repos.length - 1)) : null] : '—'),
      h('td', { class: 'meta' }, used ? used + ' ' + plural(used, 'использование', 'использования', 'использований') : t('не используется'),
        u.outdated ? h('div', { class: 'pkg-outdated' }, t('устаревшая версия')) : null),
      h('td', { class: 'meta num' }, fmtBytes(latest.size)),
      h('td', { class: 'meta' }, fmtDate(latest.pushed_at)),
      h('td', { class: 'cve-cell' }, latest.scan === undefined ? scanBadge(null, it.vulnerable)
        : cveCircles(latest.scan, { href: lv ? href + '?v=' + encodeURIComponent(lv) : href })));
  });
  return h('div', { class: 'table-wrap pkg-view' }, h('table', { class: 'pkg-table' }, h('thead', {}, head), h('tbody', {}, rows)));
}

// artifactCards: the «Плитки» view of a project's «Пакеты» tab — one tile
// per package version (the rows' facts; the name opens the package page at
// this version, the detail with downloads stays in the rows).
function artifactCards(items, opts) {
  opts = opts || {};
  const counts = new Map();
  for (const a of items) counts.set(a.format + '\n' + a.name, (counts.get(a.format + '\n' + a.name) || 0) + 1);
  return h('div', { class: 'pkg-grid tiles pkg-view' }, items.map((a) => {
    const eco = ECOSYSTEMS.find((e) => e.format === a.format);
    const href = eco ? packageHref(eco.id, a.name) + '?v=' + encodeURIComponent(a.version) : null;
    const si = scanInfo(a.scan, false);
    const n = counts.get(a.format + '\n' + a.name) || 1;
    const other = a.project && (!opts.project || opts.project.name !== a.project);
    return h('article', { class: 'pkg-card' + (si.vulnerable ? ' vulnerable' : ''), 'aria-label': a.name + ' ' + a.version + (si.vulnerable ? t(', уязвим') : '') },
      h('div', { class: 'pkg-head' },
        h('h3', { class: 'pkg-name' }, href ? h('a', { href }, a.name) : a.name),
        h('span', { class: 'pkg-ver mono' }, a.version)),
      h('div', { class: 'pkg-meta' }, chip(a.format),
        n > 1 ? h('span', {}, n + ' ' + plural(n, 'версия', 'версии', 'версий')) : null,
        h('span', {}, fmtBytes(a.size)), h('span', {}, fmtDate(a.updated_at)),
        a.pushed_by ? h('span', { class: 'clip', title: a.pushed_by }, a.pushed_by) : null),
      other ? h('div', { class: 'pkg-repos' }, h('a', { class: 'rchip', href: '#/projects/' + encodeURIComponent(a.project) }, h('span', { class: 'rchip-l' }, t('проект')), a.project)) : null,
      h('div', { class: 'pkg-cve' }, a.scan === undefined ? h('span', { class: 'muted' }, '—') : cveCircles(a.scan, href ? { href } : {})));
  }));
}

function ecoTiles(list) {
  return h('ul', { class: 'eco-tiles' }, list.map((e) => h('li', {}, h('a', {
    class: 'eco-tile fmt-' + e.format, href: ecosystemHref(e.id),
  }, h('span', { class: 'eco-t' }, h('span', { class: 'eco-dot fmt-' + e.format, 'aria-hidden': 'true' }), e.title),
  h('span', { class: 'eco-v' }, e.packages !== null ? String(e.packages) : '—', h('span', { class: 'eco-u' }, ' ' + (e.packages !== null ? plural(e.packages, 'пакет', 'пакета', 'пакетов') : t('пакетов')))),
  h('span', { class: 'eco-s' },
    e.versions !== null ? h('span', {}, e.versions + ' ' + plural(e.versions, 'версия', 'версии', 'версий')) : null,
    e.vulnerable !== null ? (e.vulnerable > 0 ? badge(e.vulnerable + ' ' + plural(e.vulnerable, 'уязвимый', 'уязвимых', 'уязвимых'), 'scan vuln') : badge(t('уязвимых нет'), 'scan ok')) : null)))));
}

async function refreshEcosystems(ctx) {
  const generation = sessionGeneration;
  try {
    const list = await api('GET', '/api/v1/ecosystems');
    if (generation !== sessionGeneration || !ctx.alive() || !Array.isArray(list)) return;
    state.ecosystems = list;
    updateEcosystemCounts(ecosystemList(list));
  } catch (e) { /* keep the last known counts */ }
}

function repoGrid(repos, canCreate) {
  if (repos.length) return h('div', { class: 'grid' }, repos.map(projectCard));
  return stateBox({
    title: t('Репозиториев пакетов пока нет'),
    text: t('Репозиторий пакетов хранит общие пакеты PHP, Go, Python и Node.js. Видимость «Внутренний» открывает их всем сотрудникам без отдельного членства.'),
    actions: canCreate ? [h('a', { class: 'btn primary', href: '#/new-project?kind=packages' }, t('Создать репозиторий пакетов'))] : [],
  });
}

async function viewPackagesHub(ctx) {
  const crumbs = [[t('Пакеты')]];
  ctx.render(pageHead({ title: t('Пакеты'), crumbs }), loading());
  await loadNav();
  if (!ctx.alive()) return;
  const canCreate = canCreateProjects();
  const repos = packageRepos();
  const rh = sectionHead(t('Репозитории пакетов'), state.projects === null ? null : repos.length + ' ' + plural(repos.length, 'репозиторий', 'репозитория', 'репозиториев'),
    canCreate ? [h('a', { class: 'btn sm', href: '#/new-project?kind=packages' }, t('+ Репозиторий пакетов'))] : null);
  ctx.render(pageHead({ title: t('Пакеты'), crumbs, sub: t('Пакеты PHP, Go, Python и Node.js из всех репозиториев, к которым у вас есть доступ, — и в каких проектах и образах они используются.') }),
    ecoTiles(ecosystemList(state.ecosystems)),
    rh, state.projects === null ? errorState(state.navError || new ApiError(0, t(NET_TEXT)), retryAll) : repoGrid(repos, canCreate));
}

async function viewPackageRepos(ctx) {
  const crumbs = [[t('Пакеты'), '#/packages'], [t('Репозитории')]];
  ctx.render(pageHead({ title: t('Репозитории пакетов'), crumbs }), loading());
  await loadNav();
  if (!ctx.alive()) return;
  const canCreate = canCreateProjects();
  const head = pageHead({
    title: t('Репозитории пакетов'), crumbs,
    sub: t('Где хранятся пакеты, кто может их загружать и как подключить репозиторий в сборке.'),
    actions: canCreate ? [h('a', { class: 'btn primary', href: '#/new-project?kind=packages' }, t('Создать репозиторий'))] : [],
  });
  if (state.projects === null) { ctx.render(head, errorState(state.navError || new ApiError(0, t(NET_TEXT)), retryAll)); return; }
  ctx.render(head, repoGrid(packageRepos(), canCreate));
}

const ECO_SORTS = { name: N_('По имени'), updated: N_('Недавно обновлённые'), usage: N_('По использованию') };

async function viewEcosystem(ctx, id) {
  const known = ECOSYSTEMS.find((e) => e.id === id);
  if (!known) {
    ctx.render(pageHead({ title: t('Пакеты'), crumbs: [[t('Пакеты'), '#/packages'], [id]] }), errorState(new ApiError(404, humanStatus(404))));
    return;
  }
  const crumbs = [[t('Пакеты'), '#/packages'], [known.title]];
  const qp = state.route.query;
  const ids = { q: uid('eco'), sort: uid('eco'), title: uid('eco') };
  const q = h('input', { id: ids.q, type: 'search', placeholder: t('Найти пакет…'), value: qp.get('q') || '', autocomplete: 'off', spellcheck: 'false' });
  const sort = h('select', { id: ids.sort }, Object.entries(ECO_SORTS).map(([k, v]) => h('option', { value: k }, t(v))));
  sort.value = ECO_SORTS[qp.get('sort')] ? qp.get('sort') : 'name';
  let page = Math.max(1, parseInt(qp.get('page'), 10) || 1);
  // «Уязвимых» is a toggle: show only packages whose latest version has findings.
  let onlyVuln = qp.get('vulnerable') === '1';
  // Framework chips (Node.js: «Vue»): show only packages marked with it.
  let framework = id === 'node' && Object.prototype.hasOwnProperty.call(FRAMEWORKS, qp.get('framework') || '') ? qp.get('framework') : '';
  const fwBar = h('div', { class: 'row fw-bar', role: 'group', 'aria-label': t('Фреймворк') });
  function drawFw(res) {
    clear(fwBar);
    if (id !== 'node') return;
    const e = ecosystemById(id) || {};
    const totals = (res && res.frameworks_total) || (state.ecosystems || []).find((x) => x && x.id === id)?.frameworks || {};
    const mk = (value, label, n) => {
      const b = h('button', { type: 'button', class: 'fchip' + (value ? ' fw-' + value : ''), 'aria-pressed': value === framework ? 'true' : 'false' },
        label, n !== undefined && n !== null ? h('span', { class: 'n', 'aria-hidden': 'true' }, String(n)) : null);
      b.addEventListener('click', () => { framework = value; page = 1; load(); });
      return b;
    };
    fwBar.append(mk('', t('Все пакеты'), e.packages));
    for (const [k, label] of Object.entries(FRAMEWORKS)) fwBar.append(mk(k, label, Number.isFinite(Number(totals[k])) ? Number(totals[k]) : null));
  }
  // «Строки» / «Плитки»: switching redraws the loaded page (no refetch).
  let view = pkgView(qp);
  let shown = null;
  const drawItems = () => (view === 'grid' ? h('div', { class: 'pkg-grid pkg-view' }, shown.map((it) => pkgCard(known, it))) : pkgRowsTable(known, shown));
  const viewToggle = pkgViewToggle(view, (v) => {
    view = v;
    syncURL();
    const cur = results.querySelector('.pkg-view');
    if (cur && shown) cur.replaceWith(drawItems());
  });
  const pageSize = 48;
  const stats = h('dl', { class: 'eco-stats' });
  const results = h('div', { class: 'eco-body', 'aria-live': 'polite' });
  const canvas = h('section', { class: 'eco-canvas fmt-' + known.format, 'aria-labelledby': ids.title },
    h('div', { class: 'eco-head' },
      h('div', { class: 'eco-head-t' }, h('h2', { id: ids.title }, h('span', { class: 'eco-dot fmt-' + known.format, 'aria-hidden': 'true' }), known.title), stats, cveLegend()),
      h('form', { class: 'eco-tools', role: 'search', onsubmit: (ev) => { ev.preventDefault(); page = 1; load(); } },
        h('label', { for: ids.q, class: 'sr-only' }, t('Поиск пакета по имени')), q,
        h('label', { for: ids.sort, class: 'inline' }, t('Сортировка')), sort, viewToggle)),
    fwBar, results);
  function drawStats(res, items) {
    const e = ecosystemById(id) || {};
    const total = res ? Number(res.total) || 0 : e.packages;
    // Exact count over all pages from the server; older servers: ecosystem
    // tile count, else the current page only.
    let vuln = res && typeof res.vulnerable_total === 'number' ? res.vulnerable_total : e.vulnerable;
    let vulnTitle = null;
    if (vuln === null || vuln === undefined) {
      if (res && !q.value.trim() && total <= items.length) vuln = items.filter((it) => scanInfo(it.latest && it.latest.scan, it.vulnerable).vulnerable).length;
      else if (items) { vuln = items.filter((it) => scanInfo(it.latest && it.latest.scan, it.vulnerable).vulnerable).length; vulnTitle = t('на этой странице'); }
    }
    clear(stats);
    const kv = (k, v, cls, title) => [h('dt', {}, k), h('dd', { class: cls || null, title }, v === null || v === undefined ? '—' : String(v) + (title ? ' ' + title : ''))];
    const vulnBtn = h('button', {
      type: 'button', class: 'vuln-toggle' + (onlyVuln ? ' on' : '') + (vuln > 0 ? ' has' : ''),
      'aria-pressed': onlyVuln ? 'true' : 'false',
      disabled: !onlyVuln && !(vuln > 0),
      title: onlyVuln ? t('Показать все пакеты') : t('Показать только уязвимые пакеты'),
      onclick: () => { onlyVuln = !onlyVuln; page = 1; load(); },
    }, vuln === null || vuln === undefined ? '—' : String(vuln) + (vulnTitle ? ' ' + vulnTitle : ''),
    onlyVuln ? h('span', { class: 'vt-x', 'aria-hidden': 'true' }, ' ✕') : null);
    append(stats,
      onlyVuln ? null : kv(q.value.trim() ? t('Найдено') : t('Пакетов'), total),
      kv(t('Версий'), e.versions),
      [h('dt', {}, t('Уязвимых')), h('dd', { class: vuln > 0 ? 'vuln' : null }, vulnBtn)]);
  }
  function syncURL() {
    const qs = new URLSearchParams();
    if (q.value.trim()) qs.set('q', q.value.trim());
    if (sort.value !== 'name') qs.set('sort', sort.value);
    if (page > 1) qs.set('page', String(page));
    if (onlyVuln) qs.set('vulnerable', '1');
    if (framework) qs.set('framework', framework);
    const vp = pkgViewParam(view, lsGet(PKG_VIEW_KEY, ''));
    if (vp) qs.set('view', vp);
    const s = qs.toString();
    history.replaceState(null, '', ecosystemHref(id) + (s ? '?' + s : ''));
  }
  let request = 0, lastPage = null;
  async function load() {
    if (!ctx.alive()) return;
    const current = ++request;
    lastPage = null;
    syncURL();
    shown = null;
    clear(results).append(view === 'list' ? loading(t('Загрузка пакетов…'), 6) : h('div', { class: 'pkg-grid', role: 'status', 'aria-label': t('Загрузка пакетов…') },
      [0, 1, 2, 3, 4, 5].map(() => h('div', { class: 'pkg-card sk', 'aria-hidden': 'true' }, h('span', { class: 'sk-bar' }), h('span', { class: 'sk-bar' }), h('span', { class: 'sk-bar' })))));
    const qs = new URLSearchParams({ page: String(page), page_size: String(pageSize), sort: sort.value, summary: '1' });
    if (q.value.trim()) qs.set('q', q.value.trim());
    if (onlyVuln) qs.set('vulnerable', '1');
    if (framework) qs.set('framework', framework);
    let res;
    try {
      res = await api('GET', '/api/v1/ecosystems/' + encodeURIComponent(id) + '/packages?' + qs);
    } catch (e) {
      if (!ctx.alive() || current !== request) return;
      drawStats(null, null);
      clear(results).append(errorState(e, load));
      return;
    }
    if (!ctx.alive() || current !== request) return;
    const items = (res && Array.isArray(res.items) ? res.items : []).filter((it) => it && it.name);
    lastPage = { res, items };
    drawStats(res, items);
    drawFw(res);
    clear(results);
    if (onlyVuln) {
      results.append(h('div', { class: 'row filter-note' },
        h('span', {}, t('Показаны только уязвимые пакеты')),
        h('button', { type: 'button', class: 'sm ghost', onclick: () => { onlyVuln = false; page = 1; load(); } }, t('Показать все'))));
    }
    if (!items.length && framework) {
      results.append(stateBox({ title: t('Пакетов {fw} нет', { fw: FRAMEWORKS[framework] }), text: t('Ни одна последняя версия пакета не помечена как {fw}: нет зависимости или peer-зависимости от vue/nuxt и ключевого слова.', { fw: FRAMEWORKS[framework] }),
        actions: [h('button', { type: 'button', onclick: () => { framework = ''; page = 1; load(); } }, t('Показать все'))] }));
      return;
    }
    if (!items.length && onlyVuln) {
      results.append(stateBox({ title: t('Уязвимых пакетов нет'), text: q.value.trim() ? t('Среди найденных по «{q}» нет пакетов с уязвимостями в последней версии.', { q: q.value.trim() }) : t('В последних версиях пакетов {eco} уязвимости не найдены.', { eco: known.title }) }));
      return;
    }
    if (!items.length) {
      results.append(q.value.trim()
        ? stateBox({ title: t('Ничего не найдено'), text: t('Нет пакетов, имя которых содержит «{q}».', { q: q.value.trim() }), actions: [h('button', { type: 'button', onclick: () => { q.value = ''; page = 1; load(); q.focus(); } }, t('Сбросить поиск'))] })
        : stateBox({
          title: t('Пакетов {eco} пока нет', { eco: known.title }),
          text: t('Загрузите пакет в репозиторий пакетов — команды для клиента есть на вкладке «Как подключиться» репозитория.'),
          actions: [h('a', { class: 'btn', href: '#/packages/repos' }, t('Репозитории пакетов'))],
        }));
      return;
    }
    shown = items;
    results.append(drawItems());
    const pages = Math.max(1, Math.ceil((Number(res.total) || 0) / pageSize));
    if (pages > 1) {
      results.append(h('div', { class: 'row pager' },
        h('button', { type: 'button', class: 'sm', disabled: page <= 1, onclick: () => { page--; load(); window.scrollTo(0, 0); } }, t('← Назад')),
        h('span', { class: 'muted small' }, t('Страница {page} из {pages} · всего {total}', { page, pages, total: res.total })),
        h('button', { type: 'button', class: 'sm', disabled: page >= pages, onclick: () => { page++; load(); window.scrollTo(0, 0); } }, t('Вперёд →'))));
    }
  }
  let timer;
  q.addEventListener('input', () => { request++; clearTimeout(timer); timer = setTimeout(() => { page = 1; load(); }, 300); });
  sort.addEventListener('change', () => { page = 1; load(); });
  drawStats(null, null);
  drawFw(null);
  ctx.render(pageHead({ title: known.title, crumbs, sub: t('Все пакеты экосистемы из доступных вам репозиториев: последняя версия, сканирование и где они используются.') }), canvas);
  refreshEcosystems(ctx).then(() => {
    if (!ctx.alive()) return;
    drawStats(lastPage?.res || null, lastPage?.items || null);
    drawFw(lastPage?.res);
  });
  await load();
}

async function viewPackage(ctx, id, name) {
  const known = ECOSYSTEMS.find((e) => e.id === id);
  const crumbs = [[t('Пакеты'), '#/packages'], [known ? known.title : id, known ? ecosystemHref(id) : null], [name]];
  if (!known) { ctx.render(pageHead({ title: name, crumbs }), errorState(new ApiError(404, humanStatus(404)))); return; }
  ctx.render(pageHead({ title: name, crumbs }), loading(t('Загрузка пакета…')));
  let item;
  try {
    item = await api('GET', '/api/v1/ecosystems/' + encodeURIComponent(id) + '/packages/' + pkgPath(name));
  } catch (e) {
    if (ctx.alive()) ctx.render(pageHead({ title: name, crumbs }), errorState(e, () => route()));
    return;
  }
  if (!ctx.alive() || !item) return;
  const latest = item.latest || {};
  const lv = latest.version ? String(latest.version) : '';
  const si = scanInfo(latest.scan, item.vulnerable);
  const pre = pkgPrerelease(item);
  let versions = Array.isArray(item.versions) && item.versions.length ? item.versions
    : [Object.assign({ used_by: item.used_by }, latest)].concat((item.older || []).map((v) => Object.assign({}, v)));
  versions = versions.filter((v) => v && v.version);
  const out = [pageHead({
    title: item.name || name, docTitle: (item.name || name) + ' · ' + known.title, crumbs,
    badges: [chip(known.format), si.vulnerable ? badge(si.label, 'scan vuln') : null],
    sub: h('span', { class: 'pkg-sub' }, lv ? [t('Последняя версия '), h('b', { class: 'mono' }, lv), pre ? [t(' (есть пре-релиз '), h('span', { class: 'mono' }, pre), ')'] : null, ' · '] : null,
      versions.length + ' ' + plural(versions.length, 'версия', 'версии', 'версий'), repoChips(item).length ? [t(' · в '), repoChips(item)] : null),
  })];
  out.push(h('section', { class: 'eco-canvas fmt-' + known.format + ' compact' }, h('div', { class: 'eco-body' }, usageBlock(item))));
  if (item.npm && typeof item.npm === 'object') out.push(npmDetails(item.npm));
  out.push(packageWatchBlock(known, String(item.name || name), item));

  out.push(sectionHead(t('Версии'), null, null));
  const tbody = h('tbody', {});
  const wantV = state.route.query.get('v');
  let focusRow = null;
  versions.forEach((v, i) => {
    const vv = String(v.version);
    const proj = (state.projects || []).find((p) => p.name === v.project) || null;
    const detail = h('tr', { class: 'detail hidden', id: 'pkgv-' + (++pkgSeq) }, h('td', { colspan: 7, class: 'detail-cell' }));
    const btn = h('button', { type: 'button', class: 'sm', 'aria-expanded': 'false', 'aria-controls': detail.id }, t('Как установить'));
    let filled = false;
    const toggle = async () => {
      const open = detail.classList.contains('hidden');
      detail.classList.toggle('hidden', !open);
      btn.setAttribute('aria-expanded', open ? 'true' : 'false');
      if (!open || filled) return;
      filled = true;
      const cell = detail.firstChild;
      const a = { format: known.format, project: String(v.project || ''), name: String(item.name || name), version: vv };
      if (v.artifact_id !== undefined && v.artifact_id !== null) {
        // The artifact detail: install commands, files and the vulnerability list.
        await renderArtifactDetail(Object.assign({ id: encodeURIComponent(String(v.artifact_id)) }, a), cell, proj);
      } else {
        const snips = installSnippets(a, proj);
        append(cell, proj && proj.public ? null : h('p', { class: 'hint' }, t('Вместо ПАРОЛЬ подставьте пароль или секрет робота с правом pull.')),
          snips.map((s) => (s.error ? h('p', { class: 'inline-error' }, s.label + ': ' + s.error) : codeBlock(s.text, s.label))));
      }
      cell.append(h('div', { class: 'detail-use' }, usageBlock({ used_by: v.used_by || {}, repositories: item.repositories })));
    };
    btn.addEventListener('click', toggle);
    const openVulns = async () => {
      if (detail.classList.contains('hidden')) await toggle();
      const hd = detail.querySelector('.vuln-h');
      if (hd) { hd.scrollIntoView({ block: 'start', behavior: reducedMotion() ? 'auto' : 'smooth' }); hd.focus({ preventScroll: true }); }
    };
    const vu = v.used_by ? pkgUses(v.used_by) : null;
    const used = vu ? vu.images.length + vu.projects.length : pkgVersionUsers(item.used_by, vv, v.version_normalized);
    const vsi = scanInfo(v.scan, i === 0 && vv === lv ? item.vulnerable : false);
    const cves = v.scan === undefined ? badge(vsi.label, 'scan ' + vsi.cls) : cveCircles(v.scan, { onOpen: openVulns });
    tbody.append(h('tr', { class: vsi.vulnerable ? 'vuln-row' : null },
      h('td', { class: 'mono' }, vv, vv === lv ? [' ', badge(t('последняя'), 'kind')] : vv === pre ? [' ', badge(t('пре-релиз'))] : null),
      h('td', { class: 'meta' }, fmtDate(v.pushed_at)),
      h('td', { class: 'meta num' }, fmtBytes(v.size)),
      h('td', {}, v.project ? h('a', { href: '#/projects/' + encodeURIComponent(v.project) }, v.project) : '—'),
      h('td', { class: 'cve-cell' }, cves),
      h('td', { class: 'num' }, used ? String(used) : '—'),
      h('td', { class: 'actions' }, btn)), detail);
    if (wantV && wantV === vv) focusRow = { btn, openVulns, vulnerable: cveModel(v.scan).state === 'found' };
  });
  out.push(h('div', { class: 'table-wrap' }, h('table', {},
    h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, t('Версия')), h('th', { scope: 'col' }, t('Загружена')), h('th', { scope: 'col' }, t('Размер')),
      h('th', { scope: 'col' }, t('Репозиторий')), h('th', { scope: 'col' }, t('Уязвимости'), ' ', cveLegend({ hidden: true })), h('th', { scope: 'col' }, t('Используется')),
      h('th', { scope: 'col' }, h('span', { class: 'sr-only' }, t('Действия'))))),
    tbody)));

  const dl = Array.isArray(item.recent_downloads) ? item.recent_downloads.filter(Boolean) : [];
  if (dl.length) {
    out.push(sectionHead(t('Недавние скачивания'), null, null));
    out.push(h('div', { class: 'table-wrap' }, h('table', {},
      h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, t('Кто')), h('th', { scope: 'col' }, t('Проект')), h('th', { scope: 'col' }, t('Версия')),
        h('th', { scope: 'col' }, t('Последний раз')), h('th', { scope: 'col' }, t('Скачиваний')))),
      h('tbody', {}, dl.map((d) => h('tr', {},
        h('td', {}, String(d.principal || '—')),
        h('td', {}, d.project ? h('a', { href: '#/projects/' + encodeURIComponent(d.project) }, String(d.project)) : '—'),
        h('td', { class: 'mono' }, String(d.version || '—')),
        h('td', { class: 'meta' }, fmtDate(d.last_seen)),
        h('td', { class: 'num' }, String(Number(d.downloads) || 0))))))));
  }
  ctx.render(out);
  // ?v=<version> (from the CVE circles of a canvas card): open that version.
  if (focusRow) {
    if (focusRow.vulnerable) await focusRow.openVulns();
    else { focusRow.btn.click(); focusRow.btn.scrollIntoView({ block: 'center', behavior: reducedMotion() ? 'auto' : 'smooth' }); }
    focusRow.btn.focus({ preventScroll: true });
  }
}

// npmDetails: the «О пакете» block of an npm package page (latest version:
// description, license, frameworks, dependencies; dist-tags per repository).
function npmDetails(n) {
  const obj = (v) => (v && typeof v === 'object' && !Array.isArray(v) ? v : {});
  const deps = (title, m) => {
    const keys = Object.keys(obj(m)).sort();
    return h('div', { class: 'npm-deps' }, h('h3', {}, title, ' ', h('span', { class: 'muted small' }, String(keys.length))),
      keys.length ? h('ul', { class: 'plain mono small' }, keys.map((k) => h('li', {}, k + ' ', h('span', { class: 'muted' }, String(obj(m)[k]))))) : h('p', { class: 'muted small' }, t('нет')));
  };
  const tags = obj(n.dist_tags);
  const repos = Object.keys(tags).sort();
  const fws = Array.isArray(n.frameworks) ? n.frameworks : [];
  const kw = Array.isArray(n.keywords) ? n.keywords.map(String) : [];
  return h('section', { class: 'panel npm-info' },
    h('h2', {}, t('О пакете'), n.version ? [' ', h('span', { class: 'mono muted small' }, String(n.version))] : null),
    n.deprecated ? h('p', { class: 'inline-error' }, t('Версия помечена устаревшей: {msg}', { msg: String(n.deprecated) })) : null,
    n.description ? h('p', {}, String(n.description)) : null,
    h('dl', { class: 'kv' },
      h('dt', {}, t('Лицензия')), h('dd', {}, n.license ? String(n.license) : '—'),
      h('dt', {}, t('Фреймворк')), h('dd', {}, fwBadges({ frameworks: fws }).length ? fwBadges({ frameworks: fws }) : '—'),
      h('dt', {}, t('Ключевые слова')), h('dd', {}, kw.length ? kw.join(', ') : '—'),
      h('dt', {}, t('Источник')), h('dd', {}, n.proxied ? t('копия из прокси-реестра') : t('опубликован в Anchorage')),
      h('dt', {}, t('Сканирование зависимостей')), h('dd', {}, n.lock_file
        ? t('{n} зависимостей из {file}', { n: Number(n.locked_dependencies) || 0, file: String(n.lock_file) })
        : t('lock-файла в пакете нет: проверяются только зависимости с точной версией'))),
    repos.length ? [h('h3', {}, 'dist-tags'), h('div', { class: 'table-wrap' }, h('table', {},
      h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, t('Репозиторий')), h('th', { scope: 'col' }, t('Тег')), h('th', { scope: 'col' }, t('Версия')))),
      h('tbody', {}, repos.flatMap((r) => Object.keys(obj(tags[r])).sort().map((tg) => h('tr', {},
        h('td', {}, h('a', { href: '#/projects/' + encodeURIComponent(r) }, r)), h('td', { class: 'mono' }, tg), h('td', { class: 'mono' }, String(tags[r][tg])))))))) ] : null,
    h('div', { class: 'npm-deps-grid' }, deps('dependencies', n.dependencies), deps('peerDependencies', n.peer_dependencies), deps('optionalDependencies', n.optional_dependencies)));
}

// ---------- search ----------

async function viewSearch(ctx) {
  const params = state.route.query;
  const q = h('input', { type: 'search', placeholder: t('Имя пакета или образа…'), value: params.get('q') || '', 'aria-label': t('Имя пакета или образа') });
  const fmt = formatSelect();
  if (params.get('format')) fmt.value = params.get('format');
  const results = h('div', { 'aria-live': 'polite' });
  const sort = { key: null, dir: 'asc' };
  let request = 0;
  async function run() {
    const current = ++request;
    const qs = new URLSearchParams();
    if (q.value.trim()) qs.set('q', q.value.trim());
    if (fmt.value) qs.set('format', fmt.value);
    clear(results).append(loading(t('Поиск…')));
    try {
      const res = await api('GET', '/api/v1/search?' + qs);
      if (!ctx.alive() || current !== request) return;
      clear(results);
      append(results, res.items.length
        ? [h('p', { class: 'small muted' }, (res.total > res.items.length ? t('Найдено: {n} из {total}', { n: res.items.length, total: res.total }) : t('Найдено: {n}', { n: res.items.length }))), artifactTable(res.items, run, { showProject: true, sort })]
        : stateBox({ title: t('Ничего не найдено'), text: t('Попробуйте другое имя или формат.') }));
    } catch (e) { if (ctx.alive() && current === request) clear(results).append(errorState(e, run)); }
  }
  ctx.render(pageHead({ title: t('Поиск артефактов'), sub: t('По всем проектам, к которым у вас есть доступ.') }),
    h('form', { class: 'toolbar', onsubmit: (ev) => { ev.preventDefault(); run(); } },
      q, fmt, h('button', { class: 'primary', type: 'submit' }, t('Найти'))),
    results);
  q.focus();
  await run();
}

// ---------- admin ----------

// systemRoleOptions: <option>s of the system roles of defs (built-in
// first, then custom), selected = value.
function systemRoleOptions(defs, value) {
  const ids = ((defs && defs.roles) || []).map((r) => r.id);
  if (!ids.length) ids.push(...Object.keys(SYSTEM_ROLE_TITLES));
  if (value && !ids.includes(value)) ids.push(value);
  return ids.map((id) => h('option', { value: id, selected: id === value }, systemRoleTitle(id)));
}

async function viewUsers(ctx) {
  const crumbs = [[t('Администрирование')], [t('Пользователи')]];
  ctx.render(pageHead({ title: t('Пользователи'), crumbs }), loading());
  const [users, defs, groups] = await Promise.all([api('GET', '/api/v1/users'), roleDefs(true), api('GET', '/api/v1/user-groups').catch(() => [])]);
  if (!ctx.alive()) return;
  const reload = () => route();
  const rows = users.map((u) => h('tr', {},
    h('td', {}, h('a', { href: '#/admin/users/' + u.id }, u.username), u.display_name ? h('div', { class: 'small muted' }, u.display_name) : null),
    h('td', {}, u.email || '—'),
    h('td', {}, u.is_admin ? badge(t('администратор'), 'ok') : badge(systemRoleTitle(u.system_role)),
      u.source && u.source !== 'local' ? [' ', badge(u.source === 'ldap' ? 'LDAP' : 'SSO', 'kind')] : null),
    h('td', { class: 'meta' }, fmtDate(u.created_at)),
    h('td', { class: 'actions' },
      h('a', { class: 'btn sm', href: '#/admin/users/' + u.id }, t('Права')),
      h('button', {
        type: 'button', class: 'sm',
        onclick: async () => {
          const r = await openDialog({
            title: t('E-mail пользователя {user}', { user: u.username }), okLabel: t('Сохранить'),
            fields: [{ key: 'email', label: 'E-mail', type: 'email', value: u.email || '' }],
            onSubmit: (v) => api('PUT', '/api/v1/users/' + u.id, { email: v.email.trim() }).then(() => true),
          });
          if (r) { toast(t('Сохранено')); reload(); }
        },
      }, 'E-mail'),
      u.source && u.source !== 'local' ? h('button', {
        type: 'button', class: 'sm',
        onclick: async () => {
          // SSO / LDAP users: the password belongs to the identity provider;
          // setting one here converts the account into a local one.
          const r = await openDialog({
            title: t('Сделать {user} локальным пользователем', { user: u.username }), okLabel: t('Сделать локальным'), danger: true,
            text: [t('Учётная запись отвяжется от провайдера входа: вход по паролю Anchorage, роль и членство в проектах больше не синхронизируются с группами. Сессии и CLI-секрет будут завершены.'),
              t('Не менее 8 символов, минимум одна буква и одна цифра.')],
            fields: [{ key: 'pw', label: t('Пароль'), type: 'password', required: true, autocomplete: 'new-password' }],
            onSubmit: (v) => api('PUT', '/api/v1/users/' + u.id, { password: v.pw, convert_to_local: true }).then(() => true),
          });
          if (r) { toast(t('Пользователь стал локальным')); reload(); }
        },
      }, t('Сделать локальным')) : h('button', {
        type: 'button', class: 'sm',
        onclick: async () => {
          const r = await openDialog({
            title: t('Новый пароль для {user}', { user: u.username }), okLabel: t('Сменить пароль'),
            text: [t('Не менее 8 символов, минимум одна буква и одна цифра.'), t('Все сессии пользователя будут завершены, CLI-секрет — отозван.')],
            fields: [{ key: 'pw', label: t('Новый пароль'), type: 'password', required: true, autocomplete: 'new-password' }],
            onSubmit: (v) => api('PUT', '/api/v1/users/' + u.id, { password: v.pw }).then(() => true),
          });
          if (r) toast(t('Пароль изменён'));
        },
      }, t('Пароль')),
      h('button', {
        type: 'button', class: 'sm danger',
        onclick: async () => {
          if (!await confirmDialog(t('Удалить пользователя?'), t('Учётная запись {user} будет удалена без возможности восстановления.', { user: u.username }), t('Удалить'), true)) return;
          if (await attempt(() => api('DELETE', '/api/v1/users/' + u.id), t('Пользователь удалён')) !== undefined) reload();
        },
      }, t('Удалить')))));
  const ids = [uid('u'), uid('u'), uid('u'), uid('u')];
  const username = h('input', { id: ids[0], type: 'text', required: true, autocomplete: 'off' });
  const email = h('input', { id: ids[1], type: 'email', autocomplete: 'off' });
  const pass = h('input', { id: ids[2], type: 'password', autocomplete: 'new-password', required: true });
  const defRole = defs.default_user_role || 'no_role';
  const role = h('select', { id: ids[3], 'aria-describedby': ids[3] + '-h' }, systemRoleOptions(defs, defRole));
  const groupChecks = groups.map((g) => ({ g, box: h('input', { type: 'checkbox', value: String(g.id), 'aria-label': g.name }) }));
  const uErr = formErrorBox();
  const uBtn = h('button', { class: 'primary', type: 'submit' }, t('Создать пользователя'));
  ctx.render(pageHead({ title: t('Пользователи'), crumbs, sub: users.length + ' ' + plural(users.length, 'учётная запись', 'учётные записи', 'учётных записей') }),
    h('div', { class: 'table-wrap' }, h('table', {},
      h('thead', {}, h('tr', {}, h('th', {}, t('Логин')), h('th', {}, 'E-mail'), h('th', {}, t('Системная роль')), h('th', {}, t('Создан')), h('th', {}, h('span', { class: 'sr-only' }, t('Действия'))))),
      h('tbody', {}, rows))),
    h('form', {
      class: 'panel', style: 'margin-top:16px',
      onsubmit: async (ev) => {
        ev.preventDefault();
        const body = { username: username.value.trim(), email: email.value.trim(), password: pass.value, system_role: role.value,
          groups: groupChecks.filter((x) => x.box.checked).map((x) => x.g.id) };
        const r = await submitInline(uBtn, uErr, () => api('POST', '/api/v1/users', body), t('Пользователь создан'), t('Создание…'));
        if (r !== undefined) reload();
      },
    }, h('h3', {}, t('Новый пользователь')),
    h('div', { class: 'form-grid' },
      h('div', {}, h('label', { for: ids[0] }, t('Логин')), username),
      h('div', {}, h('label', { for: ids[1] }, 'E-mail'), email),
      h('div', {}, h('label', { for: ids[2] }, t('Пароль')), pass, h('p', { class: 'hint' }, t('Не менее 8 символов, буква и цифра.'))),
      h('div', {}, h('label', { for: ids[3] }, t('Системная роль')), role,
        h('p', { class: 'hint', id: ids[3] + '-h' }, t('По умолчанию — «{role}» (настройка «Роль новых пользователей по умолчанию» в разделе «Роли»).', { role: systemRoleTitle(defRole) })))),
    groupChecks.length ? h('fieldset', { class: 'checks' }, h('legend', {}, t('Группы пользователей')),
      groupChecks.map((x) => h('label', { class: 'check' }, x.box, x.g.name, x.g.system_role ? h('span', { class: 'muted small' }, ' · ' + systemRoleTitle(x.g.system_role)) : null))) : null,
    uErr,
    h('div', { class: 'form-actions' }, uBtn)));
}

async function viewGroups(ctx) {
  const crumbs = [[t('Администрирование')], [t('Группы проектов')]];
  ctx.render(pageHead({ title: t('Группы проектов'), crumbs }), loading());
  const groups = await api('GET', '/api/v1/groups');
  if (!ctx.alive()) return;
  const refresh = async () => { await loadNav(); route(); };
  const fields = (g) => [
    { key: 'name', label: t('Название'), required: true, value: g ? g.name : '', maxlength: 128, placeholder: t('Например: Бэкенд') },
    { key: 'description', label: t('Описание'), type: 'textarea', value: g ? g.description : '', maxlength: 1024, placeholder: t('Необязательно') },
  ];
  const create = h('button', {
    type: 'button', class: 'primary',
    onclick: async () => {
      const r = await openDialog({
        title: t('Новая группа'), okLabel: t('Создать'), fields: fields(null),
        text: t('Группа объединяет проекты в боковой панели и на обзоре. Права доступа по-прежнему задаются в проектах.'),
        onSubmit: (v) => api('POST', '/api/v1/groups', { name: v.name.trim(), description: v.description.trim() }),
      });
      if (r) { toast(t('Группа создана')); refresh(); }
    },
  }, t('Создать группу'));
  const rows = [...groups].sort((a, b) => a.name.localeCompare(b.name, 'ru')).map((g) => h('tr', {},
    h('td', {}, h('a', { href: '#/?group=' + g.id }, g.name)),
    h('td', { class: 'small' }, g.description || h('span', { class: 'muted' }, '—')),
    h('td', {}, String(g.project_count ?? 0)),
    h('td', { class: 'meta' }, fmtDate(g.created_at)),
    h('td', { class: 'actions' },
      h('button', {
        type: 'button', class: 'sm',
        onclick: async () => {
          const r = await openDialog({
            title: t('Изменить группу'), okLabel: t('Сохранить'), fields: fields(g),
            onSubmit: (v) => api('PUT', '/api/v1/groups/' + g.id, { name: v.name.trim(), description: v.description.trim() }),
          });
          if (r) { toast(t('Группа сохранена')); refresh(); }
        },
      }, t('Изменить')),
      h('button', {
        type: 'button', class: 'sm danger',
        onclick: async () => {
          const n = Number(g.project_count) || 0;
          const ok = await confirmDialog(t('Удалить группу «{name}»?', { name: g.name }), [
            n ? t('В группе {n} {unit}. Проекты не удаляются: они останутся со всеми артефактами, участниками и правами и просто попадут в «Без группы».', { n, unit: plural(n, 'проект', 'проекта', 'проектов') })
              : t('Группа пуста. Проекты не затрагиваются.'),
          ], t('Удалить группу'), true);
          if (!ok) return;
          if (await attempt(() => api('DELETE', '/api/v1/groups/' + g.id), t('Группа удалена')) !== undefined) refresh();
        },
      }, t('Удалить')))));
  ctx.render(pageHead({ title: t('Группы проектов'), crumbs, sub: t('Группы упорядочивают проекты в боковой панели и на обзоре. Проект может входить не более чем в одну группу; группа выбирается в настройках проекта.') + ' ' + t('Права не дают — для прав используйте группы пользователей.'), actions: [create] }),
    groups.length ? h('div', { class: 'table-wrap' }, h('table', {},
      h('thead', {}, h('tr', {}, h('th', {}, t('Название')), h('th', {}, t('Описание')), h('th', {}, t('Проектов')), h('th', {}, t('Создана')), h('th', {}, h('span', { class: 'sr-only' }, t('Действия'))))),
      h('tbody', {}, rows)))
      : stateBox({ icon: '🗂', title: t('Групп пока нет'), text: t('Создайте группы для команд или направлений, затем выберите группу в настройках проекта.'), actions: [create] }));
}

// ---------- audit log ----------

// AUDIT_ACTIONS: Russian label and pill tone for every known audit action
// (the label carries the meaning; the tone only repeats it). Unknown actions
// (a newer server) are shown raw.
const AUDIT_ACTIONS = {
  push: [N_('Загрузка'), 'write'],
  delete: [N_('Удаление'), 'danger'],
  scan: [N_('Сканирование'), 'neutral'],
  login: [N_('Вход'), 'ok'],
  login_failed: [N_('Неудачный вход'), 'danger'],
  sso_login: [N_('Вход через SSO'), 'ok'],
  logout: [N_('Выход'), 'neutral'],
  create_project: [N_('Проект создан'), 'write'],
  update_project: [N_('Изменение проекта'), 'neutral'],
  delete_project: [N_('Удаление проекта'), 'danger'],
  set_project_group: [N_('Группа проекта'), 'neutral'],
  set_project_kind: [N_('Тип проекта'), 'neutral'],
  set_project_visibility: [N_('Видимость проекта'), 'warn'],
  set_composer_proxy: [N_('Прокси Composer'), 'neutral'],
  set_npm_proxy: [N_('Прокси npm'), 'neutral'],
  set_go_proxy: [N_('Прокси Go'), 'neutral'],
  npm_dist_tag: [N_('Тег npm (dist-tag)'), 'neutral'],
  npm_deprecate: [N_('Пометка устаревшей версии'), 'warn'],
  npm_unpublish: [N_('Снятие пакета npm'), 'danger'],
  npm_login: [N_('Вход через npm'), 'neutral'],
  add_member: [N_('Добавление участника'), 'write'],
  update_member: [N_('Смена роли'), 'neutral'],
  remove_member: [N_('Исключение участника'), 'danger'],
  create_robot: [N_('Создание робота'), 'write'],
  update_robot: [N_('Изменение робота'), 'neutral'],
  delete_robot: [N_('Удаление робота'), 'danger'],
  refresh_robot_secret: [N_('Новый секрет робота'), 'warn'],
  rename_robot: [N_('Переименование робота'), 'warn'],
  create_user: [N_('Создание пользователя'), 'write'],
  update_user: [N_('Изменение пользователя'), 'neutral'],
  delete_user: [N_('Удаление пользователя'), 'danger'],
  change_password: [N_('Смена пароля'), 'warn'],
  create_group: [N_('Создание группы'), 'write'],
  update_group: [N_('Изменение группы'), 'neutral'],
  delete_group: [N_('Удаление группы'), 'danger'],
  gc: [N_('Сборка мусора'), 'neutral'],
  composer_release_name: [N_('Освобождение имени'), 'warn'],
  proxy_fetch: [N_('Загрузка из прокси'), 'write'],
  proxy_refresh: [N_('Обновление из прокси'), 'neutral'],
  lifecycle_delete: [N_('Очистка образа'), 'danger'],
  lifecycle_run: [N_('Запуск очистки'), 'warn'],
  lifecycle_manual_run: [N_('Ручной запуск очистки'), 'warn'],
  retention: [N_('Очистка по сроку хранения'), 'neutral'],
  export_vulnerabilities: [N_('Выгрузка уязвимостей'), 'neutral'],
  test_notification_channel: [N_('Тест канала'), 'neutral'],
  set_system_role: [N_('Системная роль'), 'warn'],
  storage_backend_create: [N_('Создание хранилища'), 'write'],
  storage_backend_update: [N_('Изменение хранилища'), 'neutral'],
  storage_backend_delete: [N_('Удаление хранилища'), 'danger'],
  storage_backend_test: [N_('Проверка хранилища'), 'neutral'],
  storage_activate: [N_('Смена хранилища'), 'warn'],
  storage_migration_start: [N_('Запуск миграции'), 'warn'],
  storage_migration_cancel: [N_('Отмена миграции'), 'neutral'],
  update_settings: [N_('Изменение настроек'), 'warn'],
  update_lifecycle: [N_('Политика очистки'), 'neutral'],
  create_notification_channel: [N_('Создание канала'), 'write'],
  update_notification_channel: [N_('Изменение канала'), 'neutral'],
  delete_notification_channel: [N_('Удаление канала'), 'danger'],
  update_notifications: [N_('Настройки уведомлений'), 'neutral'],
  policy_block: [N_('Блокировка скачивания'), 'danger'],
};
// Login-type actions: the «входы» category of the filter.
const AUDIT_LOGIN_ACTIONS = ['login', 'login_failed', 'sso_login', 'logout'];

// auditAction maps an action to {label, tone, raw, known}.
function auditAction(action) {
  const raw = action === undefined || action === null ? '' : String(action);
  if (Object.prototype.hasOwnProperty.call(AUDIT_ACTIONS, raw)) {
    const [label, tone] = AUDIT_ACTIONS[raw];
    return { label: t(label), tone, raw, known: true };
  }
  return { label: raw || '—', tone: 'neutral', raw, known: false };
}

// midDigest shortens a digest in the middle ("sha256:6be2…67c0a"); any other
// string is returned unchanged.
function midDigest(s) {
  const str = s === undefined || s === null ? '' : String(s);
  const m = /^([a-z0-9]+(?:[.+_-][a-z0-9]+)*):([a-fA-F0-9]{16,})$/.exec(str);
  if (!m) return str;
  return m[1] + ':' + m[2].slice(0, 4) + '…' + m[2].slice(-5);
}

// shortenDigests shortens every digest inside a string, e.g. the resource
// "docker:test/nginx@sha256:<64 hex>" -> "docker:test/nginx@sha256:6be2…67c0a".
function shortenDigests(s) {
  const str = s === undefined || s === null ? '' : String(s);
  return str.replace(/(^|[^A-Za-z0-9])([a-z0-9]+:[a-fA-F0-9]{32,})(?![A-Za-z0-9])/g, (all, pre, dg) => pre + midDigest(dg));
}

// findDigest returns the first digest inside a string, or ''.
function findDigest(s) {
  const m = /(?:^|[^A-Za-z0-9])([a-z0-9]+:[a-fA-F0-9]{32,})(?![A-Za-z0-9])/.exec(s === undefined || s === null ? '' : String(s));
  return m ? m[1] : '';
}

// fmtStamp: "21.10.2026 14:03:22" (fixed width, fits the time column).
function fmtStamp(s) {
  if (!s) return '—';
  const d = new Date(s);
  if (isNaN(d)) return String(s);
  const p = (n) => String(n).padStart(2, '0');
  return p(d.getDate()) + '.' + p(d.getMonth() + 1) + '.' + d.getFullYear() + ' ' + p(d.getHours()) + ':' + p(d.getMinutes()) + ':' + p(d.getSeconds());
}

// clipCell: a single-line cell value cut with an ellipsis. When the value
// does not fit (or is shown shortened), hover and keyboard focus reveal the
// full value in a popover over the cell (markClipped decides, after layout,
// which cells need it and makes only those focusable).
function clipCell(full, opts) {
  opts = opts || {};
  const value = full === undefined || full === null ? '' : String(full);
  const shown = opts.shown !== undefined ? String(opts.shown) : value;
  const box = h('div', { class: 'xclip' + (opts.mono ? ' mono' : ''), title: value || null, 'data-short': shown !== value ? '1' : null },
    h('span', { class: 'xc-text' }, shown || '—'),
    value ? h('span', { class: 'xc-pop', 'aria-hidden': 'true' }, value) : null);
  if (shown !== value) box.setAttribute('aria-label', value);
  return box;
}

// markClipped flags the cells whose text is cut (or shortened) so that only
// they get the popover and a tab stop.
function markClipped(root) {
  for (const box of root.querySelectorAll('.xclip')) {
    const first = box.firstChild;
    const cut = box.dataset.short === '1' || (first && first.scrollWidth > first.clientWidth + 1);
    const has = !!box.querySelector('.xc-pop');
    box.classList.toggle('is-clipped', cut && has);
    if (cut && has) box.setAttribute('tabindex', '0'); else box.removeAttribute('tabindex');
  }
}

// auditTable renders audit entries (an array, or {items} of the paged API)
// as a fixed-layout table: single-line cells, full values on hover / focus.
function auditTable(entries) {
  const list = Array.isArray(entries) ? entries : (entries && Array.isArray(entries.items) ? entries.items : []);
  if (!list.length) return stateBox({ title: t('Событий нет'), text: t('Измените фильтры или период.') });
  const rows = list.map((e) => {
    const act = auditAction(e.action);
    const res = e.resource === undefined || e.resource === null ? '' : String(e.resource);
    const dg = findDigest(res);
    const copy = dg ? copyButton(dg, t('Копировать digest {digest}', { digest: midDigest(dg) }), 'xc-copy') : null;
    return h('tr', {},
      h('td', { class: 'a-time' }, h('time', { datetime: e.at || null, title: fmtDate(e.at) }, fmtStamp(e.at))),
      h('td', {}, clipCell(e.username || '')),
      h('td', {}, h('span', { class: 'apill t-' + act.tone, title: act.known ? act.label + ' (' + act.raw + ')' : act.raw || null }, act.label)),
      h('td', {}, h('div', { class: 'a-res' }, clipCell(res, { shown: shortenDigests(res), mono: true }), copy)),
      h('td', {}, clipCell(e.detail || '')));
  });
  const wrap = h('div', { class: 'table-wrap audit-wrap' }, h('table', { class: 'audit' },
    h('colgroup', {}, h('col', { class: 'c-time' }), h('col', { class: 'c-user' }), h('col', { class: 'c-act' }), h('col', { class: 'c-res' }), h('col', { class: 'c-det' })),
    h('thead', {}, h('tr', {}, [t('Время'), t('Пользователь'), t('Действие'), t('Ресурс'), t('Детали')].map((x) => h('th', { scope: 'col' }, x)))),
    h('tbody', {}, rows)));
  const mark = () => { if (wrap.isConnected) markClipped(wrap); };
  requestAnimationFrame(mark);
  let timer;
  const onResize = () => {
    if (!wrap.isConnected) { window.removeEventListener('resize', onResize); return; }
    clearTimeout(timer);
    timer = setTimeout(mark, 150);
  };
  window.addEventListener('resize', onResize);
  return wrap;
}

// auditRange turns the date filters (YYYY-MM-DD, local time) into RFC 3339
// instants: from = start of that day, to = end of that day (inclusive).
function auditRange(from, to) {
  const day = (s, end) => {
    const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(s || '');
    if (!m) return '';
    const d = end ? new Date(+m[1], +m[2] - 1, +m[3], 23, 59, 59, 999) : new Date(+m[1], +m[2] - 1, +m[3]);
    return isNaN(d) ? '' : d.toISOString();
  };
  return { from: day(from, false), to: day(to, true) };
}

const AUDIT_PAGE_SIZES = ['25', '50', '100', '200'];

async function viewAudit(ctx) {
  const crumbs = [[t('Администрирование')], [t('Аудит')]];
  const qp = state.route.query;
  let tab = qp.get('tab') === 'vulns' ? 'vulns' : 'events';
  const ids = { cat: uid('au'), user: uid('au'), act: uid('au'), q: uid('au'), from: uid('au'), to: uid('au'), size: uid('au') };

  // --- «Действия и входы» ---
  const cat = h('select', { id: ids.cat },
    h('option', { value: '' }, t('Все')), h('option', { value: 'actions' }, t('Действия')), h('option', { value: 'logins' }, t('Входы')));
  cat.value = ['actions', 'logins'].includes(qp.get('category')) ? qp.get('category') : '';
  const user = h('input', { id: ids.user, type: 'text', value: qp.get('user') || '', placeholder: t('Логин'), autocomplete: 'off', spellcheck: 'false' });
  const act = h('select', { id: ids.act });
  const fillActions = () => {
    const cur = act.value || qp.get('action') || '';
    const keys = Object.keys(AUDIT_ACTIONS).filter((k) => !cat.value || (cat.value === 'logins') === AUDIT_LOGIN_ACTIONS.includes(k))
      .sort((a, b) => auditAction(a).label.localeCompare(auditAction(b).label, uiLang()));
    if (cur && !keys.includes(cur)) keys.unshift(cur);
    clear(act).append(h('option', { value: '' }, t('Все действия')), ...keys.map((k) => h('option', { value: k }, auditAction(k).label)));
    act.value = keys.includes(cur) ? cur : '';
  };
  fillActions();
  const q = h('input', { id: ids.q, type: 'search', value: qp.get('q') || '', placeholder: t('Ресурс или детали…'), autocomplete: 'off', spellcheck: 'false' });
  const dateRe = /^\d{4}-\d{2}-\d{2}$/;
  const from = h('input', { id: ids.from, type: 'date', value: dateRe.test(qp.get('from') || '') ? qp.get('from') : '' });
  const to = h('input', { id: ids.to, type: 'date', value: dateRe.test(qp.get('to') || '') ? qp.get('to') : '' });
  const size = h('select', { id: ids.size }, AUDIT_PAGE_SIZES.map((n) => h('option', { value: n }, n)));
  size.value = AUDIT_PAGE_SIZES.includes(qp.get('page_size')) ? qp.get('page_size') : '50';
  let page = Math.max(1, parseInt(qp.get('page'), 10) || 1);
  const result = h('div', { class: 'audit-result', 'aria-live': 'polite' });
  const field = (id, label, input, cls) => h('div', { class: 'af' + (cls ? ' ' + cls : '') }, h('label', { for: id }, label), input);
  const reset = h('button', { type: 'button', class: 'ghost sm' }, t('Сбросить'));
  const filters = h('form', { class: 'audit-filters', role: 'search', 'aria-label': t('Фильтры журнала'), onsubmit: (ev) => { ev.preventDefault(); page = 1; load(); } },
    field(ids.cat, t('Категория'), cat), field(ids.user, t('Пользователь'), user), field(ids.act, t('Действие'), act),
    field(ids.q, t('Поиск'), q, 'grow'), field(ids.from, t('С'), from), field(ids.to, t('По'), to), field(ids.size, t('На странице'), size),
    h('div', { class: 'af af-btns' }, h('button', { type: 'submit', class: 'primary sm' }, t('Показать')), reset));

  function syncURL() {
    const s = new URLSearchParams();
    if (tab === 'vulns') s.set('tab', 'vulns');
    if (cat.value) s.set('category', cat.value);
    if (user.value.trim()) s.set('user', user.value.trim());
    if (act.value) s.set('action', act.value);
    if (q.value.trim()) s.set('q', q.value.trim());
    if (from.value) s.set('from', from.value);
    if (to.value) s.set('to', to.value);
    if (size.value !== '50') s.set('page_size', size.value);
    if (page > 1) s.set('page', String(page));
    const str = s.toString();
    history.replaceState(null, '', '#/admin/audit' + (str ? '?' + str : ''));
  }

  let seq = 0;
  async function load() {
    syncURL();
    const my = ++seq;
    if (from.value && to.value && from.value > to.value) {
      clear(result).append(h('p', { class: 'inline-error', role: 'alert' }, t('Дата «С» позже даты «По» — исправьте период.')));
      return;
    }
    clear(result).append(loading(t('Загрузка журнала…'), 6));
    const s = new URLSearchParams({ page: String(page), page_size: size.value, limit: size.value });
    if (cat.value) s.set('category', cat.value);
    if (user.value.trim()) s.set('user', user.value.trim());
    if (act.value) s.set('action', act.value);
    if (q.value.trim()) s.set('q', q.value.trim());
    const r = auditRange(from.value, to.value);
    if (r.from) s.set('from', r.from);
    if (r.to) s.set('to', r.to);
    let res;
    try {
      res = await api('GET', '/api/v1/audit?' + s);
    } catch (e) {
      if (my === seq && ctx.alive()) clear(result).append(errorState(e, load));
      return;
    }
    if (my !== seq || !ctx.alive()) return;
    // An older server answers with a plain array (no paging, no filters).
    const items = Array.isArray(res) ? res : (res && Array.isArray(res.items) ? res.items : []);
    const total = Array.isArray(res) ? items.length : Math.max(items.length, Number(res && res.total) || 0);
    const per = Number(size.value);
    const pages = Math.max(1, Math.ceil(total / per));
    clear(result);
    const filtered = !!(cat.value || user.value.trim() || act.value || q.value.trim() || from.value || to.value);
    if (!items.length) {
      result.append(stateBox({
        title: filtered ? t('Ничего не найдено') : t('Событий пока нет'),
        text: filtered ? t('Под эти фильтры не попало ни одного события.') : t('Здесь появятся загрузки, удаления, входы и изменения настроек.'),
        actions: filtered ? [h('button', { type: 'button', onclick: () => reset.click() }, t('Сбросить фильтры'))] : [],
      }));
      return;
    }
    result.append(h('p', { class: 'small muted audit-count' }, t('Найдено {n} {unit}', { n: total, unit: plural(total, 'событие', 'события', 'событий') }) + (pages > 1 ? t(' · страница {page} из {pages}', { page, pages }) : '')),
      auditTable(items));
    if (pages > 1) {
      const go = (n) => { page = n; load(); window.scrollTo(0, 0); };
      result.append(h('div', { class: 'row pager' },
        h('button', { type: 'button', class: 'sm', disabled: page <= 1, onclick: () => go(page - 1) }, t('← Назад')),
        h('span', { class: 'muted small' }, t('Страница {page} из {pages} · всего {total}', { page, pages, total })),
        h('button', { type: 'button', class: 'sm', disabled: page >= pages, onclick: () => go(page + 1) }, t('Вперёд →'))));
    }
  }
  let timer;
  const later = () => { clearTimeout(timer); timer = setTimeout(() => { page = 1; load(); }, 400); };
  user.addEventListener('input', later);
  q.addEventListener('input', later);
  cat.addEventListener('change', () => { fillActions(); page = 1; load(); });
  for (const el of [act, from, to, size]) el.addEventListener('change', () => { page = 1; load(); });
  reset.addEventListener('click', () => {
    cat.value = ''; user.value = ''; q.value = ''; from.value = ''; to.value = ''; size.value = '50'; act.value = '';
    fillActions(); page = 1; load();
  });
  const eventsPane = h('div', { class: 'audit-pane' }, filters, result);

  // --- «Уязвимости»: export (admin-settings.js) ---
  let vulnPane = null;
  const vulnBox = () => {
    if (vulnPane) return vulnPane;
    vulnPane = h('div', { class: 'audit-pane' }, typeof vulnExportBlock === 'function'
      ? vulnExportBlock()
      : stateBox({ title: t('Экспорт недоступен'), text: t('Модуль отчётов не загружен — обновите страницу.') }));
    return vulnPane;
  };

  const panes = h('div', {});
  const tabsDef = [['events', t('Действия и входы')], ['vulns', t('Уязвимости')]];
  const tabBtns = tabsDef.map(([id, label]) => h('button', {
    type: 'button', role: 'tab', id: 'audit-tab-' + id, class: 'seg-tab', 'aria-controls': 'audit-panel',
  }, label));
  const show = (id, focus) => {
    tab = id;
    tabBtns.forEach((b, i) => {
      const on = tabsDef[i][0] === id;
      b.setAttribute('aria-selected', on ? 'true' : 'false');
      b.tabIndex = on ? 0 : -1;
      if (on && focus) b.focus();
    });
    panes.setAttribute('aria-labelledby', 'audit-tab-' + id);
    clear(panes).append(id === 'vulns' ? vulnBox() : eventsPane);
    syncURL();
    if (id === 'events') requestAnimationFrame(() => markClipped(eventsPane));
  };
  tabBtns.forEach((b, i) => {
    b.addEventListener('click', () => show(tabsDef[i][0]));
    b.addEventListener('keydown', (ev) => {
      if (ev.key !== 'ArrowRight' && ev.key !== 'ArrowLeft') return;
      ev.preventDefault();
      show(tabsDef[(i + (ev.key === 'ArrowRight' ? 1 : tabsDef.length - 1)) % tabsDef.length][0], true);
    });
  });
  panes.id = 'audit-panel';
  panes.setAttribute('role', 'tabpanel');
  ctx.render(pageHead({ title: t('Журнал аудита'), crumbs, sub: t('Кто и что менял, входы в систему и выгрузка уязвимостей для отчётов.') }),
    h('div', { class: 'seg-tabs', role: 'tablist', 'aria-label': t('Разделы аудита') }, tabBtns), panes);
  show(tab);
  await load();
}

async function viewSystem(ctx) {
  const crumbs = [[t('Администрирование')], [t('Обзор системы')]];
  ctx.render(pageHead({ title: t('Обзор системы'), crumbs }), loading());
  const s = await api('GET', '/api/v1/systeminfo');
  state.sys = s;
  let scanners = null;
  try { scanners = await api('GET', '/api/v1/scanners'); } catch (e) { /* optional */ }
  const result = h('div', {});
  const scannerList = Array.isArray(scanners) ? scanners : (scanners && scanners.scanners) || [];
  const gcBtn = h('button', {
    type: 'button', class: 'primary',
    onclick: async () => {
      if (!await confirmDialog(t('Запустить сборку мусора?'), t('Будут удалены блобы Docker-образов, на которые не ссылается ни один манифест.'), t('Запустить'))) return;
      gcBtn.disabled = true;
      const r = await attempt(() => api('POST', '/api/v1/system/gc'));
      gcBtn.disabled = false;
      if (r) clear(result).append(h('p', {}, t('Удалено блобов: {n}, освобождено: {size}', { n: r.deleted_blobs, size: fmtBytes(r.freed_bytes) })));
    },
  }, t('Запустить сборку мусора'));
  ctx.render(pageHead({ title: t('Обзор системы'), crumbs }),
    h('div', { class: 'panel' },
      h('dl', { class: 'kv', style: 'font-size:14px' },
        h('dt', {}, t('Версия')), h('dd', {}, h('b', {}, s.version || '—')),
        h('dt', {}, t('Хранилище блобов')), h('dd', {}, s.storage_driver || '—'),
        h('dt', {}, t('Внешний адрес')), h('dd', {}, h('code', {}, s.external_url || '—')),
        h('dt', {}, t('Форматы')), h('dd', {}, h('div', { class: 'chips' }, (s.formats || Object.keys(FORMATS)).map(chip))),
        h('dt', {}, t('Создание проектов')), h('dd', {}, s.project_creation_restriction === 'admin_only' ? t('только администраторы') : t('все пользователи')),
        h('dt', {}, t('Квота проекта по умолчанию')), h('dd', {}, s.default_project_quota_bytes > 0 ? fmtBytes(s.default_project_quota_bytes) : t('без ограничений')),
        h('dt', {}, t('Проектов / групп')), h('dd', {}, (state.projects ? state.projects.length : '—') + ' / ' + state.groups.length),
        h('dt', {}, t('Сканер уязвимостей')), h('dd', {}, s.scanner_enabled ? badge(t('включён'), 'ok') : badge(t('выключен'), 'off'))),
      scannerList.length ? h('ul', {}, scannerList.map((sc) => h('li', {}, sc.name, ' (', (sc.formats || []).join(', '), ') ',
        sc.available ? badge(t('доступен'), 'ok') : badge(t('недоступен'), 'off'), sc.error ? h('span', { class: 'small muted' }, ' ' + sc.error) : null))) : null),
    h('div', { class: 'panel' }, h('h2', {}, t('Сборка мусора')),
      h('p', { class: 'muted small' }, t('Удаляет блобы Docker-образов, на которые не ссылается ни один манифест.')),
      s.gc_available === false ? h('p', { class: 'small muted' }, t('Сборка мусора не подключена на этом сервере.')) : gcBtn, result));
}

// ---------- documentation ----------

async function viewDocsIndex(ctx) {
  // «Инструкции» opens the first instruction; the others are tabs on it, so a
  // separate index of cards would only repeat them.
  const first = (await loadDocs(false) || []).find((d) => d.slug !== DOCS_ABOUT);
  if (first && ctx.alive()) { location.replace('#/docs/' + encodeURIComponent(first.slug)); return; }
  const crumbs = [[t('Документация')]];
  ctx.render(pageHead({ title: t('Документация'), crumbs }), loading());
  const list = await loadDocs(true);
  if (!ctx.alive()) return;
  if (!list) {
    ctx.render(pageHead({ title: t('Документация'), crumbs }), errorState(state.docsError || new ApiError(0, t(NET_TEXT)), () => route()));
    return;
  }
  const q = h('input', { type: 'search', placeholder: t('Найти инструкцию по названию…'), 'aria-label': t('Найти инструкцию') });
  const ul = h('ul', { class: 'doc-list' });
  const empty = h('p', { class: 'muted hidden' }, t('Ничего не найдено.'));
  const draw = () => {
    const f = q.value.trim().toLowerCase();
    clear(ul);
    const items = list.filter((d) => !f || d.title.toLowerCase().includes(f) || d.slug.toLowerCase().includes(f));
    for (const d of items) {
      ul.append(h('li', {}, h('a', { href: '#/docs/' + encodeURIComponent(d.slug) }, d.title, t(DOC_HINTS[d.slug]) ? h('span', { class: 'muted' }, t(DOC_HINTS[d.slug])) : null)));
    }
    empty.classList.toggle('hidden', items.length > 0);
  };
  q.addEventListener('input', draw);
  q.addEventListener('keydown', (ev) => {
    if (ev.key === 'Enter') { const a = ul.querySelector('a'); if (a) { ev.preventDefault(); location.hash = a.getAttribute('href'); } }
  });
  draw();
  ctx.render(pageHead({ title: t('Документация'), crumbs, sub: t('Инструкции по подключению клиентов, REST API, сканированию и эксплуатации Anchorage. Примеры уже содержат адрес этого сервера.') }),
    list.length ? [h('div', { class: 'toolbar' }, q), ul, empty] : stateBox({ title: t('Документация не найдена'), text: t('В этой сборке нет страниц документации.') }));
  if (list.length) q.focus();
}

function scrollToAnchor(id) {
  if (!id) return false;
  let el = null;
  try { el = document.getElementById(decodeURIComponent(id)); } catch (e) { el = document.getElementById(id); }
  if (!el) return false;
  el.scrollIntoView({ block: 'start', behavior: reducedMotion() ? 'auto' : 'smooth' });
  return true;
}

async function viewDoc(ctx, slug) {
  const list = (await loadDocs()) || [];
  const meta = list.find((d) => d.slug === slug);
  const crumbs = [[t('Документация'), '#/docs'], [meta ? meta.title : slug]];
  ctx.render(pageHead({ title: meta ? meta.title : t('Документация'), crumbs }), loading());
  const cacheKey = uiLang() + ':' + slug;
  let md = state.docCache.get(cacheKey);
  if (md === undefined) {
    try {
      md = await fetchText('/ui/docs/' + encodeURIComponent(slug) + docsLangQuery());
      state.docCache.set(cacheKey, md);
    } catch (e) {
      ctx.render(pageHead({ title: meta ? meta.title : t('Документация'), crumbs }), errorState(e, () => route()));
      return;
    }
  }
  if (!ctx.alive()) return;
  const doc = renderMarkdown(localizeDocs(md), { slug, docs: list });
  const title = meta ? meta.title : (doc.title.replace(/[`*_]/g, '') || slug);
  const toc = doc.headings.filter((x) => x.level === 2 || x.level === 3);
  const tocEl = toc.length > 1 ? h('nav', { class: 'toc', 'aria-label': t('На этой странице') }, h('div', { class: 't' }, t('На этой странице')),
    h('ul', {}, toc.map((x) => h('li', { class: 'l' + x.level }, anchorLink(slug, x.id, x.text))))) : null;
  const idx = list.findIndex((d) => d.slug === slug);
  const prev = idx > 0 ? list[idx - 1] : null;
  const next = idx >= 0 && idx < list.length - 1 ? list[idx + 1] : null;
  const docNav = prev || next ? h('nav', { class: 'doc-nav', 'aria-label': t('Соседние страницы') },
    prev ? h('a', { href: '#/docs/' + encodeURIComponent(prev.slug) }, h('span', { class: 'muted' }, t('← Назад')), prev.title) : null,
    next ? h('a', { class: 'next', href: '#/docs/' + encodeURIComponent(next.slug) }, h('span', { class: 'muted' }, t('Далее →')), next.title) : null) : null;
  ctx.render(
    pageHead({ title, docTitle: title, crumbs: [[t('Документация'), '#/docs'], [title]] }),
    h('div', { class: 'docs-layout' }, h('article', {}, doc.el, docNav), tocEl));
  if (state.route.anchor) setTimeout(() => scrollToAnchor(state.route.anchor), 0);
}

function anchorLink(slug, id, label) {
  const href = '#/docs/' + encodeURIComponent(slug) + '#' + id;
  return h('a', {
    href,
    onclick: (ev) => {
      ev.preventDefault();
      if (scrollToAnchor(id)) history.replaceState(null, '', href);
    },
  }, label);
}

// Docs use registry.example.com as a placeholder; substitute this server's
// external URL so the instructions are copy-pasteable.
function localizeDocs(md) {
  const ext = externalURL();
  const host = registryHost();
  return md.replace(/https:\/\/registry\.example\.com/g, ext).replace(/registry\.example\.com/g, host);
}

// ---------- safe markdown renderer (DOM nodes only) ----------

const MD = {
  fence: /^(\s*)(`{3,}|~{3,})\s*([^\s`]*)[^`]*$/,
  heading: /^\s{0,3}(#{1,6})\s+(.*?)\s*#*\s*$/,
  hr: /^\s{0,3}([-*_])(?:\s*\1){2,}\s*$/,
  list: /^(\s*)([-*+]|\d{1,9}[.)])\s+(.*)$/,
  quote: /^\s{0,3}>\s?(.*)$/,
  tableSep: /^\s*\|?\s*:?-+:?\s*(\|\s*:?-+:?\s*)*\|?\s*$/,
};

function indentOf(line) {
  const m = line.match(/^[ \t]*/)[0];
  return m.replace(/\t/g, '    ').length;
}

function renderMarkdown(src, opts) {
  const lines = String(src).replace(/\r\n?/g, '\n').split('\n');
  const ctx = { headings: [], ids: new Map(), opts, title: '', first: true };
  const root = h('div', { class: 'md' });
  mdBlocks(lines, root, ctx);
  return { el: root, headings: ctx.headings, title: ctx.title };
}

function mdStartsBlock(lines, i) {
  const l = lines[i];
  if (MD.fence.test(l) || MD.heading.test(l) || MD.hr.test(l) || MD.quote.test(l)) return true;
  const m = l.match(MD.list);
  if (m && (!/\d/.test(m[2]) || parseInt(m[2], 10) === 1)) return true;
  return l.includes('|') && i + 1 < lines.length && MD.tableSep.test(lines[i + 1]) && lines[i + 1].includes('-');
}

function mdBlocks(lines, parent, ctx) {
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    if (!line.trim()) { i++; continue; }
    let m;
    if ((m = line.match(MD.fence))) { i = mdFence(lines, i, parent, m); ctx.first = false; continue; }
    if ((m = line.match(MD.heading))) {
      const level = m[1].length;
      if (level === 1 && ctx.first && !ctx.title) {
        ctx.title = m[2]; // shown as the page title
      } else {
        mdHeading(parent, level, m[2], ctx);
      }
      ctx.first = false;
      i++;
      continue;
    }
    ctx.first = false;
    if (MD.hr.test(line)) { parent.append(h('hr')); i++; continue; }
    if (MD.quote.test(line)) {
      const buf = [];
      while (i < lines.length && (m = lines[i].match(MD.quote))) { buf.push(m[1]); i++; }
      const bq = h('blockquote');
      mdBlocks(buf, bq, ctx);
      parent.append(bq);
      continue;
    }
    if (line.includes('|') && i + 1 < lines.length && MD.tableSep.test(lines[i + 1]) && lines[i + 1].includes('-')) {
      i = mdTable(lines, i, parent, ctx);
      continue;
    }
    if (MD.list.test(line)) { i = mdList(lines, i, parent, ctx, indentOf(line)); continue; }
    const buf = [line];
    i++;
    while (i < lines.length && lines[i].trim() && !mdStartsBlock(lines, i)) { buf.push(lines[i]); i++; }
    parent.append(h('p', {}, mdInlineLines(buf, ctx)));
  }
}

function mdFence(lines, i, parent, m) {
  const indent = m[1].length;
  const marker = m[2];
  const lang = m[3] || '';
  const body = [];
  i++;
  while (i < lines.length) {
    const ln = lines[i].trim();
    if (ln.length >= marker.length && ln === marker[0].repeat(ln.length)) { i++; break; }
    let l = lines[i];
    let k = 0;
    while (k < indent && l[0] === ' ') { l = l.slice(1); k++; }
    body.push(l);
    i++;
  }
  parent.append(codeBlock(body.join('\n'), lang));
  return i;
}

function slugify(text) {
  return text.toLowerCase().trim().replace(/[^\p{L}\p{N}\s_-]/gu, '').replace(/\s/g, '-') || 'section';
}

function mdHeading(parent, level, text, ctx) {
  const plain = text.replace(/[`*_]/g, '').replace(/\[([^\]]*)\]\([^)]*\)/g, '$1');
  let id = slugify(plain);
  const n = ctx.ids.get(id) || 0;
  ctx.ids.set(id, n + 1);
  if (n) id += '-' + n;
  ctx.headings.push({ level, text: plain, id });
  parent.append(h('h' + level, { id }, mdInline(text, ctx)));
}

function mdSplitRow(line) {
  let s = line.trim();
  if (s.startsWith('|')) s = s.slice(1);
  if (s.endsWith('|') && !s.endsWith('\\|')) s = s.slice(0, -1);
  const cells = [];
  let cur = '';
  let inCode = false;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (c === '\\' && s[i + 1] === '|') { cur += '|'; i++; continue; }
    if (c === '`') inCode = !inCode;
    if (c === '|' && !inCode) { cells.push(cur.trim()); cur = ''; continue; }
    cur += c;
  }
  cells.push(cur.trim());
  return cells;
}

function mdTable(lines, i, parent, ctx) {
  const head = mdSplitRow(lines[i]);
  const aligns = mdSplitRow(lines[i + 1]).map((c) => (c.startsWith(':') && c.endsWith(':') ? 'center' : c.endsWith(':') ? 'right' : ''));
  i += 2;
  const rows = [];
  while (i < lines.length && lines[i].trim() && lines[i].includes('|')) { rows.push(mdSplitRow(lines[i])); i++; }
  const cell = (tag, text, k) => h(tag, { style: aligns[k] ? 'text-align:' + aligns[k] : null }, mdInline(text, ctx));
  parent.append(h('div', { class: 'table-wrap' }, h('table', {},
    h('thead', {}, h('tr', {}, head.map((c, k) => cell('th', c, k)))),
    h('tbody', {}, rows.map((r) => h('tr', {}, head.map((_, k) => cell('td', r[k] || '', k))))))));
  return i;
}

function mdList(lines, i, parent, ctx, base) {
  const first = lines[i].match(MD.list);
  const ordered = /\d/.test(first[2]);
  const list = h(ordered ? 'ol' : 'ul');
  if (ordered) {
    const start = parseInt(first[2], 10);
    if (start !== 1) list.setAttribute('start', String(start));
  }
  let item = null;
  let buf = [];
  let para = false;
  const flush = () => {
    if (!item || !buf.length) return;
    const nodes = mdInlineLines(buf, ctx);
    if (para) item.append(h('p', { style: 'margin:6px 0 0' }, nodes)); else append(item, nodes);
    buf = [];
  };
  while (i < lines.length) {
    const line = lines[i];
    if (!line.trim()) {
      let j = i + 1;
      while (j < lines.length && !lines[j].trim()) j++;
      if (j >= lines.length) { i = j; break; }
      const ind = indentOf(lines[j]);
      const mm = lines[j].match(MD.list);
      if (ind > base || (mm && ind === base && /\d/.test(mm[2]) === ordered)) {
        flush();
        para = !mm || ind > base;
        i = j;
        continue;
      }
      break;
    }
    const ind = indentOf(line);
    const mm = line.match(MD.list);
    if (ind < base) break;
    if (mm && ind <= base + 1) {
      if (/\d/.test(mm[2]) !== ordered) break;
      flush();
      para = false;
      item = h('li');
      list.append(item);
      buf = [mm[3]];
      i++;
      continue;
    }
    if (mm && item) { flush(); i = mdList(lines, i, item, ctx, ind); continue; }
    const fm = line.match(MD.fence);
    if (fm && item) { flush(); i = mdFence(lines, i, item, fm); continue; }
    if (!item || (ind <= base && mdStartsBlock(lines, i))) break;
    buf.push(line.trim());
    i++;
  }
  flush();
  parent.append(list);
  return i;
}

const BR = '\u0000';
function mdInlineLines(lines, ctx) {
  const joined = lines.map((l, k) => {
    const last = k === lines.length - 1;
    if (!last && (/ {2,}$/.test(l) || /\\$/.test(l))) return l.replace(/(?: {2,}|\\)$/, '') + BR;
    return l.trim();
  }).join('\n');
  return mdInline(joined, ctx);
}

function isWordChar(c) { return !!c && /[\p{L}\p{N}]/u.test(c); }

// Finds the closing delimiter for emphasis, skipping code spans.
function mdFindClose(s, from, mark) {
  for (let j = from; j < s.length; j++) {
    if (s[j] === '\\') { j++; continue; }
    if (s[j] === '`') {
      let n = 0;
      while (s[j + n] === '`') n++;
      const end = s.indexOf('`'.repeat(n), j + n);
      if (end > -1) { j = end + n - 1; continue; }
    }
    if (s.startsWith(mark, j) && j > from && !/\s/.test(s[j - 1])) {
      if (mark.length === 1 && s[j + 1] === mark) { j++; continue; }
      if (mark[0] === '_' && isWordChar(s[j + mark.length])) continue;
      return j;
    }
  }
  return -1;
}

function mdFindBracket(s, i, open, close) {
  let depth = 0;
  for (let j = i; j < s.length; j++) {
    if (s[j] === '\\') { j++; continue; }
    if (s[j] === open) depth++;
    else if (s[j] === close) { depth--; if (depth === 0) return j; }
  }
  return -1;
}

function mdInline(s, ctx) {
  const out = [];
  let buf = '';
  const pushText = () => {
    if (!buf) return;
    const parts = buf.split(BR);
    parts.forEach((p, k) => {
      if (k) out.push(h('br'));
      if (p) out.push(document.createTextNode(p));
    });
    buf = '';
  };
  let i = 0;
  while (i < s.length) {
    const c = s[i];
    if (c === '\\' && i + 1 < s.length && /[\\`*_{}[\]()#+\-.!|<>~$]/.test(s[i + 1])) { buf += s[i + 1]; i += 2; continue; }
    if (c === '`') {
      let n = 0;
      while (s[i + n] === '`') n++;
      const fence = '`'.repeat(n);
      const end = s.indexOf(fence, i + n);
      if (end > -1) {
        pushText();
        let code = s.slice(i + n, end).replace(/\n/g, ' ').split(BR).join(' ');
        if (code.length > 2 && code[0] === ' ' && code[code.length - 1] === ' ') code = code.slice(1, -1);
        out.push(h('code', {}, code));
        i = end + n;
        continue;
      }
      buf += fence;
      i += n;
      continue;
    }
    if (c === '[') {
      const close = mdFindBracket(s, i, '[', ']');
      if (close > -1 && s[close + 1] === '(') {
        const pend = mdFindBracket(s, close + 1, '(', ')');
        if (pend > -1) {
          let url = s.slice(close + 2, pend).trim().replace(/\s+"[^"]*"$/, '');
          if (url.startsWith('<') && url.endsWith('>')) url = url.slice(1, -1);
          pushText();
          out.push(mdLink(url, mdInline(s.slice(i + 1, close), ctx), ctx));
          i = pend + 1;
          continue;
        }
      }
    }
    if (c === '<') {
      const m = s.slice(i).match(/^<(https?:\/\/[^\s<>]+)>/i);
      if (m) { pushText(); out.push(mdLink(m[1], [m[1]], ctx)); i += m[0].length; continue; }
    }
    if (c === '*' || c === '_') {
      const mark = s[i + 1] === c ? c + c : c;
      const next = s[i + mark.length];
      const canOpen = next && !/\s/.test(next) && !(c === '_' && isWordChar(s[i - 1]));
      if (canOpen) {
        const end = mdFindClose(s, i + mark.length, mark);
        if (end > -1) {
          pushText();
          out.push(h(mark.length === 2 ? 'strong' : 'em', {}, mdInline(s.slice(i + mark.length, end), ctx)));
          i = end + mark.length;
          continue;
        }
      }
      buf += mark;
      i += mark.length;
      continue;
    }
    if (c === '~' && s[i + 1] === '~') {
      const end = s.indexOf('~~', i + 2);
      if (end > i + 2) { pushText(); out.push(h('del', {}, mdInline(s.slice(i + 2, end), ctx))); i = end + 2; continue; }
    }
    buf += c;
    i++;
  }
  pushText();
  return out;
}

// Only http(s), in-page anchors, other doc pages and same-origin paths become
// links; anything else (javascript:, data:, unknown relative files) is text.
function mdLink(url, children, ctx) {
  const slug = ctx.opts && ctx.opts.slug;
  if (/^https?:\/\//i.test(url)) {
    return h('a', { href: url, target: '_blank', rel: 'noopener noreferrer', class: 'ext' }, children);
  }
  if (url.startsWith('#') && slug) return anchorLink(slug, url.slice(1), children);
  const m = url.match(/^(?:\.{1,2}\/)*(?:docs\/)?([\w.-]+\.md)(?:#(.*))?$/i);
  if (m) {
    const d = ((ctx.opts && ctx.opts.docs) || []).find((x) => (x.file || '').toLowerCase() === m[1].toLowerCase());
    if (d) return h('a', { href: '#/docs/' + encodeURIComponent(d.slug) + (m[2] ? '#' + m[2] : '') }, children);
  }
  // Bare slug of another page, e.g. "(clients)" or "(clients#go)".
  const sm = url.match(/^(?:\.\/)?([\w-]+)(?:#(.*))?$/);
  if (sm) {
    const d = ((ctx.opts && ctx.opts.docs) || []).find((x) => x.slug === sm[1]);
    if (d) return h('a', { href: '#/docs/' + encodeURIComponent(d.slug) + (sm[2] ? '#' + sm[2] : '') }, children);
  }
  if (sameOriginPath(url)) return h('a', { href: url }, children);
  return h('span', {}, children);
}

// sameOriginPath accepts only absolute paths on this origin ("/ui/..."). It
// rejects "//host", "/\host" and "\host" (browsers treat "\" as "/"), any
// backslash, ASCII control or whitespace character (browsers strip or
// normalize them, so "/<TAB>/host" becomes "//host"), a scheme-like colon
// before the query, and finally anything that does not resolve to this
// origin.
function sameOriginPath(url) {
  url = String(url);
  if (!/^\/(?![\/\\])/.test(url)) return false;
  if (/[\\\u0000-\u0020\u007f]/.test(url)) return false;
  if (/^\/[^?#]*:/.test(url)) return false;
  try { return new URL(url, location.origin).origin === location.origin; } catch (e) { return false; }
}

// ---------- boot ----------

async function boot() {
  setupShell();
  syncLang();
  state.auth = loadAuth();
  renderSidebar();
  const generation = sessionGeneration;
  // Follow sign-ins and logouts of other tabs (see bumpAuthEpoch).
  window.addEventListener('storage', (ev) => {
    if (ev.key !== AUTH_EPOCH_KEY || ev.storageArea !== localStorage || state.auth) return;
    window.addEventListener('hashchange', route);
    return onAuthEpoch();
  });
  await loadSession();
  if (generation !== sessionGeneration) return;
  await Promise.all([preloadNav(location.hash), parseHash().path === '/' ? null : loadDocs()]);
  if (generation !== sessionGeneration) return;
  if (!location.hash) history.replaceState(null, '', '#/');
  window.addEventListener('hashchange', route);
  await route();
}

document.addEventListener('DOMContentLoaded', boot);
