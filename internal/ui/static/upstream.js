'use strict';
// Image import from upstream registries (Docker Hub, GHCR, Quay, …) and
// upstream watches («Следить за обновлениями»): the import dialog of the
// images tab, the watch strip of an image repository, the watch block of a
// package page, and the project settings section «Ответственный и слежение».
// Uses the globals of app.js (h, api, t, openDialog, canAct, ...). Same rule
// as app.js: data goes into the DOM through textContent / createElement /
// setAttribute only, never parsed as HTML.

// ---------- pure helpers (node-tested) ----------

const IMPORT_EXAMPLES = ['nginx:1.27', 'docker.io/library/redis:7.4', 'ghcr.io/org/app:v1.2.0', 'quay.io/prometheus/node-exporter:v1.8.2', 'registry.k8s.io/pause:3.10'];

// parseImageSource mirrors the server's reference parsing (upstream.ParseRef)
// to prefill the target: {registry, repository, tag, digest, target} or
// {error}. Docker Hub official images get the short target name ("nginx").
function parseImageSource(raw) {
  let s = String(raw === undefined || raw === null ? '' : raw).trim().replace(/^https:\/\//, '');
  if (!s) return { error: t('Укажите образ, например nginx:1.27') };
  if (/^http:\/\//.test(s) || /[\s?#\\]/.test(s)) return { error: t('Недопустимая ссылка на образ') };
  let digest = '';
  const at = s.indexOf('@');
  if (at >= 0) {
    digest = s.slice(at + 1);
    s = s.slice(0, at);
    if (!/^sha256:[a-f0-9]{64}$/.test(digest)) return { error: t('Digest должен иметь вид sha256:<64 hex>') };
  }
  let tag = '';
  const colon = s.lastIndexOf(':');
  if (colon >= 0 && s.slice(colon).indexOf('/') < 0) {
    tag = s.slice(colon + 1);
    s = s.slice(0, colon);
    if (!/^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$/.test(tag)) return { error: t('Недопустимый тег {tag}', { tag }) };
  }
  let registry = 'docker.io';
  const slash = s.indexOf('/');
  if (slash > 0) {
    const first = s.slice(0, slash);
    if (/[.:]/.test(first) || first === 'localhost') { registry = first.toLowerCase(); s = s.slice(slash + 1); }
  }
  if (['index.docker.io', 'registry-1.docker.io'].includes(registry)) registry = 'docker.io';
  if (registry === 'docker.io' && s.indexOf('/') < 0) s = 'library/' + s;
  const comp = /^[a-z0-9]+(?:(?:\.|_|__|-+)[a-z0-9]+)*$/;
  if (!s || !s.split('/').every((c) => comp.test(c))) return { error: t('Имя репозитория: строчные латинские буквы, цифры и разделители . _ -') };
  if (!tag && !digest) tag = 'latest';
  const target = registry === 'docker.io' && s.startsWith('library/') ? s.slice('library/'.length) : s;
  return { registry, repository: s, tag, digest, target };
}

// importState describes a job: {label, cls, active, percent}.
function importState(j) {
  const st = (j && j.status) || '';
  const total = Number(j && j.bytes_total) || 0;
  const done = Number(j && j.bytes_done) || 0;
  const percent = st === 'done' ? 100 : total > 0 ? Math.max(0, Math.min(99, Math.floor((done * 100) / total))) : 0;
  const map = {
    queued: [t('в очереди'), 'scan pending'],
    running: [t('импортируется'), 'scan running'],
    done: [t('готово'), 'scan ok'],
    failed: [t('ошибка'), 'scan vuln'],
  };
  const [label, cls] = map[st] || [st || '—', ''];
  return { label, cls, active: st === 'queued' || st === 'running', percent };
}

// platformChoice: the platforms field of an import request from the
// checked platforms of the inspected index ("all" when every one is).
function platformChoice(all, checked) {
  const list = Array.isArray(checked) ? checked.filter(Boolean) : [];
  if (!Array.isArray(all) || !all.length || !list.length || list.length === all.length) return 'all';
  return list;
}

// watchNews: the «новая версия» text of a watch ("" when up to date).
function watchNews(w) {
  if (!w || !w.new_version) return '';
  if (w.policy === 'digest') return t('Тег {tag} обновлён в исходном реестре', { tag: String(w.current || '') });
  return t('Доступна новая версия {v}', { v: String(w.new_version) });
}

// watchSource: where a watch looks ("Anchorage" for hosted packages).
function watchSource(w) {
  if (!w) return '';
  if (!w.upstream) return t('Anchorage (новые публикации)');
  return w.kind === 'image' ? String(w.upstream) + ':' + String(w.current || '') : String(w.upstream);
}

// ---------- shared bits ----------

function projectAPI(p) { return '/api/v1/projects/' + encodeURIComponent(p.name); }

function apiDetail(e) { return e && e.detail ? String(e.detail) : errText(e); }

function mayWatch(p) {
  return canAct(state.me, p.name, 'push', p.current_user_role) || canAct(state.me, p.name, 'policy', p.current_user_role);
}

function labeled(label, input, hint) {
  const id = input.id || uid('up');
  input.id = id;
  return h('div', { class: 'field' }, h('label', { for: id }, label), input, hint ? h('p', { class: 'hint' }, hint) : null);
}

// modal opens a dialog with a title, content and a close button; returns
// {dlg, body, close}. Esc closes it (native dialog).
function modal(title, onClose) {
  const titleId = uid('dlg');
  const dlg = h('dialog', { 'aria-labelledby': titleId, class: 'wide' });
  const body = h('div', {});
  const closeBtn = h('button', { type: 'button' }, t('Закрыть'));
  const close = () => dlg.close();
  closeBtn.addEventListener('click', close);
  dlg.addEventListener('close', () => { dlg.remove(); if (onClose) onClose(); });
  dlg.append(h('div', { class: 'dlg-body' }, h('h2', { id: titleId }, title), body, h('div', { class: 'form-actions' }, closeBtn)));
  document.body.append(dlg);
  if (typeof dlg.showModal === 'function') dlg.showModal(); else dlg.setAttribute('open', '');
  return { dlg, body, close };
}

// ---------- recent imports ----------

function importRow(j) {
  const s = importState(j);
  const bar = h('progress', { max: '100', value: String(s.percent), 'aria-label': t('Ход импорта {source}', { source: String(j.source || '') }) });
  const repoHref = '#/projects/' + encodeURIComponent(String(j.project || '')) + '/images/' + String(j.target_repository || '').split('/').map(encodeURIComponent).join('/');
  return h('li', { class: 'import-row' },
    h('div', {}, h('span', { class: 'mono' }, String(j.source || '')), ' → ',
      j.status === 'done' ? h('a', { href: repoHref }, String(j.target_repository || '') + (j.target_tag ? ':' + j.target_tag : ''))
        : h('span', { class: 'mono' }, String(j.target_repository || '') + (j.target_tag ? ':' + j.target_tag : '')),
      ' ', badge(s.label, s.cls)),
    s.active ? bar : null,
    h('div', { class: 'muted small' }, [fmtBytes(Number(j.bytes_done) || 0) + ' / ' + fmtBytes(Number(j.bytes_total) || 0),
      t('слоёв: {done} из {total}', { done: Number(j.blobs_done) || 0, total: Number(j.blobs_total) || 0 }),
      Number(j.blobs_skipped) ? t('уже были в хранилище: {n}', { n: Number(j.blobs_skipped) }) : null,
      j.created_by ? t('запустил {who}', { who: String(j.created_by) }) : null, fmtDate(j.created_at)].filter(Boolean).join(' · ')),
    j.error ? h('p', { class: 'inline-error' }, String(j.error)) : null);
}

// recentImports renders the project's recent imports and polls while some
// are unfinished; stop() ends the polling.
function recentImports(p, onDone) {
  const list = h('ul', { class: 'import-list plain', 'aria-live': 'polite' });
  const box = h('section', { 'aria-label': t('Недавние импорты') }, h('h3', {}, t('Недавние импорты')), list);
  let timer = null;
  let stopped = false;
  let wasActive = false;
  async function load() {
    if (stopped) return;
    let res;
    try {
      res = await api('GET', projectAPI(p) + '/imports?limit=10');
    } catch (e) {
      clear(list).append(h('li', { class: 'inline-error' }, errText(e)));
      return;
    }
    const items = Array.isArray(res && res.items) ? res.items : [];
    clear(list);
    if (!items.length) list.append(h('li', { class: 'muted small' }, t('Импортов пока не было.')));
    items.forEach((j) => list.append(importRow(j)));
    const active = items.some((j) => importState(j).active);
    if (wasActive && !active && onDone) onDone();
    wasActive = active;
    clearTimeout(timer);
    if (active && !stopped) timer = setTimeout(load, 1500);
  }
  load();
  return { el: box, reload: load, stop: () => { stopped = true; clearTimeout(timer); } };
}

// ---------- import dialog ----------

// importImageButton: «Импортировать образ» on the images tab (push right).
function importImageButton(p, reload) {
  const btn = h('button', { type: 'button', class: 'sm', onclick: () => importDialog(p, reload) }, t('Импортировать образ'));
  return guardAction(btn, canAct(state.me, p.name, 'push', p.current_user_role));
}

function importDialog(p, reload) {
  const recent = recentImports(p, reload);
  const m = modal(t('Импорт образа из реестра'), () => { recent.stop(); if (reload) reload(); });
  const allowed = state.sys && Array.isArray(state.sys.import_allowed_registries) ? state.sys.import_allowed_registries.map(String) : [];
  const src = h('input', { type: 'text', required: true, placeholder: 'docker.io/library/nginx:1.27', autocomplete: 'off', spellcheck: 'false', maxlength: '512' });
  const repo = h('input', { type: 'text', placeholder: 'nginx', autocomplete: 'off', spellcheck: 'false', maxlength: '255' });
  const tag = h('input', { type: 'text', placeholder: '1.27', autocomplete: 'off', spellcheck: 'false', maxlength: '128' });
  const user = h('input', { type: 'text', autocomplete: 'off', spellcheck: 'false', maxlength: '256' });
  const pass = h('input', { type: 'password', autocomplete: 'new-password', maxlength: '4096' });
  const watch = h('input', { type: 'checkbox' });
  const auto = h('input', { type: 'checkbox', disabled: true });
  watch.addEventListener('change', () => { auto.disabled = !watch.checked; if (!watch.checked) auto.checked = false; });
  const info = h('div', { 'aria-live': 'polite' });
  const plats = h('fieldset', { class: 'plats hidden' });
  const err = formErrorBox();
  let inspected = null;
  let touched = { repo: false, tag: false };
  repo.addEventListener('input', () => { touched.repo = true; });
  tag.addEventListener('input', () => { touched.tag = true; });
  const prefill = () => {
    const r = parseImageSource(src.value);
    if (r.error) return r;
    if (!touched.repo) repo.value = r.target;
    if (!touched.tag) tag.value = r.tag;
    return r;
  };
  src.addEventListener('input', () => { inspected = null; plats.classList.add('hidden'); clear(info); prefill(); });
  const creds = () => (user.value.trim() && pass.value ? { username: user.value.trim(), password: pass.value } : undefined);
  const checkBtn = h('button', { type: 'button' }, t('Проверить'));
  checkBtn.addEventListener('click', async () => {
    const r = prefill();
    if (r.error) { err.textContent = r.error; return; }
    const res = await submitInline(checkBtn, err, () => api('POST', projectAPI(p) + '/imports/inspect', { source: src.value.trim(), credentials: creds() }),
      null, t('Проверяем…'));
    if (!res) return;
    inspected = res;
    clear(info).append(h('p', { class: 'small' }, [t('Digest: {d}', { d: shortDigest(String(res.digest || '')) }),
      t('размер ≈ {size}', { size: fmtBytes(Number(res.size) || 0) }),
      res.index ? nPlatforms((res.platforms || []).length) : t('одна платформа'),
      Number(res.attestations) ? t('аттестаций: {n}', { n: Number(res.attestations) }) : null].filter(Boolean).join(' · ')));
    if (Number(res.max_bytes) && Number(res.size) > Number(res.max_bytes)) {
      info.append(h('p', { class: 'inline-error' }, t('Больше лимита импорта {limit}: выберите меньше платформ.', { limit: fmtBytes(Number(res.max_bytes)) })));
    }
    clear(plats);
    if (res.index && Array.isArray(res.platforms) && res.platforms.length) {
      plats.append(h('legend', {}, t('Платформы')));
      res.platforms.forEach((pl) => {
        const cb = h('input', { type: 'checkbox', checked: true, value: String(pl.platform || '') });
        plats.append(h('label', { class: 'check' }, cb, String(pl.platform || '—'), ' ', h('span', { class: 'muted small' }, fmtBytes(Number(pl.size) || 0))));
      });
      plats.classList.remove('hidden');
    } else {
      plats.classList.add('hidden');
    }
  });
  const go = h('button', { type: 'submit', class: 'primary' }, t('Импортировать'));
  const form = h('form', { novalidate: true },
    h('p', { class: 'muted small' }, t('Сервер сам скачает образ из исходного реестра и сохранит его в проекте {name} — как docker pull + docker push, но без docker на вашей машине.', { name: p.name })),
    labeled(t('Образ'), src, [t('Примеры: '), IMPORT_EXAMPLES.join(', '), allowed.length ? [h('br', {}), allowed.includes('*') ? t('Сервер разрешает любой публичный реестр.') : t('Разрешённые реестры: {list}', { list: allowed.join(', ') })] : null]),
    h('div', { class: 'row' }, checkBtn), info, plats,
    h('div', { class: 'grid2' }, labeled(t('Репозиторий в проекте'), repo, t('По умолчанию — имя исходного образа.')),
      labeled(t('Тег'), tag, t('По умолчанию — тег источника.'))),
    h('details', {}, h('summary', {}, t('Учётные данные исходного реестра (для приватных образов)')),
      h('p', { class: 'hint' }, t('Используются только для этого импорта и нигде не сохраняются.')),
      labeled(t('Пользователь'), user), labeled(t('Пароль или токен'), pass)),
    h('label', { class: 'check' }, watch, t('Следить за новыми версиями')),
    h('label', { class: 'check sub' }, auto, t('Импортировать новые версии автоматически')),
    err, h('div', { class: 'form-actions' }, go));
  form.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const r = prefill();
    if (r.error) { err.textContent = r.error; src.focus(); return; }
    const checked = [...plats.querySelectorAll('input[type=checkbox]')].filter((c) => c.checked).map((c) => c.value);
    const all = inspected && Array.isArray(inspected.platforms) ? inspected.platforms.map((x) => x.platform) : [];
    if (inspected && inspected.index && all.length && !checked.length) { err.textContent = t('Выберите хотя бы одну платформу'); return; }
    const body = { source: src.value.trim(), target_repository: repo.value.trim(), target_tag: tag.value.trim(),
      platforms: platformChoice(all, checked), credentials: creds(), watch: watch.checked, auto_import: auto.checked };
    const res = await submitInline(go, err, () => api('POST', projectAPI(p) + '/imports', body), t('Импорт запущен'), t('Запускаем…'));
    if (!res) return;
    pass.value = '';
    recent.reload();
  });
  m.body.append(form, recent.el);
  src.focus();
}

// ---------- image repository: watch strip ----------

// watchStrip: on an image repository page, the upstream watch of the
// repository (new version badge, check now, stop watching) or the button
// «Следить за обновлениями». slot (optional): where that button goes — the
// toolbar of the page, next to the other actions — instead of the strip.
function watchStrip(p, repo, slot) {
  const box = h('div', { class: 'watch-strip', 'aria-live': 'polite' });
  async function load() {
    let res;
    try {
      res = await api('GET', projectAPI(p) + '/watches?kind=image&name=' + encodeURIComponent(repo));
    } catch (e) { clear(box); return; }
    const items = Array.isArray(res && res.items) ? res.items : [];
    const can = !!(res && res.can_manage);
    clear(box);
    if (slot) clear(slot);
    items.forEach((w) => box.append(watchLine(p, w, can, load)));
    if (!items.length && state.me && imagesProject(p)) {
      const btn = h('button', { type: 'button', class: 'sm', onclick: () => watchImageDialog(p, repo, load) }, t('Следить за обновлениями'));
      (slot || box).append(guardAction(btn, mayWatch(p)));
    }
  }
  load();
  return box;
}

function imagesProject(p) { return kindOf(p) === 'service'; }

// watchActions: «Проверить сейчас» and «Не следить» of a watch.
function watchActions(p, w, reload) {
  const check = h('button', { type: 'button', class: 'sm' }, t('Проверить сейчас'));
  check.addEventListener('click', async () => {
    check.disabled = true;
    const r = await attempt(() => api('POST', '/api/v1/watches/' + encodeURIComponent(w.id) + '/check'));
    check.disabled = false;
    if (r) {
      toast(r.error ? t('Проверка не удалась: {error}', { error: String(r.error) }) : r.new ? t('Найдена новая версия: {v}', { v: String(r.new) }) : t('Новых версий нет'), !!r.error);
      reload();
    }
  });
  const del = h('button', { type: 'button', class: 'sm danger', 'aria-label': t('Не следить за {src}', { src: watchSource(w) }) }, t('Не следить'));
  del.addEventListener('click', async () => {
    if (!(await confirmDialog(t('Перестать следить?'), watchSource(w), t('Не следить'), true))) return;
    const r = await attempt(() => api('DELETE', projectAPI(p) + '/watches/' + encodeURIComponent(w.id)), t('Слежение выключено'));
    if (r !== undefined) reload();
  });
  return h('span', { class: 'row' }, check, ' ', del);
}

function watchLine(p, w, can, reload) {
  const news = watchNews(w);
  return h('div', { class: 'watch-line' },
    news ? badge(news, 'scan vuln') : badge(w.last_checked ? t('актуальная версия') : t('ещё не проверялось'), w.last_checked ? 'scan ok' : ''),
    ' ', h('span', { class: 'small' }, t('Следим за {src}', { src: watchSource(w) })),
    w.auto_import ? [' ', badge(t('автоимпорт'), 'kind')] : null,
    w.last_checked ? h('span', { class: 'muted small' }, ' · ' + t('проверено {when}', { when: fmtDate(w.last_checked) })) : null,
    w.last_error ? h('span', { class: 'inline-error small' }, ' ' + String(w.last_error)) : null,
    w.latest_link && /^https:\/\//.test(String(w.latest_link)) && news ? [' ', h('a', { href: String(w.latest_link), rel: 'noopener noreferrer', target: '_blank' }, t('страница версии'))] : null,
    can ? [' ', watchActions(p, w, reload)] : null);
}

function watchImageDialog(p, repo, reload) {
  const src = h('input', { type: 'text', required: true, placeholder: 'docker.io/library/nginx:1.27', autocomplete: 'off', spellcheck: 'false', maxlength: '512' });
  const auto = h('input', { type: 'checkbox' });
  const latest = h('input', { type: 'checkbox' });
  const err = formErrorBox();
  const ok = h('button', { type: 'submit', class: 'primary' }, t('Следить'));
  const m = modal(t('Следить за обновлениями {repo}', { repo }), null);
  const form = h('form', { novalidate: true },
    h('p', { class: 'muted small' }, t('Укажите образ в исходном реестре и тег, который у вас сейчас. Проверка раз в несколько часов; о новой версии сообщим в каналы уведомлений проекта и ИБ (событие «Новая версия образа/пакета»).')),
    labeled(t('Исходный образ с текущим тегом'), src, t('Тег-версия (1.27, v2.3.1) — сообщим о более новом теге того же вида; тег вроде latest — сообщим, когда он обновится.')),
    h('label', { class: 'check' }, latest, t('Следить за обновлением самого тега (digest), а не за новыми тегами')),
    h('label', { class: 'check' }, auto, t('Импортировать новые версии автоматически')),
    err, h('div', { class: 'form-actions' }, ok));
  form.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const r = parseImageSource(src.value);
    if (r.error) { err.textContent = r.error; return; }
    const res = await submitInline(ok, err, async () => {
      const w = await api('POST', projectAPI(p) + '/watches', { kind: 'image', repository: repo, upstream: src.value.trim(),
        policy: latest.checked ? 'digest' : undefined, auto_import: auto.checked });
      try { await api('POST', '/api/v1/watches/' + encodeURIComponent(w.id) + '/check'); } catch (e) { /* the periodic check retries */ }
      return w;
    }, t('Слежение включено'), t('Сохраняем…'));
    if (!res) return;
    m.close();
    reload();
  });
  m.body.append(form);
  src.focus();
}

// ---------- package page ----------

// packageWatchBlock: watches of a package in the visible projects (new
// version badges) and «Следить» for a project the user may manage.
function packageWatchBlock(eco, name, item) {
  const box = h('section', { class: 'panel watch-pkg', 'aria-labelledby': 'pw-h' });
  const list = h('div', { 'aria-live': 'polite' });
  const projects = [...new Set([].concat((item && item.versions) || [], (item && item.latest) ? [item.latest] : [])
    .map((v) => v && v.project).filter(Boolean).map(String))];
  const candidates = (state.projects || []).filter((p) => mayWatch(p));
  async function load() {
    let res;
    try {
      res = await api('GET', '/api/v1/watches?kind=package&format=' + encodeURIComponent(eco.format) + '&name=' + encodeURIComponent(name));
    } catch (e) { clear(list).append(h('p', { class: 'inline-error' }, errText(e))); return; }
    const items = Array.isArray(res && res.items) ? res.items : [];
    clear(list);
    if (!items.length) list.append(h('p', { class: 'muted small' }, t('За новыми версиями пакета пока никто не следит.')));
    items.forEach((w) => {
      const p = (state.projects || []).find((x) => x.name === w.project) || { name: w.project };
      list.append(h('div', {}, h('a', { href: '#/projects/' + encodeURIComponent(String(w.project)) }, String(w.project)), ': ',
        watchLine(p, w, mayWatch(p), load)));
    });
  }
  const follow = h('button', { type: 'button', class: 'sm', onclick: () => watchPackageDialog(eco, name, candidates, projects, load) }, t('Следить'));
  box.append(h('div', { class: 'panel-head' }, h('h2', { id: 'pw-h' }, t('Новые версии')), h('span', { class: 'spacer' }),
    state.me ? guardAction(follow, candidates.length > 0) : null), list);
  load();
  return box;
}

function watchPackageDialog(eco, name, candidates, hosting, reload) {
  const sel = h('select', {}, candidates.map((p) => h('option', { value: p.name }, p.name)));
  const pref = candidates.find((p) => hosting.includes(p.name));
  if (pref) sel.value = pref.name;
  const source = h('select', {},
    h('option', { value: '' }, t('Публичный реестр (или прокси проекта)')),
    h('option', { value: 'anchorage' }, t('Anchorage: новые публикации пакета')));
  const url = h('input', { type: 'url', placeholder: 'https://pypi.org', autocomplete: 'off', spellcheck: 'false', maxlength: '512' });
  const cur = h('input', { type: 'text', placeholder: '1.2.3', autocomplete: 'off', spellcheck: 'false', maxlength: '128' });
  const err = formErrorBox();
  const ok = h('button', { type: 'submit', class: 'primary' }, t('Следить'));
  const m = modal(t('Следить за новыми версиями {name}', { name }), null);
  const form = h('form', { novalidate: true },
    labeled(t('Проект'), sel, t('Уведомления придут в каналы этого проекта (и глобальные, если проект их наследует).')),
    labeled(t('Где искать новые версии'), source),
    labeled(t('Адрес реестра (необязательно)'), url, t('По умолчанию — прокси проекта или публичный реестр формата (pypi.org, repo.packagist.org, registry.npmjs.org, proxy.golang.org).')),
    labeled(t('Текущая версия (необязательно)'), cur, t('Пусто — самая новая версия в проекте (или использованная его роботами).')),
    err, h('div', { class: 'form-actions' }, ok));
  source.addEventListener('change', () => { url.disabled = source.value === 'anchorage'; });
  form.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const p = candidates.find((x) => x.name === sel.value);
    if (!p) { err.textContent = t('Выберите проект'); return; }
    const res = await submitInline(ok, err, async () => {
      const w = await api('POST', projectAPI(p) + '/watches', { kind: 'package', format: eco.format, name,
        upstream: source.value === 'anchorage' ? 'anchorage' : url.value.trim(), current: cur.value.trim() || undefined });
      try { await api('POST', '/api/v1/watches/' + encodeURIComponent(w.id) + '/check'); } catch (e) { /* retried periodically */ }
      return w;
    }, t('Слежение включено'), t('Сохраняем…'));
    if (!res) return;
    m.close();
    reload();
  });
  m.body.append(form);
  sel.focus();
}

// ---------- project settings: owner and watches ----------

function upstreamSettingsSection(p) {
  const base = projectAPI(p);
  const panel = h('section', { class: 'panel', 'aria-labelledby': 'ow-h' });
  const input = h('input', { type: 'text', autocomplete: 'off', spellcheck: 'false', maxlength: '128', list: uid('owl') });
  const dl = h('datalist', { id: input.getAttribute('list') });
  const err = formErrorBox();
  const save = h('button', { type: 'button', class: 'primary' }, t('Сохранить'));
  const current = h('p', { class: 'small' });
  const watches = h('div', { 'aria-live': 'polite' });
  const showOwner = (o) => {
    current.textContent = o ? t('Сейчас: {name}', { name: o.display_name && o.display_name !== o.username ? o.display_name + ' (@' + o.username + ')' : '@' + o.username })
      : t('Ответственный не назначен.');
    input.value = o ? String(o.username) : '';
  };
  (async () => {
    try { const r = await api('GET', base + '/owner'); showOwner(r && r.owner); } catch (e) { current.textContent = errText(e); }
    try {
      const ms = await api('GET', base + '/members');
      (Array.isArray(ms) ? ms : []).forEach((m) => { if (m && m.username) dl.append(h('option', { value: String(m.username) })); });
    } catch (e) { /* members list is a convenience */ }
  })();
  save.addEventListener('click', async () => {
    const r = await submitInline(save, err, () => api('PUT', base + '/owner', { username: input.value.trim() }), t('Ответственный сохранён'));
    if (r) showOwner(r.owner);
  });
  async function loadWatches() {
    let res;
    try { res = await api('GET', base + '/watches'); } catch (e) { clear(watches).append(h('p', { class: 'inline-error' }, errText(e))); return; }
    const items = Array.isArray(res && res.items) ? res.items : [];
    clear(watches);
    if (!items.length) {
      watches.append(h('p', { class: 'muted small' }, t('Слежений нет. Включите его при импорте образа, на странице репозитория образов или пакета.')));
      return;
    }
    const cols = [t('Что'), t('Источник'), t('Текущая'), t('Новая'), t('Проверено')];
    watches.append(h('div', { class: 'table-wrap' }, h('table', { class: 'stack-sm' },
      h('thead', {}, h('tr', {}, cols.map((c) => h('th', { scope: 'col' }, c)), h('th', { scope: 'col' }, h('span', { class: 'sr-only' }, t('Действия'))))),
      h('tbody', {}, items.map((w) => h('tr', {},
        h('td', { 'data-label': cols[0] }, (w.kind === 'image' ? t('образ') : String(w.format)) + ' ', h('span', { class: 'mono' }, String(w.name))),
        h('td', { 'data-label': cols[1], class: 'mono small' }, watchSource(w)),
        h('td', { 'data-label': cols[2], class: 'mono' }, String(w.current || '—')),
        h('td', { 'data-label': cols[3] }, watchNews(w) ? badge(String(w.policy === 'digest' ? shortDigest(String(w.latest_digest || '')) : w.new_version), 'scan vuln') : '—'),
        h('td', { 'data-label': cols[4], class: 'meta' }, w.last_checked ? fmtDate(w.last_checked) : t('ещё нет'), w.last_error ? h('div', { class: 'inline-error small' }, String(w.last_error)) : null),
        h('td', { class: 'actions' }, res.can_manage ? watchActions(p, w, loadWatches) : null)))))));
  }
  loadWatches();
  panel.append(h('div', { class: 'panel-head' }, h('h2', { id: 'ow-h' }, t('Ответственный и слежение за версиями'))),
    h('p', { class: 'muted small lead-in' }, t('Ответственного упоминаем в уведомлениях о новых версиях образов и пакетов проекта. Сами уведомления приходят в каналы проекта и глобальные каналы, подписанные на событие «Новая версия образа/пакета».')),
    current, labeled(t('Ответственный (имя пользователя)'), input, t('Пусто — снять назначение.')), dl, err, h('div', { class: 'form-actions' }, save),
    h('h3', {}, t('Слежение за новыми версиями')), watches);
  return panel;
}

registerProjectSettingsSection({ key: 'upstream', render: upstreamSettingsSection });

Object.assign(AUDIT_ACTIONS, {
  image_import_start: [N_('Запуск импорта образа'), 'write'],
  image_import: [N_('Импорт образа'), 'write'],
  watch_create: [N_('Слежение включено'), 'neutral'],
  watch_update: [N_('Изменение слежения'), 'neutral'],
  watch_delete: [N_('Слежение выключено'), 'neutral'],
  upstream_new_version: [N_('Новая версия в источнике'), 'warn'],
  project_owner: [N_('Ответственный за проект'), 'neutral'],
});
