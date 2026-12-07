'use strict';
// Admin pages: global settings (retention, lifecycle), notification channels;
// project settings sections: lifecycle and notifications; the vulnerability
// export block of the audit page (vulnExportBlock, used by viewAudit).
// Uses the globals of app.js (h, api, registerAdminPage, registerProjectSettingsSection, ...).
// Same rule as app.js: data goes into the DOM through textContent /
// createElement / setAttribute only, never parsed as HTML.

// ---------- pure helpers (node-tested) ----------

const LIMITS = {
  retention: [0, 36500], // days, 0 = keep forever
  keep_days: [0, 36500],
  keep_min: [0, 100000],
  interval: [1, 8760], // hours
};

// parseIntField validates one integer form value (a string from an input):
// {value} or {error}. Empty counts as 0 when allowEmpty.
function parseIntField(raw, min, max, allowEmpty) {
  const s = raw === undefined || raw === null ? '' : String(raw).trim();
  if (s === '') return allowEmpty ? { value: 0 } : { error: t('Укажите значение') };
  if (!/^\d+$/.test(s)) return { error: t('Нужно целое число от {min} до {max}', { min, max }) };
  const n = Number(s);
  if (n < min || n > max) return { error: t('Допустимо от {min} до {max}', { min, max }) };
  return { value: n };
}

// parseScore validates a CVSS threshold 0–10 (one decimal).
function parseScore(raw) {
  const s = raw === undefined || raw === null ? '' : String(raw).trim().replace(',', '.');
  if (s === '') return { value: 0 };
  if (!/^\d{1,2}(\.\d+)?$/.test(s)) return { error: t('Порог — число от 0 до 10') };
  const n = Math.round(Number(s) * 10) / 10;
  if (n < 0 || n > 10) return { error: t('Порог — число от 0 до 10') };
  return { value: n };
}

// normTags: trimmed, unique, non-empty tag patterns.
function normTags(list) {
  const out = [];
  for (const x of Array.isArray(list) ? list : []) {
    const s = String(x === undefined || x === null ? '' : x).trim();
    if (s && !out.includes(s)) out.push(s);
  }
  return out;
}

// lifecycleSentence explains a lifecycle policy {enabled, keep_days,
// keep_min, exclude_tags} in one Russian sentence, e.g. "Удаляем образы
// старше 90 дней, но в каждом репозитории оставляем минимум 10 последних;
// теги latest не трогаем".
function lifecycleSentence(p) {
  if (!p || !p.enabled) return t('Автоматическая очистка выключена — образы не удаляются');
  const days = Math.max(0, Math.floor(Number(p.keep_days) || 0));
  const min = Math.max(0, Math.floor(Number(p.keep_min) || 0));
  const tags = normTags(p.exclude_tags);
  if (!days && !min) return t('Срок хранения и минимум не заданы — политика ничего не удаляет');
  let s;
  const dunit = plural(days, 'дня', 'дней', 'дней');
  if (days && min) {
    s = t('Удаляем образы старше {days} {dunit}, но в каждом репозитории оставляем минимум {min} {munit}',
      { days, dunit, min, munit: plural(min, 'последний', 'последних', 'последних') });
  } else if (days) {
    s = t('Удаляем образы старше {days} {dunit}', { days, dunit });
  } else {
    s = t('Удаляем все образы, кроме {min} {munit} в каждом репозитории', { min, munit: plural(min, 'последнего', 'последних', 'последних') });
  }
  if (tags.length) s += t('; теги {tags} не трогаем', { tags: tags.join(', ') });
  const inc = normTags(p.include_tags);
  if (inc.length) s += t('; только образы с тегами {tags}', { tags: inc.join(', ') });
  return s;
}

// validateLifecycle: raw {enabled, keep_days, keep_min, exclude_tags} (input
// strings) -> {errors: {field: msg}, body}.
function validateLifecycle(raw) {
  const errors = {};
  const days = parseIntField(raw.keep_days, LIMITS.keep_days[0], LIMITS.keep_days[1], true);
  const min = parseIntField(raw.keep_min, LIMITS.keep_min[0], LIMITS.keep_min[1], true);
  if (days.error) errors.keep_days = days.error;
  if (min.error) errors.keep_min = min.error;
  const enabled = raw.enabled === undefined ? true : !!raw.enabled;
  if (enabled && !days.error && !min.error && !days.value && !min.value) {
    errors.keep_days = t('Задайте срок хранения или минимум образов');
  }
  const tagRe = /^[A-Za-z0-9_.*?-]{1,128}$/;
  const tags = normTags(raw.exclude_tags);
  const badEx = tags.find((x) => !tagRe.test(x));
  if (badEx) errors.exclude_tags = t('Недопустимый тег «{tag}»: буквы, цифры, «.», «_», «-» и маски * ?', { tag: badEx });
  const include = normTags(raw.include_tags);
  const badIn = include.find((x) => !tagRe.test(x));
  if (badIn) errors.include_tags = t('Недопустимый тег «{tag}»: буквы, цифры, «.», «_», «-» и маски * ?', { tag: badIn });
  return { errors, body: { enabled, keep_days: days.value || 0, keep_min: min.value || 0, exclude_tags: tags, include_tags: include } };
}

// validateSettings: raw global settings (input strings) -> {errors, body}.
function validateSettings(raw) {
  const errors = {};
  const body = {};
  for (const k of ['audit_retention_days', 'scan_report_retention_days', 'notification_log_retention_days']) {
    const r = parseIntField(raw[k], LIMITS.retention[0], LIMITS.retention[1], true);
    if (r.error) errors[k] = r.error; else body[k] = r.value;
  }
  const iv = parseIntField(raw.lifecycle_interval_hours, LIMITS.interval[0], LIMITS.interval[1], false);
  if (iv.error) errors.lifecycle_interval_hours = iv.error; else body.lifecycle_interval_hours = iv.value;
  const lc = validateLifecycle(raw.lifecycle_default || {});
  for (const [k, v] of Object.entries(lc.errors)) errors['lifecycle_default.' + k] = v;
  body.lifecycle_default = lc.body;
  return { errors, body };
}

// Robot name template presets (settings robot_name_prefix /
// robot_name_separator); robotFullName is in app.js.
const ROBOT_NAME_PRESETS = [
  { key: 'harbor', label: N_('robot$proj+name (как Harbor)'), prefix: 'robot$', separator: '+' },
  { key: 'dash', label: 'robot-proj-name', prefix: 'robot-', separator: '-' },
  { key: 'underscore', label: 'robot_proj_name', prefix: 'robot_', separator: '_' },
  { key: 'dot', label: 'robot.proj.name', prefix: 'robot.', separator: '.' },
];

// robotPresetKey: the preset of a template, or 'custom'.
function robotPresetKey(prefix, separator) {
  const p = ROBOT_NAME_PRESETS.find((x) => x.prefix === prefix && x.separator === separator);
  return p ? p.key : 'custom';
}

// validateRobotTemplate mirrors store.RobotNameTemplate.Validate:
// {errors: {robot_name_prefix?, robot_name_separator?}, body}.
function validateRobotTemplate(prefix, separator) {
  const errors = {};
  const pr = String(prefix === undefined || prefix === null ? '' : prefix).trim();
  const sep = String(separator === undefined || separator === null ? '' : separator).trim();
  if (!pr) errors.robot_name_prefix = t('Укажите префикс');
  else if (!/^[a-z][a-z0-9._-]{0,30}[$._-]$/.test(pr)) errors.robot_name_prefix = t('2–32 символа: строчные латинские буквы, цифры, «.», «_», «-»; начинается с буквы, заканчивается на «-», «_», «.» или «$»');
  if (!/^(\+|[._-]{1,3})$/.test(sep)) errors.robot_name_separator = t('«+» либо от 1 до 3 символов «-», «_», «.»');
  return { errors, body: { robot_name_prefix: pr, robot_name_separator: sep } };
}

// robotNamePreview: example full names for the template and whether they
// need quoting in shells / escaping in CI variables ("$", "+").
function robotNamePreview(prefix, separator, project) {
  const tmpl = { prefix, separator };
  const system = robotFullName(tmpl, '', 'builder');
  const proj = robotFullName(tmpl, project || 'myproj', 'ci');
  return { system, project: proj, special: /[$+]/.test(system + proj) };
}

// scoreHint: which severities a CVSS threshold lets through.
function scoreHint(n) {
  const x = Number(n) || 0;
  if (x <= 0) return t('все уязвимости, включая без балла');
  const band = x >= 9 ? 'Critical' : x >= 7 ? t('High и выше') : x >= 4 ? t('Medium и выше') : t('Low и выше');
  return t('балл ≥ {score} — {band}', { score: x.toFixed(1), band });
}

// Notification channels: per-type config fields. secret: the server never
// returns the value (it sends {"set": true}); an empty field keeps it.
const CHANNEL_TYPES = {
  telegram: {
    label: 'Telegram',
    help: N_('Сообщения от бота в группу, канал или тему группы.'),
    fields: [
      { key: 'bot_token', label: N_('Токен бота'), secret: true, required: true, placeholder: '123456789:AAF…', re: /^\d{3,20}:[A-Za-z0-9_-]{20,100}$/,
        hint: N_('Создайте бота у @BotFather (команда /newbot) и вставьте выданный токен. Затем добавьте бота в чат (в канал — администратором).') },
      { key: 'chat_id', label: N_('ID чата'), required: true, placeholder: '-1001234567890', re: /^(-?\d{1,20}|@[A-Za-z0-9_]{4,64})$/,
        hint: N_('Числовой ID группы или канала (у супергрупп начинается с -100) либо @имя публичного канала. ID видно в getUpdates бота после любого сообщения в чате.') },
      { key: 'message_thread_id', label: N_('ID темы'), placeholder: N_('необязательно'), kind: 'int', re: /^\d{1,18}$/,
        hint: N_('Только для групп с темами: message_thread_id нужной темы.') },
    ],
  },
  webhook: {
    label: 'Webhook',
    help: N_('POST с JSON-описанием события на ваш адрес.'),
    fields: [
      { key: 'url', label: 'URL', required: true, url: true, placeholder: 'https://ci.example.com/hooks/anchorage',
        hint: N_('Адрес, который примет POST с телом application/json.') },
      { key: 'secret', label: N_('Секрет подписи'), secret: true, placeholder: N_('необязательно'),
        hint: N_('Если задан, запрос подписывается: X-Anchorage-Signature: t=<время>,v1=<HMAC-SHA256 от «время.тело»>. Проверяйте подпись и время (окно 5 минут) на своей стороне. При смене адреса получателя секрет нужно ввести заново.'), max: 256 },
      { key: 'headers', label: N_('Дополнительные заголовки'), kind: 'headers', placeholder: 'Authorization: Bearer …',
        hint: N_('Необязательно. По одному на строку: «Имя: значение», не больше 10. Значения сохранённых заголовков не показываются: пустое значение оставляет сохранённое, удалённая строка удаляет заголовок. При смене адреса получателя значения нужно ввести заново.') },
    ],
  },
  slack: {
    label: 'Slack',
    help: N_('Сообщение в канал Slack через Incoming Webhook.'),
    fields: [
      { key: 'webhook_url', label: 'Incoming Webhook URL', secret: true, required: true, url: true, https: true, placeholder: 'https://hooks.slack.com/services/T…/B…/…',
        hint: N_('Slack → Apps → Incoming Webhooks → Add to Slack, выберите канал и скопируйте Webhook URL. Адрес содержит ключ — храните как пароль.') },
    ],
  },
  bitrix24: {
    label: 'Bitrix24',
    help: N_('Сообщение в чат Битрикс24 через входящий вебхук.'),
    fields: [
      { key: 'webhook_url', label: N_('URL входящего вебхука'), secret: true, required: true, url: true, https: true, rest: true, placeholder: N_('https://portal.bitrix24.ru/rest/1/<ключ>/'),
        hint: N_('Битрикс24 → Разработчикам → Другое → Входящий вебхук, права (scope): im. Скопируйте адрес вида https://portal.bitrix24.ru/rest/1/<ключ>/.') },
      { key: 'dialog_id', label: N_('ID диалога'), required: true, placeholder: 'chat123', re: /^(chat)?\d{1,20}$/,
        hint: N_('chat<номер> для группового чата (номер — в адресе чата) или ID пользователя для личных сообщений.') },
    ],
  },
};
const CHANNEL_EVENTS = [
  ['scan_vulnerable', N_('Уязвимости после сканирования'), N_('Сканирование нашло уязвимости с баллом не ниже порога.')],
  ['policy_block', N_('Блокировка скачивания'), N_('Политика проекта запретила скачать уязвимый артефакт.')],
  ['upstream_new_version', N_('Новая версия образа/пакета'), N_('Слежение за обновлениями нашло новую версию в исходном реестре (Docker Hub, PyPI, npm…) или в Anchorage; в сообщении — ответственный за проект.')],
];

// secretIsSet: the server marks a stored secret as {"set": true}.
function secretIsSet(v) {
  return !!v && typeof v === 'object' && v.set === true;
}

// parseHeaders: "Name: value" lines -> {value: {name: value}} or {error}.
// Header values are secret: the server returns stored ones as {"set": true};
// a stored header given with an empty value is sent back as that
// placeholder (kept).
const RESERVED_HEADERS = ['host', 'content-length', 'content-type', 'transfer-encoding', 'connection', 'x-anchorage-signature', 'x-anchorage-event', 'x-anchorage-delivery', 'user-agent', 'te', 'upgrade'];
function parseHeaders(text, stored) {
  const kept = stored && typeof stored === 'object' ? stored : {};
  const out = {};
  const lines = String(text || '').split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  if (lines.length > 10) return { error: t('Не больше 10 заголовков') };
  for (const l of lines) {
    const i = l.indexOf(':');
    const k = i > 0 ? l.slice(0, i).trim() : '';
    const v = i > 0 ? l.slice(i + 1).trim() : '';
    if (!/^[A-Za-z0-9-]{1,64}$/.test(k)) return { error: t('Строка «{line}»: ожидается «Имя: значение»', { line: l.slice(0, 40) }) };
    if (RESERVED_HEADERS.includes(k.toLowerCase())) return { error: t('Заголовок {name} задаёт сам сервер', { name: k }) };
    if (v.length > 1024 || /[\u0000-\u001f\u007f]/.test(v)) return { error: t('Недопустимое значение заголовка {name}', { name: k }) };
    out[k] = !v && Object.prototype.hasOwnProperty.call(kept, k) && secretIsSet(kept[k]) ? { set: true } : v;
  }
  return { value: out };
}

// validateChannel: raw editor values {type, name, enabled, min_score,
// events, config: {key: string}} and the stored channel (or null) ->
// {errors, body}. A secret left empty is omitted (kept) when it is set.
function validateChannel(raw, existing) {
  const errors = {};
  const def = Object.prototype.hasOwnProperty.call(CHANNEL_TYPES, raw.type) ? CHANNEL_TYPES[raw.type] : null;
  if (!def) errors.type = t('Выберите тип канала');
  const name = String(raw.name || '').trim();
  if (!name) errors.name = t('Укажите название');
  else if (name.length > 100) errors.name = t('Не длиннее 100 символов');
  const sc = parseScore(raw.min_score);
  if (sc.error) errors.min_score = sc.error;
  const events = CHANNEL_EVENTS.map((e) => e[0]).filter((e) => (raw.events || []).includes(e));
  if (!events.length) errors.events = t('Выберите хотя бы одно событие');
  const config = {};
  const stored = existing && existing.type === raw.type && existing.config && typeof existing.config === 'object' ? existing.config : {};
  for (const f of def ? def.fields : []) {
    const v = String((raw.config || {})[f.key] === undefined || raw.config[f.key] === null ? '' : raw.config[f.key]).trim();
    const ek = 'config.' + f.key;
    if (f.kind === 'headers') {
      const hdrs = parseHeaders(v, stored[f.key]);
      if (hdrs.error) errors[ek] = hdrs.error; else config[f.key] = hdrs.value;
      continue;
    }
    if (!v) {
      if (f.secret && secretIsSet(stored[f.key])) continue; // keep the stored secret
      if (f.required) { errors[ek] = t('Обязательное поле'); continue; }
      if (!f.secret) config[f.key] = f.kind === 'int' ? null : '';
      continue;
    }
    if (/[\u0000-\u001f\u007f]/.test(v)) { errors[ek] = t('Недопустимые символы'); continue; }
    if (f.max && v.length > f.max) { errors[ek] = t('Не длиннее {n} символов', { n: f.max }); continue; }
    if (f.url) {
      let u = null;
      try { u = new URL(v); } catch (e) { u = null; }
      if (!u || (u.protocol !== 'https:' && (f.https || u.protocol !== 'http:'))) { errors[ek] = f.https ? t('Нужен адрес https://…') : t('Нужен адрес http(s)://…'); continue; }
      if (u.username || u.password) { errors[ek] = t('Логин и пароль в адресе не допускаются'); continue; }
      if (f.rest && !u.pathname.includes('/rest/')) { errors[ek] = t('Ожидается адрес вида https://portal.bitrix24.ru/rest/1/<ключ>/'); continue; }
    }
    if (f.re && !f.re.test(v)) { errors[ek] = t('Неверный формат'); continue; }
    config[f.key] = f.kind === 'int' ? Number(v) : v;
  }
  return { errors, body: { type: raw.type, name, enabled: !!raw.enabled, min_score: sc.value || 0, events, config } };
}

// reportName: file name for a vulnerability export.
function reportName(type, project, format, now) {
  const d = now instanceof Date ? now : new Date();
  const p = (n) => String(n).padStart(2, '0');
  const safe = String(project || '').replace(/[^A-Za-z0-9._-]+/g, '_');
  return 'anchorage-vulnerabilities-' + (type === 'packages' ? 'packages' : 'images') + (safe ? '-' + safe : '') +
    '-' + d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate()) + '.' + (format === 'json' ? 'json' : 'csv');
}

// saveBlob hands a Blob to the browser as a download through a temporary
// <a download> with an object URL (no navigation, nothing parsed as HTML).
function saveBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.rel = 'noopener';
  a.style.display = 'none';
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}

// downloadReport fetches a report with the session's credentials and saves
// it. CSV gets a UTF-8 BOM so that Excel opens the Cyrillic text correctly.
async function downloadReport(path, filename, format) {
  const resp = await request('GET', path, undefined, format === 'csv' ? 'text/csv' : 'application/json');
  if (!resp.ok) {
    let detail = '';
    try { const d = await resp.json(); detail = (d && d.error) || ''; } catch (e) { /* not JSON */ }
    throw new ApiError(resp.status, humanStatus(resp.status), detail);
  }
  let blob = await resp.blob();
  if (format === 'csv') {
    const text = await blob.text(); // decoding drops a BOM the server may have sent
    blob = new Blob(['\ufeff', text], { type: 'text/csv;charset=utf-8' });
  } else {
    blob = new Blob([blob], { type: 'application/json' });
  }
  saveBlob(blob, filename);
}

// ---------- small form components ----------

// fieldBox: label + control + hint + per-field error line.
// view: what is shown in place of the bare control (e.g. a slider + field).
function fieldBox(id, label, control, hint, view) {
  const err = h('p', { class: 'field-err', id: id + '-err', role: 'alert' });
  const hintEl = hint ? h('p', { class: 'hint', id: id + '-h' }, hint) : null;
  control.setAttribute('aria-describedby', [hintEl ? id + '-h' : null, id + '-err'].filter(Boolean).join(' '));
  return { el: h('div', { class: 'fbox' }, h('label', { for: id }, label), view || control, hintEl, err), err, control };
}
// showErrors marks fields {key: fieldBox} with the messages of errors.
function showErrors(fields, errors) {
  let first = null;
  for (const [k, f] of Object.entries(fields)) {
    const msg = errors[k] || '';
    f.err.textContent = msg;
    if (msg) { f.control.setAttribute('aria-invalid', 'true'); if (!first) first = f.control; } else f.control.removeAttribute('aria-invalid');
  }
  if (first) first.focus();
  return !first;
}

function numInput(id, value, min, max) {
  return h('input', { id, type: 'number', min, max, step: 1, inputmode: 'numeric', value: value === undefined || value === null ? '' : String(value) });
}

// tagsInput: chips with a remove button + a text field (Enter, comma or
// space adds). value() returns the list. opts.listLabel / opts.placeholder
// customize the wording (default: the "exclude" phrasing).
function tagsInput(id, initial, onChange, opts) {
  opts = opts || {};
  const listLabel = opts.listLabel || t('Исключённые теги');
  const placeholder = opts.placeholder || t('например latest, release-*');
  let tags = normTags(initial);
  const list = h('ul', { class: 'tag-chips', 'aria-label': listLabel });
  const input = h('input', { id, type: 'text', placeholder: tags.length ? t('ещё тег…') : placeholder, autocomplete: 'off', spellcheck: 'false' });
  const draw = () => {
    clear(list);
    tags.forEach((tag, i) => {
      const rm = h('button', { type: 'button', class: 'tag-x', 'aria-label': t('Убрать тег {tag}', { tag }), title: t('Убрать') }, '×');
      rm.addEventListener('click', () => { tags.splice(i, 1); draw(); onChange && onChange(); input.focus(); });
      list.append(h('li', { class: 'tag-chip' }, h('span', { class: 'mono' }, tag), rm));
    });
    input.placeholder = tags.length ? t('ещё тег…') : placeholder;
  };
  const commit = () => {
    const parts = input.value.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);
    if (!parts.length) return false;
    tags = normTags(tags.concat(parts));
    input.value = '';
    draw();
    if (onChange) onChange();
    return true;
  };
  input.addEventListener('keydown', (ev) => {
    if (ev.key === 'Enter' || ev.key === ',') { if (commit() || ev.key === ',') ev.preventDefault(); else if (ev.key === 'Enter') ev.preventDefault(); }
    else if (ev.key === 'Backspace' && !input.value && tags.length) { tags.pop(); draw(); if (onChange) onChange(); }
  });
  input.addEventListener('blur', commit);
  input.addEventListener('input', () => { if (/[\s,]/.test(input.value)) commit(); });
  draw();
  return { el: h('div', { class: 'tags-input' }, list, input), input, value: () => { commit(); return tags.slice(); } };
}

// scoreControl: slider + number field 0–10 kept in sync, with the severity hint.
function scoreControl(id, value, onChange) {
  const v = parseScore(value).value || 0;
  const range = h('input', { type: 'range', min: 0, max: 10, step: 0.1, value: String(v), 'aria-label': t('Порог CVSS, ползунок'), class: 'score-range' });
  const num = h('input', { id, type: 'number', min: 0, max: 10, step: 0.1, value: String(v), inputmode: 'decimal', class: 'score-num' });
  const hint = h('span', { class: 'score-hint' });
  const paint = (x) => {
    hint.textContent = scoreHint(x);
    hint.className = 'score-hint sev-' + scoreSeverity(x);
    range.style.setProperty('--p', String(Math.max(0, Math.min(10, Number(x) || 0)) * 10) + '%');
  };
  range.addEventListener('input', () => { num.value = Number(range.value).toFixed(1); paint(range.value); if (onChange) onChange(); });
  num.addEventListener('input', () => { const r = parseScore(num.value); if (!r.error) { range.value = String(r.value); paint(r.value); } if (onChange) onChange(); });
  paint(v);
  return { el: h('div', { class: 'score-ctl' }, range, num, hint), input: num, value: () => num.value };
}

// lifecycleFields: keep_days / keep_min / exclude_tags (+ optional enabled
// switch) with the live explanation sentence.
function lifecycleFields(initial, opts) {
  opts = opts || {};
  const p = initial || {};
  const ids = { en: uid('lc'), days: uid('lc'), min: uid('lc'), tags: uid('lc'), inc: uid('lc') };
  const sentence = h('p', { class: 'lc-sentence', 'aria-live': 'polite' });
  const enabled = h('input', { type: 'checkbox', id: ids.en, checked: opts.withEnabled ? !!p.enabled : true });
  const days = fieldBox(ids.days, t('Хранить, дней'), numInput(ids.days, p.keep_days ?? 90, 0, LIMITS.keep_days[1]), t('Образы старше этого срока удаляются. 0 — без ограничения по возрасту.'));
  const min = fieldBox(ids.min, t('Оставлять минимум'), numInput(ids.min, p.keep_min ?? 10, 0, LIMITS.keep_min[1]), t('Сколько последних образов всегда остаётся в каждом репозитории, даже старых.'));
  const read = () => ({ enabled: opts.withEnabled ? enabled.checked : true, keep_days: days.control.value, keep_min: min.control.value,
    exclude_tags: tagsCtl ? tagsCtl.value() : [], include_tags: incCtl ? incCtl.value() : [] });
  const update = () => {
    const v = validateLifecycle(read());
    sentence.textContent = lifecycleSentence(v.body);
    body.classList.toggle('lc-off', opts.withEnabled ? !enabled.checked : false);
    if (opts.onChange) opts.onChange();
  };
  const incCtl = tagsInput(ids.inc, p.include_tags || [], update,
    { listLabel: t('Теги для ротации'), placeholder: t('например *dev*, team-dev*') });
  const incBox = fieldBox(ids.inc, t('Ротировать только теги'), incCtl.input,
    t('Если задано, очистка затрагивает только образы с этими тегами (например *dev*), остальные не трогаются. Пусто — вся политика применяется ко всему проекту. Маски: * и ?.'), incCtl.el);
  const tagsCtl = tagsInput(ids.tags, p.exclude_tags || ['latest'], update);
  const tagsBox = fieldBox(ids.tags, t('Не трогать теги'), tagsCtl.input, t('Образы с этими тегами не удаляются никогда. Маски: * и ?. Enter или запятая добавляет тег.'), tagsCtl.el);
  const body = h('div', { class: 'lc-body' },
    h('div', { class: 'form-grid' }, days.el, min.el), incBox.el, tagsBox.el, sentence);
  for (const el of [enabled, days.control, min.control]) { el.addEventListener('input', update); el.addEventListener('change', update); }
  update();
  const el = h('div', { class: 'lc-fields' },
    opts.withEnabled ? h('label', { class: 'check switch', for: ids.en }, enabled, t('Удалять старые образы автоматически')) : null, body);
  return {
    el, read, sentence,
    fields: { 'keep_days': days, 'keep_min': min, 'exclude_tags': tagsBox, 'include_tags': incBox },
  };
}

// lifecycleSummary: per-project result of a run / dry run. Accepts both
// {delete, total_delete, total_freed} and {deleted, deleted, freed_bytes}.
function lifecycleSummary(r) {
  const num = (...vs) => { for (const v of vs) if (v !== undefined && v !== null && Number.isFinite(Number(v))) return Number(v); return 0; };
  const list = (r && Array.isArray(r.projects) ? r.projects : []).filter((x) => x && x.project)
    .map((x) => ({ project: String(x.project), n: num(x.delete, x.deleted), freed: num(x.freed_bytes), error: x.error ? String(x.error) : '' }));
  const totalDel = r && (r.total_delete !== undefined || r.deleted !== undefined) ? num(r.total_delete, r.deleted) : list.reduce((s, x) => s + x.n, 0);
  const totalFreed = r && (r.total_freed !== undefined || r.freed_bytes !== undefined) ? num(r.total_freed, r.freed_bytes) : list.reduce((s, x) => s + x.freed, 0);
  const rows = list.filter((x) => x.n > 0 || x.error);
  if (!rows.length) return h('p', { class: 'lc-result ok' }, t('✓ Удалять нечего: все образы подходят под политику.'));
  return h('div', { class: 'lc-result' },
    h('p', {}, h('b', {}, nImages(totalDel)), r && r.dry_run === false ? t(' удалено · освобождено ') : t(' к удалению · освободится '), h('b', {}, fmtBytes(totalFreed))),
    h('div', { class: 'table-wrap' }, h('table', { class: 'compact' },
      h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, t('Проект')), h('th', { scope: 'col', class: 'num' }, t('Образов')), h('th', { scope: 'col', class: 'num' }, t('Место')))),
      h('tbody', {}, rows.map((x) => h('tr', {},
        h('td', {}, h('a', { href: '#/projects/' + encodeURIComponent(x.project) + '/settings' }, x.project),
          x.error ? h('span', { class: 'inline-error', style: 'display:block;margin:2px 0 0' }, x.error) : null),
        h('td', { class: 'num' }, String(x.n)),
        h('td', { class: 'num' }, fmtBytes(x.freed))))))));
}

// ---------- admin: «Настройки» ----------

async function viewAdminSettings(ctx) {
  const crumbs = [[t('Администрирование')], [t('Настройки')]];
  const head = () => pageHead({ title: t('Настройки'), crumbs, sub: t('Язык интерфейса, сроки хранения служебных данных и автоматическая очистка старых образов.') });
  ctx.render(head(), loading());
  let s;
  try {
    s = await api('GET', '/api/v1/admin/settings');
  } catch (e) {
    ctx.render(head(), errorState(e, () => route()));
    return;
  }
  if (!ctx.alive()) return;
  s = s || {};
  const ids = { audit: uid('set'), scan: uid('set'), notif: uid('set'), iv: uid('set') };
  const ret = (id, key, label, hint) => fieldBox(id, label, numInput(id, s[key] ?? 0, 0, LIMITS.retention[1]), hint);
  const fAudit = ret(ids.audit, 'audit_retention_days', t('Журнал аудита, дней'), t('Записи о действиях и входах старше срока удаляются. 0 — хранить всегда.'));
  const fScan = ret(ids.scan, 'scan_report_retention_days', t('Отчёты сканирования, дней'), t('Старые отчёты удаляются; последний успешный отчёт каждого артефакта остаётся всегда. 0 — хранить всегда.'));
  const fNotif = ret(ids.notif, 'notification_log_retention_days', t('Журнал уведомлений, дней'), t('История отправки уведомлений. 0 — хранить всегда.'));
  const lcDef = Object.assign({ enabled: false, keep_days: 90, keep_min: 10, exclude_tags: ['latest'], include_tags: [] }, s.lifecycle_default || {});
  let ready = false;
  const dirtyNote = h('p', { class: 'hint warn-note', hidden: true }, t('Есть несохранённые изменения: проверка и запуск используют сохранённые настройки.'));
  const markDirty = () => { dirtyNote.hidden = false; };
  const lc = lifecycleFields(lcDef, { withEnabled: true, onChange: () => { if (ready) markDirty(); } });
  const langId = uid('set');
  const langSel = h('select', { id: langId },
    [['ru', 'Русский'], ['en', 'English']].map(([k, label]) => h('option', { value: k, lang: k, selected: k === (s.ui_language || 'ru') }, label)));
  langSel.addEventListener('change', () => { if (ready) markDirty(); });
  const fLang = fieldBox(langId, t('Язык интерфейса по умолчанию'), langSel,
    t('Для страницы входа, анонимных посетителей и пользователей, которые не выбрали язык сами (меню пользователя → «Язык»).'));
  const rbt = robotTemplateFields(s, () => { if (ready) markDirty(); });
  const fIv = fieldBox(ids.iv, t('Запускать каждые, часов'), numInput(ids.iv, s.lifecycle_interval_hours ?? 24, 1, LIMITS.interval[1]), t('Как часто сервер проверяет образы по политике (от 1 до 8760).'));
  const fields = {
    audit_retention_days: fAudit, scan_report_retention_days: fScan, notification_log_retention_days: fNotif,
    lifecycle_interval_hours: fIv, 'lifecycle_default.keep_days': lc.fields.keep_days, 'lifecycle_default.keep_min': lc.fields.keep_min,
    'lifecycle_default.exclude_tags': lc.fields.exclude_tags, 'lifecycle_default.include_tags': lc.fields.include_tags,
    robot_name_prefix: rbt.fields.robot_name_prefix, robot_name_separator: rbt.fields.robot_name_separator,
  };
  const err = formErrorBox();
  const save = h('button', { type: 'submit', class: 'primary' }, t('Сохранить'));
  const dry = h('button', { type: 'button' }, t('Проверить (dry-run)'));
  const run = h('button', { type: 'button', class: 'danger' }, t('Запустить сейчас'));
  const result = h('div', { class: 'lc-out', 'aria-live': 'polite' });
  const read = () => ({
    audit_retention_days: fAudit.control.value, scan_report_retention_days: fScan.control.value,
    notification_log_retention_days: fNotif.control.value, lifecycle_interval_hours: fIv.control.value, lifecycle_default: lc.read(),
  });
  for (const f of [fAudit, fScan, fNotif, fIv]) f.control.addEventListener('input', markDirty);

  const runLifecycle = async (btn, dryRun) => {
    const r = await submitInline(btn, err, () => api('POST', '/api/v1/admin/lifecycle/run', { dry_run: dryRun }), dryRun ? null : t('Очистка выполнена'), dryRun ? t('Проверка…') : t('Очистка…'));
    if (r === undefined) return;
    clear(result).append(h('h3', {}, dryRun ? t('Что будет удалено') : t('Результат очистки')), lifecycleSummary(r));
  };
  dry.addEventListener('click', () => runLifecycle(dry, true));
  run.addEventListener('click', async () => {
    const ok = await confirmDialog(t('Запустить очистку сейчас?'), [
      t('Образы будут удалены по сохранённой политике во всех проектах, которые её используют (глобальная и собственные политики проектов).'),
      t('Удалённые образы восстановить нельзя. Сначала стоит выполнить «Проверить (dry-run)».')], t('Удалить образы'), true);
    if (ok) runLifecycle(run, false);
  });

  const form = h('form', {
    class: 'settings-form', novalidate: true,
    onsubmit: async (ev) => {
      ev.preventDefault();
      const v = validateSettings(read());
      const rv = rbt.validate();
      if (!showErrors(fields, Object.assign({}, v.errors, rv.errors))) { err.textContent = t('Исправьте отмеченные поля.'); return; }
      const body = Object.assign({}, v.body, rv.body, { ui_language: langSel.value });
      const r = await submitInline(save, err, () => api('PUT', '/api/v1/admin/settings', body), t('Настройки сохранены'), t('Сохранение…'));
      if (r !== undefined) {
        dirtyNote.hidden = true;
        // New robots are named with the saved template (robot forms).
        if (r && state.sys) { state.sys.robot_name_prefix = r.robot_name_prefix; state.sys.robot_name_separator = r.robot_name_separator; }
        // The system default may change the language of this very page.
        if (r && r.ui_language && state.sys && state.sys.ui_language !== r.ui_language) {
          state.sys.ui_language = r.ui_language;
          if (syncLang()) { renderUserbox(); renderSidebar(); route(); }
        }
      }
    },
  },
  h('section', { class: 'panel' },
    h('h2', {}, t('Интерфейс')),
    h('div', { class: 'form-grid' }, fLang.el)),
  h('section', { class: 'panel' },
    h('h2', {}, t('Шаблон имени робота')),
    h('p', { class: 'muted small lead-in' }, t('Как называются новые robot-аккаунты (логин для docker login и CI). Имена без «$» и «+» не нужно экранировать в shell и переменных CI. Существующие роботы сохраняют свои имена и секреты.')),
    rbt.el),
  h('section', { class: 'panel' },
    h('h2', {}, t('Хранение данных')),
    h('p', { class: 'muted small lead-in' }, t('Служебные записи копятся бесконечно, если не ограничить срок; устаревшие удаляет фоновая задача сервера.')),
    h('div', { class: 'form-grid' }, fAudit.el, fScan.el, fNotif.el)),
  h('section', { class: 'panel' },
    h('h2', {}, t('Очистка образов')),
    h('p', { class: 'muted small lead-in' }, t('Глобальная политика жизненного цикла для Docker-образов проектов сервисов. Проект может унаследовать её, задать свою или выключить очистку (вкладка «Настройки» проекта). Версии пакетов не удаляются.')),
    lc.el,
    h('div', { class: 'form-grid' }, fIv.el)),
  err, dirtyNote,
  h('div', { class: 'form-actions sticky-actions' }, save, h('span', { class: 'spacer' }), dry, run),
  result);
  ready = true;
  ctx.render(head(), form);
}

// robotTemplateFields: preset select, prefix and separator fields, live
// preview and the «rename existing robots» action (uses the saved template).
function robotTemplateFields(s, onChange) {
  const ids = { preset: uid('rbt'), prefix: uid('rbt'), sep: uid('rbt') };
  const prefix = h('input', { id: ids.prefix, type: 'text', value: s.robot_name_prefix || 'robot$', autocomplete: 'off', spellcheck: 'false', maxlength: 32, class: 'mono' });
  const sep = h('input', { id: ids.sep, type: 'text', value: s.robot_name_separator || '+', autocomplete: 'off', spellcheck: 'false', maxlength: 3, class: 'mono' });
  const preset = h('select', { id: ids.preset },
    ROBOT_NAME_PRESETS.map((p) => h('option', { value: p.key }, t(p.label))), h('option', { value: 'custom' }, t('Свой шаблон')));
  const fPreset = fieldBox(ids.preset, t('Шаблон'), preset);
  const fPrefix = fieldBox(ids.prefix, t('Префикс'), prefix, t('Например robot- или ci_. Имена с этим префиксом закреплены за роботами: таких пользователей создать нельзя.'));
  const fSep = fieldBox(ids.sep, t('Разделитель проекта'), sep, t('Между именем проекта и именем робота.'));
  const sysName = h('code', { class: 'mono' });
  const projName = h('code', { class: 'mono' });
  const warn = h('p', { class: 'hint warn-note' }, t('Символы «$» и «+» требуют одинарных кавычек в shell; в GitLab CI в значении переменной пишите «$$» или снимите флажок «Expand variable reference».'));
  const preview = h('div', { class: 'rbt-preview', 'aria-live': 'polite' },
    h('p', {}, t('Системный робот: '), sysName), h('p', {}, t('Проектный робот: '), projName), warn);
  const draw = () => {
    const v = validateRobotTemplate(prefix.value, sep.value);
    const pv = robotNamePreview(v.body.robot_name_prefix, v.body.robot_name_separator, 'myproj');
    sysName.textContent = pv.system;
    projName.textContent = pv.project;
    warn.hidden = !pv.special;
    preset.value = robotPresetKey(v.body.robot_name_prefix, v.body.robot_name_separator);
  };
  preset.addEventListener('change', () => {
    const p = ROBOT_NAME_PRESETS.find((x) => x.key === preset.value);
    if (p) { prefix.value = p.prefix; sep.value = p.separator; }
    draw();
    if (p) onChange();
    else prefix.focus();
  });
  for (const el of [prefix, sep]) el.addEventListener('input', () => { draw(); onChange(); });
  draw();

  // Rename: dry run first (old → new), then the confirmed run.
  const out = h('div', { 'aria-live': 'polite' });
  const renErr = formErrorBox();
  const renBtn = h('button', { type: 'button' }, t('Переименовать существующих роботов…'));
  const mapping = (r) => {
    const list = (r && Array.isArray(r.robots)) ? r.robots : [];
    if (!list.length) return h('p', { class: 'lc-result ok' }, t('✓ Все роботы уже названы по сохранённому шаблону.'));
    const why = { robot: t('имя занято другим роботом'), user: t('имя занято пользователем'), duplicate: t('два робота получили бы одно имя') };
    return h('div', { class: 'table-wrap' }, h('table', { class: 'compact' },
      h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, t('Было')), h('th', { scope: 'col' }, t('Станет')), h('th', { scope: 'col' }, t('Проект')))),
      h('tbody', {}, list.map((x) => h('tr', {},
        h('td', { class: 'mono' }, String(x.old_name)),
        h('td', {}, h('span', { class: 'mono' }, String(x.new_name)), x.conflict ? h('span', { class: 'inline-error', style: 'display:block;margin:2px 0 0' }, why[x.conflict] || String(x.conflict)) : null),
        h('td', {}, x.project ? String(x.project) : t('системный')))))));
  };
  const runRename = async () => {
    const r = await submitInline(renBtn, renErr, () => api('POST', '/api/v1/admin/robots/rename', { dry_run: true }), null, t('Проверка…'));
    if (r === undefined) return;
    clear(out).append(h('h3', {}, t('Переименование по сохранённому шаблону')), mapping(r));
    const n = (r && r.robots ? r.robots.length : 0);
    if (!n) return;
    if (r.conflicts) { out.append(h('p', { class: 'inline-error' }, t('Есть конфликты имён — переименование невозможно. Удалите или переименуйте мешающих роботов / пользователей.'))); return; }
    const go = h('button', { type: 'button', class: 'danger' }, t('Переименовать ({n})', { n }));
    go.addEventListener('click', async () => {
      const ok = await confirmDialog(t('Переименовать роботов?'), [
        t('Роботов к переименованию: {n}. Секреты, права и сроки не меняются.', { n }),
        t('Старые имена сразу перестанут работать: обновите логины в переменных CI, docker login и imagePullSecrets.')], t('Переименовать'), true);
      if (!ok) return;
      const res = await submitInline(go, renErr, () => api('POST', '/api/v1/admin/robots/rename', { dry_run: false }), t('Роботы переименованы'), t('Переименование…'));
      if (res === undefined) return;
      clear(out).append(h('h3', {}, t('Роботы переименованы')), mapping(res));
    });
    out.append(h('p', { class: 'hint warn-note' }, t('После переименования обновите имена роботов во всех CI-переменных и секретах.')), h('div', { class: 'form-actions' }, go));
  };
  renBtn.addEventListener('click', runRename);
  return {
    el: h('div', {}, h('div', { class: 'form-grid' }, fPreset.el, fPrefix.el, fSep.el), preview,
      h('div', { class: 'form-actions' }, renBtn), renErr, out),
    fields: { robot_name_prefix: fPrefix, robot_name_separator: fSep },
    validate: () => validateRobotTemplate(prefix.value, sep.value),
  };
}

// ---------- notifications: channels and log ----------

function channelEventsText(events) {
  const set = new Set(Array.isArray(events) ? events : []);
  const names = CHANNEL_EVENTS.filter((e) => set.has(e[0])).map((e) => t(e[1]).toLowerCase());
  return names.length ? names.join(', ') : t('нет событий');
}

// channelEditor opens the channel dialog; resolves with the saved channel or null.
function channelEditor(base, existing) {
  return new Promise((resolve) => {
    const ch = existing || { type: 'telegram', name: '', enabled: true, min_score: 7, events: ['scan_vulnerable', 'policy_block'], config: {} };
    const ids = { type: uid('ch'), name: uid('ch'), score: uid('ch'), title: uid('ch') };
    const dlg = h('dialog', { class: 'wide', 'aria-labelledby': ids.title });
    const type = h('div', { class: 'seg', role: 'radiogroup', 'aria-label': t('Тип канала') });
    const typeName = 'cht-' + ids.type;
    for (const [k, d] of Object.entries(CHANNEL_TYPES)) {
      type.append(h('label', { class: 'seg-opt' }, h('input', { type: 'radio', name: typeName, value: k, checked: k === ch.type, disabled: !!existing && k !== ch.type }), t(d.label)));
    }
    const curType = () => (type.querySelector('input:checked') || {}).value || 'telegram';
    const name = fieldBox(ids.name, t('Название'), h('input', { id: ids.name, type: 'text', value: ch.name || '', maxlength: 100, placeholder: t('Например: Дежурные DevOps'), autocomplete: 'off' }));
    const enabled = h('input', { type: 'checkbox', checked: ch.enabled !== false });
    const score = scoreControl(ids.score, ch.min_score ?? 7);
    const scoreBox = fieldBox(ids.score, t('Порог CVSS'), score.input, t('Уведомлять об уязвимостях с баллом не ниже порога. ≥ 9 — Critical, ≥ 7 — High, ≥ 4 — Medium. 0 — обо всех.'), score.el);
    const evBoxes = CHANNEL_EVENTS.map(([k, label, hint]) => {
      const cb = h('input', { type: 'checkbox', value: k, checked: (ch.events || []).includes(k) });
      return { k, cb, el: h('label', { class: 'check' }, cb, h('span', {}, t(label), h('span', { class: 'hint inline-hint' }, ' — ' + t(hint)))) };
    });
    const evErr = h('p', { class: 'field-err', role: 'alert' });
    const evFs = h('fieldset', {}, h('legend', {}, t('События')), evBoxes.map((x) => x.el), evErr);
    const cfgBox = h('div', { class: 'cfg-fields' });
    const typeHelp = h('p', { class: 'hint type-help' });
    let cfgFields = {};
    const drawConfig = () => {
      const ct = curType();
      const def = CHANNEL_TYPES[ct];
      typeHelp.textContent = t(def.help);
      const stored = existing && existing.type === ct && existing.config ? existing.config : {};
      cfgFields = {};
      clear(cfgBox);
      for (const f of def.fields) {
        const id = uid('cf');
        const sv = stored[f.key];
        const isSet = f.secret && secretIsSet(sv);
        // Stored headers: names only (values are secret, empty keeps them).
        const storedHeaders = f.kind === 'headers' && sv && typeof sv === 'object' ? Object.keys(sv) : [];
        const shownValue = typeof sv === 'string' || typeof sv === 'number' ? String(sv)
          : storedHeaders.length ? storedHeaders.map((k) => k + ': ').join('\n') : '';
        const input = f.kind === 'headers'
          ? h('textarea', { id, rows: 3, spellcheck: 'false', placeholder: f.placeholder || '' })
          : h('input', {
            id, type: f.secret ? 'password' : (f.url ? 'url' : 'text'), autocomplete: f.secret ? 'new-password' : 'off', spellcheck: 'false',
            inputmode: f.kind === 'int' ? 'numeric' : null,
            placeholder: isSet ? t('оставьте пустым, чтобы не менять') : t(f.placeholder || ''),
          });
        input.value = shownValue;
        const box = fieldBox(id, t(f.label), input, t(f.hint));
        if (f.secret) append(box.el.querySelector('label'), ' ', isSet ? h('span', { class: 'badge ok' }, t('задан')) : (f.required ? null : h('span', { class: 'badge' }, t('не задан'))));
        if (storedHeaders.length) append(box.el.querySelector('label'), ' ', h('span', { class: 'badge ok' }, t('значения заданы')));
        cfgFields['config.' + f.key] = box;
        box.key = f.key;
        cfgBox.append(box.el);
      }
    };
    type.addEventListener('change', drawConfig);
    drawConfig();

    const err = h('div', { class: 'inline-error', role: 'alert' });
    const testOut = h('p', { class: 'test-out small', 'aria-live': 'polite' });
    const ok = h('button', { type: 'submit', class: 'primary' }, existing ? t('Сохранить') : t('Создать канал'));
    const cancel = h('button', { type: 'button' }, t('Отмена'));
    const test = h('button', { type: 'button', disabled: !existing, title: existing ? null : t('Сохраните канал, чтобы отправить тест') }, t('Отправить тест'));
    test.addEventListener('click', async () => {
      testOut.textContent = '';
      testOut.className = 'test-out small';
      const r = await submitInline(test, err, () => api('POST', base + '/' + encodeURIComponent(existing.id) + '/test'), null, t('Отправка…'));
      if (r === undefined) return;
      const failed = r && (r.ok === false || r.status === 'failed' || (r.error && r.ok !== true));
      testOut.className = 'test-out small ' + (failed ? 'bad' : 'good');
      testOut.textContent = failed ? t('✕ Не доставлено: {error}', { error: String(r.error || t('ошибка отправки')) }) : t('✓ Тестовое сообщение отправлено — проверьте чат. Изменения в форме тест не учитывает, пока вы их не сохраните.');
    });
    let result = null;
    const form = h('form', { method: 'dialog', novalidate: true },
      h('h2', { id: ids.title }, existing ? t('Канал «{name}»', { name: existing.name || existing.id }) : t('Новый канал уведомлений')),
      h('div', { class: 'fbox' }, h('span', { class: 'flabel' }, t('Тип')), type, typeHelp),
      name.el,
      h('label', { class: 'check switch' }, enabled, t('Канал включён')),
      cfgBox, scoreBox.el, evFs, err, testOut,
      h('div', { class: 'form-actions' }, test, h('span', { class: 'spacer' }), cancel, ok));
    form.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      err.textContent = '';
      const config = {};
      for (const f of Object.values(cfgFields)) config[f.key] = f.control.value;
      const v = validateChannel({
        type: curType(), name: name.control.value, enabled: enabled.checked, min_score: score.value(),
        events: evBoxes.filter((x) => x.cb.checked).map((x) => x.k), config,
      }, existing);
      evErr.textContent = v.errors.events || '';
      if (!showErrors(Object.assign({ name, min_score: scoreBox }, cfgFields), v.errors) || v.errors.events) {
        if (v.errors.events && !Object.keys(v.errors).some((k) => k !== 'events')) evBoxes[0].cb.focus();
        return;
      }
      const r = await submitInline(ok, err, () => (existing
        ? api('PUT', base + '/' + encodeURIComponent(existing.id), v.body)
        : api('POST', base, v.body)), existing ? t('Канал сохранён') : t('Канал создан'), t('Сохранение…'));
      if (r === undefined) return;
      result = r || true;
      dlg.close('ok');
    });
    cancel.addEventListener('click', () => dlg.close('cancel'));
    dlg.addEventListener('close', () => { dlg.remove(); resolve(dlg.returnValue === 'ok' ? result : null); });
    dlg.append(form);
    document.body.append(dlg);
    if (typeof dlg.showModal === 'function') dlg.showModal(); else dlg.setAttribute('open', '');
    (existing ? name.control : type.querySelector('input:checked')).focus();
  });
}

// channelList renders the channels of base with add / edit / test / delete.
function channelList(base, opts) {
  opts = opts || {};
  const box = h('div', { class: 'ch-list', 'aria-live': 'polite' });
  const add = h('button', { type: 'button', class: 'primary sm' }, t('+ Канал'));
  add.addEventListener('click', async () => { if (await channelEditor(base, null)) load(); });
  if (opts.canManage === false) guardAction(add, false);
  async function load() {
    clear(box).append(loading(t('Загрузка каналов…'), 2));
    let list;
    try { list = await api('GET', base); } catch (e) { clear(box).append(errorState(e, load)); return; }
    list = Array.isArray(list) ? list : (list && Array.isArray(list.items) ? list.items : []);
    clear(box);
    if (!list.length) {
      box.append(h('div', { class: 'ch-empty' }, h('p', {}, opts.empty || t('Каналов пока нет.')), h('p', { class: 'muted small' }, t('Добавьте Telegram, Slack, Bitrix24 или webhook — сообщения придут, когда сканирование найдёт уязвимости.'))));
      return;
    }
    const ul = h('ul', { class: 'ch-rows' });
    for (const ch of list) {
      const def = CHANNEL_TYPES[ch.type];
      const out = h('span', { class: 'ch-test small', 'aria-live': 'polite' });
      const test = h('button', { type: 'button', class: 'sm' }, t('Тест'));
      test.addEventListener('click', async () => {
        out.textContent = '';
        test.disabled = true;
        try {
          const r = await api('POST', base + '/' + encodeURIComponent(ch.id) + '/test');
          const failed = r && (r.ok === false || r.status === 'failed' || (r.error && r.ok !== true));
          out.className = 'ch-test small ' + (failed ? 'bad' : 'good');
          out.textContent = failed ? '✕ ' + String(r.error || t('не доставлено')) : t('✓ отправлено');
          out.title = failed ? String(r.error || '') : '';
        } catch (e) {
          out.className = 'ch-test small bad';
          out.textContent = '✕ ' + errText(e);
        } finally { test.disabled = false; if (opts.onTest) opts.onTest(); }
      });
      const edit = h('button', { type: 'button', class: 'sm' }, t('Изменить'));
      edit.addEventListener('click', async () => { if (await channelEditor(base, ch)) load(); });
      const del = h('button', { type: 'button', class: 'sm danger' }, t('Удалить'));
      del.addEventListener('click', async () => {
        if (!await confirmDialog(t('Удалить канал «{name}»?', { name: ch.name || ch.id }), t('Уведомления в этот канал перестанут приходить. История отправки останется в журнале.'), t('Удалить'), true)) return;
        if (await attempt(() => api('DELETE', base + '/' + encodeURIComponent(ch.id)), t('Канал удалён')) !== undefined) load();
      });
      const ms = Number(ch.min_score) || 0;
      ul.append(h('li', { class: 'ch-row' + (ch.enabled === false ? ' off' : '') },
        h('span', { class: 'ch-type t-' + (def ? ch.type : 'other') }, def ? def.label : String(ch.type || '?')),
        h('span', { class: 'ch-main' },
          h('span', { class: 'ch-name' }, String(ch.name || '—')),
          h('span', { class: 'ch-meta' },
            ch.enabled === false ? badge(t('выключен'), 'off') : badge(t('включён'), 'ok'),
            h('span', { class: 'score sev-' + scoreSeverity(ms), title: scoreHint(ms) }, '≥ ' + ms.toFixed(1)),
            h('span', { class: 'muted' }, channelEventsText(ch.events)))),
        out,
        h('span', { class: 'ch-actions' }, test, edit, del)));
    }
    box.append(ul);
  }
  load();
  return { el: box, add, reload: load };
}

const NOTIFY_STATUS = { sent: [N_('отправлено'), 'ok'], failed: [N_('ошибка'), 'off'], skipped: [N_('пропущено'), ''] };
const NOTIFY_EVENTS = { scan_vulnerable: N_('Уязвимости'), policy_block: N_('Блокировка'), upstream_new_version: N_('Новая версия'), test: N_('Тест') };

function notifyLogTable(entries) {
  const list = Array.isArray(entries) ? entries : (entries && Array.isArray(entries.items) ? entries.items : []);
  if (!list.length) return h('p', { class: 'muted small ch-empty' }, t('Отправок пока не было.'));
  const wrap = h('div', { class: 'table-wrap audit-wrap' }, h('table', { class: 'audit nlog' },
    h('colgroup', {}, h('col', { class: 'c-time' }), h('col', { class: 'c-chan' }), h('col', { class: 'c-ev' }), h('col', { class: 'c-res' }), h('col', { class: 'c-st' }), h('col', { class: 'c-det' })),
    h('thead', {}, h('tr', {}, [t('Время'), t('Канал'), t('Событие'), t('Артефакт'), t('Статус'), t('Ошибка')].map((x) => h('th', { scope: 'col' }, x)))),
    h('tbody', {}, list.map((e) => {
      const st = NOTIFY_STATUS[e.status] || [String(e.status || '—'), ''];
      const art = e.artifact === undefined || e.artifact === null ? '' : String(e.artifact);
      return h('tr', {},
        h('td', { class: 'a-time' }, h('time', { datetime: e.at || null, title: fmtDate(e.at) }, fmtStamp(e.at))),
        h('td', {}, clipCell((e.channel_name || ('#' + (e.channel_id ?? '?'))) + (CHANNEL_TYPES[e.type] ? ' · ' + CHANNEL_TYPES[e.type].label : ''))),
        h('td', {}, h('span', { class: 'apill t-neutral', title: e.event || null }, t(NOTIFY_EVENTS[e.event]) || String(e.event || '—'))),
        h('td', {}, clipCell(art, { shown: shortenDigests(art), mono: true })),
        h('td', {}, badge(t(st[0]), st[1])),
        h('td', {}, clipCell(e.error || '')));
    }))));
  requestAnimationFrame(() => { if (wrap.isConnected) markClipped(wrap); });
  return wrap;
}

function notifyLog(path) {
  const box = h('div', { 'aria-live': 'polite' });
  const limit = h('select', { 'aria-label': t('Сколько записей показать') }, ['50', '100', '200', '500'].map((n) => h('option', { value: n }, n)));
  const refresh = h('button', { type: 'button', class: 'sm' }, t('Обновить'));
  async function load() {
    clear(box).append(loading(t('Загрузка журнала…'), 3));
    try {
      const r = await api('GET', path + (path.includes('?') ? '&' : '?') + 'limit=' + limit.value);
      clear(box).append(notifyLogTable(r));
    } catch (e) { clear(box).append(errorState(e, load)); }
  }
  limit.addEventListener('change', load);
  refresh.addEventListener('click', load);
  load();
  return { el: box, tools: [limit, refresh], reload: load };
}

async function viewAdminNotifications(ctx) {
  const crumbs = [[t('Администрирование')], [t('Уведомления')]];
  const base = '/api/v1/admin/notifications/channels';
  const log = notifyLog('/api/v1/admin/notifications/log');
  const ch = channelList(base, { empty: t('Глобальных каналов пока нет.'), onTest: () => log.reload() });
  ctx.render(pageHead({
    title: t('Уведомления'), crumbs,
    sub: t('Глобальные каналы получают события всех проектов, которые наследуют глобальные каналы. Проект может добавить свои каналы в «Настройках».'),
  }),
  h('section', { class: 'panel' }, h('div', { class: 'panel-head' }, h('h2', {}, t('Глобальные каналы')), h('span', { class: 'spacer' }), ch.add), ch.el),
  h('section', { class: 'panel' }, h('div', { class: 'panel-head' }, h('h2', {}, t('Журнал отправки')), h('span', { class: 'spacer' }), log.tools), log.el));
}

// ---------- project settings: lifecycle ----------

const LC_MODES = [
  ['inherit', N_('Наследовать глобальную'), N_('Используется политика из «Администрирование → Настройки».')],
  ['custom', N_('Своя'), N_('Свои сроки и исключения для этого проекта.')],
  ['disabled', N_('Выключено'), N_('Образы проекта никогда не удаляются автоматически.')],
];

function lifecycleSection(p, kind) {
  if (kind === 'packages') {
    return h('section', { class: 'panel' }, h('h2', {}, t('Жизненный цикл')),
      h('p', { class: 'muted small' }, t('Автоматическая очистка касается только Docker-образов проектов сервисов. Версии пакетов не удаляются: от них зависят сборки, и удалить версию можно только вручную.')));
  }
  const path = '/api/v1/projects/' + encodeURIComponent(p.name) + '/lifecycle';
  const panel = h('section', { class: 'panel', 'aria-labelledby': 'lc-h' }, h('h2', { id: 'lc-h' }, t('Жизненный цикл образов')), loading(t('Загрузка политики…'), 2));
  (async () => {
    let cur;
    try { cur = await api('GET', path); } catch (e) {
      clear(panel).append(h('h2', {}, t('Жизненный цикл образов')), h('p', { class: 'muted small' }, e.status === 404 || e.status === 501 ? t('Сервер не поддерживает политики очистки.') : errText(e)));
      return;
    }
    cur = cur || {};
    const name = uid('lcm');
    let mode = ['inherit', 'custom', 'disabled'].includes(cur.mode) ? cur.mode : 'inherit';
    const seg = h('div', { class: 'seg', role: 'radiogroup', 'aria-label': t('Режим очистки') },
      LC_MODES.map(([k, label]) => h('label', { class: 'seg-opt' }, h('input', { type: 'radio', name, value: k, checked: k === mode }), t(label))));
    const modeHint = h('p', { class: 'hint' });
    const eff = cur.effective || {};
    // «Своя» starts from the project's own values, or from the policy in effect.
    const seed = cur.mode === 'custom' ? cur : (eff.enabled ? eff : {});
    const custom = lifecycleFields({
      enabled: true, keep_days: seed.keep_days ?? 90, keep_min: seed.keep_min ?? 10,
      exclude_tags: Array.isArray(seed.exclude_tags) ? seed.exclude_tags : ['latest'],
      include_tags: Array.isArray(seed.include_tags) ? seed.include_tags : [],
    });
    const effBox = h('div', { class: 'lc-eff' });
    // source: from the server, or derived from the saved mode.
    const drawEff = (e, savedMode) => {
      const own = e && e.source ? e.source === 'project' : savedMode !== 'inherit';
      const src = savedMode === 'disabled' ? t('очистка выключена для проекта') : own ? t('политика проекта') : t('глобальная политика');
      clear(effBox).append(h('span', { class: 'lc-eff-k' }, t('Сейчас действует')), ' ', badge(src, own ? 'kind' : ''),
        h('p', { class: 'lc-sentence' }, lifecycleSentence(e)));
    };
    drawEff(eff, mode);
    const draw = () => {
      mode = (seg.querySelector('input:checked') || {}).value || 'inherit';
      modeHint.textContent = t(LC_MODES.find((m) => m[0] === mode)[2]);
      custom.el.hidden = mode !== 'custom';
    };
    seg.addEventListener('change', draw);
    draw();
    const err = formErrorBox();
    const save = h('button', { type: 'submit', class: 'primary' }, t('Сохранить'));
    const prev = h('button', { type: 'button' }, t('Предпросмотр'));
    const out = h('div', { class: 'lc-out', 'aria-live': 'polite' });
    const body = () => {
      if (mode !== 'custom') return { body: { mode }, errors: {} };
      const v = validateLifecycle(custom.read());
      return { errors: v.errors, body: { mode, keep_days: v.body.keep_days, keep_min: v.body.keep_min, exclude_tags: v.body.exclude_tags, include_tags: v.body.include_tags } };
    };
    prev.addEventListener('click', async () => {
      const b = body();
      if (!showErrors(custom.fields, b.errors)) return;
      const r = await submitInline(prev, err, () => api('POST', path + '/preview', b.body), null, t('Расчёт…'));
      if (r === undefined) return;
      clear(out).append(previewTable(r));
    });
    const form = h('form', {
      novalidate: true,
      onsubmit: async (ev) => {
        ev.preventDefault();
        const b = body();
        if (!showErrors(custom.fields, b.errors)) return;
        const r = await submitInline(save, err, () => api('PUT', path, b.body), t('Политика сохранена'), t('Сохранение…'));
        if (r && r.effective) drawEff(r.effective, r.mode || b.body.mode);
      },
    }, seg, modeHint, custom.el, effBox, err,
    h('div', { class: 'form-actions' }, save, prev), out);
    clear(panel).append(h('h2', { id: 'lc-h' }, t('Жизненный цикл образов')),
      h('p', { class: 'muted small lead-in' }, t('Старые Docker-образы удаляются автоматически по расписанию. Перед изменением посмотрите «Предпросмотр» — он покажет, что будет удалено.')),
      form);
  })();
  return panel;
}

function previewTable(r) {
  const list = (r && Array.isArray(r.delete) ? r.delete : []).filter(Boolean);
  const keep = Number(r && r.keep) || 0;
  if (!list.length) return h('p', { class: 'lc-result ok' }, (keep ? t('✓ Удалять нечего: остаются все {images}.', { images: nImages(keep) }) : t('✓ Удалять нечего.')));
  const freed = Number(r.freed_bytes) || list.reduce((s, x) => s + (Number(x.size) || 0), 0);
  const wrap = h('div', { class: 'lc-result' },
    h('p', {}, t('Будет удалено '), h('b', {}, nImages(list.length)), t(', освободится '), h('b', {}, fmtBytes(freed)), keep ? t(' · останется ') + nImages(keep) : ''),
    h('div', { class: 'table-wrap audit-wrap' }, h('table', { class: 'audit lc-prev' },
      h('colgroup', {}, h('col', { class: 'c-repo' }), h('col', { class: 'c-dg' }), h('col', { class: 'c-tags' }), h('col', { class: 'c-time' }), h('col', { class: 'c-size' })),
      h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, t('Репозиторий')), h('th', { scope: 'col' }, 'Digest'), h('th', { scope: 'col' }, t('Теги')), h('th', { scope: 'col' }, t('Загружен')), h('th', { scope: 'col', class: 'num' }, t('Размер')))),
      h('tbody', {}, list.slice(0, 500).map((x) => h('tr', {},
        h('td', {}, clipCell(String(x.repository || ''))),
        h('td', {}, clipCell(String(x.digest || ''), { shown: midDigest(x.digest), mono: true })),
        h('td', {}, clipCell((Array.isArray(x.tags) && x.tags.length ? x.tags.join(', ') : ''), { mono: true })),
        h('td', { class: 'a-time' }, fmtStamp(x.pushed_at)),
        h('td', { class: 'num' }, fmtBytes(x.size))))))),
    list.length > 500 ? h('p', { class: 'small muted' }, t('Показаны первые 500 из {n}.', { n: list.length })) : null);
  requestAnimationFrame(() => { if (wrap.isConnected) markClipped(wrap); });
  return wrap;
}

// ---------- project settings: notifications ----------

function notificationsSection(p) {
  const base = '/api/v1/projects/' + encodeURIComponent(p.name) + '/notifications';
  const panel = h('section', { class: 'panel', 'aria-labelledby': 'nt-h' });
  const inherit = h('input', { type: 'checkbox', disabled: true });
  const inheritLbl = h('label', { class: 'check switch' }, inherit, t('Также отправлять в глобальные каналы'));
  const inheritHint = h('p', { class: 'hint' }, t('Глобальные каналы настраивает администратор системы (Администрирование → Уведомления).'));
  (async () => {
    try {
      const r = await api('GET', base);
      inherit.checked = !r || r.inherit_global !== false;
      inherit.disabled = false;
    } catch (e) { inheritHint.textContent = t('Не удалось загрузить: {error}', { error: errText(e) }); }
  })();
  inherit.addEventListener('change', async () => {
    const want = inherit.checked;
    inherit.disabled = true;
    const r = await attempt(() => api('PUT', base, { inherit_global: want }), want ? t('Глобальные каналы подключены') : t('Глобальные каналы отключены для проекта'));
    if (r === undefined) inherit.checked = !want;
    inherit.disabled = false;
  });
  const log = notifyLog(base + '/log');
  const ch = channelList(base + '/channels', { empty: t('У проекта нет своих каналов.'), onTest: () => log.reload() });
  panel.append(h('div', { class: 'panel-head' }, h('h2', { id: 'nt-h' }, t('Уведомления')), h('span', { class: 'spacer' }), ch.add),
    h('p', { class: 'muted small lead-in' }, t('Куда сообщать, когда сканирование находит уязвимости в артефактах проекта или скачивание блокируется политикой.')),
    inheritLbl, inheritHint,
    h('h3', {}, t('Каналы проекта')), ch.el,
    h('div', { class: 'panel-head sub' }, h('h3', {}, t('Журнал отправки')), h('span', { class: 'spacer' }), log.tools), log.el);
  return panel;
}

// ---------- audit page: vulnerability export ----------

function vulnExportBlock() {
  const ids = { project: uid('vx'), score: uid('vx') };
  const name = uid('vxt');
  let type = 'images';
  const typeSeg = h('div', { class: 'seg', role: 'radiogroup', 'aria-label': t('Что выгружать') },
    [['images', t('Образы')], ['packages', t('Пакеты')]].map(([k, label]) => h('label', { class: 'seg-opt' }, h('input', { type: 'radio', name, value: k, checked: k === type }), label)));
  // Versions: by default only the freshest version of each package and the
  // freshest image of each repository (old versions don't inflate counts).
  let versions = 'latest';
  const vname = uid('vxv');
  const versionSeg = h('div', { class: 'seg', role: 'radiogroup', 'aria-label': t('Какие версии учитывать') },
    [['latest', t('Только свежие')], ['all', t('Все версии')]].map(([k, label]) => h('label', { class: 'seg-opt' }, h('input', { type: 'radio', name: vname, value: k, checked: k === versions }), label)));
  const project = h('select', { id: ids.project });
  const fillProjects = () => {
    const cur = project.value;
    const list = (state.projects || []).filter((p) => type === 'packages' || kindOf(p) === 'service').map((p) => p.name).sort((a, b) => a.localeCompare(b));
    clear(project).append(h('option', { value: '' }, t('Все проекты')), ...list.map((n) => h('option', { value: n }, n)));
    project.value = list.includes(cur) ? cur : '';
  };
  fillProjects();
  const score = scoreControl(ids.score, 0, () => later());
  const sevs = SEVERITIES.map((s) => {
    const cb = h('input', { type: 'checkbox', value: s, checked: s !== 'UNKNOWN' && s !== 'LOW' });
    cb.addEventListener('change', () => draw());
    return { s, cb, el: h('label', { class: 'check sev-check' }, cb, sevBadge(s)) };
  });
  const result = h('div', { class: 'vx-result', 'aria-live': 'polite' });
  const err = formErrorBox();
  const csv = h('button', { type: 'button', class: 'primary' }, t('Скачать CSV'));
  const json = h('button', { type: 'button' }, t('Скачать JSON'));
  let items = [];
  const selected = () => sevs.filter((x) => x.cb.checked).map((x) => x.s);
  const params = (extra) => {
    const s = new URLSearchParams({ type, versions });
    if (project.value) s.set('project', project.value);
    const sc = parseScore(score.value());
    if (!sc.error && sc.value > 0) s.set('min_score', String(sc.value));
    if (selected().length && selected().length < SEVERITIES.length) s.set('severity', selected().join(','));
    for (const [k, v] of Object.entries(extra || {})) s.set(k, v);
    return s;
  };
  function draw() {
    clear(result);
    const sel = selected();
    if (!sel.length) { result.append(h('p', { class: 'inline-error' }, t('Отметьте хотя бы один уровень важности.'))); return; }
    const rows = items.filter((it) => sel.some((s) => Number((it.summary || {})[s]) > 0));
    if (!rows.length) {
      result.append(stateBox({ icon: '✓', title: t('Подходящих уязвимостей нет'), text: type === 'packages' ? t('Под выбранные фильтры не попал ни один пакет.') : t('Под выбранные фильтры не попал ни один образ.') }));
      return;
    }
    const total = rows.reduce((s, it) => s + sel.reduce((acc, k) => acc + (Number((it.summary || {})[k]) || 0), 0), 0);
    result.append(h('p', { class: 'small muted' }, nArtifacts(rows.length) + ' · ' + total + ' ' + plural(total, 'уязвимость', 'уязвимости', 'уязвимостей') + t(' выбранных уровней') + (rows.length > 300 ? t(' · показаны первые 300') : '')));
    const tbody = h('tbody', {}, rows.slice(0, 300).map((it) => {
      const nm = String(it.name || '');
      const ver = type === 'images' ? (Array.isArray(it.tags) && it.tags.length ? it.tags.join(', ') : midDigest(it.digest || it.version)) : String(it.version || '');
      const href = type === 'images' && it.project
        ? imageHref({ project: String(it.project), repository: nm, digest: it.digest ? String(it.digest) : '' })
        : '#/projects/' + encodeURIComponent(String(it.project || '')) + '/packages';
      const ms = Number(it.max_score);
      return h('tr', {},
        h('td', {}, clipCell(String(it.project || ''))),
        h('td', {}, h('a', { class: 'xlink', href, title: nm }, h('span', { class: 'xc-text' }, nm || '—'))),
        h('td', {}, clipCell(ver, { mono: true, shown: ver })),
        h('td', { class: 'cve-cell' }, cveCircles({ status: 'success', summary: it.summary || {} })),
        h('td', { class: 'num' }, Number.isFinite(ms) && it.max_score !== null ? h('span', { class: 'score sev-' + scoreSeverity(ms) }, ms.toFixed(1)) : h('span', { class: 'muted' }, '—')),
        h('td', { class: 'a-time' }, fmtStamp(it.scanned_at)));
    }));
    const wrap = h('div', { class: 'table-wrap audit-wrap' }, h('table', { class: 'audit vx' },
      h('colgroup', {}, h('col', { class: 'c-proj' }), h('col', { class: 'c-name' }), h('col', { class: 'c-ver' }), h('col', { class: 'c-cve' }), h('col', { class: 'c-score' }), h('col', { class: 'c-time' })),
      h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, t('Проект')), h('th', { scope: 'col' }, type === 'packages' ? t('Пакет') : t('Образ')),
        h('th', { scope: 'col' }, type === 'packages' ? t('Версия') : t('Теги / digest')), h('th', { scope: 'col' }, t('Уязвимости '), cveLegend({ hidden: true })),
        h('th', { scope: 'col', class: 'num' }, t('Макс.')), h('th', { scope: 'col' }, t('Сканирован')))),
      tbody));
    result.append(wrap);
    requestAnimationFrame(() => { if (wrap.isConnected) markClipped(wrap); });
  }
  let seq = 0;
  async function load() {
    const sc = parseScore(score.value());
    if (sc.error) { clear(result).append(h('p', { class: 'inline-error' }, sc.error)); return; }
    const my = ++seq;
    clear(result).append(loading(t('Подготовка предпросмотра…'), 4));
    try {
      const r = await api('GET', '/api/v1/reports/vulnerabilities/summary?' + params());
      if (my !== seq) return;
      items = (r && Array.isArray(r.items) ? r.items : Array.isArray(r) ? r : []).filter(Boolean);
      items.sort((a, b) => (Number(b.max_score) || 0) - (Number(a.max_score) || 0));
      draw();
    } catch (e) {
      if (my === seq) clear(result).append(errorState(e, load));
    }
  }
  let timer;
  function later() { clearTimeout(timer); timer = setTimeout(load, 350); }
  typeSeg.addEventListener('change', () => { type = (typeSeg.querySelector('input:checked') || {}).value || 'images'; fillProjects(); load(); });
  project.addEventListener('change', load);
  versionSeg.addEventListener('change', () => { versions = (versionSeg.querySelector('input:checked') || {}).value || 'latest'; load(); });
  const dl = (btn, format) => async () => {
    if (!selected().length) { err.textContent = t('Отметьте хотя бы один уровень важности.'); return; }
    await submitInline(btn, err, () => downloadReport('/api/v1/reports/vulnerabilities?' + params({ format }), reportName(type, project.value, format), format), t('Файл сохранён'), t('Готовлю файл…'));
  };
  csv.addEventListener('click', dl(csv, 'csv'));
  json.addEventListener('click', dl(json, 'json'));
  const scoreBox = fieldBox(ids.score, t('Минимальный балл CVSS'), score.input, t('0 — все уязвимости. Балл без CVSS оценивается по уровню важности.'), score.el);
  const el = h('div', { class: 'vx' },
    h('section', { class: 'panel vx-form' },
      h('h2', {}, t('Выгрузка уязвимостей')),
      h('p', { class: 'muted small lead-in' }, t('Отчёт по последнему успешному сканированию. По умолчанию учитываются только свежие версии: последняя версия каждого пакета и последний образ с тегом в каждом репозитории. CSV открывается в Excel (UTF-8 с BOM), JSON — для скриптов и систем учёта.')),
      h('div', { class: 'vx-grid' },
        h('div', { class: 'fbox' }, h('span', { class: 'flabel' }, t('Тип')), typeSeg),
        h('div', { class: 'fbox' }, h('span', { class: 'flabel' }, t('Версии')), versionSeg),
        h('div', { class: 'fbox' }, h('label', { for: ids.project }, t('Проект')), project),
        scoreBox.el,
        h('fieldset', { class: 'fbox' }, h('legend', {}, t('Уровни важности')), h('div', { class: 'sev-row' }, sevs.map((x) => x.el)))),
      err,
      h('div', { class: 'form-actions' }, csv, json)),
    h('h3', { class: 'vx-h' }, t('Предпросмотр')), result);
  if (state.projects === null) loadNav().then(fillProjects).catch(() => {});
  load();
  return el;
}

// ---------- limits: «Лимиты и квоты» (global) and the project section ----------

// LIMIT_FIELDS: the global limits (GET/PUT /api/v1/admin/limits). kind:
// rate (requests per second, fractional), count (integer), factor
// (multiplier, no «-1»), gib (bytes shown in GiB).
const LIMIT_GROUPS = [
  [N_('С одного IP-адреса'), N_('Проверяются до входа, по адресу клиента. Раннеры CI за NAT приходят с одного адреса: docker push грузит до 5 слоёв сразу.'), [
    ['ip_rps', N_('Запросов в секунду'), 'rate'], ['ip_burst', N_('Всплеск запросов'), 'count'],
    ['max_concurrent_per_ip', N_('Одновременных запросов'), 'count'], ['max_uploads_per_ip', N_('Одновременных загрузок'), 'count'],
  ]],
  [N_('На пользователя или робота'), N_('Проверяются после входа; анонимные запросы — по IP-адресу. Роботы и пользователи получают бюджет, умноженный на свой множитель.'), [
    ['registry_rps', N_('Реестр и пакеты, запросов в секунду'), 'rate'], ['registry_burst', N_('Реестр и пакеты, всплеск'), 'count'],
    ['api_rps', N_('REST API, запросов в секунду'), 'rate'], ['api_burst', N_('REST API, всплеск'), 'count'],
    ['expensive_rps', N_('Тяжёлые операции, запросов в секунду'), 'rate'], ['expensive_burst', N_('Тяжёлые операции, всплеск'), 'count'],
    ['robot_factor', N_('Множитель для роботов'), 'factor'], ['user_factor', N_('Множитель для пользователей'), 'factor'],
  ]],
  [N_('Сервер и загрузки Docker'), N_('Сессия загрузки — один слой образа в процессе docker push; оборванные сессии перестают учитываться через 3 минуты.'), [
    ['max_concurrent', N_('Одновременных запросов на сервер'), 'count'],
    ['upload_sessions_per_principal', N_('Сессий загрузки на пользователя или робота в проекте'), 'count'],
    ['upload_sessions_per_project', N_('Сессий загрузки на проект'), 'count'],
  ]],
  [N_('Квоты'), N_('Проект без своей квоты (в его настройках «По умолчанию») получает эту.'), [
    ['default_project_quota_bytes', N_('Квота проекта по умолчанию, ГиБ'), 'gib'],
  ]],
];
const GIB = 1073741824;

// limitText formats a limit in force (0 = no limit).
function limitText(v, kind) {
  if (!(Number(v) > 0)) return t('без ограничения');
  if (kind === 'gib') return fmtBytes(v);
  if (kind === 'factor') return '×' + v;
  return String(+Number(v).toFixed(3));
}

// limitInput: empty = inherit (0), -1 = no limit; returns {box, read()}
// where read() gives {value} or {error}.
function limitInput(key, label, kind, own, inherited, eff, opts) {
  const id = uid('lim');
  const shown = !own ? '' : own < 0 ? '-1' : kind === 'gib' ? String(+(own / GIB).toFixed(2)) : String(own);
  const input = h('input', { id, type: 'number', step: kind === 'count' ? 1 : 'any', min: kind === 'factor' ? 0 : -1,
    value: shown, placeholder: limitText(inherited, kind), disabled: !!(opts && opts.readOnly) });
  const hint = (opts && opts.inheritLabel ? opts.inheritLabel : t('Пусто — как на сервере: ')) + limitText(inherited, kind) +
    (kind === 'factor' ? '' : t('; -1 — без ограничения')) + '. ' + t('Сейчас: ') + limitText(eff, kind) + '.';
  const box = fieldBox(id, t(label), input, hint);
  const read = () => {
    const raw = input.value.trim();
    if (raw === '') return { value: 0 };
    const n = Number(raw);
    if (!Number.isFinite(n)) return { error: t('Введите число') };
    if (n < 0) return kind === 'factor' ? { error: t('Множитель не может быть отрицательным') } : { value: -1 };
    if (kind === 'count' && !Number.isInteger(n)) return { error: t('Введите целое число') };
    if (kind === 'gib') return { value: Math.round(n * GIB) };
    return { value: n };
  };
  return { key, box, read };
}

// readLimits collects the inputs; errors go to the fields.
function readLimits(inputs) {
  const body = {}, errors = {}, fields = {};
  for (const f of inputs) {
    fields[f.key] = f.box;
    const r = f.read();
    if (r.error) errors[f.key] = r.error; else body[f.key] = r.value;
  }
  return { body, errors, fields };
}

const THROTTLE_REASONS = {
  ip_rate: N_('запросов с IP'), rate: N_('запросов пользователя или робота'), ip_concurrency: N_('одновременных запросов с IP'),
  concurrency: N_('одновременных запросов на сервер'), ip_uploads: N_('одновременных загрузок с IP'),
};

async function viewAdminLimits(ctx) {
  const crumbs = [[t('Администрирование')], [t('Лимиты и квоты')]];
  const head = () => pageHead({ title: t('Лимиты и квоты'), crumbs,
    sub: t('Защита от перебора и перегрузки и квота проектов. Изменения действуют сразу, без перезапуска; для отдельного проекта их можно переопределить в его настройках.') });
  ctx.render(head(), loading());
  let v;
  try { v = await api('GET', '/api/v1/admin/limits'); } catch (e) {
    ctx.render(head(), errorState(e, () => route()));
    return;
  }
  if (!ctx.alive()) return;
  const draw = (v) => {
    const set = v.settings || {}, base = v.base || {}, eff = v.effective || {};
    const inputs = [];
    const enId = uid('lim');
    const cfgOn = base.enabled !== false;
    const en = h('select', { id: enId },
      h('option', { value: '', selected: set.enabled === null || set.enabled === undefined }, t('По конфигурации') + ': ' + (cfgOn ? t('включены') : t('выключены'))),
      h('option', { value: 'on', selected: set.enabled === true }, t('Включены')),
      h('option', { value: 'off', selected: set.enabled === false }, t('Выключены (аварийно)')));
    const sections = LIMIT_GROUPS.map(([title, lead, list]) => {
      const fs = list.map(([key, label, kind]) => limitInput(key, label, kind, set[key], base[key], eff[key]));
      inputs.push(...fs);
      return h('section', { class: 'panel' }, h('h2', {}, t(title)), h('p', { class: 'muted small lead-in' }, t(lead)),
        h('div', { class: 'form-grid' }, fs.map((f) => f.box.el)));
    });
    const th = Object.entries(v.throttled || {}).filter(([, n]) => n > 0);
    const err = formErrorBox();
    const save = h('button', { type: 'submit', class: 'primary' }, t('Сохранить'));
    const reset = h('button', { type: 'button' }, t('Сбросить к значениям сервера'));
    reset.addEventListener('click', async () => {
      const ok = await confirmDialog(t('Сбросить все лимиты?'), [t('Все значения вернутся к конфигурации сервера (переменные окружения ANCHORAGE_LIMITS_*, ANCHORAGE_PROJECT_DEFAULT_QUOTA_BYTES). Лимиты проектов не меняются.')], t('Сбросить'), false);
      if (!ok) return;
      const body = { enabled: null };
      for (const f of inputs) body[f.key] = 0;
      const r = await submitInline(reset, err, () => api('PUT', '/api/v1/admin/limits', body), t('Лимиты сброшены'), t('Сохранение…'));
      if (r) draw(r);
    });
    const form = h('form', {
      class: 'settings-form', novalidate: true,
      onsubmit: async (ev) => {
        ev.preventDefault();
        const rd = readLimits(inputs);
        if (!showErrors(rd.fields, rd.errors)) { err.textContent = t('Исправьте отмеченные поля.'); return; }
        rd.body.enabled = en.value === '' ? null : en.value === 'on';
        const r = await submitInline(save, err, () => api('PUT', '/api/v1/admin/limits', rd.body), t('Лимиты сохранены'), t('Сохранение…'));
        if (r) {
          if (state.sys) state.sys.default_project_quota_bytes = (r.effective || {}).default_project_quota_bytes;
          draw(r);
        }
      },
    },
    h('section', { class: 'panel' }, h('h2', {}, t('Ограничение запросов')),
      h('p', { class: 'muted small lead-in' }, t('Пустое поле — значение из конфигурации сервера (переменные ANCHORAGE_LIMITS_*), -1 — без ограничения. Превышение отвечает 429 с названием сработавшего лимита.')),
      h('div', { class: 'form-grid' }, fieldBox(enId, t('Лимиты запросов'), en, t('«Выключены» снимает защиту от перебора и DDoS со всего сервера — только на время аварии.')).el),
      th.length ? h('p', { class: 'hint' }, t('Отказано с момента запуска: ') + th.map(([k, n]) => (THROTTLE_REASONS[k] ? t(THROTTLE_REASONS[k]) : k) + ' — ' + n).join(', ')) : null),
    sections, err,
    h('div', { class: 'form-actions sticky-actions' }, save, h('span', { class: 'spacer' }), reset));
    ctx.render(head(), form);
  };
  draw(v);
}

// limitsSection: the project's own limits (project settings). Everybody
// who sees the settings sees them; administrators and DevOps change them.
function limitsSection(p) {
  const path = '/api/v1/projects/' + encodeURIComponent(p.name) + '/limits';
  const title = t('Лимиты проекта');
  const panel = h('section', { class: 'panel' }, h('h2', {}, title), loading(t('Загрузка…'), 2));
  const draw = (v) => {
    const g = v.global || {}, eff = v.effective || {};
    const ro = !v.can_edit;
    const opts = { readOnly: ro, inheritLabel: t('Пусто — глобальное значение: ') };
    const rf = g.robot_factor || 1, uf = g.user_factor || 1;
    const regHint = t('Глобально на пользователя или робота: ') + limitText(g.registry_rps, 'rate') + t(' в секунду (роботам ×') + rf + t(', пользователям ×') + uf + t('). Свой бюджет проекта — без множителей.');
    const inputs = [
      limitInput('registry_rps', N_('Реестр и пакеты, запросов в секунду'), 'rate', v.registry_rps, g.registry_rps, eff.registry_rps, opts),
      limitInput('registry_burst', N_('Реестр и пакеты, всплеск'), 'count', v.registry_burst, g.registry_burst, eff.registry_burst, opts),
      limitInput('upload_sessions_per_principal', N_('Сессий загрузки на пользователя или робота'), 'count', v.upload_sessions_per_principal, g.upload_sessions_per_principal, eff.upload_sessions_per_principal, opts),
      limitInput('upload_sessions_per_project', N_('Сессий загрузки на проект'), 'count', v.upload_sessions_per_project, g.upload_sessions_per_project, eff.upload_sessions_per_project, opts),
    ];
    const err = formErrorBox();
    const save = h('button', { type: 'submit', class: 'primary' }, t('Сохранить лимиты'));
    const form = h('form', {
      novalidate: true,
      onsubmit: async (ev) => {
        ev.preventDefault();
        const rd = readLimits(inputs);
        if (!showErrors(rd.fields, rd.errors)) return;
        const r = await submitInline(save, err, () => api('PUT', path, rd.body), t('Лимиты сохранены'), t('Сохранение…'));
        if (r) draw(r);
      },
    },
    h('p', { class: 'muted small lead-in' }, t('Ограничения запросов к реестру Docker и репозиториям пакетов этого проекта и одновременных загрузок образов. Квота хранилища — в разделе «Безопасность» выше.')),
    h('p', { class: 'hint' }, regHint),
    h('div', { class: 'form-grid' }, inputs.map((f) => f.box.el)),
    ro ? h('p', { class: 'hint' }, t('Менять лимиты проекта могут администраторы и DevOps: они ослабляют защиту сервера.')) : null,
    err, ro ? null : h('div', { class: 'form-actions' }, save));
    clear(panel).append(h('h2', {}, title), form);
  };
  api('GET', path).then(draw).catch((e) => {
    clear(panel).append(h('h2', {}, title), h('p', { class: 'muted small' }, e.status === 404 || e.status === 503 ? t('Сервер не поддерживает лимиты проектов.') : errText(e)));
  });
  return panel;
}

// ---------- registration ----------

registerAdminPage({ key: 'settings', title: N_('Настройки'), fn: viewAdminSettings });
registerAdminPage({ key: 'notifications', title: N_('Уведомления'), fn: viewAdminNotifications });
registerAdminPage({ key: 'limits', title: N_('Лимиты и квоты'), fn: viewAdminLimits });
registerProjectSettingsSection({ key: 'lifecycle', render: lifecycleSection });
registerProjectSettingsSection({ key: 'notifications', render: notificationsSection });
registerProjectSettingsSection({ key: 'limits', render: limitsSection });
