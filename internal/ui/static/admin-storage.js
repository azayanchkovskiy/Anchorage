'use strict';
// Admin page: blob storage backends (S3, NFS, SMB, local disk), connection
// checks, switching with background data migration.
// Uses the globals of app.js (h, api, registerAdminPage, ...). Same rule as
// app.js: data goes into the DOM through textContent / createElement /
// setAttribute only, never parsed as HTML. Everything lives inside an IIFE
// so helper names do not clash with the other admin-*.js files.
(function () {
  // ---------- pure helpers (node-tested, see storage_ui_test.go) ----------

  const STORAGE_KINDS = {
    s3: { badge: 'S3', title: 'S3', text: N_('AWS S3, MinIO, Yandex Object Storage, VK Cloud, Selectel, Ceph и другие S3-совместимые') },
    smb: { badge: 'SMB', title: 'SMB', text: N_('Общая папка Windows / Samba / NAS. Подключение изнутри Anchorage, монтировать ничего не нужно') },
    nfs: { badge: 'NFS', title: 'NFS', text: N_('Экспорт NFS, смонтированный в контейнер как том Docker или через fstab на хосте') },
    filesystem: { badge: N_('Диск'), title: N_('Локальный диск'), text: N_('Каталог на диске сервера или подключённый том (PVC, локальный том Docker)') },
  };
  const DEFAULT_NFS_OPTIONS = 'nfsvers=4,rw';
  const DEFAULT_NFS_MOUNT = '/data/nfs';

  // yamlStr quotes a YAML scalar (a JSON string is a valid YAML double-quoted
  // scalar). U+2028/U+2029 are line breaks for YAML but not escaped by JSON.
  function yamlStr(s) { return JSON.stringify(String(s)).replace(/\u2028/g, '\\u2028').replace(/\u2029/g, '\\u2029'); }
  // fstabEsc escapes whitespace and backslashes the way fstab(5) expects.
  function fstabEsc(s) {
    return String(s).replace(/\\/g, '\\134').replace(/ /g, '\\040').replace(/\t/g, '\\011').replace(/\n/g, '\\012');
  }
  // nfsHost brackets a bare IPv6 address for "host:/export" notation.
  function nfsHost(server) {
    const s = String(server || '').trim();
    return s.includes(':') && !s.startsWith('[') ? '[' + s + ']' : s;
  }
  function nfsParts(cfg) {
    const c = cfg || {};
    return {
      server: String(c.server || '').trim() || 'nfs.example.local',
      exp: String(c.export || '').trim() || '/export/anchorage',
      opts: String(c.options || '').trim() || DEFAULT_NFS_OPTIONS,
      mp: String(c.mount_path || '').trim() || DEFAULT_NFS_MOUNT,
    };
  }
  function nfsType(opts) { return /(^|,)(nfs)?vers=4/.test(opts) ? 'nfs4' : 'nfs'; }

  // nfsComposeSnippet: a docker-compose named volume backed by NFS (the Docker
  // daemon mounts it, the container needs no privileges). The long volume
  // syntax keeps the mount path a separate value (no "src:dst" parsing).
  function nfsComposeSnippet(cfg) {
    const p = nfsParts(cfg);
    return [
      'services:',
      '  anchorage:',
      '    volumes:',
      '      - type: volume',
      '        source: anchorage-nfs',
      '        target: ' + yamlStr(p.mp),
      '',
      'volumes:',
      '  anchorage-nfs:',
      '    driver: local',
      '    driver_opts:',
      '      type: nfs',
      '      o: ' + yamlStr('addr=' + String(p.server).replace(/^\[|\]$/g, '') + ',' + p.opts),
      '      device: ' + yamlStr(':' + p.exp),
    ].join('\n');
  }
  // nfsFstabLine: the same mount for /etc/fstab (installation without Docker,
  // or a host mount bind-mounted into the container).
  function nfsFstabLine(cfg) {
    const p = nfsParts(cfg);
    return [fstabEsc(nfsHost(p.server) + ':' + p.exp), fstabEsc(p.mp), nfsType(p.opts), fstabEsc(p.opts + ',_netdev'), '0', '0'].join('  ');
  }
  // nfsMountCommand: a one-off manual mount; every value goes through shq and
  // "--" ends the options, so a value starting with "-" stays an operand.
  function nfsMountCommand(cfg) {
    const p = nfsParts(cfg);
    return 'sudo mkdir -p -- ' + shq(p.mp) + ' && sudo mount -t ' + nfsType(p.opts) + ' -o ' + shq(p.opts) + ' -- ' +
      shq(nfsHost(p.server) + ':' + p.exp) + ' ' + shq(p.mp);
  }

  // migrationPercent: 0..100 from job counters.
  function migrationPercent(m) {
    if (!m || !m.total) return m && m.state === 'done' ? 100 : 0;
    const done = (m.copied || 0) + (m.skipped || 0) + (m.failed || 0);
    return Math.max(0, Math.min(100, Math.floor((done * 100) / m.total)));
  }

  const MIGRATION_STATES = {
    running: [N_('идёт перенос'), 'warn'],
    done: [N_('завершён'), 'ok'],
    failed: [N_('ошибка'), 'off'],
    cancelled: [N_('отменён'), 'off'],
  };

  // ---------- form ----------

  // Field definitions per kind: [key, label, hint, opts].
  const FIELDS = {
    s3: [
      ['endpoint', N_('Адрес (endpoint)'), N_('host[:port] без схемы: s3.amazonaws.com, storage.yandexcloud.net, minio:9000. Можно вставить URL — https:// включит HTTPS'), { required: true, placeholder: 'storage.yandexcloud.net' }],
      ['region', N_('Регион'), N_('Для MinIO и SeaweedFS обычно us-east-1, для Yandex — ru-central1'), { placeholder: 'us-east-1' }],
      ['bucket', N_('Бакет'), N_('Должен существовать, иначе отметьте «Создать бакет»'), { required: true, placeholder: 'anchorage' }],
      ['prefix', N_('Префикс ключей'), N_('Необязательно. Позволяет держать несколько инсталляций в одном бакете'), { placeholder: 'anchorage/prod' }],
      ['access_key', N_('Ключ доступа (access key)'), N_('Обязателен. Ключи из окружения AWS_* или IAM-роль — только при storage.allow_ambient_credentials: true'), {}],
      ['secret_key', N_('Секретный ключ'), N_('Хранится зашифрованным и никогда не показывается. При смене адреса, бакета, региона или ключа доступа введите заново'), { secret: true }],
      ['use_ssl', 'HTTPS', N_('Включите для облачных провайдеров'), { check: true }],
      ['path_style', N_('Path-style адресация'), N_('Нужна для MinIO, SeaweedFS, Ceph и большинства self-hosted S3'), { check: true }],
      ['create_bucket', N_('Создать бакет, если его нет'), '', { check: true }],
    ],
    smb: [
      ['host', N_('Сервер'), N_('Имя или IP SMB-сервера, без \\\\ и пути'), { required: true, placeholder: 'nas.example.local' }],
      ['port', N_('Порт'), N_('Обычно 445'), { number: true, placeholder: '445' }],
      ['share', N_('Общая папка (share)'), N_('Имя ресурса, как в \\\\сервер\\ресурс'), { required: true, placeholder: 'registry' }],
      ['path', N_('Каталог внутри папки'), N_('Необязательно; создаётся автоматически'), { placeholder: 'anchorage' }],
      ['domain', N_('Домен'), N_('Домен Active Directory или рабочая группа; можно оставить пустым'), { placeholder: 'CORP' }],
      ['user', N_('Пользователь'), N_('Нужны права на чтение, запись и удаление. Для гостевого доступа — guest'), { required: true, autocomplete: 'off' }],
      ['password', N_('Пароль'), N_('Хранится зашифрованным и никогда не показывается. При смене сервера, папки или пользователя введите заново'), { secret: true }],
    ],
    nfs: [
      ['server', N_('NFS-сервер'), N_('Имя или IP сервера NFS'), { required: true, placeholder: '10.0.0.5' }],
      ['export', N_('Экспорт'), N_('Путь экспорта на сервере (см. /etc/exports)'), { required: true, placeholder: '/export/anchorage' }],
      ['options', N_('Опции монтирования'), N_('Через запятую, например nfsvers=4,rw или nfsvers=4.1,rw,hard'), { placeholder: DEFAULT_NFS_OPTIONS }],
      ['mount_path', N_('Точка монтирования в контейнере'), N_('Каталог, куда смонтирован экспорт; Anchorage проверяет, что это действительно NFS и что запись разрешена'), { required: true, placeholder: DEFAULT_NFS_MOUNT }],
    ],
    filesystem: [
      ['root', N_('Каталог'), N_('Абсолютный путь на сервере (в контейнере — путь внутри тома), например /data/blobs'), { required: true, placeholder: '/data/blobs' }],
    ],
  };

  function checksList(rep) {
    if (!rep) return null;
    const items = (rep.checks || []).map((c) => h('li', {},
      c.ok ? badge('✓', 'ok') : badge('✗', 'off'), ' ', h('b', {}, c.name), c.detail ? ' — ' + c.detail : ''));
    return h('div', { class: 'panel small', role: 'status' },
      h('p', {}, rep.ok ? badge(t('Проверка пройдена'), 'ok') : badge(t('Ошибка'), 'off'),
        rep.ok && rep.latency_ms !== undefined && rep.latency_ms !== null ? t(' средняя задержка операции: {ms} мс', { ms: rep.latency_ms }) : ''),
      items.length ? h('ul', {}, items) : null,
      !rep.ok && rep.error && !items.length ? h('p', {}, rep.error) : null);
  }

  // backendForm renders the add/edit form. existing: backend or null.
  function backendForm(existing, onDone) {
    const editing = !!existing;
    let kind = editing ? existing.kind : 's3';
    const cfg = Object.assign({}, editing ? existing.config : {});
    const secretsSet = (editing && existing.secrets) || {};
    const nameId = uid('stn');
    const name = h('input', { id: nameId, type: 'text', required: true, maxlength: 100, value: editing ? existing.name : '', autocomplete: 'off', placeholder: t('Например: Yandex S3 prod') });
    const fieldsBox = h('div', {});
    const snippetsBox = h('div', {});
    const testOut = h('div', {});
    const err = formErrorBox();
    let inputs = {};
    let clearBoxes = {}; // secret key -> "clear the stored secret" checkbox

    function values() {
      const out = {};
      for (const [key, , , o] of FIELDS[kind]) {
        const el = inputs[key];
        if (!el) continue;
        if (o.check) out[key] = el.checked;
        else if (o.number) out[key] = el.value.trim() === '' ? 0 : Number(el.value);
        else out[key] = el.value;
      }
      return out;
    }

    function renderSnippets() {
      clear(snippetsBox);
      if (kind !== 'nfs') return;
      const v = values();
      append(snippetsBox,
        h('h3', {}, t('Как смонтировать')),
        h('p', { class: 'hint' }, t('Docker: добавьте том в docker-compose.yml и пересоздайте контейнер (docker compose up -d). Монтирует демон Docker — контейнеру не нужны привилегии.')),
        codeBlock(nfsComposeSnippet(v), 'yaml'),
        h('p', { class: 'hint' }, t('Без Docker или с монтированием на хосте: строка для /etc/fstab (при Docker затем пробросьте каталог в контейнер: - /путь/на/хосте:{path}).', { path: v.mount_path || DEFAULT_NFS_MOUNT })),
        codeBlock(nfsFstabLine(v), 'fstab'),
        h('p', { class: 'hint' }, t('Разовое ручное монтирование:')),
        codeBlock(nfsMountCommand(v), 'sh'));
    }

    // clearSecrets lists the stored secrets the admin chose to remove.
    function clearSecrets() {
      return Object.keys(clearBoxes).filter((k) => clearBoxes[k].checked);
    }

    function renderFields() {
      clear(fieldsBox);
      clear(testOut);
      inputs = {};
      clearBoxes = {};
      const grid = h('div', { class: 'form-grid' });
      const checks = h('div', {});
      for (const [key, label, hint, o] of FIELDS[kind]) {
        const id = uid('stf');
        if (o.check) {
          const box = h('input', { id, type: 'checkbox', checked: !!cfg[key] });
          inputs[key] = box;
          checks.append(h('label', { class: 'check' }, box, h('span', {}, t(label), hint ? h('span', { class: 'hint' }, ' — ' + t(hint)) : null)));
          continue;
        }
        let ph = o.placeholder;
        if (o.secret && secretsSet[key] && secretsSet[key].set) ph = t('задан — оставьте пустым, чтобы не менять');
        const input = h('input', {
          id, type: o.secret ? 'password' : (o.number ? 'number' : 'text'), required: o.required && !o.secret, placeholder: ph,
          autocomplete: o.secret ? 'new-password' : 'off', spellcheck: 'false', min: o.number ? 1 : undefined, max: o.number ? 65535 : undefined,
          value: o.secret ? '' : (cfg[key] === undefined || cfg[key] === null || cfg[key] === 0 ? '' : String(cfg[key])),
        });
        if (kind === 'nfs') input.addEventListener('input', renderSnippets);
        inputs[key] = input;
        let clearLabel = null;
        if (o.secret && editing && secretsSet[key] && secretsSet[key].set) {
          const cb = h('input', { type: 'checkbox' });
          cb.addEventListener('change', () => {
            input.disabled = cb.checked;
            if (cb.checked) input.value = '';
          });
          clearBoxes[key] = cb;
          clearLabel = h('label', { class: 'check' }, cb, h('span', {}, t('Удалить сохранённое значение'), h('span', { class: 'hint' }, kind === 'smb' ? t(' — например, для гостевого доступа') : '')));
        }
        grid.append(h('div', {}, h('label', { for: id }, t(label)), input, clearLabel, hint ? h('p', { class: 'hint' }, t(hint)) : null));
      }
      if (kind === 's3' && !editing && cfg.use_ssl === undefined) inputs.use_ssl.checked = true;
      if (kind === 'smb' && !inputs.port.value) inputs.port.value = '445';
      if (kind === 'nfs') {
        if (!inputs.options.value) inputs.options.value = DEFAULT_NFS_OPTIONS;
        if (!inputs.mount_path.value) inputs.mount_path.value = DEFAULT_NFS_MOUNT;
      }
      append(fieldsBox, grid, checks);
      renderSnippets();
    }

    const kindName = uid('stk');
    const kindRadios = Object.keys(STORAGE_KINDS).map((k) => {
      const r = h('input', { type: 'radio', name: kindName, value: k, checked: k === kind, disabled: editing });
      r.addEventListener('change', () => {
        if (!r.checked) return;
        kind = k;
        kindHint.textContent = t(STORAGE_KINDS[k].text);
        renderFields();
      });
      return h('label', { class: 'seg-opt' }, r, h('span', {}, t(STORAGE_KINDS[k].title)));
    });
    const kindHint = h('p', { class: 'hint' }, t(STORAGE_KINDS[kind].text));

    async function runTest(btn, mountOnly) {
      clear(testOut);
      const body = { kind, config: values(), mount_only: !!mountOnly };
      if (editing) body.id = existing.id;
      // A secret marked for removal must not be merged from the stored backend.
      if (editing && clearSecrets().length) delete body.id;
      const rep = await submitInline(btn, err, () => api('POST', '/api/v1/admin/storage/test', body), null, t('Проверка…'));
      if (rep) testOut.append(checksList(rep));
    }
    const testBtn = h('button', { type: 'button' }, t('Проверить подключение'));
    testBtn.addEventListener('click', () => runTest(testBtn, false));
    const mountBtn = h('button', { type: 'button' }, t('Проверить монтирование'));
    mountBtn.addEventListener('click', () => runTest(mountBtn, true));
    const saveBtn = h('button', { type: 'submit', class: 'primary' }, editing ? t('Сохранить') : t('Добавить хранилище'));
    const cancelBtn = h('button', { type: 'button', onclick: () => onDone(null) }, t('Отмена'));

    const form = h('form', {
      class: 'panel', 'aria-label': editing ? t('Изменение хранилища') : t('Новое хранилище'),
      onsubmit: async (ev) => {
        ev.preventDefault();
        const body = { kind, name: name.value.trim(), config: values() };
        if (editing && clearSecrets().length) body.clear_secrets = clearSecrets();
        const res = await submitInline(saveBtn, err, () => (editing
          ? api('PUT', '/api/v1/admin/storage/backends/' + existing.id, body)
          : api('POST', '/api/v1/admin/storage/backends', body)), editing ? t('Хранилище сохранено') : t('Хранилище добавлено'), t('Сохранение…'));
        if (res) onDone(res);
      },
    },
    h('h2', {}, editing ? t('Изменить «{name}»', { name: existing.name }) : t('Новое хранилище')),
    editing && existing.active ? h('p', { class: 'small warn-note' }, t('Это активное хранилище: новые настройки применятся сразу после успешного подключения. Они должны указывать на те же данные — для переезда в другое место добавьте новое хранилище и сделайте его активным.')) : null,
    h('div', {}, h('label', { for: nameId }, t('Название')), name),
    h('fieldset', {}, h('legend', {}, t('Тип')), h('div', { class: 'seg', role: 'radiogroup', 'aria-label': t('Тип хранилища') }, kindRadios), kindHint),
    fieldsBox, snippetsBox, testOut, err,
    h('div', { class: 'form-actions' }, cancelBtn, testBtn, mountBtn, saveBtn));
    const syncMountBtn = () => { mountBtn.hidden = kind !== 'nfs'; };
    for (const r of kindRadios) r.querySelector('input').addEventListener('change', syncMountBtn);
    renderFields();
    syncMountBtn();
    return form;
  }

  // ---------- page ----------

  async function viewStorage(ctx) {
    const crumbs = [[t('Администрирование')], [t('Хранилище')]];
    const head = () => pageHead({
      title: t('Хранилище'), crumbs,
      sub: t('Где Anchorage хранит слои образов и файлы пакетов: S3, общая папка SMB, NFS или локальный диск. Метаданные остаются в базе данных.'),
      actions: [addBtn],
    });
    const addBtn = h('button', { type: 'button', class: 'primary' }, t('+ Добавить хранилище'));
    const formBox = h('div', {});
    const migBox = h('div', {});
    const listBox = h('div', {});
    const outBoxes = {};
    let data = null;
    let pollTimer = null;

    addBtn.addEventListener('click', () => openForm(null));

    function openForm(b) {
      clear(formBox).append(backendForm(b, (res) => {
        clear(formBox);
        if (res) reload();
      }));
      formBox.scrollIntoView({ block: 'nearest' });
    }

    function backendName(id) {
      const b = data && data.backends.find((x) => x.id === id);
      return b ? b.name : '#' + id;
    }

    function renderMigration() {
      clear(migBox);
      const m = data && data.migration;
      if (!m) return;
      const running = data.migration_running;
      const st = MIGRATION_STATES[m.state] || [m.state, ''];
      const pct = migrationPercent(m);
      const cancelBtn = h('button', { type: 'button', class: 'danger' }, t('Отменить перенос'));
      cancelBtn.addEventListener('click', async () => {
        if (!await confirmDialog(t('Отменить перенос?'), [t('Текущее хранилище останется активным, ничего не потеряется.'), t('Уже скопированные объекты останутся в целевом хранилище; при повторном запуске они будут пропущены.')], t('Отменить перенос'), true)) return;
        cancelBtn.disabled = true;
        const r = await attempt(() => api('POST', '/api/v1/admin/storage/migration/cancel'), t('Перенос отменён'));
        cancelBtn.disabled = false;
        if (r) reload();
      });
      append(migBox, h('div', { class: 'panel', 'aria-live': 'polite' },
        h('h2', {}, t('Перенос данных '), badge(t(st[0]), st[1])),
        h('p', {}, '«' + backendName(m.source_id) + '» → «' + backendName(m.target_id) + '»',
          m.copy_data === false ? t(' (без копирования, данные уже были на месте)') : ''),
        m.copy_data !== false ? h('progress', { max: 100, value: pct, style: 'width:100%;height:12px', 'aria-label': t('Прогресс переноса') }) : null,
        h('dl', { class: 'kv' },
          h('dt', {}, t('Объектов')), h('dd', {}, t('{done} из {total}', { done: m.copied + m.skipped + m.failed, total: m.total }) + ' (' + pct + '%)'),
          h('dt', {}, t('Скопировано')), h('dd', {}, m.copied + ' · ' + fmtBytes(m.bytes)),
          h('dt', {}, t('Пропущено (уже были)')), h('dd', {}, String(m.skipped)),
          m.failed ? h('dt', {}, t('Ошибок')) : null, m.failed ? h('dd', {}, String(m.failed)) : null,
          h('dt', {}, t('Запущен')), h('dd', {}, fmtDate(m.started_at) + (m.started_by ? ' · ' + m.started_by : '')),
          m.finished_at ? h('dt', {}, t('Завершён')) : null, m.finished_at ? h('dd', {}, fmtDate(m.finished_at)) : null),
        m.error ? h('p', { class: m.state === 'failed' ? 'inline-error' : 'small muted', role: m.state === 'failed' ? 'alert' : null }, m.error) : null,
        running ? h('p', { class: 'hint' }, t('Пока идёт перенос, чтение идёт из нового хранилища с откатом на текущее, а запись — в оба. Реестр продолжает работать.')) : null,
        running ? h('div', { class: 'form-actions' }, cancelBtn) : null));
    }

    async function activate(b, migrate) {
      const cur = data.backends.find((x) => x.active);
      const u = data.usage;
      const size = u && u.objects ? t(' (по метаданным ~{n} {unit}, {size})', { n: u.objects, unit: plural(u.objects, 'объект', 'объекта', 'объектов'), size: fmtBytes(u.bytes) }) : '';
      const ok = migrate
        ? await confirmDialog(t('Сделать «{name}» активным?', { name: b.name }), [
          t('Все объекты{size} будут скопированы из «{from}» в «{to}» в фоне. Реестр продолжает работать: чтение идёт из нового хранилища с откатом на текущее, запись — в оба.', { size, from: cur ? cur.name : t('текущего'), to: b.name }),
          t('Когда копирование закончится, Anchorage автоматически переключится на «{name}». Старое хранилище остаётся нетронутым — удалите его данные вручную, когда убедитесь, что всё работает.', { name: b.name }),
          t('Перенос можно отменить; повторный запуск пропустит уже скопированные объекты. Перезапуск сервера продолжит перенос.'),
        ], t('Начать перенос'))
        : await confirmDialog(t('Переключить без переноса данных?'), [
          t('Используйте, только если «{name}» уже содержит все данные (например, тот же бакет или та же папка, подключённые иначе).', { name: b.name }),
          t('Anchorage сверит списки объектов и откажется переключаться, если в «{name}» чего-то не хватает.', { name: b.name }),
        ], t('Переключить'), true);
      if (!ok) return;
      const r = await attempt(() => api('POST', '/api/v1/admin/storage/backends/' + b.id + '/activate', { migrate }),
        migrate ? t('Перенос данных запущен') : t('Хранилище переключено'));
      if (r && r.warning) toast(r.warning);
      if (r) reload();
    }

    function card(b) {
      const k = STORAGE_KINDS[b.kind] ? { badge: t(STORAGE_KINDS[b.kind].badge) } : { badge: b.kind };
      const out = h('div', {});
      outBoxes[b.id] = out;
      const busy = data.migration_running && data.migration && (data.migration.source_id === b.id || data.migration.target_id === b.id);
      const locked = data.locked;
      const testBtn = h('button', { type: 'button', class: 'sm' }, t('Проверить подключение'));
      testBtn.addEventListener('click', async () => {
        clear(out);
        const errBox = formErrorBox();
        out.append(errBox);
        const rep = await submitInline(testBtn, errBox, () => api('POST', '/api/v1/admin/storage/backends/' + b.id + '/test', {}), null, t('Проверка…'));
        if (rep) out.append(checksList(rep));
      });
      const editBtn = h('button', { type: 'button', class: 'sm', disabled: busy }, t('Изменить'));
      editBtn.addEventListener('click', () => openForm(b));
      const actBtn = !b.active ? h('button', { type: 'button', class: 'sm primary', disabled: busy || locked || data.migration_running }, t('Сделать активным')) : null;
      if (actBtn) actBtn.addEventListener('click', () => activate(b, true));
      const noCopyBtn = !b.active ? h('button', { type: 'button', class: 'sm ghost', disabled: busy || locked || data.migration_running }, t('Без переноса…')) : null;
      if (noCopyBtn) noCopyBtn.addEventListener('click', () => activate(b, false));
      const delBtn = !b.active ? h('button', { type: 'button', class: 'sm danger', disabled: busy }, t('Удалить')) : null;
      if (delBtn) {
        delBtn.addEventListener('click', async () => {
          if (!await confirmDialog(t('Удалить хранилище «{name}»?', { name: b.name }), t('Удаляются только настройки подключения. Данные в самом хранилище не трогаются.'), t('Удалить'), true)) return;
          if (await attempt(() => api('DELETE', '/api/v1/admin/storage/backends/' + b.id), t('Хранилище удалено')) !== undefined) reload();
        });
      }
      const usage = b.active && data.usage
        ? h('p', { class: 'small' }, data.usage.objects + ' ' + plural(data.usage.objects, 'объект', 'объекта', 'объектов') + ' · ' + fmtBytes(data.usage.bytes),
          h('span', { class: 'muted', title: t('Оценка по метаданным в базе: слои и манифесты образов, файлы пакетов') }, t(' (по метаданным)')))
        : null;
      return h('section', { class: 'card', 'aria-label': b.name },
        h('div', { class: 'card-title' }, badge(k.badge, 'kind'), h('span', { class: 'name', title: b.name }, b.name),
          b.active ? badge(t('Активно'), 'ok') : null, busy && !b.active ? badge(t('перенос'), 'warn') : null),
        h('p', { class: 'mono muted' }, b.location || '—'),
        usage,
        b.error ? h('p', { class: 'inline-error', role: 'alert' }, b.error) : null,
        h('div', { class: 'row', style: 'flex-wrap:wrap;gap:6px;margin-top:auto' }, testBtn, editBtn, actBtn, noCopyBtn, delBtn),
        out);
    }

    function renderList() {
      clear(listBox);
      if (data.secret_key_weak) {
        listBox.append(h('div', { class: 'panel small notice', role: 'alert' },
          t('ANCHORAGE_SECRET_KEY короче 32 байт: секреты хранилищ и SSO зашифрованы слабым ключом. Задайте длинное случайное значение (например, openssl rand -base64 32) и введите секреты заново.')));
      }
      if (data.locked) {
        listBox.append(h('div', { class: 'panel small notice' },
          t('Хранилище зафиксировано в конфигурации (ANCHORAGE_STORAGE_LOCK=1): используется раздел storage из config.yaml / переменных окружения, переключение здесь отключено. Сейчас используется драйвер «{driver}».', { driver: data.current_driver })));
      }
      listBox.append(h('div', { class: 'grid' }, data.backends.map(card)));
    }

    function schedulePoll() {
      clearTimeout(pollTimer);
      if (!data || !data.migration_running) return;
      pollTimer = setTimeout(async () => {
        if (!ctx.alive()) return;
        let m;
        try { m = await api('GET', '/api/v1/admin/storage/migration'); } catch (e) { schedulePoll(); return; }
        if (!ctx.alive()) return;
        if (!m.migration_running) { reload(); return; }
        data.migration = m.migration;
        renderMigration();
        schedulePoll();
      }, 2000);
    }

    async function reload() {
      try {
        data = await api('GET', '/api/v1/admin/storage');
      } catch (e) {
        toast(errText(e), true);
        return;
      }
      if (!ctx.alive()) return;
      renderMigration();
      renderList();
      schedulePoll();
    }

    ctx.render(head(), loading());
    data = await api('GET', '/api/v1/admin/storage');
    ctx.render(head(), migBox, formBox, listBox,
      h('p', { class: 'hint' }, t('Подробнее о драйверах, монтировании NFS и переносе данных — в документации, раздел «Хранилище блобов».')));
    renderMigration();
    renderList();
    schedulePoll();
  }

  registerAdminPage({ key: 'storage', title: N_('Хранилище'), fn: viewStorage });
})();
