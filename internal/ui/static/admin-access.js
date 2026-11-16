'use strict';
// Access pages: roles (built-in presets and custom roles, the permission
// matrices, the default role of new users), user groups and the page of a
// user with the effective permissions and their sources.
// Uses the globals of app.js (h, api, registerAdminPage, roleDefs, ...).
// Same rule as app.js: data goes into the DOM through textContent /
// createElement / setAttribute only, never parsed as HTML. Helpers live
// inside an IIFE.
(function () {
  // ---------- pure helpers (node-tested, see access_ui_test.go) ----------

  // Capability and project action texts (the server sends Russian ones;
  // these are translated). Order = display order of the server lists.
  const CAP_TEXT = {
    users: [N_('Пользователи и роли'), N_('Создание и удаление пользователей, группы пользователей, системные и собственные роли.')],
    auth_providers: [N_('Аутентификация'), N_('Провайдеры входа Keycloak, GitLab, LDAP и сопоставление групп с ролями.')],
    storage: [N_('Хранилище'), N_('Настройки хранилища блобов (файловая система, S3, NFS, SMB).')],
    settings: [N_('Системные настройки'), N_('Глобальные параметры сервера.')],
    gc: [N_('Сборка мусора'), N_('Запуск очистки неиспользуемых блобов реестра.')],
    audit: [N_('Аудит'), N_('Чтение всего журнала аудита, в том числе любого проекта.')],
    system_robots: [N_('Системные роботы'), N_('Создание и изменение системных robot-аккаунтов.')],
    groups: [N_('Группы проектов'), N_('Создание, переименование и удаление групп проектов.')],
    create_projects: [N_('Создание проектов'), N_('Создание проектов сервисов и репозиториев пакетов (с учётом настройки projects.creation_restriction).')],
    manage_projects: [N_('Управление всеми проектами'), N_('Настройки любого проекта (прокси, квоты, видимость), участники, роботы проекта, удаление.')],
    read_all: [N_('Чтение всех проектов'), N_('Просмотр и pull во всех проектах, включая приватные; просмотр всех уязвимостей.')],
    push_all: [N_('Push везде'), N_('Загрузка образов и пакетов в любой проект.')],
    delete_all: [N_('Удаление везде'), N_('Удаление артефактов в любом проекте.')],
    scan_all: [N_('Сканирование'), N_('Запуск сканирования любых артефактов.')],
    security_policy: [N_('Политика безопасности'), N_('Изменение политики любого проекта: автосканирование, запрет скачивания уязвимых артефактов, порог важности.')],
    member_write: [N_('Права по роли в проекте'), N_('Роль в проекте даёт push, удаление и управление. Без этой возможности роль в проекте даёт только чтение и pull.')],
  };
  const ACTION_TEXT = {
    read: [N_('Чтение'), N_('Просмотр проекта, списка артефактов и отчётов сканирования.')],
    pull: [N_('Pull / скачивание'), N_('docker pull, установка пакетов (pip, composer, go, npm).')],
    push: [N_('Push / загрузка'), N_('docker push, публикация пакетов, импорт образов.')],
    delete: [N_('Удаление'), N_('Удаление артефактов, тегов и репозиториев.')],
    scan: [N_('Сканирование'), N_('Запуск сканирования уязвимостей.')],
    policy: [N_('Политика безопасности'), N_('Автосканирование, запрет скачивания уязвимых артефактов, порог важности.')],
    members: [N_('Участники'), N_('Добавление, смена роли и исключение участников и групп.')],
    robots: [N_('Роботы'), N_('Создание, изменение и удаление роботов проекта.')],
    settings: [N_('Настройки проекта'), N_('Описание, видимость, прокси, квота, группа, правила очистки, уведомления, отслеживание версий.')],
    manage: [N_('Полное управление'), N_('Всё перечисленное, а также удаление проекта и журнал аудита проекта.')],
  };
  // Built-in role descriptions (the server sends Russian ones).
  const ROLE_DESCR = {
    admin: N_('Полный доступ: пользователи и роли, аутентификация, хранилище, все проекты, сборка мусора, аудит.'),
    devsecops: N_('DevOps и InfoSec вместе: эксплуатация всех проектов и политика безопасности. Без управления пользователями, аутентификацией и хранилищем.'),
    devops: N_('Эксплуатация: создание проектов, групп и репозиториев пакетов; управление всеми проектами (настройки, прокси, квоты, участники, роботы), push/pull/удаление везде, системные роботы, сборка мусора, чтение аудита.'),
    infosec: N_('Безопасность: чтение и pull всех проектов, сканирование, просмотр всех уязвимостей, политика безопасности любого проекта, чтение аудита. Без push и удаления (кроме прав по членству в проектах).'),
    developer: N_('Разработчик: создание проектов (если разрешено настройкой сервера), чтение внутренних и публичных проектов; push — по роли в проекте.'),
    viewer: N_('Наблюдатель: только чтение и pull внутренних и публичных проектов и проектов, где он участник. Роль в проекте выше гостя не даёт push: Viewer — потолок прав.'),
    no_role: N_('Никаких системных прав: нельзя создавать проекты и видеть чужие приватные проекты. Права дают только роли в проектах (свои и групп) и системные роли групп — без потолка Viewer.'),
    project_admin: N_('Всё в проекте: артефакты, политика, участники, роботы, настройки, удаление проекта.'),
    maintainer: N_('Чтение, pull, push, удаление и сканирование.'),
    developer_project: N_('Чтение, pull и push.'),
    guest: N_('Чтение и pull.'),
    limited_guest: N_('Только pull.'),
  };

  // permText: [title, description] of a capability / project action, with
  // the server's texts (info) as a fallback.
  function permText(kind, id, info) {
    const x = (kind === 'cap' ? CAP_TEXT : ACTION_TEXT)[id];
    if (x) return [t(x[0]), t(x[1])];
    return [(info && info.title) || id, (info && info.description) || ''];
  }

  // roleDescr: the description of a role (built-in translated; custom as
  // written). scope: 'system' | 'project'.
  function roleDescr(r, scope) {
    if (r.builtin) {
      const key = scope === 'project' && r.id === 'developer' ? 'developer_project' : r.id;
      if (ROLE_DESCR[key]) return t(ROLE_DESCR[key]);
    }
    return r.description || '';
  }

  // togglePerm returns perms with id switched on / off, in the order of
  // order (the server's list of capabilities or actions).
  function togglePerm(perms, id, on, order) {
    const set = new Set(perms || []);
    if (on) set.add(id); else set.delete(id);
    return order.filter((x) => set.has(x));
  }

  // roleSlug derives the name part of a custom role ID from a title: ASCII
  // letters and digits, other characters become "-"; at most 48 characters.
  function roleSlug(title) {
    return String(title || '').toLowerCase().normalize('NFKD').replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 48).replace(/-+$/, '');
  }

  // samePerms reports whether two permission lists hold the same items.
  function samePerms(a, b) {
    const x = [...new Set(a || [])].sort();
    const y = [...new Set(b || [])].sort();
    return x.length === y.length && x.every((v, i) => v === y[i]);
  }

  // usageText: a short summary of where a role is assigned ('' if nowhere).
  function usageText(u) {
    if (!u) return '';
    const parts = [];
    if (u.users) parts.push(t('пользователей: {n}', { n: u.users }));
    if (u.groups) parts.push(t('групп: {n}', { n: u.groups }));
    if (u.project_members || u.project_groups) parts.push(t('членств в проектах: {n}', { n: (u.project_members || 0) + (u.project_groups || 0) }));
    if (u.mappings) parts.push(t('сопоставлений SSO: {n}', { n: u.mappings }));
    return parts.join(', ');
  }

  // sourceText: where a right comes from (GET /api/v1/users/{id}/access
  // sources: {source: 'own'|'group', group, title}).
  function sourceText(src) {
    if (!src) return '';
    if (src.source === 'group') return t('группа «{group}»: {role}', { group: src.group, role: src.title || src.role });
    return t('своя роль: {role}', { role: src.title || src.role });
  }

  // grantText: one project grant ({source, group, title, idp}).
  function grantText(g) {
    const role = g.title || g.role;
    if (g.source === 'group') return t('{role} — через группу «{group}»', { role, group: g.group });
    return g.idp ? t('{role} — участник (SSO)', { role }) : t('{role} — участник', { role });
  }

  // ---------- shared bits ----------

  const capList = (defs) => (defs.capabilities || []).map((c) => c.id);
  const actList = (defs) => (defs.project_actions || []).map((a) => a.id);

  function permHead(kind, id, info) {
    const [title, descr] = permText(kind, id, info);
    return h('th', { scope: 'row' }, h('div', {}, title), h('div', { class: 'small muted' }, descr));
  }

  // ---------- page: roles ----------

  async function viewRoles(ctx) {
    const crumbs = [[t('Администрирование')], [t('Роли')]];
    ctx.render(pageHead({ title: t('Роли'), crumbs }), loading());
    const [defs, users] = await Promise.all([roleDefs(true), api('GET', '/api/v1/users')]);
    if (!ctx.alive()) return;
    const reload = () => route();
    const holders = h('div', { class: 'panel hidden', id: 'role-holders', tabindex: '-1' });

    async function showHolders(r, scope) {
      clear(holders).classList.remove('hidden');
      holders.append(h('h2', {}, t('Кто имеет роль «{role}»', { role: r.title })), loading());
      try {
        const x = await api('GET', '/api/v1/roles/' + encodeURIComponent(r.id) + '/holders');
        clear(holders).append(h('h2', {}, t('Кто имеет роль «{role}»', { role: scope === 'project' ? projectRoleTitle(r.id) : systemRoleTitle(r.id) })));
        const list = (items) => (items.length ? h('ul', { class: 'plain' }, items) : h('p', { class: 'muted small' }, t('Никого.')));
        if (scope === 'system') {
          holders.append(h('h3', {}, t('Пользователи (своя роль)')),
            list(x.users.map((u) => h('li', {}, h('a', { href: '#/admin/users/' + u.id }, u.username)))),
            h('h3', {}, t('Группы пользователей')),
            list(x.groups.map((g) => h('li', {}, h('a', { href: '#/admin/user-groups/' + g.id }, g.name)))));
        }
        holders.append(h('h3', {}, t('Членство в проектах')),
          list(x.projects.map((m) => h('li', {}, h('a', { href: '#/projects/' + encodeURIComponent(m.project) + '/members' }, m.project), ' — ',
            m.group ? t('группа «{group}»', { group: m.group }) : m.username))));
      } catch (e) {
        clear(holders).append(errorState(e));
      }
      holders.focus();
    }

    async function removeRole(r, scope) {
      const u = r.usage || {};
      const inUse = (u.users || 0) + (u.groups || 0) + (u.project_members || 0) + (u.project_groups || 0) + (u.mappings || 0) > 0
        || (scope === 'system' && defs.default_user_role === r.id);
      let reassign = null;
      if (inUse) {
        // The role is assigned: choose the role that replaces it everywhere.
        const opts = scope === 'system'
          ? [h('option', { value: '' }, t('Без системной роли'))].concat((defs.roles || []).filter((x) => x.id !== r.id && x.id !== 'admin').map((x) => h('option', { value: x.id }, systemRoleTitle(x.id))))
          : (defs.project_roles || []).filter((x) => x.id !== r.id).map((x) => h('option', { value: x.id }, projectRoleTitle(x.id)));
        const sel = h('select', { 'aria-label': t('Заменить на') }, opts);
        if (scope === 'project') sel.value = 'guest';
        const ok = await new Promise((resolve) => {
          const dlg = h('dialog', { 'aria-labelledby': 'dlg-reassign' });
          const yes = h('button', { type: 'submit', class: 'danger solid' }, t('Удалить и заменить'));
          const no = h('button', { type: 'button' }, t('Отмена'));
          let res = false;
          const form = h('form', { method: 'dialog' },
            h('h2', { id: 'dlg-reassign' }, t('Удалить роль «{role}»?', { role: r.title })),
            h('p', {}, t('Роль назначена ({usage}). Выберите роль, которая заменит её везде.', { usage: usageText(u) || t('роль новых пользователей по умолчанию') })),
            h('div', {}, h('label', {}, t('Заменить на'), ' ', sel)),
            h('div', { class: 'form-actions' }, no, yes));
          form.addEventListener('submit', (ev) => { ev.preventDefault(); res = true; dlg.close('ok'); });
          no.addEventListener('click', () => dlg.close('cancel'));
          dlg.addEventListener('close', () => { dlg.remove(); resolve(res); });
          dlg.append(form);
          document.body.append(dlg);
          if (typeof dlg.showModal === 'function') dlg.showModal(); else dlg.setAttribute('open', '');
          sel.focus();
        });
        if (!ok) return;
        reassign = sel.value;
      } else if (!await confirmDialog(t('Удалить роль «{role}»?', { role: r.title }), t('Роль никому не назначена.'), t('Удалить'), true)) {
        return;
      }
      const q = reassign === null ? '' : '?reassign=' + encodeURIComponent(reassign);
      if (await attempt(() => api('DELETE', '/api/v1/roles/' + encodeURIComponent(r.id) + q), t('Роль удалена')) !== undefined) reload();
    }

    async function editRole(r) {
      const res = await openDialog({
        title: t('Изменить роль «{role}»', { role: r.title }), okLabel: t('Сохранить'),
        fields: [
          { key: 'title', label: t('Название'), required: true, value: r.title, maxlength: 64 },
          { key: 'description', label: t('Описание'), type: 'textarea', value: r.description || '', maxlength: 1024 },
        ],
        onSubmit: (v) => api('PUT', '/api/v1/roles/' + encodeURIComponent(r.id), { title: v.title.trim(), description: v.description.trim() }),
      });
      if (res) { toast(t('Роль сохранена')); reload(); }
    }

    // matrix: roles × permissions; built-in columns are read-only presets,
    // custom columns have checkboxes and a «Сохранить» button.
    function matrix(scope) {
      const roles = scope === 'system' ? (defs.roles || []) : (defs.project_roles || []);
      const perms = scope === 'system' ? (defs.capabilities || []) : (defs.project_actions || []);
      const order = scope === 'system' ? capList(defs) : actList(defs);
      const key = scope === 'system' ? 'capabilities' : 'actions';
      const title = (r) => (scope === 'system' ? systemRoleTitle(r.id) : projectRoleTitle(r.id));
      const state0 = new Map(roles.map((r) => [r.id, (r[key] || []).slice()]));
      const saveBtns = new Map();
      const head = h('tr', {}, h('th', { scope: 'col' }, scope === 'system' ? t('Возможность') : t('Действие')), roles.map((r) => {
        const save = r.builtin ? null : h('button', { type: 'button', class: 'sm primary', disabled: true }, t('Сохранить'));
        if (save) {
          saveBtns.set(r.id, save);
          save.addEventListener('click', async () => {
            const perms2 = state0.get(r.id);
            if (await attempt(() => api('PUT', '/api/v1/roles/' + encodeURIComponent(r.id), { permissions: perms2 }), t('Права роли «{role}» сохранены', { role: r.title })) !== undefined) reload();
          });
        }
        return h('th', { scope: 'col', class: 'role-col' },
          h('div', {}, title(r)), r.builtin ? h('div', { class: 'small muted' }, t('встроенная')) : h('div', { class: 'small mono muted' }, r.id),
          r.usage ? h('div', { class: 'small muted' }, usageText(r.usage) || t('не назначена')) : null,
          h('div', { class: 'role-col-actions' },
            save,
            h('button', { type: 'button', class: 'sm', title: t('Кто имеет эту роль'), onclick: () => showHolders(r, scope) }, t('Кто')),
            h('button', { type: 'button', class: 'sm', title: t('Создать роль с такими же правами'), onclick: () => openCreate(scope, r) }, t('Клонировать')),
            r.builtin ? null : h('button', { type: 'button', class: 'sm', onclick: () => editRole(r) }, t('Изменить')),
            r.builtin ? null : h('button', { type: 'button', class: 'sm danger', onclick: () => removeRole(r, scope) }, t('Удалить'))));
      }));
      const rows = perms.map((pi) => h('tr', {}, permHead(scope === 'system' ? 'cap' : 'act', pi.id, pi), roles.map((r) => {
        const yes = (r[key] || []).includes(pi.id) || (scope === 'system' && r.id === 'admin');
        const label = title(r) + ': ' + permText(scope === 'system' ? 'cap' : 'act', pi.id, pi)[0];
        if (r.builtin) {
          return h('td', { class: 'role-cell' + (yes ? ' yes' : '') },
            h('span', { 'aria-hidden': 'true' }, yes ? '✓' : '—'), h('span', { class: 'sr-only' }, label + ': ' + (yes ? t('да') : t('нет'))));
        }
        const box = h('input', { type: 'checkbox', checked: yes, 'aria-label': label });
        box.addEventListener('change', () => {
          const next = togglePerm(state0.get(r.id), pi.id, box.checked, order);
          state0.set(r.id, next);
          saveBtns.get(r.id).disabled = samePerms(next, r[key]);
        });
        return h('td', { class: 'role-cell' }, box);
      })));
      return h('div', { class: 'table-wrap' }, h('table', { class: 'role-matrix' }, h('thead', {}, head), h('tbody', {}, rows)));
    }

    // create form (also used by «Клонировать»).
    const cIds = { scope: uid('rl'), title: uid('rl'), name: uid('rl'), descr: uid('rl') };
    const cScope = h('select', { id: cIds.scope }, h('option', { value: 'system' }, t('Системная (действует везде)')), h('option', { value: 'project' }, t('Роль в проекте')));
    const cTitle = h('input', { id: cIds.title, type: 'text', required: true, maxlength: 64, placeholder: t('Например: Релиз-менеджер') });
    const cName = h('input', { id: cIds.name, type: 'text', required: true, maxlength: 48, pattern: '[a-z0-9][a-z0-9_-]*', spellcheck: 'false', placeholder: 'release-managers', 'aria-describedby': cIds.name + '-h' });
    const cDescr = h('textarea', { id: cIds.descr, maxlength: 1024, rows: 2 });
    let cFrom = null; // role being cloned: {id, perms}
    const cFromNote = h('p', { class: 'hint' });
    let nameTouched = false;
    cName.addEventListener('input', () => { nameTouched = true; });
    cTitle.addEventListener('input', () => { if (!nameTouched) cName.value = roleSlug(cTitle.value); });
    cScope.addEventListener('change', () => { cFrom = null; cFromNote.textContent = ''; });
    const cErr = formErrorBox();
    const cBtn = h('button', { type: 'submit', class: 'primary' }, t('Создать роль'));
    const createPanel = h('form', {
      class: 'panel', id: 'role-create',
      onsubmit: async (ev) => {
        ev.preventDefault();
        const body = { scope: cScope.value, name: cName.value.trim(), title: cTitle.value.trim(), description: cDescr.value.trim(), permissions: cFrom ? cFrom.perms : [] };
        const r = await submitInline(cBtn, cErr, () => api('POST', '/api/v1/roles', body), t('Роль создана'), t('Создание…'));
        if (r !== undefined) reload();
      },
    }, h('h2', {}, t('Новая роль')),
    h('p', { class: 'hint' }, t('Права новой роли отмечаются флажками в матрице выше. Встроенные роли не меняются — клонируйте их, чтобы взять за основу.')),
    h('div', { class: 'form-grid' },
      h('div', {}, h('label', { for: cIds.scope }, t('Тип')), cScope),
      h('div', {}, h('label', { for: cIds.title }, t('Название')), cTitle),
      h('div', {}, h('label', { for: cIds.name }, t('Идентификатор')), cName, h('p', { class: 'hint', id: cIds.name + '-h' }, t('Латиница, цифры, «-» и «_»; роль получит ID custom:<идентификатор>.'))),
      h('div', {}, h('label', { for: cIds.descr }, t('Описание')), cDescr)),
    cFromNote, cErr, h('div', { class: 'form-actions' }, cBtn));
    function openCreate(scope, from) {
      cScope.value = scope;
      cFrom = { id: from.id, perms: (scope === 'system' ? (from.id === 'admin' ? capList(defs) : from.capabilities) : from.actions || []).slice() };
      cFromNote.textContent = t('Права скопируются из роли «{role}».', { role: scope === 'system' ? systemRoleTitle(from.id) : projectRoleTitle(from.id) });
      cTitle.value = t('{role} (копия)', { role: scope === 'system' ? systemRoleTitle(from.id) : projectRoleTitle(from.id) });
      nameTouched = false;
      cName.value = roleSlug(from.id.replace(/^custom:/, '') + '-copy');
      createPanel.scrollIntoView({ block: 'start' });
      cTitle.focus();
    }

    // default role of new users
    const dId = uid('rl');
    const dSel = h('select', { id: dId }, systemRoleOptions(defs, defs.default_user_role || 'no_role'));
    const dBtn = h('button', { type: 'button', class: 'primary' }, t('Сохранить'));
    dBtn.addEventListener('click', async () => {
      if (await attempt(() => api('PUT', '/api/v1/roles/default', { role: dSel.value }), t('Роль по умолчанию: {role}', { role: systemRoleTitle(dSel.value) })) !== undefined) reload();
    });

    // users and their own system role
    const userRows = users.map((u) => {
      const sel = h('select', { 'aria-label': t('Системная роль {user}', { user: u.username }) }, systemRoleOptions(defs, u.system_role));
      let current = u.system_role;
      sel.addEventListener('change', async () => {
        const next = sel.value;
        sel.disabled = true;
        const r = await attempt(() => api('PUT', '/api/v1/users/' + u.id, { system_role: next }), t('Роль {user}: {role}', { user: u.username, role: systemRoleTitle(next) }));
        sel.disabled = false;
        if (r === undefined) sel.value = current; else current = next;
      });
      const endSessions = h('button', {
        type: 'button', class: 'sm',
        onclick: async () => {
          if (!await confirmDialog(t('Завершить все сессии {user}?', { user: u.username }), t('Пользователь будет выведен из веб-интерфейса на всех устройствах. CLI-секрет и пароль не меняются.'), t('Завершить'), true)) return;
          await attempt(() => api('DELETE', '/api/v1/users/' + u.id + '/sessions'), t('Сессии {user} завершены', { user: u.username }));
        },
      }, t('Завершить все сессии'));
      const revokeCli = u.cli_secret_set ? h('button', {
        type: 'button', class: 'sm danger',
        onclick: async () => {
          if (!await confirmDialog(t('Отозвать CLI-секрет {user}?', { user: u.username }), t('docker / pip / composer / go с этим секретом перестанут работать; пользователь сможет выпустить новый.'), t('Отозвать'), true)) return;
          if (await attempt(() => api('DELETE', '/api/v1/users/' + u.id + '/cli-secret'), t('CLI-секрет {user} отозван', { user: u.username })) !== undefined) revokeCli.remove();
        },
      }, t('Отозвать CLI-секрет')) : null;
      return h('tr', {},
        h('td', {}, h('a', { href: '#/admin/users/' + u.id }, u.username), u.display_name ? h('div', { class: 'small muted' }, u.display_name) : null),
        h('td', {}, u.source && u.source !== 'local' ? badge(u.source === 'ldap' ? 'LDAP' : 'SSO', 'kind') : badge(t('локальный'))),
        h('td', {}, sel),
        h('td', { class: 'meta' }, u.last_login_at ? fmtDate(u.last_login_at) : '—'),
        h('td', { class: 'actions' }, endSessions, revokeCli));
    });
    const descr = h('dl', { class: 'kv role-descr' }, (defs.roles || []).concat(defs.project_roles || []).map((r) => {
      const scope = (defs.roles || []).includes(r) ? 'system' : 'project';
      return [h('dt', {}, scope === 'system' ? systemRoleTitle(r.id) : projectRoleTitle(r.id), ' ', badge(scope === 'system' ? t('системная') : t('в проекте'))), h('dd', {}, roleDescr(r, scope) || '—')];
    }));
    ctx.render(pageHead({ title: t('Роли'), crumbs, sub: t('Права пользователя = своя системная роль ∪ системные роли его групп; в проекте к ним добавляются роли в проекте (свои и групп).') }),
      h('div', { class: 'panel' },
        h('h2', {}, t('Роль новых пользователей по умолчанию')),
        h('p', { class: 'hint' }, t('Её получают пользователи, созданные без явной роли, и пользователи SSO / LDAP, если у провайдера выбрано «Как для новых пользователей». Существующие пользователи не меняются. Рекомендуется «Без системной роли»: права выдаются явно — ролями в проектах и группами.')),
        h('div', { class: 'row' }, h('label', { for: dId, class: 'sr-only' }, t('Роль новых пользователей по умолчанию')), dSel, dBtn)),
      h('div', { class: 'panel' },
        h('h2', {}, t('Системные роли')),
        h('p', { class: 'hint' }, t('Действуют во всех проектах. Встроенные роли — готовые наборы, их нельзя изменить; собственные роли редактируются флажками.')),
        matrix('system'),
        h('p', { class: 'hint' }, t('Потолок Viewer: если ни одна роль пользователя не даёт «Права по роли в проекте», роли в проектах дают ему только чтение и pull.'))),
      h('div', { class: 'panel' },
        h('h2', {}, t('Роли в проектах')),
        h('p', { class: 'hint' }, t('Выдаются в проекте (вкладка «Участники») пользователю или группе пользователей. «Полное управление» включает участников, роботов, настройки и политику.')),
        matrix('project')),
      holders,
      createPanel,
      h('div', { class: 'panel' }, h('h2', {}, t('Описание ролей')), descr),
      h('div', { class: 'panel' },
        h('h2', {}, t('Пользователи')),
        h('p', { class: 'hint' }, t('Для пользователей SSO и LDAP роль пересчитывается при каждом входе, если у их провайдера есть сопоставления групп с системными ролями (раздел «Аутентификация»).')),
        h('div', { class: 'table-wrap' }, h('table', {},
          h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, t('Логин')), h('th', { scope: 'col' }, t('Источник')), h('th', { scope: 'col' }, t('Системная роль')), h('th', { scope: 'col' }, t('Последний вход')), h('th', { scope: 'col' }, h('span', { class: 'sr-only' }, t('Действия'))))),
          h('tbody', {}, userRows)))));
  }

  // ---------- page: user groups ----------

  async function viewUserGroups(ctx) {
    const crumbs = [[t('Администрирование')], [t('Группы пользователей')]];
    ctx.render(pageHead({ title: t('Группы пользователей'), crumbs }), loading());
    const [groups, defs] = await Promise.all([api('GET', '/api/v1/user-groups'), roleDefs(true)]);
    if (!ctx.alive()) return;
    const ids = { name: uid('ug'), descr: uid('ug'), role: uid('ug') };
    const name = h('input', { id: ids.name, type: 'text', required: true, maxlength: 64, placeholder: t('Например: backend') });
    const descr = h('input', { id: ids.descr, type: 'text', maxlength: 1024, placeholder: t('Необязательно') });
    const role = h('select', { id: ids.role }, h('option', { value: '' }, t('— без системной роли —')), systemRoleOptions(defs, ''));
    role.value = '';
    const err = formErrorBox();
    const btn = h('button', { type: 'submit', class: 'primary' }, t('Создать группу'));
    const rows = groups.map((g) => h('tr', {},
      h('td', {}, h('a', { href: '#/admin/user-groups/' + g.id }, g.name)),
      h('td', { class: 'small' }, g.description || h('span', { class: 'muted' }, '—')),
      h('td', {}, g.system_role ? badge(systemRoleTitle(g.system_role)) : h('span', { class: 'muted' }, '—')),
      h('td', {}, String(g.member_count ?? 0)),
      h('td', { class: 'meta' }, fmtDate(g.created_at))));
    ctx.render(pageHead({ title: t('Группы пользователей'), crumbs, sub: t('Участники группы получают её системную роль и роли в проектах, куда добавлена группа. Права складываются с собственными.') }),
      groups.length ? h('div', { class: 'table-wrap' }, h('table', {},
        h('thead', {}, h('tr', {}, h('th', {}, t('Название')), h('th', {}, t('Описание')), h('th', {}, t('Системная роль')), h('th', {}, t('Участников')), h('th', {}, t('Создана')))),
        h('tbody', {}, rows)))
        : stateBox({ icon: '👥', title: t('Групп пользователей пока нет'), text: t('Создайте группу, назначьте ей системную роль или добавьте её в проекты — участники получат эти права.') }),
      h('form', {
        class: 'panel', style: 'margin-top:16px',
        onsubmit: async (ev) => {
          ev.preventDefault();
          const r = await submitInline(btn, err, () => api('POST', '/api/v1/user-groups', { name: name.value.trim(), description: descr.value.trim(), system_role: role.value }), t('Группа создана'), t('Создание…'));
          if (r !== undefined) location.hash = '#/admin/user-groups/' + r.id;
        },
      }, h('h3', {}, t('Новая группа')),
      h('div', { class: 'form-grid' },
        h('div', {}, h('label', { for: ids.name }, t('Название')), name),
        h('div', {}, h('label', { for: ids.descr }, t('Описание')), descr),
        h('div', {}, h('label', { for: ids.role }, t('Системная роль')), role)),
      err, h('div', { class: 'form-actions' }, btn)));
  }

  async function viewUserGroup(ctx, id) {
    const crumbs = [[t('Администрирование')], [t('Группы пользователей'), '#/admin/user-groups']];
    ctx.render(pageHead({ title: t('Группа'), crumbs }), loading());
    const [x, defs, users] = await Promise.all([api('GET', '/api/v1/user-groups/' + id), roleDefs(true), api('GET', '/api/v1/users').catch(() => [])]);
    if (!ctx.alive()) return;
    const g = x.group;
    const reload = () => route();
    const rid = uid('ug');
    const role = h('select', { id: rid }, h('option', { value: '' }, t('— без системной роли —')), systemRoleOptions(defs, g.system_role));
    role.value = g.system_role || '';
    role.addEventListener('change', async () => {
      const next = role.value;
      if (await attempt(() => api('PUT', '/api/v1/user-groups/' + g.id, { system_role: next }), t('Системная роль группы: {role}', { role: next ? systemRoleTitle(next) : t('нет') })) === undefined) role.value = g.system_role || '';
      else g.system_role = next;
    });
    const memberRows = x.members.map((m) => h('tr', {},
      h('td', {}, h('a', { href: '#/admin/users/' + m.user_id }, m.username), m.source === 'idp' ? [' ', badge('SSO', 'kind')] : null),
      h('td', { class: 'actions' }, h('button', {
        type: 'button', class: 'sm danger',
        onclick: async () => {
          if (!await confirmDialog(t('Убрать {user} из группы?', { user: m.username }), t('Пользователь потеряет права, которые даёт группа «{group}».', { group: g.name }), t('Убрать'), true)) return;
          if (await attempt(() => api('DELETE', '/api/v1/user-groups/' + g.id + '/members/' + m.user_id), t('Участник убран')) !== undefined) reload();
        },
      }, t('Убрать')))));
    const listId = uid('ug');
    const addId = uid('ug');
    const add = h('input', { id: addId, type: 'text', required: true, autocomplete: 'off', list: listId, placeholder: t('имя пользователя') });
    const known = h('datalist', { id: listId }, users.filter((u) => !x.members.some((m) => m.user_id === u.id)).map((u) => h('option', { value: u.username })));
    const addErr = formErrorBox();
    const addBtn = h('button', { type: 'submit', class: 'primary' }, t('Добавить'));
    const projRows = x.projects.map((p) => h('tr', {},
      h('td', {}, h('a', { href: '#/projects/' + encodeURIComponent(p.project) + '/members' }, p.project)),
      h('td', {}, projectRoleTitle(p.role))));
    const edit = h('button', {
      type: 'button',
      onclick: async () => {
        const r = await openDialog({
          title: t('Изменить группу'), okLabel: t('Сохранить'),
          fields: [
            { key: 'name', label: t('Название'), required: true, value: g.name, maxlength: 64 },
            { key: 'description', label: t('Описание'), type: 'textarea', value: g.description || '', maxlength: 1024 },
          ],
          onSubmit: (v) => api('PUT', '/api/v1/user-groups/' + g.id, { name: v.name.trim(), description: v.description.trim() }),
        });
        if (r) { toast(t('Группа сохранена')); reload(); }
      },
    }, t('Изменить'));
    const del = h('button', {
      type: 'button', class: 'danger',
      onclick: async () => {
        if (!await confirmDialog(t('Удалить группу «{name}»?', { name: g.name }), t('Участники потеряют права группы, группа исчезнет из проектов и сопоставлений SSO. Пользователи не удаляются.'), t('Удалить группу'), true)) return;
        if (await attempt(() => api('DELETE', '/api/v1/user-groups/' + g.id), t('Группа удалена')) !== undefined) location.hash = '#/admin/user-groups';
      },
    }, t('Удалить'));
    ctx.render(pageHead({ title: g.name, crumbs: crumbs.concat([[g.name]]), sub: g.description || null, actions: [edit, del] }),
      h('div', { class: 'panel' }, h('h2', {}, t('Системная роль группы')),
        h('p', { class: 'hint' }, t('Добавляется к собственной роли каждого участника (права складываются).')),
        h('div', { class: 'row' }, h('label', { for: rid, class: 'sr-only' }, t('Системная роль')), role)),
      h('div', { class: 'panel' }, h('h2', {}, t('Участники'), ' ', h('span', { class: 'muted small' }, String(x.members.length))),
        x.members.length ? h('div', { class: 'table-wrap' }, h('table', {},
          h('thead', {}, h('tr', {}, h('th', {}, t('Пользователь')), h('th', {}, h('span', { class: 'sr-only' }, t('Действия'))))),
          h('tbody', {}, memberRows))) : h('p', { class: 'muted small' }, t('В группе пока никого нет.')),
        h('form', {
          onsubmit: async (ev) => {
            ev.preventDefault();
            const name = add.value.trim();
            const r = await submitInline(addBtn, addErr, () => api('POST', '/api/v1/user-groups/' + g.id + '/members', { username: name }), t('{user} добавлен в группу', { user: name }), t('Добавление…'));
            if (r !== undefined) reload();
          },
        }, h('label', { for: addId, class: 'sr-only' }, t('Имя пользователя')), known, h('div', { class: 'row' }, add, addBtn), addErr)),
      h('div', { class: 'panel' }, h('h2', {}, t('Проекты группы')),
        h('p', { class: 'hint' }, t('Группу добавляют в проект на его вкладке «Участники».')),
        x.projects.length ? h('div', { class: 'table-wrap' }, h('table', {},
          h('thead', {}, h('tr', {}, h('th', {}, t('Проект')), h('th', {}, t('Роль')))),
          h('tbody', {}, projRows))) : h('p', { class: 'muted small' }, t('Группа не участвует ни в одном проекте.'))));
  }

  // ---------- page: a user and the effective permissions ----------

  async function viewUser(ctx, id) {
    const crumbs = [[t('Администрирование')], [t('Пользователи'), '#/admin/users']];
    ctx.render(pageHead({ title: t('Пользователь'), crumbs }), loading());
    const [acc, defs, groups] = await Promise.all([api('GET', '/api/v1/users/' + id + '/access'), roleDefs(true), api('GET', '/api/v1/user-groups').catch(() => [])]);
    if (!ctx.alive()) return;
    const u = acc.user;
    const reload = () => route();
    const rid = uid('us');
    const role = h('select', { id: rid }, systemRoleOptions(defs, u.system_role));
    role.addEventListener('change', async () => {
      const next = role.value;
      if (await attempt(() => api('PUT', '/api/v1/users/' + u.id, { system_role: next }), t('Роль {user}: {role}', { user: u.username, role: systemRoleTitle(next) })) === undefined) role.value = u.system_role;
      else reload();
    });
    const mine = new Set(acc.groups.map((g) => g.id));
    const groupRows = acc.groups.map((g) => h('tr', {},
      h('td', {}, h('a', { href: '#/admin/user-groups/' + g.id }, g.name)),
      h('td', {}, g.system_role ? systemRoleTitle(g.system_role) : h('span', { class: 'muted' }, '—')),
      h('td', { class: 'actions' }, h('button', {
        type: 'button', class: 'sm danger',
        onclick: async () => {
          if (await attempt(() => api('DELETE', '/api/v1/user-groups/' + g.id + '/members/' + u.id), t('{user} убран из группы «{group}»', { user: u.username, group: g.name })) !== undefined) reload();
        },
      }, t('Убрать')))));
    const gid = uid('us');
    const gsel = h('select', { id: gid }, groups.filter((g) => !mine.has(g.id)).map((g) => h('option', { value: String(g.id) }, g.name)));
    const gBtn = h('button', { type: 'button', class: 'primary', disabled: !gsel.options.length }, t('Добавить в группу'));
    gBtn.addEventListener('click', async () => {
      if (await attempt(() => api('POST', '/api/v1/user-groups/' + gsel.value + '/members', { user_id: u.id }), t('Пользователь добавлен в группу')) !== undefined) reload();
    });
    const capInfo = new Map((defs.capabilities || []).map((c) => [c.id, c]));
    const capRows = acc.capabilities.map((c) => h('tr', {},
      permHead('cap', c.id, capInfo.get(c.id)),
      h('td', {}, h('ul', { class: 'plain' }, c.sources.map((s) => h('li', {}, sourceText(s)))))));
    const actTitle = (a) => permText('act', a)[0];
    const projRows = acc.projects.map((p) => h('tr', {},
      h('td', {}, h('a', { href: '#/projects/' + encodeURIComponent(p.project) + '/members' }, p.project)),
      h('td', {}, h('ul', { class: 'plain' }, p.grants.map((g) => h('li', {}, grantText(g))))),
      h('td', { class: 'small' }, p.actions.length ? p.actions.map(actTitle).join(', ') : '—')));
    const ga = acc.global_actions || [];
    ctx.render(pageHead({
      title: u.username, crumbs: crumbs.concat([[u.username]]),
      badges: [acc.is_admin ? badge(t('администратор'), 'ok') : null, u.source && u.source !== 'local' ? badge(u.source === 'ldap' ? 'LDAP' : 'SSO', 'kind') : badge(t('локальный'))],
      sub: u.display_name || u.email || null,
    }),
    h('div', { class: 'panel' }, h('h2', {}, t('Собственная системная роль')),
      u.source && u.source !== 'local' ? h('p', { class: 'hint' }, t('Если у провайдера входа есть сопоставления групп с системными ролями, роль пересчитается при следующем входе.')) : null,
      h('div', { class: 'row' }, h('label', { for: rid, class: 'sr-only' }, t('Системная роль')), role)),
    h('div', { class: 'panel' }, h('h2', {}, t('Группы пользователей')),
      acc.groups.length ? h('div', { class: 'table-wrap' }, h('table', {},
        h('thead', {}, h('tr', {}, h('th', {}, t('Группа')), h('th', {}, t('Системная роль группы')), h('th', {}, h('span', { class: 'sr-only' }, t('Действия'))))),
        h('tbody', {}, groupRows))) : h('p', { class: 'muted small' }, t('Не состоит в группах.')),
      gsel.options.length ? h('div', { class: 'row' }, h('label', { for: gid, class: 'sr-only' }, t('Группа')), gsel, gBtn) : null),
    h('div', { class: 'panel' }, h('h2', {}, t('Итоговые права')),
      h('p', {}, t('Системные роли: '), acc.system_roles.map((s, i) => [i ? ', ' : '', h('b', {}, s.title || s.role), ' ', h('span', { class: 'muted small' }, s.source === 'group' ? t('(группа «{group}»)', { group: s.group }) : t('(своя)'))])),
      acc.action_ceiling ? h('p', { class: 'hint warn-note' }, t('Потолок Viewer: роли в проектах дают этому пользователю только чтение и pull.')) : null,
      h('p', {}, t('Во всех проектах: '), ga.length ? ga.map(actTitle).join(', ') : t('ничего сверх публичных и внутренних проектов (чтение и pull)')),
      acc.capabilities.length ? h('div', { class: 'table-wrap' }, h('table', {},
        h('thead', {}, h('tr', {}, h('th', {}, t('Возможность')), h('th', {}, t('Откуда')))),
        h('tbody', {}, capRows))) : h('p', { class: 'muted small' }, t('Системных возможностей нет.'))),
    h('div', { class: 'panel' }, h('h2', {}, t('Проекты')),
      acc.projects.length ? h('div', { class: 'table-wrap' }, h('table', {},
        h('thead', {}, h('tr', {}, h('th', {}, t('Проект')), h('th', {}, t('Роли и откуда')), h('th', {}, t('Итоговые действия')))),
        h('tbody', {}, projRows))) : h('p', { class: 'muted small' }, t('Не участвует в проектах (ни сам, ни через группы).'))));
  }

  registerAdminPage({ key: 'roles', title: N_('Роли'), cap: 'users', fn: viewRoles });
  registerAdminPage({ key: 'user-groups', title: N_('Группы пользователей'), cap: 'users', fn: viewUserGroups });
  // Detail pages (numeric IDs) are routes of their own.
  routes.push({ re: /^\/admin\/user-groups\/(\d+)$/, fn: viewUserGroup, admin: true, cap: 'users' });
  routes.push({ re: /^\/admin\/users\/(\d+)$/, fn: viewUser, admin: true, cap: 'users' });
})();
