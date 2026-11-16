'use strict';
// Admin pages: roles and authentication providers (Keycloak, GitLab, LDAP).
// Uses the globals of app.js (h, api, registerAdminPage, ...). Same rule as
// app.js: data goes into the DOM through textContent / createElement /
// setAttribute only, never parsed as HTML; every shell command is built with
// shq. Helpers live inside an IIFE; the functions app.js calls
// (renderSsoButtons, openCliSecret, policySettings) are put on window.
(function () {
  // ---------- pure helpers (node-tested, see auth_ui_test.go) ----------

  const SYSTEM_ROLES = ['admin', 'devsecops', 'devops', 'infosec', 'developer', 'viewer', 'no_role'];
  const PROJECT_ROLES = ['project_admin', 'maintainer', 'developer', 'guest', 'limited_guest'];

  // Presets: type, badge and default configuration of a new provider.
  const PRESETS = {
    keycloak: {
      type: 'oidc', title: 'Keycloak', badge: 'OIDC · Keycloak',
      config: { issuer_url: '', client_id: 'anchorage', scopes: 'openid profile email', username_claim: 'preferred_username', email_claim: 'email', name_claim: 'name', groups_claim: 'groups', default_role: 'default', required_groups: [], allow_insecure: false },
    },
    gitlab: {
      type: 'oidc', title: 'GitLab', badge: 'OIDC · GitLab',
      config: { issuer_url: '', client_id: '', scopes: 'openid profile email', username_claim: 'nickname', email_claim: 'email', name_claim: 'name', groups_claim: 'groups', default_role: 'default', required_groups: [], allow_insecure: false },
    },
    generic: {
      type: 'oidc', title: N_('Другой OIDC'), badge: 'OIDC',
      config: { issuer_url: '', client_id: '', scopes: 'openid profile email', username_claim: 'preferred_username', email_claim: 'email', name_claim: 'name', groups_claim: 'groups', default_role: 'default', required_groups: [], allow_insecure: false },
    },
    ldap: {
      type: 'ldap', title: 'LDAP / Active Directory', badge: 'LDAP',
      config: {
        url: 'ldaps://ldap.example.com:636', start_tls: false, insecure_skip_verify: false, bind_dn: '', user_base_dn: '',
        user_filter: '(&(objectClass=person)(uid={username}))', username_attr: 'uid', email_attr: 'mail', display_name_attr: 'cn',
        group_source: 'memberof', member_of_attr: 'memberOf', group_base_dn: '', group_filter: '(member={dn})', group_name_attr: 'cn', default_role: 'default',
        required_groups: [], allow_insecure: false,
      },
    },
  };

  // presetConfig returns a fresh default configuration of a preset.
  function presetConfig(preset) {
    const p = PRESETS[Object.prototype.hasOwnProperty.call(PRESETS, preset) ? preset : 'generic'];
    const c = Object.assign({}, p.config);
    c.required_groups = [];
    return c;
  }

  // parseGroupList: one group per line (DNs contain commas), trimmed,
  // without empty lines and duplicates.
  function parseGroupList(text) {
    const out = [];
    for (const line of String(text || '').split(/\r?\n/)) {
      const g = line.trim();
      if (g && !out.includes(g)) out.push(g);
    }
    return out;
  }

  // Identity providers where anyone can create an account.
  const PUBLIC_IDP_HOSTS = ['gitlab.com', 'github.com', 'accounts.google.com', 'login.microsoftonline.com', 'login.live.com',
    'appleid.apple.com', 'bitbucket.org', 'facebook.com', 'www.facebook.com', 'auth0.com', 'okta.com'];

  function hostOf(u) {
    const m = /^[a-z][a-z0-9+.-]*:\/\/([^/?#:@]+)/i.exec(String(u || '').trim());
    return m ? m[1].toLowerCase() : '';
  }

  // openRegistrationWarning: text of the warning shown when anyone who can
  // register at the IdP would get into Anchorage (no required groups and a
  // default role), '' otherwise.
  function openRegistrationWarning(preset, cfg) {
    cfg = cfg || {};
    const restricted = (Array.isArray(cfg.required_groups) && cfg.required_groups.length > 0) || cfg.default_role === 'none';
    if (restricted) return '';
    const host = hostOf(cfg.issuer_url);
    const pub = host && PUBLIC_IDP_HOSTS.some((h) => host === h || host.endsWith('.' + h));
    if (pub) {
      return t('Публичный провайдер ({host}): войти сможет любой его пользователь и получит роль по умолчанию — в том числе доступ к внутренним проектам. Укажите обязательные группы или роль по умолчанию «не пускать».', { host });
    }
    if (preset === 'keycloak') {
      return t('Если в realm Keycloak включена самостоятельная регистрация (Realm settings → Login → User registration), любой зарегистрировавшийся получит роль по умолчанию. Укажите обязательные группы или роль по умолчанию «не пускать».');
    }
    return '';
  }

  // mappingWarnings: warnings for mappings that grant a system role by a
  // bare group name (rows {group, role}); pv: the provider view.
  function mappingWarnings(pv, rows) {
    const out = [];
    const cfg = (pv && pv.config) || {};
    (rows || []).forEach((r, i) => {
      const g = String(r.group || '').trim();
      if (!g || !r.role) return;
      if (pv && pv.type === 'ldap') {
        if (!g.includes('=') && !cfg.group_base_dn) {
          out.push(t('Строка {n}: короткое имя «{group}» не сработает без «Базы поиска групп» — укажите полный DN группы (cn=…,ou=…,dc=…) или базу групп.', { n: i + 1, group: g }));
        }
      } else if (pv && pv.preset === 'gitlab' && !g.includes('/')) {
        out.push(t('Строка {n}: «{group}» — группа верхнего уровня без пути. На публичном GitLab её может создать кто угодно; надёжнее подгруппа вашей организации (org/{group}).', { n: i + 1, group: g }));
      }
    });
    return out;
  }

  // providerBadge: "OIDC · Keycloak" / "LDAP" for a provider {type, preset}.
  function providerBadge(p) {
    if (p && p.type === 'ldap') return 'LDAP';
    const pr = PRESETS[p && p.preset];
    return pr && pr.type === 'oidc' ? pr.badge : 'OIDC';
  }

  // mappingPayload validates editor rows [{group, role, project, projectRole,
  // userGroup}] (roles built-in or custom:<name>; userGroup: a local user
  // group name) and returns {mappings} for PUT …/mappings, or {error, row}.
  function mappingPayload(rows) {
    const out = [];
    for (let i = 0; i < rows.length; i++) {
      const r = rows[i];
      const group = String(r.group || '').trim();
      const role = String(r.role || '');
      const project = String(r.project || '');
      const projectRole = String(r.projectRole || '');
      const userGroup = String(r.userGroup || '').trim();
      if (!group && !role && !project && !userGroup) continue; // empty row
      if (!group) return { error: t('Строка {n}: укажите группу', { n: i + 1 }), row: i };
      const custom = (x) => /^custom:[a-z0-9][a-z0-9_-]{0,47}$/.test(x);
      if (role && !SYSTEM_ROLES.includes(role) && !custom(role)) return { error: t('Строка {n}: неизвестная роль', { n: i + 1 }), row: i };
      if (project && !PROJECT_ROLES.includes(projectRole) && !custom(projectRole)) return { error: t('Строка {n}: выберите роль в проекте', { n: i + 1 }), row: i };
      if (!role && !project && !userGroup) return { error: t('Строка {n}: выберите системную роль, проект и/или группу пользователей', { n: i + 1 }), row: i };
      const m = { external_group: group };
      if (role) m.system_role = role;
      if (project) { m.project = project; m.project_role = projectRole; }
      if (userGroup) m.user_group = userGroup;
      out.push(m);
    }
    return { mappings: out };
  }

  // ssoErrorText maps the fixed sso_error codes of the OIDC callback.
  function ssoErrorText(code) {
    return {
      state: t('Вход не завершён: истёк срок ожидания или вход начат в другом браузере. Попробуйте ещё раз.'),
      denied: t('Провайдер отклонил вход.'),
      token: t('Не удалось проверить ответ провайдера (токен). Обратитесь к администратору.'),
      provider: t('Провайдер входа недоступен или выключен.'),
      unavailable: t('Провайдер входа не отвечает. Попробуйте позже.'),
      conflict: t('Имя пользователя из провайдера уже занято другой учётной записью. Обратитесь к администратору.'),
      username: t('Провайдер передал недопустимое имя пользователя.'),
      internal: t('Внутренняя ошибка при входе.'),
      forbidden: t('Вход через этого провайдера вам не разрешён: нет нужной группы. Обратитесь к администратору.'),
      config: t('Вход через провайдера не настроен: администратору нужно задать external_url сервера.'),
    }[code] || (code ? t('Не удалось войти через провайдера.') : '');
  }

  // cliLoginCommands: copyable commands for a CLI secret (shell-quoted).
  function cliLoginCommands(host, user) {
    return 'echo "$ANCHORAGE_CLI_SECRET" | docker login ' + shq(host) + ' -u ' + shq(user) + ' --password-stdin';
  }

  // cliReauthText maps the 403 codes of POST /api/v1/me/cli-secret.
  function cliReauthText(code) {
    return {
      password_required: t('Введите текущий пароль.'),
      password_incorrect: t('Текущий пароль неверен.'),
      reauth_required: t('Из соображений безопасности войдите заново через провайдера (выйдите и войдите) и выпустите секрет в течение 10 минут.'),
    }[code] || '';
  }

  // cliReauthCode recognizes the 403 answer (by its message) of
  // POST /api/v1/me/cli-secret; src is the user's source.
  function cliReauthCode(detail, src) {
    const d = String(detail || '');
    if (/sign in again/.test(d)) return 'reauth_required';
    if (/enter your current password/.test(d)) return 'password_required';
    if (/incorrect/.test(d)) return 'password_incorrect';
    return src === 'oidc' ? 'reauth_required' : 'password_incorrect';
  }

  // ---------- shared bits ----------

  const roleTitle = (r) => (r ? systemRoleTitle(r) : '—');
  // roleSelect: built-in and custom system roles (custom ones when the
  // definitions are loaded, see roleDefs in app.js).
  function roleSelect(value, opts) {
    opts = opts || {};
    const ids = SYSTEM_ROLES.slice();
    for (const r of (state.roleDefs && state.roleDefs.roles) || []) if (!ids.includes(r.id)) ids.push(r.id);
    if (value && !ids.includes(value) && !(opts.extra || []).some((x) => x.value === value)) ids.push(value);
    const sel = h('select', { 'aria-label': opts.label || t('Системная роль'), id: opts.id || null },
      opts.empty ? h('option', { value: '' }, opts.empty) : null,
      ids.map((r) => h('option', { value: r, selected: r === value }, roleTitle(r))),
      (opts.extra || []).map((x) => h('option', { value: x.value, selected: x.value === value }, x.label)));
    if (!opts.empty) sel.value = value || 'no_role';
    return sel;
  }

  // ---------- page: authentication providers ----------

  // Field definitions: key, label, kind (text|password|check|select), help
  // per preset (or common), placeholder.
  const OIDC_FIELDS = [
    { key: 'issuer_url', label: 'Issuer URL', required: true, placeholder: 'https://idp.example.com',
      placeholders: { keycloak: 'https://keycloak.example.com/realms/main', gitlab: 'https://gitlab.example.com', generic: 'https://idp.example.com' }, help: {
      keycloak: N_('Адрес realm: https://<keycloak>/realms/<realm>. Его видно в Realm settings → General → Endpoints → OpenID Endpoint Configuration (без /.well-known/…).'),
      gitlab: N_('Адрес вашего GitLab, например https://gitlab.example.com (без пути).'),
      generic: N_('Issuer провайдера: адрес, по которому доступен /.well-known/openid-configuration.'),
    } },
    { key: 'client_id', label: 'Client ID', required: true, help: {
      keycloak: N_('Clients → Create client: тип OpenID Connect, Client ID (например anchorage), Client authentication — On, Standard flow — On.'),
      gitlab: N_('Admin Area → Applications (или Group/User settings → Applications) → New application. Это поле Application ID.'),
      generic: N_('Идентификатор клиента, зарегистрированного у провайдера.'),
    } },
    { key: 'client_secret', label: 'Client secret', kind: 'password', help: {
      keycloak: N_('Clients → <клиент> → Credentials → Client secret.'),
      gitlab: N_('Secret приложения GitLab (показывается при создании, можно перевыпустить).'),
      generic: N_('Секрет клиента. Хранится в базе зашифрованным и не возвращается через API.'),
    } },
    { key: 'scopes', label: 'Scopes', help: {
      keycloak: N_('Обычно openid profile email. Группы добавляет маппер (см. «Claim с группами»).'),
      gitlab: N_('openid profile email. В приложении GitLab отметьте scopes openid, profile, email.'),
      generic: N_('Через пробел; openid обязателен.'),
    } },
    { key: 'username_claim', label: N_('Claim с логином'), help: { keycloak: 'preferred_username', gitlab: N_('nickname — логин GitLab'), generic: N_('Обычно preferred_username.') } },
    { key: 'email_claim', label: N_('Claim с e-mail'), help: { common: N_('Обычно email.') } },
    { key: 'name_claim', label: N_('Claim с именем'), help: { common: N_('Обычно name.') } },
    { key: 'groups_claim', label: N_('Claim с группами'), help: {
      keycloak: N_('Добавьте маппер: Clients → <клиент> → Client scopes → <клиент>-dedicated → Configure a new mapper → Group Membership; Token Claim Name = groups, Add to ID token — On. С «Full group path» группы приходят как /devops — ведущий «/» при сравнении отбрасывается.'),
      gitlab: N_('groups: GitLab отдаёт полные пути групп (group/subgroup) в UserInfo; Anchorage запрашивает UserInfo сам, если в ID-токене групп нет. Только прямые группы — groups_direct.'),
      generic: N_('Список строк или строка. Можно указать вложенный claim через точку: realm_access.roles.'),
    } },
    { key: 'allow_insecure', label: N_('Разрешить http:// (без TLS)'), kind: 'check', warn: N_('Небезопасно: коды авторизации и токены передаются открытым текстом и могут быть перехвачены. Только для стендов.') },
  ];
  const LDAP_FIELDS = [
    { key: 'url', label: N_('Адрес сервера'), required: true, placeholder: 'ldaps://ldap.example.com:636', help: { common: N_('ldaps://host:636 (TLS) или ldap://host:389 (лучше со StartTLS).') } },
    { key: 'start_tls', label: N_('StartTLS (для ldap://)'), kind: 'check' },
    { key: 'insecure_skip_verify', label: N_('Не проверять сертификат сервера'), kind: 'check', warn: N_('Небезопасно: пароль пользователей можно перехватить подменой сервера. Только для проверки стенда.') },
    { key: 'allow_insecure', label: N_('Разрешить ldap:// без StartTLS'), kind: 'check', warn: N_('Небезопасно: пароли пользователей и сервисной учётной записи передаются открытым текстом. Только для стендов.') },
    { key: 'bind_dn', label: N_('Bind DN сервисной учётной записи'), placeholder: 'cn=anchorage,ou=services,dc=example,dc=com', help: { common: N_('Учётная запись только для чтения, под которой ищутся пользователи и группы. Пусто — анонимный поиск.') } },
    { key: 'bind_password', label: N_('Пароль сервисной учётной записи'), kind: 'password' },
    { key: 'user_base_dn', label: N_('База поиска пользователей'), required: true, placeholder: 'ou=people,dc=example,dc=com' },
    { key: 'user_filter', label: N_('Фильтр пользователя'), help: { common: N_('Подстановка {username} экранируется. Active Directory: (&(objectClass=user)(sAMAccountName={username})).') } },
    { key: 'username_attr', label: N_('Атрибут логина'), help: { common: N_('uid (OpenLDAP) или sAMAccountName (AD).') } },
    { key: 'email_attr', label: N_('Атрибут e-mail') },
    { key: 'display_name_attr', label: N_('Атрибут имени') },
    { key: 'group_source', label: N_('Откуда брать группы'), kind: 'select', options: [['memberof', N_('Атрибут memberOf у пользователя')], ['search', N_('Поиск групп')], ['none', N_('Не использовать группы')]] },
    { key: 'member_of_attr', label: N_('Атрибут memberOf'), show: (c) => c.group_source === 'memberof', help: { common: N_('Сопоставлять можно по полному DN группы; по короткому имени (CN) — только для групп под «Базой поиска групп».') } },
    { key: 'group_base_dn', label: N_('База поиска групп'), show: (c) => c.group_source === 'search' || c.group_source === 'memberof', placeholder: 'ou=groups,dc=example,dc=com',
      help: { common: N_('Для memberOf: короткие имена групп (devops) сопоставляются только для групп под этой базой — одноимённая группа из другого OU не подойдёт. Пусто — сопоставление только по полному DN.') } },
    { key: 'group_filter', label: N_('Фильтр групп'), show: (c) => c.group_source === 'search', help: { common: N_('{dn} — DN пользователя, {username} — логин. Пример: (member={dn}) или (memberUid={username}).') } },
    { key: 'group_name_attr', label: N_('Атрибут имени группы'), show: (c) => c.group_source === 'search' },
  ];

  function fieldHelp(f, preset) {
    if (!f.help) return '';
    return t(f.help[preset] || f.help.common || f.help.generic || '');
  }

  // providerForm renders the create / edit form. pv: provider view or null.
  function providerForm(preset, pv, onDone) {
    const type = pv ? pv.type : PRESETS[preset].type;
    preset = pv ? pv.preset : preset;
    const cfg = Object.assign(presetConfig(type === 'ldap' ? 'ldap' : preset), pv ? pv.config : {});
    const inputs = {};
    const fields = type === 'ldap' ? LDAP_FIELDS : OIDC_FIELDS;
    const nameId = uid('ap');
    const name = h('input', { id: nameId, type: 'text', required: true, maxlength: 64, value: pv ? pv.name : t((PRESETS[preset] || PRESETS.generic).title) });
    const enabled = h('input', { type: 'checkbox', checked: pv ? pv.enabled : false });
    const defRoleId = uid('ap');
    const defRole = roleSelect(cfg.default_role || 'viewer', { id: defRoleId, label: t('Роль по умолчанию'),
      extra: [{ value: 'default', label: t('Как для новых пользователей (настройка сервера)') }, { value: 'none', label: t('— не пускать —') }] });
    const reqId = uid('ap');
    const reqGroups = h('textarea', { id: reqId, rows: 3, spellcheck: 'false', maxlength: 20000,
      placeholder: type === 'ldap' ? 'cn=anchorage-users,ou=groups,dc=example,dc=com' : (preset === 'gitlab' ? 'my-org/anchorage-users' : '/anchorage-users') });
    reqGroups.value = (Array.isArray(cfg.required_groups) ? cfg.required_groups : []).join('\n');
    const openWarn = h('p', { class: 'hint warn-note hidden', role: 'status' });
    const rows = [];
    const toggles = [];
    for (const f of fields) {
      const id = uid('ap');
      let input;
      if (f.kind === 'check') {
        input = h('input', { type: 'checkbox', checked: !!cfg[f.key] });
        const warn = f.warn ? h('p', { class: 'hint warn-note' + (cfg[f.key] ? '' : ' hidden') }, t(f.warn)) : null;
        if (warn) input.addEventListener('change', () => warn.classList.toggle('hidden', !input.checked));
        rows.push(h('div', { class: 'wide-field' }, h('label', { class: 'check' }, input, t(f.label)), warn));
      } else if (f.kind === 'select') {
        input = h('select', { id }, f.options.map(([v, l]) => h('option', { value: v, selected: cfg[f.key] === v }, t(l))));
        rows.push(h('div', {}, h('label', { for: id }, t(f.label)), input));
      } else {
        const secretSet = f.kind === 'password' && pv && ((f.key === 'client_secret' && pv.client_secret_set) || (f.key === 'bind_password' && pv.bind_password_set));
        input = h('input', {
          id, type: f.kind === 'password' ? 'password' : 'text', autocomplete: f.kind === 'password' ? 'new-password' : 'off', spellcheck: 'false',
          placeholder: secretSet ? t('задан — оставьте пустым, чтобы не менять') : ((f.placeholders && f.placeholders[preset]) || f.placeholder || ''), required: !!f.required, maxlength: 1024,
        });
        input.value = f.kind === 'password' ? '' : (cfg[f.key] || '');
        const help = fieldHelp(f, preset);
        const row = h('div', {}, h('label', { for: id }, t(f.label)), input, help ? h('p', { class: 'hint' }, help) : null);
        rows.push(row);
        if (f.show) toggles.push([row, f.show]);
      }
      inputs[f.key] = input;
    }
    const sync = () => {
      const cur = { group_source: inputs.group_source ? inputs.group_source.value : '' };
      for (const [row, show] of toggles) row.classList.toggle('hidden', !show(cur));
    };
    if (inputs.group_source) inputs.group_source.addEventListener('change', sync);
    sync();
    const syncWarn = () => {
      const msg = type === 'oidc' ? openRegistrationWarning(preset, {
        issuer_url: inputs.issuer_url ? inputs.issuer_url.value : '', required_groups: parseGroupList(reqGroups.value), default_role: defRole.value,
      }) : '';
      openWarn.textContent = msg;
      openWarn.classList.toggle('hidden', !msg);
    };
    for (const el of [inputs.issuer_url, reqGroups, defRole]) if (el) el.addEventListener(el === defRole ? 'change' : 'input', syncWarn);
    syncWarn();

    const err = formErrorBox();
    const save = h('button', { class: 'primary', type: 'submit' }, pv ? t('Сохранить') : t('Создать'));
    const cancel = h('button', { type: 'button', onclick: () => onDone(null) }, t('Отмена'));
    const redirect = type === 'oidc'
      ? h('div', { class: 'panel-note' }, h('b', {}, t('Redirect URI для провайдера: ')),
        pv ? (pv.redirect_url ? copyable(pv.redirect_url) : h('span', { class: 'warn-note' }, t('не задан external_url сервера — вход через OIDC не работает')))
          : h('span', { class: 'mono' }, externalURL() + '/api/v1/auth/oidc/<id>/callback'),
        pv ? null : h('p', { class: 'hint' }, t('Точный адрес появится после создания. Укажите его в Keycloak (Valid redirect URIs) или в приложении GitLab (Callback URL).')))
      : null;
    return h('form', {
      class: 'panel provider-form',
      onsubmit: async (ev) => {
        ev.preventDefault();
        const config = { default_role: defRole.value, required_groups: parseGroupList(reqGroups.value) };
        for (const f of fields) {
          const el = inputs[f.key];
          config[f.key] = f.kind === 'check' ? el.checked : el.value.trim();
        }
        const body = { name: name.value.trim(), enabled: enabled.checked, config };
        if (!pv) { body.type = type; body.preset = preset; }
        const r = await submitInline(save, err, () => (pv
          ? api('PUT', '/api/v1/admin/auth/providers/' + pv.id, body)
          : api('POST', '/api/v1/admin/auth/providers', body)), pv ? t('Провайдер сохранён') : t('Провайдер создан'), t('Сохранение…'));
        if (r) onDone(r);
      },
    },
    h('h2', {}, (pv ? t('Изменить: {name}', { name: pv.name }) : t('Новый провайдер {name}', { name: PRESETS[preset] ? t(PRESETS[preset].title) : preset }))),
    redirect,
    h('div', { class: 'form-grid' },
      h('div', {}, h('label', { for: nameId }, t('Название на кнопке входа')), name)),
    h('h3', { class: 'form-sec' }, t('Подключение')),
    h('div', { class: 'form-grid' }, rows),
    h('h3', { class: 'form-sec' }, t('Доступ')),
    h('div', { class: 'form-grid' },
      h('div', {}, h('label', { for: defRoleId }, t('Роль по умолчанию')), defRole,
        h('p', { class: 'hint' }, t('Системная роль пользователя, если ни одно сопоставление групп не подошло. «Не пускать» — вход только для пользователей с подошедшим сопоставлением.'))),
      h('div', { class: 'wide-field' }, h('label', { for: reqId }, t('Обязательные группы (по одной в строке)')), reqGroups,
        h('p', { class: 'hint' }, t('Если заданы, войти могут только участники хотя бы одной из этих групп (сравнение как у сопоставлений). Пусто — без ограничения.')),
        openWarn)),
    h('label', { class: 'check' }, enabled, t('Включён (пользователи могут входить)')),
    err, h('div', { class: 'form-actions' }, cancel, save));
  }

  function copyable(text) {
    return h('span', { class: 'copyable copy-line' }, h('code', { class: 'mono' }, text), copyButton(text, t('Копировать адрес {url}', { url: text })));
  }

  // testPanel: «Проверить подключение» with the result.
  function testPanel(pv) {
    const out = h('pre', { class: 'test-result hidden' });
    const status = h('p', { class: 'test-out small', 'aria-live': 'polite' });
    const uId = uid('t');
    const pId = uid('t');
    const user = pv.type === 'ldap' ? h('input', { id: uId, type: 'text', autocomplete: 'off', spellcheck: 'false', placeholder: t('например ivan') }) : null;
    const pass = pv.type === 'ldap' ? h('input', { id: pId, type: 'password', autocomplete: 'new-password' }) : null;
    const btn = h('button', { type: 'button', class: 'primary' }, t('Проверить подключение'));
    btn.addEventListener('click', async () => {
      btn.disabled = true;
      status.className = 'test-out small';
      status.textContent = t('Проверка…');
      out.classList.add('hidden');
      try {
        const body = pv.type === 'ldap' ? { username: user.value.trim(), password: pass.value } : {};
        const r = await api('POST', '/api/v1/admin/auth/providers/' + pv.id + '/test', body);
        if (r.ok) {
          status.className = 'test-out small good';
          status.textContent = t('✓ Подключение работает');
          const shown = Object.assign({}, r);
          delete shown.ok;
          out.textContent = JSON.stringify(shown, null, 2);
          out.classList.remove('hidden');
        } else {
          status.className = 'test-out small bad';
          status.textContent = '✗ ' + (r.error || t('ошибка'));
        }
      } catch (e) {
        status.className = 'test-out small bad';
        status.textContent = '✗ ' + errText(e);
      } finally {
        btn.disabled = false;
        if (pass) pass.value = '';
      }
    });
    return h('div', { class: 'panel' }, h('h3', {}, t('Проверка подключения')),
      pv.type === 'oidc'
        ? h('p', { class: 'hint' }, t('Загружает discovery-документ (/.well-known/openid-configuration) и ключи JWKS.'))
        : [h('p', { class: 'hint' }, t('Подключается и выполняет bind сервисной учётной записью. Укажите логин, чтобы проверить поиск пользователя и его группы; пароль — чтобы проверить и вход.')),
          h('div', { class: 'form-grid' }, h('div', {}, h('label', { for: uId }, t('Логин (необязательно)')), user), h('div', {}, h('label', { for: pId }, t('Пароль (необязательно)')), pass))],
      h('div', { class: 'form-actions' }, btn), status, out);
  }

  // mappingsEditor: rows external group → system role and/or project + role.
  async function mappingsEditor(pv) {
    const [list, projects, defs, ugroups] = await Promise.all([
      api('GET', '/api/v1/admin/auth/providers/' + pv.id + '/mappings'),
      api('GET', '/api/v1/projects').catch(() => []),
      roleDefs().catch(() => null),
      api('GET', '/api/v1/user-groups').catch(() => []),
    ]);
    const names = projects.map((p) => p.name).sort();
    const projRoles = projectRoleIds(defs);
    const gnames = ugroups.map((g) => g.name);
    const tbody = h('tbody', {});
    const rows = [];
    const addRow = (m) => {
      m = m || {};
      const group = h('input', { type: 'text', value: m.external_group || '', 'aria-label': t('Группа'), placeholder: pv.type === 'ldap' ? t('devops или cn=devops,ou=groups,…') : 'devops', maxlength: 512, spellcheck: 'false' });
      const role = roleSelect(m.system_role || '', { empty: t('— не менять —'), label: t('Системная роль') });
      const proj = h('select', { 'aria-label': t('Проект') }, h('option', { value: '' }, t('— без проекта —')),
        names.map((n) => h('option', { value: n, selected: n === m.project }, n)));
      if (m.project && !names.includes(m.project)) proj.append(h('option', { value: m.project, selected: true }, m.project));
      const prole = h('select', { 'aria-label': t('Роль в проекте') }, h('option', { value: '' }, '—'),
        projRoles.map((r) => h('option', { value: r, selected: r === m.project_role }, projectRoleTitle(r))));
      const ugroup = h('select', { 'aria-label': t('Группа пользователей') }, h('option', { value: '' }, t('— без группы —')),
        gnames.map((n) => h('option', { value: n, selected: n === m.user_group }, n)));
      if (m.user_group && !gnames.includes(m.user_group)) ugroup.append(h('option', { value: m.user_group, selected: true }, m.user_group));
      const syncP = () => { prole.disabled = !proj.value; if (!proj.value) prole.value = ''; else if (!prole.value) prole.value = 'developer'; };
      proj.addEventListener('change', syncP);
      syncP();
      const row = { group, role, proj, prole, ugroup };
      const tr = h('tr', {}, h('td', {}, group), h('td', {}, role), h('td', {}, proj), h('td', {}, prole), h('td', {}, ugroup),
        h('td', { class: 'actions' }, h('button', {
          type: 'button', class: 'sm danger', 'aria-label': t('Удалить строку'),
          onclick: () => { rows.splice(rows.indexOf(row), 1); tr.remove(); },
        }, t('Удалить'))));
      row.tr = tr;
      rows.push(row);
      tbody.append(tr);
      return row;
    };
    list.forEach(addRow);
    if (!list.length) addRow();
    const err = formErrorBox();
    const warns = h('div', { class: 'hint warn-note hidden', role: 'status' });
    const syncWarns = () => {
      const list = mappingWarnings(pv, rows.map((r) => ({ group: r.group.value, role: r.role.value })));
      clear(warns);
      list.forEach((w) => warns.append(h('div', {}, w)));
      warns.classList.toggle('hidden', !list.length);
    };
    tbody.addEventListener('input', syncWarns);
    tbody.addEventListener('change', syncWarns);
    syncWarns();
    const save = h('button', { type: 'button', class: 'primary' }, t('Сохранить сопоставления'));
    save.addEventListener('click', async () => {
      syncWarns();
      const res = mappingPayload(rows.map((r) => ({ group: r.group.value, role: r.role.value, project: r.proj.value, projectRole: r.prole.value, userGroup: r.ugroup.value })));
      if (res.error) { err.textContent = res.error; if (rows[res.row]) rows[res.row].group.focus(); return; }
      await submitInline(save, err, () => api('PUT', '/api/v1/admin/auth/providers/' + pv.id + '/mappings', { mappings: res.mappings }), t('Сопоставления сохранены'), t('Сохранение…'));
    });
    return h('div', { class: 'panel' },
      h('h3', {}, t('Сопоставление групп')),
      h('p', { class: 'hint' }, pv.type === 'ldap'
        ? t('Группа — полный DN (cn=devops,ou=groups,dc=…) или CN (devops) — короткое имя подходит только для групп под «Базой поиска групп». Сравнение без учёта регистра.')
        : pv.preset === 'gitlab'
          ? t('Группа — полный путь группы GitLab (org/devops); сравнивается путь целиком, без учёта регистра.')
          : t('Группа — значение из claim с группами (для Keycloak с полным путём — /devops или devops). Сравнение без учёта регистра.')),
      h('p', { class: 'hint' }, t('Системная роль: из всех подошедших групп берётся старшая (DevOps + InfoSec = DevSecOps); если ни одна не подошла — роль по умолчанию. Членство в проектах из сопоставлений добавляется, меняется и снимается при каждом входе; участников, добавленных вручную, это не затрагивает.')),
      h('p', { class: 'hint' }, t('Группа пользователей: участник получает системную роль и проекты локальной группы («Доступ → Группы пользователей»); членство тоже синхронизируется при входе.')),
      h('div', { class: 'table-wrap' }, h('table', { class: 'mapping-table' },
        h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, t('Группа')), h('th', { scope: 'col' }, t('Системная роль')), h('th', { scope: 'col' }, t('Проект')), h('th', { scope: 'col' }, t('Роль в проекте')), h('th', { scope: 'col' }, t('Группа пользователей')), h('th', { scope: 'col' }, h('span', { class: 'sr-only' }, t('Действия'))))),
        tbody)),
      warns,
      h('div', { class: 'form-actions' }, h('button', { type: 'button', onclick: () => addRow().group.focus() }, t('+ Добавить строку')), h('span', { class: 'spacer' }), save),
      err);
  }

  async function viewAuth(ctx) {
    const crumbs = [[t('Администрирование')], [t('Аутентификация')]];
    ctx.render(pageHead({ title: t('Аутентификация'), crumbs }), loading());
    const [list] = await Promise.all([api('GET', '/api/v1/admin/auth/providers'), roleDefs(true).catch(() => null)]);
    if (!ctx.alive()) return;
    const work = h('div', {});
    let modal = null;
    let current = null;
    // After a change: close the dialog, re-render the page and reopen the
    // dialog of the same provider type with fresh data.
    const reload = () => {
      if (modal && modal.open) modal.close();
      history.replaceState(null, '', '#/admin/auth' + (current ? '?open=' + current : ''));
      route();
    };
    const open = async (pv, what) => {
      clear(work);
      if (what === 'edit') {
        append(work, providerForm(pv.preset, pv, (r) => { if (r) reload(); else clear(work); }));
      } else if (what === 'details') {
        append(work, h('div', { class: 'panel-head sub' }, h('h2', {}, pv.name), badge(providerBadge(pv), 'kind')),
          pv.type === 'oidc' ? h('div', { class: 'panel' }, h('b', {}, 'Redirect URI: '),
            pv.redirect_url ? copyable(pv.redirect_url) : h('span', { class: 'warn-note' }, t('не задан external_url сервера — вход через OIDC не работает')),
            h('p', { class: 'hint' }, t('Keycloak: Clients → <клиент> → Settings → Valid redirect URIs. GitLab: поле Callback URL приложения.'))) : null,
          testPanel(pv), loading(t('Загрузка сопоставлений…'), 2));
        try {
          const ed = await mappingsEditor(pv);
          const sk = work.querySelector('.skeleton');
          if (sk) sk.replaceWith(ed);
        } catch (e) { append(work, errorState(e)); }
      }
      work.scrollIntoView({ block: 'start', behavior: reducedMotion() ? 'auto' : 'smooth' });
    };
    const rows = list.map((pv) => {
      const toggle = h('input', { type: 'checkbox', checked: pv.enabled, 'aria-label': t('Включить {name}', { name: pv.name }) });
      toggle.addEventListener('change', async () => {
        toggle.disabled = true;
        const r = await attempt(() => api('PUT', '/api/v1/admin/auth/providers/' + pv.id, { enabled: toggle.checked }), toggle.checked ? t('Провайдер включён') : t('Провайдер выключен'));
        toggle.disabled = false;
        if (r === undefined) toggle.checked = !toggle.checked; else pv.enabled = r.enabled;
      });
      return h('tr', {},
        h('td', {}, h('b', {}, pv.name)),
        h('td', {}, badge(providerBadge(pv), 'kind')),
        h('td', {}, h('label', { class: 'check' }, toggle, t('включён'))),
        h('td', { class: 'small muted' }, pv.type === 'oidc' ? (pv.config.issuer_url || '') : (pv.config.url || '')),
        h('td', { class: 'actions' },
          h('button', { type: 'button', class: 'sm', onclick: () => open(pv, 'details') }, t('Проверка и группы')),
          h('button', { type: 'button', class: 'sm', onclick: () => open(pv, 'edit') }, t('Изменить')),
          h('button', {
            type: 'button', class: 'sm danger',
            onclick: async () => {
              if (!await confirmDialog(t('Удалить провайдера {name}?', { name: pv.name }), t('Его пользователи не смогут войти, членство в проектах из сопоставлений будет снято. Учётные записи останутся.'), t('Удалить'), true)) return;
              if (await attempt(() => api('DELETE', '/api/v1/admin/auth/providers/' + pv.id), t('Провайдер удалён')) !== undefined) reload();
            },
          }, t('Удалить'))));
    });
    // One tab per provider type, each with its own list, defaults and help.
    const TAB_HELP = {
      keycloak: t('Keycloak: создайте клиента (OpenID Connect, Client authentication — On), укажите Redirect URI из формы, добавьте mapper «Group Membership» с именем claim «groups» (Full group path — по желанию). Адрес издателя: https://<keycloak>/realms/<realm>.'),
      gitlab: t('GitLab: Admin Area → Applications (или группа → Settings → Applications), Callback URL — Redirect URI из формы, scopes: openid, profile, email. Адрес издателя — адрес GitLab. Группы сопоставляйте по полному пути (org/team).'),
      ldap: t('LDAP / Active Directory: сервисная учётная запись для поиска (bind DN), база поиска пользователей и способ получения групп (memberOf или поиск групп). Используйте ldaps:// или StartTLS.'),
      generic: t('Любой провайдер OpenID Connect с discovery (/.well-known/openid-configuration): Authentik, Dex, Okta, Azure AD и т. п.'),
    };
    const TAB_KEYS = ['keycloak', 'gitlab', 'ldap', 'generic'];
    const TILE_TEXT = {
      keycloak: t('OpenID Connect, группы из Keycloak'),
      gitlab: t('Вход через учётные записи GitLab'),
      ldap: t('Каталог LDAP или Active Directory'),
      generic: t('Authentik, Dex, Okta, Azure AD и др.'),
    };
    const ofTab = (key) => list.filter((pv) => (pv.type === 'ldap' ? 'ldap' : (PRESETS[pv.preset] && pv.type === 'oidc' ? pv.preset : 'generic')) === key);
    const statusText = (key) => {
      const mine = ofTab(key);
      if (!mine.length) return t('не настроен');
      const on = mine.filter((pv) => pv.enabled).length;
      return mine.length + ' ' + plural(mine.length, 'провайдер', 'провайдера', 'провайдеров') + ' · ' + (on ? t('включено {n}', { n: on }) : t('все выключены'));
    };
    // Tiles: one per provider type; a click opens its settings in a dialog.
    const tiles = h('div', { class: 'auth-tiles' }, TAB_KEYS.map((key) => {
      const mine = ofTab(key);
      const on = mine.some((pv) => pv.enabled);
      return h('button', {
        type: 'button', class: 'auth-tile' + (on ? ' on' : mine.length ? ' set' : ''), 'aria-haspopup': 'dialog',
        onclick: () => openModal(key),
      },
      h('span', { class: 'at-title' }, t(PRESETS[key].title)),
      h('span', { class: 'at-text' }, TILE_TEXT[key]),
      h('span', { class: 'at-status' }, h('span', { class: 'at-dot', 'aria-hidden': 'true' }), statusText(key)));
    }));
    function openModal(key) {
      current = key;
      clear(work);
      const mine = ofTab(key);
      const myRows = rows.filter((_, i) => mine.includes(list[i]));
      const newForm = () => providerForm(key, null, (r) => { if (r) reload(); else if (mine.length) clear(work); else modal.close(); });
      const titleId = uid('am');
      const close = h('button', { type: 'button', class: 'icon-btn dlg-close', 'aria-label': t('Закрыть'), onclick: () => modal.close() }, '✕');
      modal = h('dialog', { class: 'auth-modal', 'aria-labelledby': titleId },
        h('div', { class: 'dlg-head' }, h('h2', { id: titleId }, t(PRESETS[key].title)), h('span', { class: 'spacer' }), close),
        h('p', { class: 'muted small lead-in' }, TAB_HELP[key]),
        mine.length ? h('div', { class: 'table-wrap' }, h('table', {},
          h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, t('Название')), h('th', { scope: 'col' }, t('Тип')), h('th', { scope: 'col' }, t('Статус')), h('th', { scope: 'col' }, t('Адрес')), h('th', { scope: 'col' }, h('span', { class: 'sr-only' }, t('Действия'))))),
          h('tbody', {}, myRows))) : null,
        mine.length ? h('div', { class: 'toolbar' }, h('button', {
          type: 'button', onclick: () => { clear(work); append(work, newForm()); work.scrollIntoView({ block: 'start' }); },
        }, t('+ Добавить ещё {name}', { name: t(PRESETS[key].title) }))) : null,
        work);
      // Nothing configured for this type yet: the form is open right away.
      if (!mine.length) append(work, newForm());
      modal.addEventListener('close', () => {
        modal.remove();
        current = null;
        history.replaceState(null, '', '#/admin/auth');
      });
      // Click on the backdrop closes the dialog.
      modal.addEventListener('click', (ev) => { if (ev.target === modal) modal.close(); });
      document.body.append(modal);
      if (typeof modal.showModal === 'function') modal.showModal(); else modal.setAttribute('open', '');
      history.replaceState(null, '', '#/admin/auth?open=' + key);
    }
    ctx.render(pageHead({ title: t('Аутентификация'), crumbs, sub: t('Вход через Keycloak, GitLab (OpenID Connect) и LDAP с сопоставлением групп и ролей. Пользователи SSO создаются при первом входе; для docker / pip / composer / go им нужен CLI-секрет (меню пользователя → «CLI-секрет»).') }),
      tiles);
    const reopen = state.route.query.get('open');
    if (TAB_KEYS.includes(reopen)) openModal(reopen);
  }

  // ---------- login page: SSO buttons ----------

  async function renderSsoButtons(box, next, ssoError) {
    const msg = ssoErrorText(ssoError);
    if (msg) box.append(h('div', { class: 'inline-error', role: 'alert' }, msg));
    let list = [];
    try { list = await api('GET', '/api/v1/auth/providers'); } catch (e) { return; }
    const oidc = (Array.isArray(list) ? list : []).filter((p) => p.type === 'oidc' && /^\/api\/v1\/auth\/oidc\/\d+\/start$/.test(p.login_url || ''));
    const ldap = (Array.isArray(list) ? list : []).filter((p) => p.type === 'ldap');
    if (!oidc.length && !ldap.length) return;
    const q = next && next !== '#/' ? '?next=' + encodeURIComponent(next) : '';
    append(box, h('div', { class: 'sso-sep' }, h('span', {}, t('или'))),
      oidc.map((p) => h('a', { class: 'btn sso-btn', href: p.login_url + q }, t('Войти через {name}', { name: p.name }))),
      ldap.length ? h('p', { class: 'hint' }, t('Корпоративная учётная запись ({names}): введите логин и пароль домена в форму выше.', { names: ldap.map((p) => p.name).join(', ') })) : null);
  }

  // ---------- user menu: CLI secret ----------

  function openCliSecret() {
    const me = state.me;
    if (!me || me.kind !== 'user') return;
    const dlg = h('dialog', { 'aria-labelledby': 'cli-title', class: 'wide' });
    const body = h('div', {});
    const err = h('div', { class: 'inline-error', role: 'alert' });
    const close = h('button', { type: 'button', onclick: () => dlg.close() }, t('Закрыть'));
    const gen = h('button', { type: 'button', class: 'primary' }, me.user && me.user.cli_secret_set ? t('Выпустить новый') : t('Сгенерировать'));
    const revoke = me.user && me.user.cli_secret_set ? h('button', { type: 'button', class: 'danger' }, t('Отозвать')) : null;
    // Local and LDAP users confirm with their current password; OIDC users
    // (no password) must have signed in within the last 10 minutes.
    const src = me.user && me.user.source ? me.user.source : 'local';
    const pwId = uid('cli');
    const pw = src === 'oidc' ? null : h('input', { id: pwId, type: 'password', autocomplete: 'current-password', required: true });
    append(body,
      h('p', {}, t('CLI-секрет заменяет пароль в docker, pip, composer и go — нужен пользователям SSO (Keycloak, GitLab), у которых нет пароля в Anchorage.')),
      h('p', { class: 'small muted' }, t('Секрет показывается один раз. Новый секрет сразу отменяет прежний.')),
      pw ? h('div', {}, h('label', { for: pwId }, src === 'ldap' ? t('Текущий пароль домена') : t('Текущий пароль')), pw)
        : h('p', { class: 'small muted' }, t('Выпуск секрета доступен в течение 10 минут после входа через провайдера.')));
    gen.addEventListener('click', async () => {
      err.textContent = '';
      if (pw && !pw.value) { err.textContent = cliReauthText('password_required'); pw.focus(); return; }
      gen.disabled = true;
      try {
        const r = await api('POST', '/api/v1/me/cli-secret', pw ? { password: pw.value } : undefined);
        if (pw) pw.value = '';
        if (me.user) me.user.cli_secret_set = true;
        clear(body).append(h('div', { class: 'panel secret', role: 'status' },
          h('p', {}, h('b', {}, t('Сохраните секрет сейчас — повторно он показан не будет.'))),
          secretValue(r.secret, t('Копировать CLI-секрет')),
          h('p', { class: 'small muted' }, t('Логин: {user}. Пример (секрет — в переменной окружения ANCHORAGE_CLI_SECRET):', { user: r.username })),
          codeBlock(cliLoginCommands(registryHost(), r.username), 'shell')));
        gen.remove();
        if (revoke) revoke.remove();
      } catch (e) {
        err.textContent = (e && e.status === 403 && cliReauthText(cliReauthCode(e.detail, src))) || errText(e);
        if (pw) { pw.value = ''; pw.focus(); }
        gen.disabled = false;
      }
    });
    if (revoke) {
      revoke.addEventListener('click', async () => {
        err.textContent = '';
        try {
          await api('DELETE', '/api/v1/me/cli-secret');
          if (me.user) me.user.cli_secret_set = false;
          toast(t('CLI-секрет отозван'));
          dlg.close();
        } catch (e) { err.textContent = errText(e); }
      });
    }
    dlg.append(h('form', { method: 'dialog', onsubmit: (ev) => { ev.preventDefault(); gen.click(); } }, h('h2', { id: 'cli-title' }, t('CLI-секрет')), body, err,
      h('div', { class: 'form-actions' }, revoke, h('span', { class: 'spacer' }), close, gen)));
    dlg.addEventListener('close', () => dlg.remove());
    document.body.append(dlg);
    if (typeof dlg.showModal === 'function') dlg.showModal(); else dlg.setAttribute('open', '');
    (pw || gen).focus();
  }

  // ---------- project settings: security policy only (InfoSec) ----------

  async function policySettings(p, body) {
    const sevId = uid('pol');
    const auto = h('input', { type: 'checkbox', checked: p.auto_scan });
    const prevent = h('input', { type: 'checkbox', checked: p.prevent_vulnerable });
    const sev = h('select', { id: sevId }, ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'].map((s) => h('option', { value: s, selected: s === p.severity_threshold }, s)));
    const err = formErrorBox();
    const save = h('button', { class: 'primary', type: 'submit' }, t('Сохранить политику'));
    append(body, h('form', {
      class: 'panel',
      onsubmit: async (ev) => {
        ev.preventDefault();
        const r = await submitInline(save, err, () => api('PUT', '/api/v1/projects/' + encodeURIComponent(p.name),
          { auto_scan: auto.checked, prevent_vulnerable: prevent.checked, severity_threshold: sev.value }), t('Политика сохранена'), t('Сохранение…'));
        if (r) Object.assign(p, r);
      },
    },
    h('h2', {}, t('Политика безопасности')),
    h('p', { class: 'hint' }, t('Ваша системная роль позволяет менять только политику безопасности проекта. Остальные настройки — у администраторов проекта и DevOps.')),
    h('label', { class: 'check' }, auto, t('Автоматически сканировать артефакты при загрузке')),
    h('label', { class: 'check' }, prevent, t('Запрещать скачивание артефактов с уязвимостями')),
    h('div', { class: 'form-grid' }, h('div', {}, h('label', { for: sevId }, t('Порог важности уязвимостей')), sev)),
    err, h('div', { class: 'form-actions' }, save)));
  }

  window.renderSsoButtons = renderSsoButtons;
  window.openCliSecret = openCliSecret;
  window.policySettings = policySettings;

  registerAdminPage({ key: 'auth', title: N_('Аутентификация'), cap: 'auth_providers', fn: viewAuth });
})();
