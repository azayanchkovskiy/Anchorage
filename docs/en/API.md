# Anchorage REST API (`/api/v1`)

Reference for the Anchorage management REST API: project groups, projects, members, robot accounts, users,
artifacts, search, audit, statistics, image imports and version watches, notifications, reports. Client protocols
(Docker Registry v2, PyPI, Composer, GOPROXY) are described separately; the npm protocol is summarized in "npm registry".

## General information

- Format is JSON; timestamps are RFC 3339 in UTC. Requests with a body **must** send
  `Content-Type: application/json` (otherwise `415`).
- Authentication:
  - HTTP Basic: `-u user:password` (user) or `-u 'robot$proj+ci:SECRET'` (robot; the name follows the robot
    name template, see "Robot accounts");
  - Bearer: `Authorization: Bearer <name>:<secret>` (the string may be base64-encoded). Both a robot name and
    secret and a user login and password are accepted.
  - Web UI session: the `anchorage_session` cookie (HttpOnly, SameSite=Strict) or
    `Authorization: Bearer anc_s_…` — a token from `POST /api/v1/auth/login` or from SSO sign-in (see "Sign-in and
    sessions"). Accepted **only** on `/api/…` and `/ui/…`; registry clients (`/v2`, `/repository`) use Basic and
    the cookie is ignored there. An `Authorization` header takes precedence over the cookie.
  - A user's CLI secret (`POST /api/v1/me/cli-secret`) is accepted as the password in Basic — for SSO users
    who have no password. LDAP users may also pass their domain password in Basic.
  - Without an `Authorization` header (and without a session cookie) the request runs anonymously. By default
    (`ui.anonymous_browse: false`, `ANCHORAGE_UI_ANONYMOUS_BROWSE`) an anonymous caller gets `401` on every
    `/api/v1/…` and `/ui/docs…` path except `/api/v1/auth/*` (sign-in, SSO, provider list) and
    `GET /api/v1/systeminfo` (reduced answer); `GET /api/v1/me` answers `401` to anonymous callers as well. The
    answer carries `WWW-Authenticate: Basic` unless the request has `X-Requested-With`. Only with
    `ui.anonymous_browse: true` do anonymous callers see public projects — every mention of anonymous callers below
    applies to that mode. Client protocols (`/v2`, `/repository`) do not depend on the setting: public images and
    packages can always be pulled anonymously.
  - `GET /healthz` — no authentication, answers `ok`.
  - Invalid credentials → `401` with `WWW-Authenticate: Basic realm="Anchorage"`.
  - Brute-force protection (all protocols: `/api/v1`, `/v2`, `/repository`). Response time for a non-existent
    user is the same as for a wrong password. When triggered, the response is `429` with `Retry-After` (seconds
    until unblocking); the request that triggers the blocking also gets `429`.
    - **User + client IP.** The first 5 consecutive failures for a "name, IP" pair are free. Each further one
      delays the next password check for that pair: 1 s, 2 s, 4 s, … up to 5 minutes. The counter resets
      on a successful sign-in or after 15 minutes without failures. A name is never blocked globally: the correct password
      from another IP is accepted.
    - **Robots** (an existing robot or any name with the robot prefix — the current one or `robot$`) are not
      blocked by name: their secrets are 192-bit random values.
    - **Client IP, all names.** 50 failures within 5 minutes from one IP (users and robots combined) → `429`
      for 5 minutes for password checks from that IP. Robots with the correct secret still get through;
      with a wrong one — `429`. A successful sign-in does not reset this counter.
    - **Cache.** Credentials successfully verified from the same IP within the last 30 s are accepted from the cache
      regardless of blocking. So an already working client does not drop off during an attack. The cache key
      includes the IP, so a blocked client at another address cannot verify a guessed password.
    - **Client IP** is the address of the TCP connection. Only if it is in `server.trusted_proxies`
      (`ANCHORAGE_TRUSTED_PROXIES`) is the rightmost address from `X-Forwarded-For` that is not in the list used,
      or `X-Real-IP` (if there is no `X-Forwarded-For`). From untrusted peers these headers are ignored,
      so spoofing them achieves nothing.
    - **Residual risk.** Behind a proxy without `trusted_proxies`, all clients share one IP — the proxy's address.
      An attacker can then delay sign-in of a specific user (up to 5 minutes between attempts)
      and exhaust the shared IP limit. Robots and already signed-in clients (cache) keep working.
      Configure `trusted_proxies`.
  - The authentication cache lasts 30 s; changes to users, roles and robots flush it immediately, and a disabled
    or expired robot is rejected even on a cache hit.
- CSRF protection (only `/api/v1`, methods other than GET/HEAD/OPTIONS): the request is rejected with `403` if the
  `Origin` header is present and does not match the request host or `external_url`, or if `Sec-Fetch-Site: cross-site`;
  a body with a type other than `application/json` → `415`. Client protocols (`/v2`, `/repository`) are not affected.
  A request that authenticates with the session cookie (no `Authorization`, paths `/api/…` and `/ui/…`) must also
  carry the `X-Requested-With` header (otherwise `403`): another site cannot send it without a CORS preflight, so even
  a body-less POST from an old browser carrying only the cookie is rejected. The cookie itself is `SameSite=Strict`.
  - Requests with `Authorization` (Basic, Bearer, a session token) do not need `X-Requested-With`: curl and
    scripts only need `-u` and `Content-Type: application/json` on requests with a body.
  - Requests without `Origin` and `Sec-Fetch-Site` (curl, scripts) pass through. Residual risk: a POST **without a body**
    from a very old browser that does not send `Origin` on cross-origin requests but stores Basic credentials
    for this server. Modern browsers always send `Origin`. Only actions without a body are affected:
    `POST /api/v1/system/gc`, robot `refresh` (secret rotation breaks CI), starting a scan.
  - Behind a reverse proxy that rewrites `Host`, set `external_url` to the public address
    (for example `https://registry.example.com`), otherwise the web UI will get `403` on all changes.
- Errors: `{"error": "description"}` and a status:

| Code | When |
|---|---|
| 400 | malformed JSON, invalid fields (name, password, role, action, format) |
| 401 | authentication required (anonymous request to a restricted resource) |
| 403 | insufficient permissions; cross-origin request (CSRF) |
| 404 | object not found **or** a private project is not visible to the caller (except `GET /api/v1/audit?project=`, see "Audit"). The Docker Registry API (`/v2`) differs here: an existing but inaccessible project → `403 DENIED` (anonymous — `401`), a non-existent one → `404 NAME_UNKNOWN` |
| 409 | conflict: object already exists, deleting the last administrator, etc. |
| 415 | request body is not `application/json` |
| 429 | too many failed sign-in attempts (see `Retry-After`) |
| 501 | feature not enabled (garbage collection) |

Requests with the `X-Requested-With` header (web UI) receive 401/403 from api module endpoints without the
`WWW-Authenticate` header, so the browser does not show the native sign-in dialog (the same applies to `401` for invalid credentials).
Scanning endpoints (scan module, see below) do not make this exception: on denial they always send a challenge.

In the examples:

```sh
export A=https://registry.example.com
export ADMIN="admin:$ADMIN_PASSWORD"
export J='Content-Type: application/json'
```

`PASSWORD`, `$ADMIN_PASSWORD`, `$ANCHORAGE_ROBOT_SECRET` are placeholders: substitute your own values.

## Roles and actions

Project actions (`auth.ProjectActions`): `read`, `pull`, `push`, `delete`, `scan`, `policy`, `members`,
`robots`, `settings`, `manage`. `manage` includes `policy`, `members`, `robots`, and `settings`; deleting the
project and reading the project audit log require `manage` itself.

| Role | read | pull | push | delete | scan | policy | members | robots | settings | manage |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|
| `project_admin` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `maintainer` | ✓ | ✓ | ✓ | ✓ | ✓ | | | | | |
| `developer` | ✓ | ✓ | ✓ | | | | | | | |
| `guest` | ✓ | ✓ | | | | | | | | |
| `limited_guest` | | ✓ | | | | | | | | |

A custom project role (`custom:<name>`) grants the chosen subset of these actions.

* `policy` — only the security policy fields (`auto_scan`, `prevent_vulnerable`, `severity_threshold`) in
  `PUT /api/v1/projects/{name}`;
* `members` — project members: users (`/members`) and groups (`/group-members`);
* `robots` — project robots;
* `settings` — `PUT /api/v1/projects/{name}` with any other fields, cleanup (`/lifecycle`), project notification
  channels, watches, owner (`PUT /owner`).

The system administrator (`is_admin`) can do everything. A public project (`public`) grants `read` and `pull` to everyone, including anonymous users.
An internal project (`internal`, like "internal" in GitLab) grants `read` and `pull` to any signed-in **user**
without membership; anonymous users get nothing. `internal` does not apply to robots, except in one case: a project robot
of a **service project** (`kind: service`) gets `read` and `pull` (only those) in **internal package repositories**
(`kind: packages`, `internal: true`) — so that a service's CI can install shared dependencies with its own robot; for this the
robot's own permissions must include `read` or `pull` (a robot with only `push` does not get this right). It does not get into private
package repositories or other service projects (even internal ones); a package repository's robot
does not get this right. Otherwise a project robot works only in its own project, and a system robot only in
the projects listed in its permissions (including `"*"`). A member's permissions are combined with
`internal` (for example, a `developer` in an internal project can `push`).

### System roles

Every user has an own `system_role`: `admin`, `devsecops`, `devops`, `infosec`, `developer`, `viewer`,
`no_role`, or a custom role `custom:<name>` (capability table — `auth.SystemRoleCaps`, `GET /api/v1/roles`;
description — in GUIDE.md, "Roles"). A user group may have a system role of its own.

* A user's system capabilities = the union of the capabilities of the own role and of the roles of **all** the
  user's groups; the user is an administrator if any of them is `admin`.
* Permissions in a project = the actions the capabilities grant in **all** projects ∪ the actions of every role
  in that project (the own membership and the memberships of groups).
* Ceiling: if no system role grants `member_write`, project roles grant no more than `read pull`.

| System role | In all projects | Limit on the project role |
|---|---|---|
| `admin` | everything (`is_admin: true`) | — |
| `devops`, `devsecops` | `read pull push delete scan manage policy members robots settings` | — |
| `infosec` | `read pull scan policy` | — |
| `developer` | — | — |
| `viewer` | — | no more than `read pull` |
| `no_role` | — | — |

Capabilities → actions in all projects: `read_all` → `read pull`, `push_all` → `push`, `delete_all` →
`delete`, `scan_all` → `scan`, `security_policy` → `policy`, `manage_projects` → `manage` (and everything it
includes). Roles with `read_all` see all projects in lists. Admin endpoints check capabilities: users, user
groups, and roles — `users`; authentication providers — `auth_providers`; garbage collection — `gc`; system
robots — `system_robots`; project groups — `groups`; the full audit log — `audit`.
Creating projects — `create_projects` (for `developer` — if `creation_restriction: everyone`).

`GET /api/v1/projects/{name}` returns `allowed_actions` — the caller's actions in the project.
`GET /api/v1/me` for a user adds `system_role` (own), `system_roles` (own and those of groups), `groups`
(`[{id, name, system_role}]`), `capabilities`, `global_actions`, `action_ceiling` (only with a ceiling), and
`session` (the request came with a session token).

#### `GET /api/v1/roles`
Any signed-in user.

```json
{"roles":[{"id":"devops","title":"DevOps","description":"…","capabilities":["gc","audit","…"],
   "global_actions":["read","pull","…"],"builtin":true,
   "usage":{"users":3,"groups":1,"project_members":0,"project_groups":0,"mappings":1}},
  {"id":"viewer","…":"…","action_ceiling":["read","pull"]}],
 "project_roles":[{"id":"developer","title":"Разработчик","description":"…","actions":["read","pull","push"],"builtin":true,"usage":{…}}],
 "capabilities":[{"id":"users","title":"…","description":"…"},…],
 "project_actions":[{"id":"read","title":"…","description":"…"},…],
 "default_user_role":"no_role"}
```

`action_ceiling` — only for roles without `member_write`; `usage` — only for holders of `users`.

#### Custom roles (`users` capability)

| Method | Path | Description |
|---|---|---|
| POST | `/api/v1/roles` | `{scope, name, title, description, permissions}` → `201`; `scope`: `system` (`permissions` are capabilities) or `project` (actions); the ID is `custom:<name>`, `name`: 1–48 characters `a-z 0-9 _ -`; taken → `409` |
| PUT | `/api/v1/roles/{id}` | `{title?, description?, permissions?}`; `scope` cannot change; a built-in role → `409` |
| DELETE | `/api/v1/roles/{id}?reassign=R` | `204`; the role is in use (including as `default_user_role`) and there is no `reassign` → `409` with `usage`; `reassign` replaces it everywhere (system: `""` = `no_role`; project: a role is required); a built-in role → `409` |
| GET | `/api/v1/roles/{id}/holders` | `{role, users:[{id,username}], groups:[{id,name,system_role}], projects:[{project, username?, group?, group_id?}]}` |
| PUT | `/api/v1/roles/default` | `{"role": R}` — the default role for new users (the same as `default_user_role` in `/api/v1/admin/settings`) |

Built-in roles are read-only presets; to clone one, create a custom role with the same `permissions`.
An unknown capability or action → `400`. A non-administrator with `users` cannot give a role (or a user, or a
group) capabilities they do not hold themselves (`403`), and only an administrator assigns the `admin` role.
Audit: `create_role`, `update_role` (detail `before -> after`), `delete_role`, `set_default_user_role`.

```sh
curl -s -H "$J" -u $ADMIN -X POST $A/api/v1/roles \
  -d '{"scope":"project","name":"release","title":"Release manager","permissions":["read","pull","push","members"]}'
curl -s -H "$J" -u $ADMIN -X PUT $A/api/v1/roles/default -d '{"role":"developer"}'
curl -s -u $ADMIN -X DELETE "$A/api/v1/roles/custom:release?reassign=developer"
```

Robots can only have `read`, `pull`, `push`, `delete`, `scan`. `policy`, `members`, `robots`, `settings`, and
`manage` cannot be granted to a robot (`400`), and for robots created earlier with `manage` it is ignored (`403`).

---

## System

### `GET /api/v1/systeminfo`
Available without authentication. While a login is required (`ui.anonymous_browse: false`, the default), an
anonymous caller gets only `{"anonymous_browse":false,"limited":true,"ui_language":"ru"}` — what the login window
needs — and every other `/api/v1` method (except `/api/v1/auth/*`; `/api/v1/me` answers `401` to anonymous callers)
and `/ui/docs` answer `401`. The answer for a signed-in user or robot (`anonymous_browse` is the setting's value):

```sh
curl -s -u alice:PASSWORD $A/api/v1/systeminfo
```
```json
{"version":"1.0.0","anonymous_browse":false,"storage_driver":"s3","external_url":"https://registry.example.com",
 "scanner_enabled":true,"gc_available":true,"formats":["docker","pypi","composer","go","npm"],
 "project_creation_restriction":"everyone",
 "composer_proxy_allowed_hosts":["repo.packagist.org","packagist.org","mirrors.tencent.com"],
 "npm_proxy_allowed_hosts":["registry.npmjs.org","registry.yarnpkg.com","registry.npmmirror.com"],
 "go_proxy_allowed_hosts":["proxy.golang.org"],
 "ui_language":"ru","robot_name_prefix":"robot$","robot_name_separator":"+",
 "import_allowed_registries":["docker.io","registry-1.docker.io","ghcr.io","quay.io","registry.k8s.io","gcr.io",
   "mcr.microsoft.com","public.ecr.aws"],
 "import_max_bytes":10737418240,"watch_interval_seconds":21600}
```

`robot_name_prefix`, `robot_name_separator` — the name template of new robots (see "Operational settings").
`import_allowed_registries` — the registries images may be imported from and watched in
(`imports.allowed_registries`; `"*"` — any public host); `import_max_bytes` — the size limit of one import
(`imports.max_bytes`, 10 GiB by default); `watch_interval_seconds` — the interval of scheduled watch checks
(`watch.interval`, 6 h by default; `0` — scheduled checks are off).
`composer_proxy_allowed_hosts` — the hosts a project's `composer_proxy_url` may point to
(setting `composer_proxy.allowed_hosts`; `"*"` — any public host).
`npm_proxy_allowed_hosts` — the same for `npm_proxy_url` (setting `npm_proxy.allowed_hosts`).
`go_proxy_allowed_hosts` — the same for `go_proxy_url` (setting `go_proxy.allowed_hosts`).

### `GET /api/v1/me`
The current account and its roles in projects (`projects`, with the project `kind`). `internal_projects` — internal
projects available to the user without membership (`read` + `pull`). For a robot — a `robot` field (permissions, expiry);
`projects` and `internal_projects` are empty. `language` — the user's own UI language (`""` — the default from
the settings; always `""` for a robot). Anonymous callers get `401`.

```sh
curl -s -u alice:PASSWORD $A/api/v1/me
```
```json
{"kind":"user","name":"alice","is_admin":false,
 "user":{"id":2,"username":"alice","email":"a@example.com","is_admin":false,"created_at":"..."},
 "system_role":"developer","capabilities":["create_projects","member_write"],"global_actions":[],"session":false,"language":"",
 "projects":[{"project_id":1,"project":"team","role":"project_admin","kind":"service"}],
 "internal_projects":[{"project_id":5,"project":"shared","kind":"packages"}]}
```

### `PUT /api/v1/me/language`
Users only (a robot → `400`). `{"language":"en"}` — `"ru"`, `"en"` or `""` (reset to the default language); any
other value or a missing field → `400`. Response `200` `{"language":"en"}`.

```sh
curl -s -H "$J" -u alice:PASSWORD -X PUT $A/api/v1/me/language -d '{"language":"en"}'
```

### `POST /api/v1/me/password`
Change your own password (users only). The current password is required. Password policy:
at least 8 characters, at least one letter and one digit. Response `204`; wrong old password → `403`.

```sh
curl -s -H "$J" -u alice:PASSWORD -X POST $A/api/v1/me/password \
  -d '{"old_password":"PASSWORD","new_password":"NEW_PASSWORD"}'
```

### `POST /api/v1/system/gc` (Admin, DevOps, DevSecOps)
Garbage collection of Docker blobs not referenced by any manifest.
Response: `{"deleted_blobs": 12, "freed_bytes": 73400320}`. If GC is not enabled — `501`.

```sh
curl -s -u "$ADMIN" -X POST $A/api/v1/system/gc
```

### `GET /api/v1/stats/overview` (any signed-in principal, robots included)
Statistics of the overview page: downloads, uploads, requests, unfinished image uploads and errors for the
windows `day` (the last 24 hours), `week` (7×24 h) and `month` (30×24 h); the windows are rolling and end with
the current hour. An anonymous request gets `401`.

Scope:
- whoever sees every project (Admin, DevOps, InfoSec, DevSecOps — the `read_all` capability) gets
  `"scope":"global"`: totals over all projects, deleted ones included;
- everybody else gets `"scope":"projects"`: totals over the projects they may read;
- HTTP request counters (`requests`, `errors`, `rejected`, the `by_family` breakdown) belong to no project and
  are shown only to holders of the `audit` capability (the people who read the whole audit log); for others
  these fields and series are absent and `"requests": false`.

Fields of `windows.<window>.totals`:
- `downloads` — Docker manifest GETs with content and package file downloads (answered `200`);
  `blob_downloads` — Docker blob GETs; `download_bytes` — bytes of manifests, blobs (`206` included) and files;
- `uploads` = `images_pushed` (manifests pushed by tag) + `packages_published` (package publications; copies
  cached by a proxy are not counted); `blob_uploads` — completed blob uploads; `upload_bytes` — bytes of blobs,
  manifests and package files;
- `incomplete_uploads` = `uploads_failed` (a Docker upload session ended without a blob: `DELETE`, wrong digest,
  quota exceeded, storage failure) + `uploads_abandoned` (garbage collection removed an abandoned session);
- `requests` — all HTTP requests (except `/healthz`), `errors` — `5xx` answers, `rejected` — `4xx` answers except
  `401` (the normal login challenge of Docker clients). `by_family` — the same three numbers per route family
  `docker`, `pypi`, `composer`, `go`, `npm`, `api`, `ui`.

`windows.<window>.previous` — the same totals for the previous window of the same length, or `null` when it is
not covered by the collected statistics: less than two windows are kept (`retention_hours`, see
`stats.retention`, 30 days by default — so by default `month` has no comparison) or collection started later
(`collecting_since`). `hourly` — 24 hourly values (the last one is the current hour), `daily` — 30 values of
24 hours (oldest first): `start` — start of the first bucket, `step` — its length in seconds, `data` — the
series `downloads`, `uploads`, `incomplete_uploads`, `requests`, `errors`. `incomplete_uploads_open` — Docker
upload sessions open now, `incomplete_uploads_stale` — those of them not updated for over an hour.
`generated_at` — when the answer was computed (not cached: `Cache-Control: no-store`).

Counters are kept in memory and written to the database every 30 seconds (and on shutdown), so fresh events
show up with a short delay.

```sh
curl -s -u "$ADMIN" $A/api/v1/stats/overview
# {"scope":"global","requests":true,"generated_at":"…","collecting_since":"2026-10-01T00:00:00Z","retention_hours":720,
#  "windows":{"day":{"totals":{"downloads":120,"download_bytes":734003200,"uploads":7,"images_pushed":5,
#    "packages_published":2,"incomplete_uploads":1,"requests":5400,"errors":0,"rejected":12,…},
#    "previous":{…},"by_family":{"docker":{"requests":4100,"errors":0,"rejected":9},…}},
#    "week":{…},"month":{…,"previous":null}},
#  "hourly":{"start":"…","step":3600,"data":{"downloads":[…24]}},"daily":{"start":"…","step":86400,"data":{…}},
#  "incomplete_uploads_open":2,"incomplete_uploads_stale":1}
```

### `GET /api/v1/stats/integrations` (any signed-in principal)
Overview integrations: the notification channels (`telegram`, `slack`, `bitrix24`, `webhook`) with their delivery
over the last 8 hours. An anonymous request gets `401`. Global channels (the security service) are shown only to
administrators (who also manage the global settings); project ones to those who may read the project, as with the
rest of the overview data. The 8-hour window is counted from now; the response is not cached (`Cache-Control: no-store`).

`window_hours` is the window size (8). `integrations` is an array of channels (global first, then by project name
and channel name). Element fields: `channel_id`; `scope` — `global` or `project`; `project` — the project name (only
for project channels); `type`, `name`, `enabled`; `failures` — the number of delivery failures in the window (`0`
when there were none); `last_error`, `last_error_at` — the last failure's text and time (only when there was one;
the text already has secrets removed). The UI highlights a card with `failures > 0` in red.

```sh
curl -s -u "$ADMIN" $A/api/v1/stats/integrations
# {"window_hours":8,"integrations":[
#   {"channel_id":3,"scope":"global","type":"webhook","name":"siem","enabled":true,"failures":2,
#    "last_error":"HTTP 500 Internal Server Error","last_error_at":"2026-11-10T08:12:00Z"},
#   {"channel_id":7,"scope":"project","project":"payments","type":"telegram","name":"alerts","enabled":true,"failures":0}]}
```

---

## Users ("Users and roles" capability, `users`)

Password and CLI secret hashes are never returned. User fields: `id, username, email, is_admin,
system_role, source` (`local`, `oidc`, `ldap`), `provider_id`, `display_name`, `cli_secret_set`, `last_login_at`. Name: 2–64 characters, Latin letters, digits, `. _ @ -`.
Names are **case-insensitive**: `Alice` and `alice` are the same user (sign-in, Basic, search); creating `ALICE`
when `alice` exists is not allowed (`409`). Pairs of names that differed only in case before the upgrade are kept
(the exact spelling takes precedence); new collisions are forbidden.

| Method | Path | Description |
|---|---|---|
| GET | `/api/v1/users` | list |
| POST | `/api/v1/users` | create `{username, email, password, system_role?, groups?}` → `201`. `system_role` is optional: without it the `default_user_role` setting is used (default `no_role`); `is_admin: true` = `admin`. `groups` — IDs of user groups to add the user to right away. Unknown fields (for example, a misspelt `role`) → `400`. The name `anonymous` and names with the robot prefix (`robot$`, the current `robot_name_prefix`) → `400`; an existing robot's name → `409` |
| GET | `/api/v1/users/{id}` | get |
| GET | `/api/v1/users/{id}/access` | effective permissions with their sources (see below) |
| PUT | `/api/v1/users/{id}` | change any of `{email, system_role, is_admin, password}`; `is_admin: false` on an admin = the role from `default_user_role`. A new password **ends all sessions and revokes the CLI secret** of the user. A password cannot be set for an SSO/LDAP user (`400`), except by explicit conversion to local: `{"password":"…","convert_to_local":true}` — the link to the provider is removed, and memberships from mappings become manual |
| DELETE | `/api/v1/users/{id}` | delete → `204` |
| DELETE | `/api/v1/users/{id}/sessions` | end all of the user's web UI sessions → `204` |
| DELETE | `/api/v1/users/{id}/cli-secret` | revoke the user's CLI secret → `204` |

Restrictions (`409`): you cannot delete yourself; you cannot delete or demote the last administrator (counting
administrators through groups with the `admin` role); you cannot delete a user who is the last `project_admin`
of any project. A non-administrator with `users` assigns only roles whose capabilities they all hold
themselves, and never `admin` (`403`). Audit: `create_user`, `set_system_role`, `add_group_member`.

```sh
curl -s -H "$J" -u "$ADMIN" -X POST $A/api/v1/users \
  -d '{"username":"bob","email":"bob@example.com","password":"INITIAL_PASSWORD","system_role":"developer","groups":[2]}'
curl -s -H "$J" -u "$ADMIN" -X PUT $A/api/v1/users/3 -d '{"system_role":"devops"}'
curl -s -H "$J" -u "$ADMIN" -X PUT $A/api/v1/users/3 -d '{"password":"NEW_PASSWORD"}'
curl -s -u "$ADMIN" -X DELETE $A/api/v1/users/3
```

### Effective permissions: `GET /api/v1/users/{id}/access`, `GET /api/v1/me/access`

The first needs `users`; the second is for any signed-in user about themselves. Response:
`{user, is_admin, system_roles:[{role, title, source: "own"|"group", group_id?, group?}],
groups:[{id, name, system_role}], capabilities:[{id, sources:[…as in system_roles]}], global_actions:[…],
action_ceiling?:[…], projects:[{project_id, project, kind, grants:[{role, title, source: "own"|"group",
group_id?, group?, idp?}], actions:[…]}]}` — `actions` are the effective actions in the project.

### User groups (`users` capability)

Local groups of users: a group has an optional system role (all members get it), and a group can be made a
project member (see "Project members"). Fields: `id, name, description, system_role` (`""` — none),
`member_count`, `created_at`, `updated_at`. The name is unique, case-insensitive (`409`).

| Method | Path | Description |
|---|---|---|
| GET | `/api/v1/user-groups` | list; signed-in users without `users` get only `[{id, name}]` (to pick a group for a project) |
| POST | `/api/v1/user-groups` | `{name, description, system_role}` → `201` |
| GET | `/api/v1/user-groups/{id}` | `{group, members:[{group_id, user_id, username, source: "manual"|"idp"}], projects:[{project_id, project, group_id, group, role, member_count}]}` |
| PUT | `/api/v1/user-groups/{id}` | `{name?, description?, system_role?}` |
| DELETE | `/api/v1/user-groups/{id}` | `204` |
| POST | `/api/v1/user-groups/{id}/members` | `{username` or `user_id}` → `201` |
| DELETE | `/api/v1/user-groups/{id}/members/{user_id}` | `204` |

Restrictions (`409`): you cannot remove a member from a group with the `admin` role, change that group's role,
or delete it if this removes the last administrator; you cannot delete a group that is the last
`project_admin` of a project. A group's role follows the same escalation rules as a user's role (`403`).
Audit: `create_user_group`, `update_user_group`, `set_group_system_role`, `delete_user_group`,
`add_group_member`, `remove_group_member`.

```sh
curl -s -H "$J" -u $ADMIN -X POST $A/api/v1/user-groups -d '{"name":"ops","system_role":"devops"}'
curl -s -H "$J" -u $ADMIN -X POST $A/api/v1/user-groups/2/members -d '{"username":"bob"}'
curl -s -u $ADMIN $A/api/v1/users/3/access
```

---

## Sign-in and sessions

### `POST /api/v1/auth/login`
`{"username","password"}` — a local user (password or CLI secret) or an LDAP user (local accounts are
checked first, then enabled LDAP providers; an LDAP user is created on first sign-in). Response `200`:
`{"token":"anc_s_…","expires_at":"…","user":{"name","system_role","is_admin"}}` and the cookie
`anchorage_session=<token>; Path=/; HttpOnly; SameSite=Strict` (`Secure` when the request arrived over HTTPS — directly
or from a trusted proxy with `X-Forwarded-Proto: https` — or `external_url` starts with `https://`). The web UI uses only
the cookie: it is shared by all tabs and survives a browser restart; `token` in the body is for API clients. A cookie
of an earlier session sent with the request ends that session. Invalid credentials → `401`,
brute-force blocking → `429` + `Retry-After` (the same limiter as for Basic), robots → `400` (they use Basic).
The token is 256 bits of random data; only its SHA-256 is stored in the database. Lifetime — `auth.session_ttl` (12 h) after
the last request, but no more than 7 days from sign-in. The sliding expiry (and the cookie's `Max-Age` with it) is
renewed at most once per tenth of `session_ttl` (and at most once a minute), so an idle session expires after
90–100 % of `session_ttl`. A cookie of an unknown or expired session is removed and the request proceeds anonymously.

```sh
TOKEN=$(curl -s -H "$J" -X POST $A/api/v1/auth/login -d '{"username":"alice","password":"PASSWORD"}' | jq -r .token)
curl -s -H "Authorization: Bearer $TOKEN" $A/api/v1/me
```

### `POST /api/v1/auth/logout`
Ends the current session — from `Authorization: Bearer anc_s_…` and/or the cookie — and removes the
`anchorage_session` cookie (`204`).

### `GET /api/v1/auth/providers`
No authentication: enabled providers for the sign-in page `[{"id","name","type","preset","login_url"}]`
(`login_url` — OIDC only).

### `GET /api/v1/auth/oidc/{id}/start?next=#/…`
Redirects the browser to the provider (authorization code + PKCE S256, `state`, `nonce`; browser binding —
cookie `anchorage_sso`, HttpOnly, SameSite=Lax, path `/api/v1/auth/`, 10 minutes). The server stores nothing:
`state` is an encrypted (AES-256-GCM, per-process key) blob with the provider, `nonce`, PKCE verifier, `next`, expiry
and cookie hash, so anonymous `/start` requests do not consume server memory. After a server restart,
sign-ins in progress must be restarted. Requires `external_url` in the configuration: the redirect URI is never built from
the `Host` header (without it — `/#/login?sso_error=config`).

### `GET /api/v1/auth/oidc/{id}/callback`
The provider's redirect URI: `<external_url>/api/v1/auth/oidc/{id}/callback`. Verifies `state` and the cookie, exchanges the code
for tokens, verifies the ID token signature (RS256/384/512, ES256/384/512 via JWKS; `none` and HMAC are rejected),
`iss`, `aud`/`azp`, `exp`, `nbf`, `iat` (60 s leeway), `nonce`; reads UserInfo if needed (GitLab groups).
`iss` must match the issuer from the discovery document (the configured issuer and discovery are compared ignoring a single
trailing `/`). Creates/updates the user, applies group mappings and redirects to
`/#/sso?code=…&next=…` — a **one-time code** (60 s), not a session token. Error → `/#/login?sso_error=<code>`:
`state`, `denied`, `token`, `provider`, `unavailable`, `conflict` (name taken by another account),
`username`, `forbidden` (no required group / `default_role: none` without a mapping), `config`
(`external_url` not set), `internal`.

### `POST /api/v1/auth/sso/exchange`
`{"code":"…"}` → the same response and the same `anchorage_session` cookie as `POST /api/v1/auth/login`. The code
is single-use (the first attempt consumes it), lives 60 s and is accepted only together with the `anchorage_sso` cookie
of the browser that started the sign-in; the `/api/v1` CSRF protection applies (same origin, JSON). Otherwise `401`. This way a
`#/sso?code=…` link planted by an attacker cannot "log in" the victim to the attacker's account.

### `POST /api/v1/me/cli-secret`, `DELETE /api/v1/me/cli-secret`
Users only. `POST` issues a new CLI secret and returns it once:
`{"username":"kate","secret":"…"}`; the previous one stops working. `DELETE` revokes it (`204`). It is used as the
password in Basic (`docker login -u kate`).

`POST` requires proof that the request is made by the owner, not by someone who hijacked the session:
local and LDAP users pass their current password `{"password":"…"}` (a CLI secret does not count as a password;
brute-force protection applies — `429`); OIDC users (no password) — a sign-in through the provider no more than
10 minutes ago. Otherwise `403` with `code`: `password_required`, `password_incorrect` or `reauth_required`.

Changing your own password (`POST /api/v1/me/password`) ends all of the user's **other** sessions.

## Authentication providers (admin)

| Method | Path | Description |
|---|---|---|
| GET | `/api/v1/admin/auth/providers` | list |
| POST | `/api/v1/admin/auth/providers` | create `{type, preset, name, enabled, config}` → `201` |
| GET / PUT / DELETE | `/api/v1/admin/auth/providers/{id}` | get / update (fields may be passed partially) / delete (`204`) |
| POST | `/api/v1/admin/auth/providers/{id}/test` | test the connection; LDAP body `{username?, password?}` → `{"ok":true,…}` or `{"ok":false,"error"}` |
| GET / PUT | `/api/v1/admin/auth/providers/{id}/mappings` | group mappings; `PUT {"mappings":[…]}` replaces all of them |

`type`: `oidc` (`preset`: `keycloak`, `gitlab`, `generic`) or `ldap` (`preset`: `ldap`, `generic`); the type cannot be changed
after creation. The name is unique, case-insensitive (`409`). Secrets (`client_secret`, `bind_password`)
are stored encrypted and are not returned: instead there are `client_secret_set` / `bind_password_set`; an empty
value in `PUT` keeps the previous secret. For OIDC the response includes `redirect_url`.

OIDC `config`: `issuer_url` (Keycloak: `https://kc/realms/<realm>`, GitLab: `https://gitlab.example.com`),
`client_id`, `client_secret`, `scopes` (default `openid profile email`), `username_claim`
(`preferred_username`, for GitLab — `nickname`), `email_claim`, `name_claim`, `groups_claim` (`groups`; may be
`realm_access.roles`), `default_role`, `required_groups`, `allow_insecure`. `issuer_url` and all addresses from
discovery must be `https://`; `http://` — only with `allow_insecure: true` (test setups). Discovery and JWKS errors
are cached for 30 s; concurrent requests to the provider are coalesced.

LDAP `config`: `url` (`ldap://` / `ldaps://`), `start_tls`, `insecure_skip_verify`, `bind_dn`, `bind_password`,
`user_base_dn`, `user_filter` (default `(&(objectClass=person)(uid={username}))`), `username_attr` (`uid`),
`email_attr` (`mail`), `display_name_attr` (`cn`), `group_source` (`memberof` | `search` | `none`),
`member_of_attr` (`memberOf`), `group_base_dn`, `group_filter` (`(member={dn})`, also `{username}`),
`group_name_attr` (`cn`), `default_role`, `required_groups`, `allow_insecure`. `ldap://` without `start_tls`
is rejected (`400`, and for previously saved providers — at sign-in), unless `allow_insecure: true`. `group_base_dn` for
`memberof`: short group names (CN) are matched **only** for groups under this base; without it — only
full DNs. DNs are compared in normalized form (case and whitespace do not matter).

`default_role` — the system role used if no mapping matched (default `viewer`); `"default"` — the server
setting `default_user_role`; `"none"` —
such users cannot sign in (`sso_error=forbidden`). `required_groups` — a list of groups (compared the same way as
mappings); if not empty, only a member of at least one of them can sign in. A user who has left the
required groups loses all sessions and the CLI secret on the next sign-in attempt.

When `issuer_url` (OIDC), `url` or `bind_dn` (LDAP) changes, the saved secret is not carried over: without a new
`client_secret` / `bind_password` → `400`. A mapping never demotes the last administrator
(audit `idp_demotion_blocked`). During LDAP sign-in, a provider that rejected the user (name taken, no
required group) does not stop checking the next LDAP providers.

Mapping (GitLab — full group path `org/devops`, LDAP — full DN or CN under `group_base_dn`):
`{"external_group":"devops","system_role":"devops"}`,
`{"external_group":"team-a","project":"alpha","project_role":"developer"}` (or `project_id`); both may be
combined in one row; up to 500 rows. A row can also add users to a local user group:
`"user_group":"ops"` (or `user_group_id`). Roles in mappings may be custom (`custom:<name>`).
The response is a list with `id`, `project_id`, `project`, `user_group_id`, `user_group`.

```sh
curl -s -H "$J" -u "$ADMIN" -X POST $A/api/v1/admin/auth/providers -d '{
  "preset":"keycloak","name":"Keycloak","enabled":true,
  "config":{"issuer_url":"https://kc.example.com/realms/main","client_id":"anchorage","client_secret":"…"}}'
curl -s -H "$J" -u "$ADMIN" -X PUT $A/api/v1/admin/auth/providers/1/mappings -d '{"mappings":[
  {"external_group":"devops","system_role":"devops"},
  {"external_group":"security","system_role":"infosec"},
  {"external_group":"team-payments","project":"payments","project_role":"developer"}]}'
curl -s -H "$J" -u "$ADMIN" -X POST $A/api/v1/admin/auth/providers/2/test -d '{"username":"ivan"}'
```

Audit: `create_auth_provider`, `update_auth_provider`, `enable_auth_provider` / `disable_auth_provider`,
`delete_auth_provider`, `test_auth_provider`, `update_auth_mappings`, `login` (password), `ldap_login`,
`sso_login`, `sso_login_failed`, `logout`, `create_user` (JIT), `set_system_role`, `add_member` / `update_member` / `remove_member`
(marked `idp`), `regenerate_cli_secret`, `revoke_cli_secret`, `cli_secret_reauth_failed`, `end_user_sessions`,
`idp_demotion_blocked`.

---

## Projects

Project object:

```json
{"id":1,"name":"team","description":"","kind":"service","public":false,"internal":false,
 "auto_scan":true,"prevent_vulnerable":true,
 "severity_threshold":"HIGH","quota_bytes":10737418240,"created_at":"...",
 "group_id":3,"group_name":"Backend","composer_proxy_url":"https://repo.packagist.org","npm_proxy_url":"","go_proxy_url":"",
 "usage_bytes":52428800,"artifact_count":17,
 "counts":{"images":12,"packages":5,"repositories":4,"by_format":{"docker":12,"pypi":0,"composer":5,"go":0,"npm":0}},
 "current_user_role":"project_admin"}
```

- `kind` — project type: `service` (default; a service project — its Docker images and, if needed, its
  own packages) or `packages` (a shared package repository for many services, like a Nexus hosted/proxy repository).
  Docker images **cannot** be pushed to a `packages` project: `docker push` gets `403` with the OCI error `DENIED`
  `project is a package repository; push images to a service project`. Packages (pypi, composer, go, npm) are allowed in
  projects of both types. Existing projects become `service` after the upgrade. Changing `service` → `packages` is
  a single conditional write "no Docker artifacts" (`409` if there are any), serialized with writes of the project's manifests and
  blobs: `PUT manifest`, `PATCH` / `PUT` of an open upload session and `mount` that did not complete before the change
  get `403 DENIED` (the session is deleted).
- `public` / `internal` — visibility: `public` — `read`+`pull` for everyone, including anonymous users; `internal` — for all signed-in
  users (not anonymous; among robots — only `read`+`pull` for project robots of service projects, if the project is a
  package repository); both `false` — members only. `public` includes `internal`:
  with `public: true` the `internal` field is stored as `false`.
- `auto_scan` — scan on upload; `prevent_vulnerable` + `severity_threshold`
  (`LOW|MEDIUM|HIGH|CRITICAL`) — block downloads of vulnerable artifacts; `quota_bytes` (`0` — the
  default quota, `projects.default_quota_bytes`, 100 GiB; a positive value — a custom quota in bytes; `-1` — unlimited;
  other negative values — `400`); `effective_quota_bytes` — the quota in force (read-only, `0` — unlimited).
- `group_id` — the project's group (a number or `null`, see "Project groups"); `group_name` — its name
  (`""` if there is no group). The `group_id` and `group_name` keys are always present.
- `composer_proxy_url` — the address of the upstream Composer repository (usually `https://repo.packagist.org`).
  If set, the project's Composer repository additionally works as a caching proxy: a package that
  is not in the project is fetched from upstream on first request, stored in the project and scanned like a regular
  artifact (quota, `auto_scan`, and the `prevent_vulnerable` policy apply). `""` — proxy disabled.
  Names that have at least one native version in the project (uploaded, not fetched through the proxy)
  are served only from the project: upstream is not queried or merged for them (protection against dependency
  confusion). With `prevent_vulnerable`, the first download of a new version through the proxy waits for the scan
  result; if the scan has not finished in time, the response is `503` with `Retry-After` — retry the request later.
  When the project is deleted, the proxy metadata cache is deleted too.
- `npm_proxy_url` — the address of the upstream npm registry (usually `https://registry.npmjs.org`): the project's
  npm registry becomes a caching proxy (see "npm registry"). Validated like `composer_proxy_url`, host from
  `npm_proxy.allowed_hosts`; a path in the URL is allowed. Changes are audited as `set_npm_proxy`.
- `docker_proxy_registry` — `""` (default) or a registry of `imports.allowed_registries` (`docker.io`, `ghcr.io`, …):
  the project becomes a pull-through cache — an image missing at a `docker pull` by a signed-in user or robot is
  imported from that registry (see the user guide, "Docker Hub proxy"). `registry-1.docker.io` is stored as
  `docker.io`; `400` for a package repository. Changes are audited as `set_docker_proxy`.
- `go_proxy_url` — the address of the upstream Go module proxy (usually `https://proxy.golang.org`; `""` — the
  default, proxy off): the project's GOPROXY becomes a caching proxy. Modules missing from the project come from the
  upstream (`@v/list` and `@latest` are cached in memory for a few minutes, `.info` and `.mod` permanently); a `.zip`
  is verified like an upload on the first request (archive format, `go.mod` matches the upstream `.mod`) and stored
  in the project as a regular artifact (quota, scanning, `prevent_vulnerable`, pull policy). Modules with versions
  uploaded to the project, and the paths below them, are never requested from the upstream (dependency confusion).
  The server does not check `sum.golang.org` — the `go` command does (`GOSUMDB`). Validated like
  `composer_proxy_url`, host from `go_proxy.allowed_hosts`; a path in the URL is allowed. Changes are audited as
  `set_go_proxy`, module downloads through the proxy as `proxy_fetch`.
- `usage_bytes`, `artifact_count`, `counts`, `current_user_role`, `group_name` — computed fields.
  `counts` — the number of artifacts (versions) by category: `images` (docker), `packages` (pypi + composer + go + npm) and
  `by_format` (always every format); `artifact_count = images + packages`; `repositories` — the number of
  Docker repositories (names of top-level images), shown by the «Images» tab.

The `kind` and `internal` fields in `POST` and `PUT` (not passed — not changed; on `POST` the defaults are `service` / `false`):

| Field | Value | Errors |
|---|---|---|
| `kind` | `service` or `packages` (case-insensitive). Changing `packages → service` is always allowed; `service → packages` — only if the project has no Docker images | `400` — any other value; `409` `project holds docker images; delete them before changing kind to packages` |
| `internal` | `true` / `false`; ignored when `public: true` (stored as `false`) | — |

Type and visibility changes are written to the audit log: `set_project_kind` (`detail`: `"service -> packages"`) and
`set_project_visibility` (`detail`: `"private -> internal"`, values `public|internal|private`).

The `group_id` and `composer_proxy_url` fields in `POST` and `PUT` (only someone with `settings` can change them,
i.e. a user, not a robot; on `POST` that is the project creator):

| Field | Value | Errors (`400`) |
|---|---|---|
| `group_id` | group ID; `null` — remove the project from the group; field not passed or equal to the current value — no change. Groups are curated by the roles with the "Project groups" capability (Admin, DevOps, DevSecOps): they can specify any group, others — only a group they see in `GET /api/v1/groups` (one that already contains a project visible to them) | `group_id: group not found` — the same for a non-existent and an inaccessible group; not a number |
| `composer_proxy_url` | an absolute `https://` URL (the proxy works over https only), host from `composer_proxy.allowed_hosts` (see `systeminfo`); `""` — disable the proxy; field not passed — no change. Leading/trailing whitespace and a trailing `/` are stripped | `http://` and other schemes, no host, contains `user:pass@`, `?query` or `#fragment`, longer than 512 characters; host not in the allowed list (the message includes the list) |

Changes are written to the audit log as separate entries: `set_project_group` (`detail`: `"old -> new"`,
`none` — no group) and `set_composer_proxy` (`detail`: `"old -> new"`, `disabled` — turned off).

| Method | Path | Permissions |
|---|---|---|
| GET | `/api/v1/projects?kind=` | Admin, DevOps, DevSecOps, InfoSec (the `read_all` capability) — all; user — public + internal + those where they are a member; robot — projects from its permissions; anonymous — public. `kind=service\|packages` — filter by type (any other value → `400`) |
| POST | `/api/v1/projects` | **user** (not a robot): Admin, DevOps, DevSecOps — always; Developer — with `projects.creation_restriction: everyone` (default) but not with `admin_only` (`ANCHORAGE_PROJECT_CREATION`); InfoSec and Viewer — never (`403`); the creator becomes `project_admin` |
| GET | `/api/v1/projects/{name}` | any access to the project |
| PUT | `/api/v1/projects/{name}` | `settings` (policy fields only — `policy`); partial update, the name cannot be changed |
| DELETE | `/api/v1/projects/{name}` | `manage`; deletes artifacts, package files from storage, members, project robots and system robots' permissions on this project |

Project name: `^[a-z0-9]+(?:[._-][a-z0-9]+)*$`, 2–63 characters. Duplicate → `409`.
Docker blobs are not deleted immediately when a project is deleted (they are shared and content-addressed) — GC removes them.

```sh
curl -s -H "$J" -u alice:PASSWORD -X POST $A/api/v1/projects \
  -d '{"name":"team","description":"Team","public":false,"auto_scan":true}'
curl -s -u alice:PASSWORD $A/api/v1/projects
curl -s -H "$J" -u alice:PASSWORD -X PUT $A/api/v1/projects/team \
  -d '{"prevent_vulnerable":true,"severity_threshold":"CRITICAL","quota_bytes":10737418240}'
curl -s -u alice:PASSWORD -X DELETE $A/api/v1/projects/team
# move the project into group 3 and enable the Packagist proxy
curl -s -H "$J" -u alice:PASSWORD -X PUT $A/api/v1/projects/team \
  -d '{"group_id":3,"composer_proxy_url":"https://repo.packagist.org"}'
# a shared package repository visible to all employees, with the Packagist proxy
curl -s -H "$J" -u "$ADMIN" -X POST $A/api/v1/projects \
  -d '{"name":"shared","kind":"packages","internal":true,"composer_proxy_url":"https://repo.packagist.org"}'
curl -s -u alice:PASSWORD "$A/api/v1/projects?kind=packages"
# remove from the group, disable the proxy
curl -s -H "$J" -u alice:PASSWORD -X PUT $A/api/v1/projects/team -d '{"group_id":null,"composer_proxy_url":""}'
```

---

## Project groups

A group is a folder for projects in the UI (navigation). Permissions are not inherited: access is still
determined by the project itself. A project belongs to at most one group (the project's `group_id`).

Group object:

```json
{"id":3,"name":"Backend","description":"Backend services","project_count":4,"created_at":"..."}
```

| Method | Path | Permissions |
|---|---|---|
| GET | `/api/v1/groups` | any signed-in caller (anonymous — only with `ui.anonymous_browse: true`). Roles with the "Project groups" capability or `read_all` see all groups (including empty ones), others — only groups containing at least one project visible to them; `project_count` counts only projects visible to the caller |
| POST | `/api/v1/groups` | Admin, DevOps, DevSecOps (the "Project groups" capability); `{name, description}` → `201` |
| GET | `/api/v1/groups/{id}` | visibility as in the list, otherwise `404` |
| PUT | `/api/v1/groups/{id}` | "Project groups"; any of `{name, description}` (missing fields are not changed) |
| DELETE | `/api/v1/groups/{id}` | "Project groups" → `204`; the group's projects remain, their `group_id` becomes `null` |

Name: 1–64 characters after trimming surrounding whitespace, unique case-insensitively (`Backend` and `backend` are
the same name, `409`); empty or longer than 64 → `400`. The name is normalized to Unicode NFC; control characters
(`\n`, `\t`, etc.), invisible characters (zero-width, BOM) and text direction characters (`U+202E`, etc.) → `400`. Changing the case of your own group's name is allowed.
Description — up to 1024 characters. The list is sorted by name. Audit: `create_group`, `update_group`
(`detail`: `renamed from <old name>` on rename), `delete_group`; resource `group:<name>`.

```sh
curl -s -H "$J" -u "$ADMIN" -X POST $A/api/v1/groups -d '{"name":"Backend","description":"Backend services"}'
curl -s -u alice:PASSWORD $A/api/v1/groups
curl -s -H "$J" -u "$ADMIN" -X PUT $A/api/v1/groups/3 -d '{"name":"Platform"}'
curl -s -u "$ADMIN" -X DELETE $A/api/v1/groups/3
```

---

## Project members

Members are users and user groups. Changing them needs the `members` action (included in `manage`).

| Method | Path | Permissions |
|---|---|---|
| GET | `/api/v1/projects/{name}/members` | `read` |
| POST | `/api/v1/projects/{name}/members` | `members`; `{username` or `user_id, role}` → `201`; already a member → `409` |
| PUT | `/api/v1/projects/{name}/members/{user_id}` | `members`; `{role}` |
| DELETE | `/api/v1/projects/{name}/members/{user_id}` | `members` → `204` |
| GET | `/api/v1/projects/{name}/group-members` | `read`; `[{project_id, project, group_id, group, role, member_count}]` |
| POST | `/api/v1/projects/{name}/group-members` | `members`; `{group` or `group_id, role}` → `201`; already a member → `409` |
| PUT | `/api/v1/projects/{name}/group-members/{group_id}` | `members`; `{role}` |
| DELETE | `/api/v1/projects/{name}/group-members/{group_id}` | `members` → `204` |

Role: `project_admin`, `maintainer`, `developer`, `guest`, `limited_guest`, or a custom project role
`custom:<name>`. A role can be granted only if the caller holds all of its actions in this project (`403`).
All members of a group get the group's role. The last `project_admin` — a user or a non-empty group — cannot be
demoted or removed (`409`). The authentication cache is flushed on every change. Group audit:
`add_group_member`, `update_group_member`, `remove_group_member`.

```sh
curl -s -H "$J" -u alice:PASSWORD -X POST $A/api/v1/projects/team/members -d '{"username":"bob","role":"developer"}'
curl -s -H "$J" -u alice:PASSWORD -X PUT $A/api/v1/projects/team/members/3 -d '{"role":"maintainer"}'
curl -s -u alice:PASSWORD -X DELETE $A/api/v1/projects/team/members/3
curl -s -H "$J" -u alice:PASSWORD -X POST $A/api/v1/projects/team/group-members -d '{"group":"team-a","role":"developer"}'
```

---

## Robot accounts (service accounts)

As in Harbor v2: project robots (`robot$<project>+<name>`) and system robots (`robot$<name>`). The prefix and the
separator are set by an administrator (`robot_name_prefix`, `robot_name_separator` in `/api/v1/admin/settings`),
for example `robot-<project>-<name>` / `robot-<name>`. The template applies on creation; the `name` field of the
responses is always the full name (the login), and the response shape does not depend on the template. A robot is
identified by its exact full name (the name is never parsed), so a full name equal to another robot's or a user's
→ `409`.
The secret is returned **only** on creation and on secret refresh:

```json
{"id":5,"name":"robot$team+ci","secret":"q3V...","expires_at":"2026-11-20T10:00:00Z"}
```

All other responses contain no secret (and no secret hash):

```json
{"id":5,"name":"robot$team+ci","description":"CI","level":"project","project_id":1,
 "permissions":[{"project":"team","project_id":1,"actions":["read","pull","push"]}],
 "disabled":false,"expires_at":"2026-11-20T10:00:00Z","expired":false,"created_at":"..."}
```

Create/update body:

| Field | Description |
|---|---|
| `name` | on creation only; `^[a-z0-9]+(?:[._-][a-z0-9]+)*$`, up to 63 characters |
| `description` | description |
| `duration_days` | lifetime in days; `-1` — never expires; not specified or `0` — 30 days; on PUT the lifetime is counted again from the current moment |
| `permissions` | `[{project, actions:[...]}]`, actions from `read, pull, push, delete, scan` (`manage`, `policy`, `members`, `robots`, `settings` → `400`) |
| `disabled` | disable the robot |

Project robot: all permissions are forcibly bound to its project (`project` may be omitted;
another project → `400`). System robot: `project` is `"*"` (all projects) or the name of an existing project.
The server stores the project's `project_id` along with the name (the field appears in responses), and the permission applies only to
that project: when the project is deleted, system robots' permissions on it are deleted, and a new project with the same name
does not get them.
Only users (not robots) can manage robots: project robots require `robots`, system robots require `system_robots`. A project robot's
permissions cannot exceed the creator's own actions in that project (`400`).
A disabled or expired robot fails authentication (`401`).

### Project robots (`robots`)

| Method | Path |
|---|---|
| GET | `/api/v1/projects/{name}/robots` |
| POST | `/api/v1/projects/{name}/robots` → `201` + secret |
| GET | `/api/v1/projects/{name}/robots/{id}` |
| PUT | `/api/v1/projects/{name}/robots/{id}` |
| DELETE | `/api/v1/projects/{name}/robots/{id}` → `204` |
| POST | `/api/v1/projects/{name}/robots/{id}/refresh` → new secret; the old one stops working |

```sh
curl -s -H "$J" -u alice:PASSWORD -X POST $A/api/v1/projects/team/robots \
  -d '{"name":"ci","description":"GitLab CI","duration_days":90,
       "permissions":[{"project":"team","actions":["read","pull","push"]}]}'
# usage
docker login registry.example.com -u 'robot$team+ci' -p "$ANCHORAGE_ROBOT_SECRET"
curl -s -u 'robot$team+ci:'"$ANCHORAGE_ROBOT_SECRET" $A/api/v1/projects/team/artifacts
# disable / new secret / delete
curl -s -H "$J" -u alice:PASSWORD -X PUT $A/api/v1/projects/team/robots/5 -d '{"disabled":true}'
curl -s -u alice:PASSWORD -X POST $A/api/v1/projects/team/robots/5/refresh
curl -s -u alice:PASSWORD -X DELETE $A/api/v1/projects/team/robots/5
```

### System robots (Admin, DevOps, DevSecOps)

| Method | Path |
|---|---|
| GET | `/api/v1/robots` |
| POST | `/api/v1/robots` |
| GET / PUT / DELETE | `/api/v1/robots/{id}` |
| POST | `/api/v1/robots/{id}/refresh` |

```sh
curl -s -H "$J" -u "$ADMIN" -X POST $A/api/v1/robots \
  -d '{"name":"mirror","duration_days":-1,
       "permissions":[{"project":"*","actions":["read","pull"]},{"project":"team","actions":["push"]}]}'
```

### Renaming robots to the template (admin)

`POST /api/v1/admin/robots/rename` with `{"dry_run": true}` (the default when there is no body) returns which
robots would get new names under the **saved** template, changing nothing; `{"dry_run": false}` renames them.
Secrets, permissions and expiry stay; the old names stop working at once. Every rename is an audit entry
`rename_robot` (resource — the new name, `detail` — `renamed from <old name>`). If any new name is taken
(`conflict`: `robot` — by a robot that keeps its name, `user` — by a user, `duplicate` — two robots would get the
same name), nothing is renamed: `409` with the same body. With `dry_run: true` the answer is always `200`;
conflicts show in the rows' `conflict` field and the `conflicts` counter. `robots` lists only robots whose name
changes (`project` for project robots), `unchanged` counts those already matching the template. Robots cannot
call it (`403`).

```sh
curl -s -H "$J" -u "$ADMIN" -X POST $A/api/v1/admin/robots/rename -d '{"dry_run":false}'
```
```json
{"dry_run":false,"prefix":"robot-","separator":"-","unchanged":0,"conflicts":0,
 "robots":[{"id":5,"project":"team","old_name":"robot$team+ci","new_name":"robot-team-ci"},
           {"id":7,"old_name":"robot$mirror","new_name":"robot-mirror"}]}
```

---

## Artifacts

An artifact is a single version: a Docker manifest (`version` = digest), a PyPI release, a Composer package version, a Go module version,
an npm package version.

```json
{"id":42,"project_id":1,"project":"team","format":"docker","name":"web","version":"sha256:ab12...",
 "digest":"sha256:ab12...","size":31457280,"media_type":"application/vnd.oci.image.manifest.v1+json",
 "metadata":{...},"pushed_by":"robot$team+ci","tags":["latest","1.4.0"],
 "created_at":"...","updated_at":"..."}
```

### `GET /api/v1/projects/{name}/artifacts` (`read`)
Parameters: `format` (`docker|pypi|composer|go|npm`), `category` (`images` = docker, `packages` = pypi|composer|go|npm;
any other value → `400`; together with `format` both conditions apply, e.g. `category=images&format=go` returns
an empty list), `q` (name substring; `%`, `_` and `\` are matched literally), `page` (from 1), `page_size` (default 50, maximum 500),
`all=1` — every Docker manifest. For images also `repository` (the exact repository name, e.g.
`tools/composer`), `tag` (a substring of one of the tags, ASCII case-insensitive) and `tagged=1` (tagged images only).

By default Docker images are **top-level** only: a manifest that is not listed by an image index (manifest
list) of the same repository (tagged or not) and is not auxiliary — a BuildKit attestation manifest
(`vnd.docker.reference.type` annotation, platform `unknown/unknown`, in-toto layers) or an OCI referrer
(`subject`: signature, SBOM). A multi-arch image is one row (the index); its platforms and attestations are
shown by `GET /api/v1/artifacts/{id}`. `?all=1` returns every manifest. `total` and the project's
`counts.images` count top-level images; `GET /api/v1/search` filters the same way. Docker items have
`total_size` (an index: its manifest plus its stored platforms, attestations excluded; otherwise `size`),
and an index has `platform_count`.

```sh
curl -s -u alice:PASSWORD "$A/api/v1/projects/team/artifacts?format=pypi&q=requests&page=1&page_size=20"
```
```json
{"items":[...],"total":3,"page":1,"page_size":20}
```

### `GET /api/v1/artifacts/{id}` (`read`)
The artifact with its list of files (`files: [{id, artifact_id, filename, sha256, size, created_at}]`), and for Docker — with tags
and the image structure:

* `image_kind` — `index` (multi-arch), `image` (single platform) or `auxiliary` (an auxiliary manifest);
* `platforms` — the platforms of an index (attestations excluded): `artifact_id` (0 — manifest not uploaded), `digest`,
  `media_type`, `os`, `architecture`, `variant`, `size`, `config`, `created`, `scan` (as in lists) and `layers`;
* `attestations` — auxiliary manifests: attestation entries of the index and OCI referrers of the image and its platforms:
  `digest`, `type` (`provenance`, `sbom`, `signature` or `attestation` — mixed/unknown), `types`,
  `for_digest` (the image described), `artifact_id`, `size`;
* `layers` — the layers of a single-platform image (`digest`, `size`, `media_type`, `foreign` for external ones), `config`,
  `os`, `architecture`, `variant`, `created` (build time from the config; absent for rows stored before this version).

The `scan` report of an index is the report of the platform the scanner picks (`linux/amd64`, otherwise the first).

```json
{"id":7,"format":"docker","name":"app","digest":"sha256:idx…","size":1205,"total_size":59811840,"platform_count":2,
 "tags":["latest"],"scan":{"status":"success","summary":{"CRITICAL":0,"HIGH":2,"MEDIUM":5,"LOW":1,"UNKNOWN":0},"max_score":8.8},
 "image_kind":"index","layers":[],
 "platforms":[{"artifact_id":5,"digest":"sha256:amd…","media_type":"application/vnd.oci.image.manifest.v1+json",
   "os":"linux","architecture":"amd64","size":31457280,"config":"sha256:cfg…","created":"2026-10-01T12:00:00Z",
   "scan":{"status":"success","summary":{"CRITICAL":0,"HIGH":2,"MEDIUM":5,"LOW":1,"UNKNOWN":0},"max_score":8.8},
   "layers":[{"digest":"sha256:l1…","size":31457000,"media_type":"application/vnd.oci.image.layer.v1.tar+gzip"}]}],
 "attestations":[{"artifact_id":6,"digest":"sha256:att…","type":"attestation","types":["provenance","sbom"],
   "for_digest":"sha256:amd…","size":1840}]}
```

### Image repositories: `GET /api/v1/projects/{name}/repositories` (`read`)
The images of a project grouped by name (like repositories in Harbor): one row per repository, over its top-level
images (attestations and the platforms of indexes are not counted; a repository holding only auxiliary manifests
is not listed). One aggregating query per page. Parameters: `q` (name substring, ASCII case-insensitive), `sort` —
`updated` (default, most recently built first), `name` (alphabetical), `size` (largest first; any other value →
`400`), `page` (from 1), `per_page` (default 50, maximum 500; `page_size` is accepted too).

Fields: `artifact_count` — top-level images (tagged or not), `tag_count` — tags, `size` — the sum of the images'
`total_size` (shared layers are counted in every image, no deduplication), `updated_at` and `pushed_by` — the most
recently pushed image, `latest` — the most recently pushed **tagged** image (the most recent untagged one when
nothing is tagged): `artifact_id`, `digest`, `tags`, `scan` (as in the artifact list); `max_score` — the highest
CVSS score of the latest reports of all images of the repository (`null` — unknown / no findings). The UI shows the
CVE wax seals of the `latest` image and «max X» of the repository.

`GET /api/v1/projects/{name}/repositories/{repo}` — one repository (the name may contain `/`), `404` if there is
none. The images of a repository — `GET /api/v1/projects/{name}/artifacts?category=images&repository={repo}`.

`DELETE /api/v1/projects/{name}/repositories/{repo}` (`delete`) deletes every manifest of the repository: first
the top-level images (one `delete` audit event each, as `DELETE /api/v1/artifacts/{id}`, with the tags in the
detail), then the remaining platforms and auxiliary manifests. Tags go with their manifests, blobs are reclaimed
by GC. The response is `200` `{"repository","images","manifests"}`; `404` if the repository has no manifests.

```sh
curl -s -u alice:PASSWORD "$A/api/v1/projects/global/repositories?q=comp&sort=updated&per_page=20"
curl -s -u alice:PASSWORD -X DELETE $A/api/v1/projects/global/repositories/tools/composer
```
```json
{"items":[{"name":"composer","artifact_count":3,"tag_count":4,"size":412000000,
  "updated_at":"2026-10-20T09:12:00Z","pushed_by":"robot$global+ci","max_score":9.8,
  "latest":{"artifact_id":71,"digest":"sha256:idx…","tags":["2","2.10.3"],
    "scan":{"status":"success","summary":{"CRITICAL":0,"HIGH":2,"MEDIUM":5,"LOW":1,"UNKNOWN":0},"max_score":8.8}}}],
 "total":2,"page":1,"per_page":20}
```

### `DELETE /api/v1/artifacts/{id}` (`delete`)
Deletes the record and the package files from storage; for Docker only the records (manifest and tags) are deleted,
blobs are freed by GC. Response `204`, a `delete` event in the audit log.

```sh
curl -s -u alice:PASSWORD -X DELETE $A/api/v1/artifacts/42
```

### Scanning (scan module)
These routes are implemented by the scanner module:

- `POST /api/v1/artifacts/{id}/scan` (`scan`) — enqueue, `202`; a manifest that is not a container image
  (attestation, signature, SBOM, OCI artifact) is not scanned — `409`;
- `GET /api/v1/artifacts/{id}/vulnerabilities` (`read`) — `{report, last_success, vulnerabilities:[...]}`,
  filters `severity=HIGH,CRITICAL`, `min_severity=MEDIUM`, `min_score=7.5`. Each finding contains
  `score` (CVSS base score 0–10, or `null` if unknown) and `score_source`: `cvss_v3` / `cvss_v2`
  (computed from the OSV vector), `nvd` / `ghsa` / `redhat` / … (vendor score from Trivy), `ghsa` (OSV
  `database_specific`) or `severity` — a representative score by severity when there is no own score (CRITICAL 9.0,
  HIGH 7.5, MEDIUM 5.0, LOW 2.5; UNKNOWN has no score). CVSS v4 vectors are not computed — the severity-based
  score is used for them. The report (`report`) includes `max_score`. Sorting: severity, then score.
  Findings stored before scores were introduced have `score: null` until rescanned;
- `POST /api/v1/projects/{name}/scan` (`scan`) — scan all artifacts of the project (except auxiliary
  manifests), `{"queued": N}`;
- `GET /api/v1/scanners` — list of scanners and their availability.

---

### The `scan` field in artifact lists

Items of `GET /api/v1/projects/{name}/artifacts`, `GET /api/v1/search` and the `GET /api/v1/artifacts/{id}` response
contain the artifact's latest scan report (any status) or `null` if the artifact has not been scanned:

```json
"scan":{"status":"success","scanner":"trivy","finished_at":"2026-10-22T10:00:00Z",
        "summary":{"CRITICAL":0,"HIGH":2,"MEDIUM":5,"LOW":1,"UNKNOWN":0},"max_score":8.8}
```

`max_score` — the highest CVSS score among the report's findings (`null` if there are no findings, scores are unknown, or
the report is not successful).

`status` — `pending|running|success|error`; `finished_at` — `null` until the scan finishes. `summary` always
has all five keys (0 if there are no findings). Reports are loaded with a single query for the whole page.

---

## Packages by ecosystem

Packages (PyPI, Composer, Go, npm) from all projects where the caller has `read` (anonymous — public only),
grouped by ecosystem and name. Ecosystems: `php` (format `composer`), `go` (`go`), `python` (`pypi`),
`node` (`npm`).

### `GET /api/v1/ecosystems`

```json
[{"id":"php","title":"PHP · Composer","format":"composer","packages":12,"versions":57,"vulnerable":2},
 {"id":"go","title":"Go","format":"go","packages":3,"versions":9,"vulnerable":0},
 {"id":"python","title":"Python · PyPI","format":"pypi","packages":8,"versions":20,"vulnerable":1},
 {"id":"node","title":"Node.js · npm","format":"npm","packages":30,"versions":41,"vulnerable":3,"frameworks":{"vue":12}}]
```

`packages` — the number of distinct names, `versions` — the number of versions (artifacts) in visible projects,
`vulnerable` — the number of packages whose `latest` version has findings in its last successful scan (the same ones
marked `"vulnerable": true` in the list).
`frameworks` (`node` only) — the number of packages whose latest version carries a framework marker (`vue`).

### `GET /api/v1/ecosystems/{id}/packages?q=&page=&page_size=&sort=`

With `summary=1`, `older` is an empty array. The version count, repositories and latest version information are unchanged. Use the package detail endpoint or omit this parameter to get the full history.

`q` — name substring; `page` from 1; `page_size` — default 50, maximum 200;
`sort` — `name` (default), `updated` (last change, newest first), `usage` (number of distinct
consumer projects and images in `used_by`, descending; computed as an SQL aggregate over rows visible to the
caller only). Unknown ecosystem → `404`, unknown `sort` → `400`.
`framework=vue` (`node` only) keeps the packages whose latest version is marked Vue; the response then has
`frameworks_total` — counters for every framework — and items have `frameworks`. An unknown framework or the
filter on another ecosystem → `400`. `vulnerable=1` (or `true`) keeps only vulnerable packages; the response always
has `vulnerable_total` — the number of vulnerable packages among all that match `q` and `framework` (not just the page).

```json
{"items":[{
  "name":"acme/log",
  "latest":{"version":"1.10.0","version_normalized":"1.10.0.0","artifact_id":42,"project":"shared","pushed_at":"...","size":10240,
            "scan":{"status":"success","scanner":"osv","finished_at":"...","summary":{"CRITICAL":0,"HIGH":1,"MEDIUM":0,"LOW":0,"UNKNOWN":0}}},
  "latest_any":{"version":"2.0.0-RC1","version_normalized":"2.0.0.0-RC1","artifact_id":43, ...},
  "versions_count":4,
  "older":[{"version":"2.0.0-RC1", ...},{"version":"1.2.0","version_normalized":"1.2.0.0","artifact_id":41,"project":"shared","pushed_at":"...","size":10100,"scan":null}, ...],
  "repositories":["shared"],
  "used_by":{
    "projects":[{"name":"billing","kind":"service","outdated":true,
                 "versions":[{"version":"1.2.0","version_normalized":"1.2.0.0","outdated":true}]}],
    "images":[{"project":"billing","repository":"api","tags":["latest"],"digest":"sha256:...","artifact_id":77,
               "version":"v1.10.0","version_normalized":"1.10.0.0","outdated":false}]},
  "vulnerable":true}],
 "page":1,"page_size":50,"total":1,"vulnerable_total":1}
```

The UI groups `used_by.images` by repository (`project`/`repository`): one chip per repository with the package
versions and the number of builds; the API returns individual images.

* Versions are ordered by the ecosystem's rules (PEP 440 for Python, the Composer normalized version — `dev-*`
  branches below any numbered version, semver for Go); for equal versions in different repositories — the newer upload wins.
* `latest` — the highest **stable** version if there is one, otherwise the highest overall. Unstable:
  PEP 440 pre/dev (`1.0rc1`, `1.0b2`, `1.0.dev1`); Composer `dev-*`, `*-dev`, `alpha` / `beta` / `RC`
  (`patch` is stable); Go with a pre-release part, including pseudo-versions.
  `latest_any` — the highest version, only if it is newer than `latest` (pre-release / dev); otherwise the field is absent.
  `older` — all versions except `latest`, newest first (including `latest_any`); each has `scan`.
* `version_normalized` (on every version and usage) — the normalized form according to the ecosystem's rules:
  PEP 440 canonical (`1.0`, `1.0.0`, `v1.0` → `1`), the Composer normalized version (`v6.4.1` → `6.4.1.0`),
  Go semver as is; `""` — the version is invalid for the ecosystem. Equal versions have equal forms.
* `used_by.projects` — projects whose **project robots** downloaded the package's files; `versions` — which versions
  (newest first; objects `{version, version_normalized, outdated}`); `outdated` on a project — the newest of the
  versions it downloaded is older than `latest`;
  `used_by.images` — images whose inventory (Trivy, on a successful scan) contains a package with this name;
  `version` — the version in the image, even if it does not exist in Anchorage. Untagged child manifests of a multi-arch index
  do not duplicate the index. `outdated` — the version in the image is older than `latest` (compared on the server by the
  ecosystem's rules; an invalid version — `false`); `inventory_truncated: true` — the image inventory is incomplete (more than
  20,000 packages or Trivy output larger than 64 MiB).
* `vulnerable` — the last successful scan of the latest version has findings.

### `GET /api/v1/ecosystems/{id}/packages/{name}`

`name` may contain `/` (`acme/log`, `github.com/acme/log`); for Python the name is normalized (PEP 503),
for Composer it is lowercased. The response is the same item plus:

```json
"versions":[{"version":"1.10.0","artifact_id":42,"project":"shared","pushed_at":"...","size":10240,"scan":{...},
             "used_by":{"projects":[{"name":"billing","kind":"service","outdated":false}],"images":[...]}}, ...],
"recent_downloads":[{"principal":"robot$billing+ci","principal_kind":"robot","project":"billing","version":"1.2.0","last_seen":"...","downloads":14},
                    {"principal":"alice","principal_kind":"user","project":null,"version":"1.10.0","last_seen":"...","downloads":1},
                    {"principal":"—","principal_kind":"user","aggregated":true,"project":null,"version":"1.10.0","last_seen":"...","downloads":7}]
```

`versions` — all versions (newest first) with `used_by` for exactly that version (images — by version equality, taking
the ecosystem's normalization into account). `recent_downloads` — up to 50 latest download records: `project` — the project
of the project robot that downloaded it, `null` for users, system robots and anonymous users; `principal_kind` —
`user` / `robot` / `anonymous`. The principal's name is visible only to the administrator, to the principal itself and (for
project robots) to readers of the consumer project; other principals are collapsed into a row
`"principal":"—"`, `"aggregated":true` (summed per version and principal kind). For anonymous users `recent_downloads`
is always `[]`. A package with no visible versions → `404` (anonymous — `401`).

For `node` the response also has `npm` — data of the latest version: `version`, `description`, `license`, `keywords`,
`homepage`, `dependencies`, `peer_dependencies`, `optional_dependencies`, `deprecated`, `frameworks`,
`lock_file` and `locked_dependencies` (how many dependencies were taken from the lock file for scanning), `proxied` and
`dist_tags` — `{"<repository>":{"latest":"1.2.0",...}}`.

**Visibility.** Only artifacts, consumer projects, images and download records from projects
where the caller has `read` are used: a download by a robot of someone else's private project is shown neither in `used_by` nor
in `recent_downloads`.

**Data sources.** Downloads of package files (`/repository/pypi/.../packages/...`, Composer `dist` and
`proxy-dist`, Go `.zip` / `.mod`; only a full `GET` with a `200` response — not `HEAD`, not `Range` (`206`), not
`304`) are recorded asynchronously in `package_usage` (artifact, consumer project, principal kind and name,
first/last download, counter; the user name `anonymous` and names with the robot prefix (`robot$…` and the template's current prefix) are
reserved for users); when the queue overflows, events
are dropped. The image inventory (`image_packages`) is replaced on every successful Trivy scan; packages with a name longer than
214 bytes, a version longer than 128, control / bidi / zero-width characters, or a name invalid for the
ecosystem (PEP 508, `vendor/package`, Go module path) are dropped.

---

## npm registry

The npm registry protocol (`/repository/npm/{project}/`, not `/api/v1`) for npm, yarn (v1, berry) and pnpm.
`{pkg}` is `name`, `@scope%2fname` or `@scope/name`. Authentication — Basic (`_auth` in `.npmrc`) or
`Authorization: Bearer <base64 user:password>` (`_authToken`), robot secrets included.

| Method and path | Permission | Purpose |
|---|---|---|
| `GET /{pkg}` | `pull` | packument; `Accept: application/vnd.npm.install-v1+json` — abbreviated format, otherwise full (with `_rev`, `time`, `readme`) |
| `GET /{pkg}/{version\|tag}` | `pull` | version manifest |
| `GET /{pkg}/-/{name}-{version}.tgz` | `pull` | tarball (`prevent_vulnerable` policy → `412`, downloads recorded) |
| `PUT /{pkg}` | `push` | `npm publish`: exactly one semver version and one tarball (base64, up to 160 MiB); `integrity`/`shasum` and the tarball's `package.json` must match the document; an existing version → `409`; quota → `413` |
| `PUT /{pkg}/-rev/{rev}` | `push` (+`delete` to remove versions) | packument update: versions missing from the document are deleted; `deprecated`, dist-tags |
| `DELETE /{pkg}/-rev/{rev}` | `delete` | unpublish the whole package (and release the name) |
| `DELETE /{pkg}/-/{file}/-rev/{rev}` | `delete` | delete a version by its tarball |
| `GET\|PUT\|DELETE /-/package/{pkg}/dist-tags[/{tag}]` | `pull` / `push` | dist-tags (`latest` cannot be removed) |
| `PUT /-/user/org.couchdb.user:{name}` | — | `npm login --auth-type=legacy`: checks the password, answers `{"token":"<base64 user:password>"}` |
| `GET /-/whoami`, `GET /-/ping`, `GET /-/v1/search?text=` | `pull` | utility |
| `POST /-/npm/v1/security/advisories/bulk` | `pull` | `npm audit` from OSV data |

Package metadata (`dependencies`, `bin`, `engines`, etc.) is taken from the `package.json` inside the tarball, not
from the client's document. Proxy (`npm_proxy_url`): packages missing from the project are requested from the upstream
(abbreviated packument, cached for 2 minutes in memory, with a copy in storage for when the upstream is down), tarball
links are rewritten to Anchorage, a tarball is checked against its `integrity` on the first download and stored
(`502` on a mismatch). Names with versions published in the project and every name of their scope are never
requested upstream. Audit actions: `push`, `delete`, `proxy_fetch`, `npm_dist_tag`, `npm_deprecate`,
`npm_unpublish`, `npm_login`.

---

## Search

### `GET /api/v1/search?q=&format=&category=&limit=`
Search for components by name substring across all projects where the caller has `read`
(anonymous — public only; users — internal as well). `category` — as in the artifact list
(`images|packages`). `limit` — default 100, maximum 500.

```sh
curl -s -u alice:PASSWORD "$A/api/v1/search?q=log&format=go"
```
```json
{"items":[{"id":7,"project":"team","format":"go","name":"example.com/log","version":"v1.2.0", ...}],"total":1}
```

---

## Audit

### `GET /api/v1/audit`
Without `project` — the full log (Admin, DevOps, DevSecOps, InfoSec). With `project` — the project's events (requires `manage`
or one of these roles; not available to robots).
Unlike other endpoints, here an invisible or non-existent project yields `403` (`401` for anonymous users)
rather than `404`; an admin gets `404` for a non-existent project.

Parameters (all optional, combined with AND):

| Parameter | Value |
|---|---|
| `project` | project name |
| `category` | `actions` — actions, `logins` — sign-ins and sign-outs (`login`, `login_failed`, `logout`, `sso_login`, `sso_login_failed`, `ldap_login`, `ldap_login_failed`); empty or `all` — everything |
| `user` | substring of the user / robot name |
| `action` | exact action names, comma-separated (`push,delete`) |
| `q` | substring in `resource` or `detail` (the characters `%` and `_` are matched literally) |
| `from`, `to` | inclusive time bounds: RFC 3339 (`2026-10-01T00:00:00Z`) or a date `YYYY-MM-DD` (for `to` — until the end of the day, UTC) |
| `page`, `page_size` | page (from 1) and its size (default 50, maximum 500; `limit` is a synonym for `page_size`) |

Response (newest entries first):

```sh
curl -s -u "$ADMIN" "$A/api/v1/audit?category=logins&user=alice&from=2026-10-01&page=1&page_size=50"
curl -s -u alice:PASSWORD "$A/api/v1/audit?project=team&action=lifecycle_delete"
```
```json
{"items":[{"id":120,"at":"...","username":"alice","project_id":1,"action":"create_robot",
  "resource":"robot$team+ci","detail":"team:read,pull,push"}],
 "total":1,"page":1,"page_size":50}
```

Compatibility: `?legacy=1` returns the old format — an array of the latest `limit` entries (default 100,
maximum 1000) without filters.

Recorded actions: `create_project`, `update_project`, `delete_project`, `add_member`, `update_member`,
`remove_member`, `create_robot`, `update_robot`, `refresh_robot_secret`, `delete_robot`, `create_user`,
`update_user`, `delete_user`, `change_password`, `delete`, `gc`, `create_group`, `update_group`, `delete_group`
(without `project_id`, visible only in the full log), `set_project_group`, `set_composer_proxy`, as well as `push` and `scan`
from the format and scanner modules; operations: `update_settings`, `retention` (user `system`, how much was
deleted), `update_lifecycle`, `lifecycle_delete` (each deleted manifest), `lifecycle_run`,
`lifecycle_manual_run`, `create_notification_channel`, `update_notification_channel`,
`delete_notification_channel`, `test_notification_channel`, `update_notifications`, `export_vulnerabilities`;
projects: `set_project_kind`, `set_project_visibility`, `set_npm_proxy`, `set_go_proxy`, `project_owner`; robots: `rename_robot`;
imports and watches: `image_import_start` (the request), `image_import` (the job's outcome), `watch_create`,
`watch_update`, `watch_delete`, `upstream_new_version` (user `system`); packages: `proxy_fetch`,
`composer_release_name`, `npm_dist_tag`, `npm_deprecate`, `npm_unpublish`, `npm_login`; sign-ins — see
`category=logins` and "Sign-in and sessions".

---

## Operational settings (admin)

### `GET /api/v1/admin/settings`, `PUT /api/v1/admin/settings`

```json
{"audit_retention_days":365,"scan_report_retention_days":180,"notification_log_retention_days":90,
 "lifecycle_default":{"enabled":false,"keep_days":90,"keep_min":10,"exclude_tags":["latest"],"include_tags":[]},
 "lifecycle_interval_hours":24,"ui_language":"ru","robot_name_prefix":"robot$","robot_name_separator":"+"}
```

`PUT` is a partial update: only the passed keys change; `lifecycle_default` is merged field by field
(`exclude_tags` is replaced as a whole). Unknown keys and out-of-range values → `400`, nothing changes.

| Field | Range | Meaning |
|---|---|---|
| `audit_retention_days` | 0–36500 | keep audit log entries for N days (0 — forever) |
| `scan_report_retention_days` | 0–36500 | keep scan reports for N days; an artifact's latest report and latest successful report are never deleted (the blocking policy and the UI rely on them); `pending`/`running` are not deleted |
| `notification_log_retention_days` | 0–36500 | keep the notification log for N days |
| `lifecycle_default` | see below | image cleanup rule for projects in `inherit` mode |
| `lifecycle_interval_hours` | 1–720 | how often to run scheduled image cleanup |
| `ui_language` | `ru`, `en` | the default UI language |
| `robot_name_prefix` | 2–32 characters `[a-z0-9._-]`, starting with a letter, ending with `-`, `_`, `.` or `$` | the name prefix of new robots (default `robot$`) |
| `robot_name_separator` | `+` or 1–3 of `-`, `_`, `.` | the separator between project and name (default `+`) |

Robot name template: a system robot is `<prefix><name>`, a project robot `<prefix><project><separator><name>`.
A new template applies to new robots only; existing ones are renamed by a separate call,
`POST /api/v1/admin/robots/rename`. A prefix that existing user names start with → `409` (the message lists up to
5 of them); once saved, no user with that prefix (nor with `robot$`) can be created.

Cleanup of old records runs once an hour (and at startup); if anything is deleted, `retention` is written to the audit log.

---

## Limits and quotas (admin)

Request limits, Docker upload session caps and the default project quota change at run time, without a restart:
values set in the web UI override the server configuration (`limits.*`, `projects.default_quota_bytes`), and a
project's limits override the global values for that project. In every number `0` means inherit (the configuration
or the global value) and a negative one no limit (stored as `-1`). Other replicas pick changes up within 15 seconds.
Changes are audited (`update_limits`).

### `GET /api/v1/admin/limits`, `PUT /api/v1/admin/limits` (admin)

The response: `settings` — the stored values, `base` — the configuration values, `effective` — the values in force
(`0` means no limit), `throttled` — `429` refusals since start by reason (`ip_rate`, `rate`, `ip_concurrency`,
`concurrency`, `ip_uploads`). `PUT` takes the `settings` fields (or the whole `GET` response) and changes only those given:

| Field | What it limits |
|---|---|
| `enabled` | `true` / `false` — turn request limits on / off in an emergency; `null` — as configured |
| `ip_rps`, `ip_burst` | requests per second and burst per IP (before sign-in) |
| `max_concurrent_per_ip`, `max_uploads_per_ip` | concurrent requests and uploads per IP |
| `max_concurrent` | concurrent requests per replica |
| `api_rps` / `api_burst`, `registry_rps` / `registry_burst`, `expensive_rps` / `expensive_burst` | budgets per user or robot: REST API, registry and packages, expensive operations |
| `robot_factor`, `user_factor` | budget multipliers (`0` — as configured; negative — `400`) |
| `upload_sessions_per_principal`, `upload_sessions_per_project` | concurrent Docker upload sessions per user/robot in a project and per project |
| `default_project_quota_bytes` | quota of projects without their own (`quota_bytes: 0`), bytes |

```bash
curl -s -u admin:PASSWORD -X PUT $A/api/v1/admin/limits -H 'Content-Type: application/json' \
  -d '{"max_uploads_per_ip":512,"default_project_quota_bytes":214748364800}'
```

### `GET /api/v1/projects/{name}/limits` (`settings`), `PUT` (`manage_projects`)

Project limits: `registry_rps`, `registry_burst` — the budget of every user or robot for this project's Docker
registry and package repositories (separate from the global one, no multipliers); `upload_sessions_per_principal`,
`upload_sessions_per_project` — Docker upload sessions. The response also has `effective` (values in force),
`global` (global values for comparison) and `can_edit`. Only administrators and DevOps (`manage_projects`) change
project limits: a project administrator gets `403`, because limits weaken the server's protection.

```bash
curl -s -u admin:PASSWORD -X PUT $A/api/v1/projects/likezaim67/limits -H 'Content-Type: application/json' \
  -d '{"registry_rps":1000,"upload_sessions_per_principal":1024}'
```

---

## Image lifecycle (cleanup, like retention in Harbor)

The rule is applied to each Docker repository of the project separately:

1. manifests are ordered by last push (the time the manifest was uploaded or a tag was last moved to
   it);
2. the `keep_min` newest are **always** kept, even if they are older than `keep_days` ("if there are no new ones — how many
   copies to keep");
3. the rest are deleted if their last push is older than `keep_days` days (`keep_days: 0` — no age
   limit, i.e. nothing is deleted);
4. a manifest with a tag matching any `exclude_tags` pattern (`*` — any sequence of characters,
   case-sensitive: `latest`, `release-*`, `v*.*`) is never deleted;
5. child manifests of a multi-arch index are not deleted on their own and do not count towards `keep_min`: they
   are deleted together with the index if they have no tag of their own and are not used by another (remaining) index;
   for nested indexes — at all levels (children are deleted explicitly after their parents, in nesting order);
6. signatures / attestations / SBOMs — manifests with `subject` and manifests with an old-scheme cosign tag
   `sha256-<hex>.sig|.att|.sbom` (subject — `sha256:<hex>`) — are not ranked and do not count towards `keep_min`.
   Such a manifest of a kept image is never deleted (with any tags); a manifest of a deleted image
   is deleted together with it unless one of its tags matches `exclude_tags` (the cosign tag itself does not protect it).
   If the subject is not in the repository, the manifest is ranked as a regular one.

If `include_tags` is set (the same patterns as `exclude_tags`), the rule covers **only** manifests that have a
tag matching one of the patterns (for example `*dev*`, `team-dev*`) — rotation of the chosen images; everything
else, including untagged manifests, is left alone, and `keep_days`, `keep_min` and `exclude_tags` apply within that
subset. An empty `include_tags` means the rule covers the whole project.

Deletion follows the same path as `DELETE /v2/<name>/manifests/<digest>`: the artifact row, its tags,
scan reports and blob references are deleted; each top-level manifest is written to the audit log as `lifecycle_delete`,
and the summary as `lifecycle_run` ("manifests deleted: N (with children: M)"). Space in
storage is freed by the next garbage collection (`gc.interval` or `POST /api/v1/system/gc`). Packages
(PyPI, Composer, Go) are **not affected** by the rule.

### `GET /api/v1/projects/{name}/lifecycle` (`settings`)
```json
{"mode":"inherit","keep_days":90,"keep_min":10,"exclude_tags":["latest"],"include_tags":[],
 "effective":{"enabled":false,"keep_days":90,"keep_min":10,"exclude_tags":["latest"],"include_tags":[]},
 "global":{"enabled":false,"keep_days":90,"keep_min":10,"exclude_tags":["latest"],"include_tags":[]}}
```
`mode`: `inherit` — `lifecycle_default` from the global settings applies; `custom` — the project's own values
(enabled); `disabled` — nothing is deleted in the project. `effective` — the resulting rule, `global` — the current
global one. The project's own values are kept even with `inherit` / `disabled`.

### `PUT /api/v1/projects/{name}/lifecycle` (`settings`)
Partial update `{mode?, keep_days?, keep_min?, exclude_tags?, include_tags?}` (the `effective` / `global` fields may be
sent back — they are ignored). The response is the same as for `GET`. Validation errors → `400`.

### `POST /api/v1/projects/{name}/lifecycle/preview` (`settings`)
What the rule would delete right now. The body is optional; if `{mode?, keep_days?, keep_min?, exclude_tags?, include_tags?}` is passed,
the calculation uses these (not yet saved) values.
```json
{"enabled":true,"policy":{"enabled":true,"keep_days":30,"keep_min":1,"exclude_tags":["latest"],"include_tags":["*dev*"]},
 "delete":[{"repository":"app","digest":"sha256:…","tags":["1.0"],"pushed_at":"2026-03-01T10:00:00Z","size":31457280},
           {"repository":"app","digest":"sha256:…","tags":[],"pushed_at":"…","size":1024,"child":true}],
 "keep":12,"freed_bytes":28311552}
```
`child: true` — a child manifest removed together with its index; `referrer: true` — a signature/SBOM of an image being
deleted. `freed_bytes` is an estimate: layers and manifest bodies not referenced by the remaining manifests of the project
(layers shared with other projects stay on disk). The calculation runs even when the rule is disabled (`enabled: false`).

### `POST /api/v1/admin/lifecycle/run` (admin)
Body `{"dry_run": true|false}` (no body — `false`). Processes all projects with images and an enabled
resulting rule; on schedule the same is done every `lifecycle_interval_hours` on behalf of `system`.
```json
{"dry_run":true,"deleted":3,"freed_bytes":52428800,
 "projects":[{"project":"svc","policy":{…},"deleted":3,"kept":10,"freed_bytes":52428800,
              "items":[…only with dry_run…],"error":""}]}
```

---

## Notifications

Channels: `telegram`, `slack`, `bitrix24`, `webhook`. Global channels (admin) receive events from all projects
that have `inherit_global` enabled; project channels (`settings`) — only events of their own project.

Events (`events`): `scan_vulnerable` — a scan finished and found vulnerabilities with
`score >= min_score` (one message per report and channel; not resent for the same report);
`policy_block` — a download was blocked by the vulnerability policy (at most once an hour per artifact);
`upstream_new_version` — a watch found a new version of an image or package (see "Image imports and
version watches").

Message (in Russian): project, image/package, number of findings by severity (with a score not below the channel's threshold),
maximum score, the 5 most dangerous CVEs with scores and fixed versions, a link to the artifact in
the UI (`external_url`). Telegram — `parse_mode=HTML`, Slack — mrkdwn, Bitrix24 — BB code; all
user-supplied strings are escaped.

### Channel
```json
{"id":3,"project":null,"type":"telegram","name":"Security","enabled":true,"min_score":7.0,
 "events":["policy_block","scan_vulnerable"],
 "config":{"bot_token":{"set":true},"chat_id":"-1001234567890","message_thread_id":null},
 "created_at":"…","updated_at":"…"}
```

| `type` | `config` (secrets marked with *) |
|---|---|
| `telegram` | `bot_token`* (`123456:ABC…` from @BotFather), `chat_id` (a number or `@channel`), `message_thread_id` (forum topic, optional) |
| `webhook` | `url` (http/https), `secret`* (HMAC key), `headers` (optional, up to 10 headers; values are secrets*) |
| `slack` | `webhook_url`* (Incoming Webhook, https only) |
| `bitrix24` | `webhook_url`* (inbound webhook `https://portal.bitrix24.ru/rest/1/<key>/`, https only, `im` permission), `dialog_id` (`chat123` or a user id) |

Secrets are stored encrypted (`secret_key`) and are **never returned**: instead of the value — `{"set": true|false}`.
On `PUT` the secret is kept if the field is not passed, is `null`, or this object is passed; a string replaces it.
`headers` values are returned the same way: `{"Authorization":{"set":true}}`. On `PUT` without `headers` all headers
are kept; a passed object defines the full set: a string — a new value, `null` or `{"set":true}` —
the previous value of that header (for an unknown name — `400`), missing names are removed, `{}`/`null`
remove all. `webhook_url` (Slack, Bitrix24) and `url` addresses are stored in canonical form.
If a webhook's recipient changes (scheme, host or port of `url`), a configured `secret` must be passed
again as a string (an empty string disables signing), and `headers` must be passed with string values (or `{}`);
otherwise `400`.
`min_score` — 0–10 (default 7.0), `events` defaults to `["scan_vulnerable"]`, `name` — 1–100 characters,
no more than 50 channels per project (and 50 global ones). The channel type cannot be changed.

A webhook receives a `POST` with JSON:
```json
{"event":"scan_vulnerable","project":"svc",
 "artifact":{"format":"docker","name":"app","version":"sha256:…","digest":"sha256:…","tags":["1.4.2"]},
 "summary":{"CRITICAL":1,"HIGH":2,"MEDIUM":0,"LOW":0,"UNKNOWN":0},"total":3,"max_score":9.8,"min_score":7,
 "vulnerabilities":[{"id":"CVE-2026-1","score":9.8,"severity":"CRITICAL","package":"openssl",
                     "installed":"3.0.0","fixed":"3.0.9","url":"https://…"}],
 "link":"https://registry.example/#/projects/svc/images?digest=…&repo=app","sent_at":"2026-10-22T10:00:00Z"}
```
`vulnerabilities` — up to 20 findings in descending order of score. For `policy_block`, `reason` and `principal` are added;
for a test message — `"event":"test","test":true`. Headers: `X-Anchorage-Event`;
`X-Anchorage-Delivery: <uuid>` (the same across retries of one delivery — for deduplication); with
a configured `secret` — `X-Anchorage-Signature: t=<unix-time>,v1=<hex(HMAC-SHA256(secret, "<t>." + body))>`
(each attempt is signed with its own time). The receiver computes the HMAC over the raw body, compares it with `v1`
in constant time and rejects requests whose `t` differs from its clock by more than 5 minutes (an example is
in the guide, section "Verifying the webhook signature"). The old `sha256=<hex>` format is not sent.
Bitrix24: `POST <webhook_url>im.message.add.json` with `{"DIALOG_ID", "MESSAGE"}`.

Delivery is asynchronous: a queue of 1000 events (on overflow the event is dropped and logged to the server
log), up to 3 retries with 1/2/4 s pauses on network errors, `429` and `5xx` (`4xx` errors are not retried),
10 s timeout per attempt. Redirects are not followed. SSRF protection: connections are opened only to public
addresses (checked after DNS, including on retries), `slack` and `bitrix24` — https only; for a webhook
into the internal network enable `notifications.allow_private_webhooks` / `ANCHORAGE_NOTIFY_ALLOW_PRIVATE=true`.
The Telegram Bot API address is set with `notifications.telegram_api_url` (trusted; the address check does not
apply to it).

### Global channels (admin)
- `GET /api/v1/admin/notifications/channels` → `[channel]`
- `POST /api/v1/admin/notifications/channels` `{type, name, enabled?, min_score?, events?, config}` → `201` channel
- `PUT /api/v1/admin/notifications/channels/{id}` (partial, without `type`) → channel
- `DELETE /api/v1/admin/notifications/channels/{id}` → `204`
- `POST /api/v1/admin/notifications/channels/{id}/test` → `{"status":"sent"}` or `{"status":"failed","error":"HTTP 403 Forbidden"}` (a single attempt; logged as `test`)
- `GET /api/v1/admin/notifications/log?limit=100` → log of all deliveries

### Project channels (`settings`)
The same routes under `/api/v1/projects/{name}/notifications/channels[/{id}[/test]]` (a channel of another project or
a global one → `404`), plus:
- `GET /api/v1/projects/{name}/notifications` → `{"inherit_global": true}`; `PUT` with the same body — whether to use
  global channels for the project's events (yes by default);
- `GET /api/v1/projects/{name}/notifications/log?limit=` — deliveries of the project's channels. Deliveries of global
  channels (including those about this project's events) and their errors appear only in the administrator's log.

The log's `error` stores only the response status (`HTTP 403 Forbidden`) or the network error reason without
the request address; the recipient's response body is not stored (for Telegram and Bitrix24 — only their API's error field,
as a single line of up to 200 characters).

Log:
```json
[{"at":"…","channel_id":3,"channel_name":"Security","type":"telegram","event":"scan_vulnerable",
  "artifact":"docker:svc/app@sha256:…","artifact_id":42,"status":"sent","error":""}]
```
`status`: `sent`, `failed` (`error` holds the reason, with secrets stripped), `skipped` (already sent for this report).

---

## Image imports and version watches

### Import: `POST /api/v1/projects/{name}/imports` (`push`)

The server copies an image from an external registry into the project (like `skopeo copy`): the manifest or
index, configs and layers are downloaded with sha256 verification and stored through the same path as
`docker push` (tags, child manifests, platforms, `push` audit, scan on push). The job runs in the background —
the answer is `202` right away.

```json
{"source":"docker.io/library/nginx:1.27",
 "target_repository":"nginx", "target_tag":"1.27",
 "platforms":["linux/amd64","linux/arm64"],
 "credentials":{"username":"bot","password":"…"},
 "watch":true, "auto_import":false}
```

* `source` — image reference: `nginx:1.27`, `nginx` (= `docker.io/library/nginx:latest`),
  `ghcr.io/org/app@sha256:…`, `quay.io/org/app:v1`, `registry.k8s.io/pause:3.10`. Docker Hub: `docker.io`,
  `index.docker.io`, `registry-1.docker.io` are the same; one-component names get `library/`.
* `target_repository` — default: the image name (`nginx` for official Docker Hub images, otherwise the whole
  path: `bitnami/redis`, `org/app`); `target_tag` — default: the source tag (a digest-only import without
  `target_tag` stores the manifest untagged).
* `platforms` — `"all"` (default) or a list of `os/arch[/variant]`; `linux/arm64` also matches
  `linux/arm64/v8`. With a filter, a new index with the selected manifests only (and the attestations whose
  `vnd.docker.reference.digest` is selected) is stored, so its digest differs from the source; without a
  filter the index is stored byte for byte.
* `credentials` — optional; used by this job only (Basic, or exchanged for a Bearer token following
  `WWW-Authenticate`), **never stored** in the database or logs.
* `watch` — after a successful import, create (or update) a new version watch of this repository;
  `auto_import` — the watch imports new versions automatically (only together with `watch: true`).

Answer `202` (the job; `GET` returns the same shape):
```json
{"id":7,"project":"svc","project_id":1,"source":"docker.io/library/nginx:1.27",
 "target_repository":"nginx","target_tag":"1.27","platforms":["linux/amd64","linux/arm64"],
 "watch":true,"watch_id":3,"status":"done","error":"",
 "bytes_total":40213345,"bytes_done":40213345,"blobs_total":14,"blobs_done":14,"blobs_skipped":2,
 "manifest_digest":"sha256:…","source_digest":"sha256:…","created_by":"alice",
 "created_at":"…","started_at":"…","finished_at":"…","repository_link":"#/projects/svc/images/nginx"}
```
`status`: `queued` → `running` → `done` | `failed` (`error` is the reason: quota, `imports.max_bytes`, digest
mismatch, refused by the registry, unreachable address, interrupted by a restart). `blobs_skipped` — blobs the
project already had (not downloaded). `manifest_digest` — the stored manifest/index, `source_digest` — the
source one.

Request errors: `400` (invalid reference, tag, platforms; the project is a package repository), `403` (no
`push`; registry not in `imports.allowed_registries`; the registry address is internal), `401` for anonymous
callers, `501` — imports are not available. `watch_id`, `started_at`, `finished_at` appear once set.

### `POST /api/v1/projects/{name}/imports/inspect` (`push`)

`{"source":"…","credentials":{…}}` → a description of the source without importing (the "Inspect" button):
```json
{"source":"docker.io/library/redis:7.4","digest":"sha256:…","media_type":"application/vnd.oci.image.index.v1+json",
 "index":true,"platforms":[{"platform":"linux/amd64","digest":"sha256:…","size":41234567}],
 "attestations":6,"size":290000000,"max_bytes":10737418240,"target_repository":"redis","target_tag":"7.4"}
```
`size` — manifests, configs and layers of every platform (attestations excluded). `target_repository`/`target_tag`
are the defaults for an import (`""` when the name is not valid in the project). Errors: `400` — invalid reference,
`403` — registry not allowed or internal address, `404` — no such image upstream, `424` — the registry denied
access (a private image — pass `credentials`) or another upstream error (message in `error`).

### `GET /api/v1/projects/{name}/imports?limit=` (`read`), `GET /api/v1/imports/{id}` (`read`)

The latest jobs of the project, newest first (`{"items":[…]}`, `limit` — 50 by default, maximum 500), and one job
(a job of an invisible project → `404`).

### Watches: `GET /api/v1/projects/{name}/watches?kind=&name=` (`read`)

```json
{"can_manage":true,"items":[
 {"id":3,"project_id":1,"project":"svc","kind":"image","format":"docker","name":"nginx",
  "upstream":"docker.io/library/nginx","policy":"semver","current":"1.27","current_digest":"sha256:…",
  "latest":"1.28","latest_digest":"","latest_link":"https://hub.docker.com/_/nginx/tags?name=1.28",
  "last_notified":"1.28","last_checked":"…","last_error":"","enabled":true,"auto_import":false,
  "new_version":"1.28","created_by":"alice","created_at":"…","updated_at":"…"}]}
```
`new_version` — the newer version found (`"<tag>@<digest>"` for `policy=digest`); empty — up to date.
`can_manage` — whether the caller may create and change the project's watches. The `kind` (`image`, `package`) and
`name` filters are exact. `last_checked` is absent until the first check.

### `POST /api/v1/projects/{name}/watches` (`push` or "Security policy")

Image:
```json
{"kind":"image","repository":"nginx","upstream":"docker.io/library/nginx:1.27","policy":"semver","auto_import":false}
```
`upstream` — the source image with the current tag (or give `current` separately); the registry must be in
`imports.allowed_registries`. `policy`: `semver` (default for version tags) — a newer tag of the same shape
(number of components and suffix: `1.27` → `1.28`, `1.27-alpine` → `1.28-alpine`; pre-releases only if the
current tag is one); `digest` (default for `latest` and the like) — the tag points to another digest (the first
check records the current one). `repository` — the repository in the project (default — as for an import); a
`packages` project cannot watch images (`400`).

Package:
```json
{"kind":"package","format":"pypi","name":"requests","upstream":"","current":"2.31.0"}
```
`format`: `pypi`, `composer`, `npm`, `go`. `upstream`: empty — the project's proxy (`composer_proxy_url`,
`npm_proxy_url`, `go_proxy_url`) or the format's public registry (`https://pypi.org`, `https://repo.packagist.org`,
`https://registry.npmjs.org`, `https://proxy.golang.org`); an https URL from `watch.package_hosts` (and the
`composer_proxy.allowed_hosts` / `npm_proxy.allowed_hosts` / `go_proxy.allowed_hosts` lists); `"anchorage"` — versions published in public
or internal Anchorage projects. The current version is the greatest of `current`, the package versions in the
project and (for `anchorage`) the versions the project's robots downloaded; without one the first check takes
the newest stable version. Versions come from the PyPI JSON API (yanked excluded), Packagist p2 (dev branches
excluded), the npm packument (deprecated excluded) and GOPROXY `@v/list`. Package watches always use
`policy: semver` and ignore `auto_import`; `upstream` `"local"` and `"hosted"` are synonyms of `"anchorage"`.

`201` — the watch, `400` — invalid fields, `403` — registry not in `imports.allowed_registries`, `409` — the
project already watches this name and source, `501` — watches are not available.

### `PUT /api/v1/projects/{name}/watches/{id}`, `DELETE …/watches/{id}` (`push` or "Security policy")

`PUT` takes `current`, `policy`, `auto_import`, `enabled` (any subset); the response is the watch. Changing
`current` or `policy` resets the recorded digest. `DELETE` → `204`. A watch of another project → `404`.

### `POST /api/v1/watches/{id}/check` (`push` or "Security policy")

Check now: `{"watch":{…},"new":"1.28","notified":true,"import_id":12}`; `import_id` and `error` are present only
when set (a failed check keeps status `200` and reports `error`). `notified` — this call sent
the notification (each version is notified once, by the scheduled or a manual check), `import_id` — the
automatic import started.

### `GET /api/v1/watches?kind=&format=&name=`

Watches of an image/package in every project where the caller has `read` (badges on package pages):
`{"items":[…]}`. All three parameters are required (`kind`: `image`|`package`, `format`, `name`), otherwise `400`.

### Responsible person: `GET /api/v1/projects/{name}/owner` (`read`), `PUT` (`settings`)

`PUT {"username":"olga"}` (an empty string clears it) → `{"owner":{"user_id":5,"username":"olga","display_name":"Olga Ivanova"}}`;
without one — `{"owner":null}`; an unknown user → `400`. `GET` answers the same way. Audited as `project_owner`.
Mentioned in `upstream_new_version` notifications.

### The `upstream_new_version` notification

Channels subscribed to the event (the project's own channels and the inherited global ones) get one message
per new version of each watch; the `min_score` threshold does not apply. Webhook (signature and headers as for
the other events):
```json
{"event":"upstream_new_version","project":"svc",
 "artifact":{"format":"docker","name":"nginx","version":"1.28","digest":""},
 "summary":{"CRITICAL":0,"HIGH":0,"MEDIUM":0,"LOW":0,"UNKNOWN":0},"total":0,"max_score":null,"min_score":0,
 "vulnerabilities":[],"link":"https://registry.example/#/projects/svc/images?repo=nginx",
 "upstream":{"watch_id":3,"kind":"image","format":"docker","name":"nginx","upstream":"docker.io/library/nginx",
             "policy":"semver","current":"1.27","new":"1.28",
             "upstream_link":"https://hub.docker.com/_/nginx/tags?name=1.28",
             "owner":"olga","owner_name":"Olga Ivanova","owner_email":"olga@example.com","auto_import":false},
 "sent_at":"…"}
```
For `policy=digest`, `upstream` carries `current_digest` and `new_digest` (`current` = `new` = the tag).
`upstream_link`, `owner`, `owner_name`, `owner_email` and `auto_import` are omitted when empty (no responsible
person — no `owner*`); `upstream` is empty for packages hosted in Anchorage. `link` — the UI page of the image
repository or package (empty without `external_url`).

## Vulnerability reports

### `GET /api/v1/reports/vulnerabilities?type=images|packages&project=&min_score=&severity=&format=csv|json`
Export of findings from the last **successful** scan of each artifact in projects the caller can
read (admin — all; anonymous — `401`). `type` — `images` (default) or `packages`; `project` —
only this project (`404` if not visible); `min_score` — 0–10 (findings without a score are excluded when `min_score > 0`);
`severity` — comma-separated severities. `format` — `csv` (default) or `json` (an array of rows).
At most 100,000 rows (when truncated — header `X-Anchorage-Truncated: true`). The response has
`Content-Disposition: attachment; filename="vulnerabilities-<type>-<YYYY-MM-DD>.<format>"`; the export
is written to the audit log (`export_vulnerabilities`).

JSON row:
```json
{"project":"svc","kind":"image","ecosystem":"docker","name":"app","version":"sha256:…","tags":["1.4.2"],
 "digest":"sha256:…","vuln_id":"CVE-2026-1","severity":"CRITICAL","score":9.8,"score_source":"nvd",
 "package":"openssl","installed_version":"3.0.0","fixed_version":"3.0.9","title":"…","url":"https://…",
 "scanned_at":"2026-10-22T10:00:00Z"}
```
`kind` — `image` / `package`, `ecosystem` — `docker`, `php`, `go`, `python`.

The CSV is designed for Excel with Russian regional settings: UTF-8 with BOM, `;` separator, CRLF line endings,
scores with a decimal comma (`9,8`), dates as `YYYY-MM-DD HH:MM:SS` (UTC), column headers in Russian. Values containing `;`,
quotes or line breaks are quoted; cells starting with `=`, `+`, `-`, `@`, a tab or
CR get a `'` prefix (protection against CSV formula injection).

### `GET /api/v1/reports/vulnerabilities/summary?type=&project=&min_score=&severity=`
A summary for preview — the same filters, one row per artifact with matching findings (up to 5000, in
descending order of maximum score):
```json
{"items":[{"artifact_id":42,"project":"svc","kind":"image","ecosystem":"docker","name":"app",
           "version":"sha256:…","digest":"sha256:…","tags":["1.4.2"],
           "counts":{"CRITICAL":1,"HIGH":2,"MEDIUM":0,"LOW":0,"UNKNOWN":0},"total":3,"max_score":9.8,
           "scanned_at":"…"}],
 "artifacts":1,"vulnerabilities":3}
```

---

## Web UI

The built-in SPA is served at `GET /` and `GET /ui/` (static assets — `/ui/static/`). Sign-in with login/password or robot
name/secret. A user's session lives in the HttpOnly cookie `anchorage_session`: the script never sees the token, the
sign-in is shared by all tabs and survives a browser restart (within the session lifetime). On load the UI calls
`GET /api/v1/me`; other tabs learn about a sign-in or sign-out through a `storage` event on the `anchorage.authEpoch`
key in `localStorage` (a counter, no secret) and re-read `/me`. Robots get no session: their name and secret are kept
in their tab's `sessionStorage` and sent as HTTP Basic. Passwords, secrets and tokens are never written to
`localStorage`.

Built-in documentation: `GET /ui/docs?lang=ru|en` → `[{"slug","title","file"}]`, `GET /ui/docs/{slug}?lang=` — the
page text (`text/markdown`, `404` for an unknown one). With `ui.anonymous_browse: false` both answer `401` to
anonymous callers.
