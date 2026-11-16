# Anchorage user guide

This guide is for everyone who publishes or downloads images and packages: developers, QA engineers,
DevOps engineers, and anyone setting up CI. Below, `https://registry.example.com` is the address of our
Anchorage (substitute your own), and `myproj` is the project name.

## What is Anchorage

Anchorage is the company's internal artifact registry. It is a single place that holds:

* **Docker/OCI images** — `docker push` / `docker pull`;
* **Python packages** — `pip install` / `twine upload`;
* **PHP packages** — `composer require`, including a caching Packagist proxy;
* **Go modules** — via `GOPROXY`;
* **Node.js packages** (including Vue) — `npm` / `yarn` / `pnpm`, with a caching registry.npmjs.org proxy.

The ideas come from Harbor (projects, roles, robots, scanning, quotas) and Nexus (many formats in one place,
proxy repositories). Everything is managed through the web UI at `https://registry.example.com/`
and through the [REST API](api).

The web UI opens **only after you sign in** (user name and password, Keycloak, GitLab or LDAP); public images
and packages can be downloaded without signing in. The server version (currently v0.2.1) is shown at the bottom
of the sidebar; an overview of the features is in [«About»](about), the change history is in the repository's
`CHANGELOG.md`.

## Core concepts

### Groups → projects → artifacts

```
Group "Backend"               ← a folder in the UI, created by an administrator
 ├── project billing          ← the unit of access: members, robots, settings
 │    ├── docker: billing/api:1.4.0
 │    ├── pypi:   billing-client 2.1.0
 │    └── composer: acme/billing-sdk 1.0.3
 └── project payments
```

* A **group** is just a folder that makes projects easy to find. Permissions are **not inherited**: access is always
  granted at the project level. A project can belong to one group or to none. Groups are created and renamed by
  the system administrator ("Administration → Groups"); group names are unique case-insensitively;
  control characters, invisible (zero-width) characters, and text-direction characters are not allowed in names.
  A project administrator can put a project into a group (the "Settings" tab → "Group", or the "Group" field
  when creating the project; in the UI only service projects have groups — package repositories are shown
  as a separate "Packages" list in the sidebar), but only into a group they can already see in the sidebar (one that contains
  a project they have access to). The system administrator can put a project into any group, including an empty one.
* A **project** is the main unit of isolation. A project has members with roles, robot accounts, a quota,
  and scanning settings. Artifacts of all formats can live side by side in a single project.
* An **artifact** is a single version of something: a Docker manifest (tags are references to it), a PyPI release,
  a Composer package version, a Go module version, or an npm package version. Package versions are immutable: you cannot upload the same
  version again (`409`); you have to delete it first.

### Formats and URLs

| Format | Client URL |
|---|---|
| Docker | `registry.example.com/myproj/<image>:<tag>` |
| PyPI (pip) | `https://registry.example.com/repository/pypi/myproj/simple/` |
| PyPI (twine) | `https://registry.example.com/repository/pypi/myproj/` |
| Composer | `https://registry.example.com/repository/composer/myproj` |
| Go | `https://registry.example.com/repository/go/myproj` |
| npm (npm, yarn, pnpm) | `https://registry.example.com/repository/npm/myproj/` |

Detailed setup for each client is in ["Connecting clients"](clients).

### Projects (services) and packages (shared repositories)

A project has a **type** (`kind`):

* **Service project** (`service`, the default) — images of a specific service: `billing/api`, `billing/worker`…
  You can also put packages here that only this service needs (for example, its client library).
* **Package repository** (`packages`) — a repository of PHP/Python/Go/npm packages shared by many services,
  like a hosted/proxy repository in Nexus. Most builds use the same dependencies, so it is convenient
  to keep them (and cache them from Packagist) in one place instead of duplicating them in every service project.
  **Docker images cannot be uploaded to a package repository**: `docker push` gets
  `denied: project is a package repository; push images to a service project` — push images to a service project.

Packages are allowed in projects of both types. After the upgrade, all existing projects are service projects.
The type can be changed in the project settings (the "Settings" tab → "Type"): package repository → service project
is always allowed; service project → package repository only if it contains no Docker images (otherwise `409`; delete
the images first). Checking and changing the type is atomic: a `docker push` started before the change will not complete —
writing the manifest, finishing a layer upload (`PATCH` / `PUT` on an already open session), and `mount` after the change get
`403 DENIED`.

In the UI, service projects are listed in the sidebar under "Projects" (by group), and package
repositories under "Packages". A service project page has two artifact tabs — "Images" and "Packages";
a package repository has no "Images" tab. Client connection commands are on the "How to connect" tab,
and the command for a specific version is in the "How to download" block of the expanded artifact row.
The project list can be filtered (`GET /api/v1/projects?kind=packages`), and a project's artifacts can be filtered
by category: images (`category=images`) or packages (`category=packages`). The project card shows
how many images and packages of each format it contains.

#### Recommended layout

```
shared            ← type packages, visibility "internal", Packagist proxy
 ├── composer: acme/common 2.3.0, + cached monolog/monolog, symfony/* …
 ├── pypi:     acme-utils 1.4.0
 └── go:       git.example.com/acme/log v1.2.0
billing           ← type service: images billing/api, billing/worker
payments          ← type service: images payments/api
```

1. An administrator creates **one shared package repository** (`shared`, type "packages") with **"internal"**
   visibility and enables the **Packagist proxy** in it (`composer_proxy_url: https://repo.packagist.org`).
   Shared internal libraries are published there as well; upload permissions (`developer`/`maintainer`) go
   only to those who release them.
2. Each service gets **its own service project** for images, with its own members, robots, and quota.
3. All services take their dependencies from `shared`:
   `"repositories": [{"type": "composer", "url": "https://registry.example.com/repository/composer/shared"}, {"packagist.org": false}]`.
4. CI access to the shared repository:
   * a service's project robot (`robot$billing+ci`) can **read and download** (`read`, `pull`) packages from
     **internal** package repositories (`shared`) — no separate robot is needed: the same service robot
     pushes images to its own project and installs dependencies from `shared` (`auth.json` / `pip.conf` / `.netrc`).
     It cannot upload to `shared`, and it cannot reach private package repositories or other service
     projects. This robot's downloads are attributed to its project — the "Packages" section shows which services
     use a package (see ["Packages by ecosystem"](#packages-by-ecosystem));
   * a system robot with `read`, `pull` on `shared` (or on `"*"`) still works, but its
     downloads are not tied to any project (they are visible only in "Recent downloads");
   * developers on their own machines access `shared` with their own login: an internal project is available
     to any signed-in user.

### Public, internal, and private projects

* A **public** project: anyone can download (`pull`) its images and packages, even without signing in
  (`docker pull`, `pip`, `composer`, `go`, `npm`). The web UI and the REST API (`/api/v1`) require a login by default:
  without one only the login window opens and the API answers `401`. To let anonymous visitors browse public projects
  in the UI as well, set `ui.anonymous_browse: true` (`ANCHORAGE_UI_ANONYMOUS_BROWSE=true`).
  Only members with the appropriate role can upload and delete.
* An **internal** project (`internal`, like "internal" in GitLab): **any signed-in user** can view and download it
  without being added as a member; anonymous users cannot see it. "Internal" by itself gives robots no
  access, with one exception: a project robot of a **service project** gets `read` and `pull` (and only those) in
  internal **package repositories** (type `packages`) if it has `read` or `pull` itself. Otherwise explicit permissions are required (a project robot — its own
  project; a system robot — the projects in its permissions, or `"*"`).
  This is convenient for shared package repositories. A public project is already open to everyone, so the "internal" flag
  is not stored for it.
* A **private** project (the default): visible only to members, robots with permissions on it, and administrators.
  In the API (`/api/v1`) and the package protocols (`/repository/...`), Anchorage does not even reveal to outsiders that
  the project exists: an anonymous user gets `401`, and a signed-in user or robot without access gets `404`, as if
  the project did not exist. The Docker Registry API (`/v2`) responds differently, like Docker Hub and Harbor: anonymous — `401` (the client
  asks for a login), signed in without access to an existing project — `403 DENIED`, nonexistent project —
  `404 NAME_UNKNOWN`; other users' projects do not appear in `/v2/_catalog`.

Any signed-in user can create a project (unless an administrator has restricted this with the setting
`projects.creation_restriction: admin_only`). The creator automatically becomes the project administrator.

## Roles

A user's permissions come from two levels:

* a **system role** — a set of system capabilities (users, storage, reading all projects, push everywhere,
  and so on) that applies to all projects at once;
* a **project role** — a set of actions in a specific project; it is granted to a user or a user group on the
  project's **"Members"** tab.

Both kinds of roles can be held directly or through **user groups**. Besides the built-in roles you can create
**custom** ones (see below). All of this is configured in the **"Access"** section: the "Users", "User groups",
"System robots", "Project groups", "Roles", and "Authentication" tabs.

### Project roles

| Role | `read` | `pull` | `push` | `delete` | `scan` | `policy` | `members` | `robots` | `settings` | `manage` |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|
| Project Admin (`project_admin`) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| Maintainer (`maintainer`) | ✓ | ✓ | ✓ | ✓ | ✓ | | | | | |
| Developer (`developer`) | ✓ | ✓ | ✓ | | | | | | | |
| Guest (`guest`) | ✓ | ✓ | | | | | | | | |
| Limited Guest (`limited_guest`) | | ✓ | | | | | | | | |

* `read` — see the project, the artifact list, scan reports;
* `pull` — download images and packages;
* `push` — upload new versions, import images;
* `delete` — delete artifacts, tags, and repositories;
* `scan` — start scanning manually;
* `policy` — the project's security policy: auto-scan, blocking downloads of vulnerable artifacts, severity
  threshold;
* `members` — add members (users and groups), change their roles, and remove them;
* `robots` — create, change, and delete project robots;
* `settings` — project settings: description, visibility, proxy, quota, project group, cleanup rules,
  notifications, version watches, owner;
* `manage` — full management: includes `policy`, `members`, `robots`, and `settings`; **only** `manage` allows
  deleting the project and reading the project audit log.

Robots can get only `read`, `pull`, `push`, `delete`, `scan`: `policy`, `members`, `robots`, `settings`, and
`manage` can never be granted to a robot.

A project always keeps at least one project administrator — a user or a non-empty group with the
`project_admin` role: the last one cannot be demoted or removed.

### System roles

Built-in system roles (the capabilities are also shown in **"Access → Roles"**):

| Capability | Admin | DevSecOps | DevOps | InfoSec | Developer | Viewer | No system role |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|
| Users, user groups, and roles (`users`) | ✓ | | | | | | |
| Authentication providers, SSO and LDAP (`auth_providers`) | ✓ | | | | | | |
| Storage, system settings (`storage`, `settings`) | ✓ | | | | | | |
| Garbage collection (`gc`) | ✓ | ✓ | ✓ | | | | |
| System-wide audit log (`audit`) | ✓ | ✓ | ✓ | ✓ | | | |
| System robots (`system_robots`) | ✓ | ✓ | ✓ | | | | |
| Project groups (`groups`) | ✓ | ✓ | ✓ | | | | |
| Creating projects and package repositories (`create_projects`) | ✓ | ✓ | ✓ | | ✓¹ | | |
| Managing any project: settings, members, robots, deletion (`manage_projects`) | ✓ | ✓ | ✓ | | | | |
| Read and pull on all projects, including private ones; all vulnerabilities (`read_all`) | ✓ | ✓ | ✓ | ✓ | | | |
| Push everywhere (`push_all`), delete everywhere (`delete_all`) | ✓ | ✓ | ✓ | | | | |
| Scanning any artifacts (`scan_all`) | ✓ | ✓ | ✓ | ✓ | | | |
| Security policy of any project (`security_policy`) | ✓ | ✓ | ✓ | ✓ | | | |
| Permissions by project role (`member_write`) | ✓ | ✓ | ✓ | ✓ | ✓ | | ✓ |

¹ Developer can create projects only if `projects.creation_restriction` = `everyone` (the default). Admin,
DevOps, and DevSecOps can always create projects.

* **Admin** (`admin`) — everything, including users, roles, authentication, and storage.
* **DevOps** (`devops`) — operations: creates projects, project groups, and package repositories, manages all
  projects, push/pull/delete everywhere, system robots, garbage collection, reading the audit log. Does not
  manage users, roles, authentication, or storage.
* **InfoSec** (`infosec`) — security: reads and downloads everything, scans, sees all vulnerabilities, changes
  **only** the security policy of any project, reads the audit log. Push and delete only through project roles.
* **DevSecOps** (`devsecops`) — DevOps and InfoSec combined.
* **Developer** (`developer`) — can create projects; push and everything else come from project roles.
* **Viewer** (`viewer`) — read and pull only; cannot create projects; a project role gives them no more than
  read and pull (even `project_admin`).
* **No system role** (`no_role`) — no system rights at all: cannot create projects or see other people's
  private projects. Permissions come only from project roles (own and of groups) and from the system roles of
  groups — and, unlike Viewer, **without a ceiling**: `project_admin` in a project is a full administrator of
  that project.

Internal and public projects can be read by every signed-in user, whatever the system role.
The `is_admin` flag is kept in the API: `is_admin: true` ⇔ `system_role: "admin"`.

### Default role for new users

A new local user created without an explicit role gets the role from the **"Default role for new users"**
setting (`default_user_role`). The default is **"No system role"** (`no_role`) — least privilege: no project
creation, no global rights; access appears only after the user is added to projects or groups. Existing users
are not changed by this setting. Change it in **"Access → Roles"**, with `PUT /api/v1/roles/default` (the
"Users and roles" capability), or with `PUT /api/v1/admin/settings` and the `default_user_role` field.

SSO/LDAP providers have their own "default role"; the "server default" value (`default`) uses this setting.
Existing providers keep their explicit value (for example, Viewer). If only project or user-group mappings
matched a user and the provider's default role is "do not let in", the user gets "No system role" (not
Viewer): the mappings provide the permissions.

### Custom roles

**"Access → Roles"** has two matrices: system roles × capabilities and project roles × actions. Built-in roles
are read-only presets: they cannot be edited or deleted, but they can be **cloned** — create a custom role
with the same checkboxes and change it.

* A custom role gets the ID `custom:<name>` (name: lowercase Latin letters, digits, `_`, `-`).
* A custom system role is a set of capabilities (the checkboxes from the table above); a custom project role is
  a set of actions (`read` … `manage`).
* The **"Who has this role"** button lists users, groups, and project memberships with the role.
* A role that is in use (by users, groups, project members, provider mappings, or as the default role for new
  users) can be deleted only with a replacement: the UI asks for the role to put in its place everywhere (a
  system role can be replaced with "no role").
* Creating, changing (with "before → after"), and deleting roles and changing the default role are written to
  the audit log.

Custom roles are granted wherever built-in ones are: to a user, a group, a project member, in SSO/LDAP group
mappings.

### User groups

A **user group** ("Access → User groups") is a local list of users with an optional system role. Do not
confuse it with **project groups** (the "Project groups" tab): those only put projects into folders and grant
no permissions.

* All members of a group get its **system role** (in addition to their own).
* A group can be added as a **project member** with a project role (project "Members" tab → group): all its
  members get the role.
* The group page shows its system role, members, and the projects where it is a member.
* Members are added by hand or through an SSO/LDAP provider's group mapping: a mapping row can target a local
  user group — at sign-in the user is added to it or removed from it according to their provider groups.
* When creating a user ("Access → Users") you can choose the role and the groups right away.

### Effective permissions

* **System permissions** = the union of the capabilities of the user's own system role and of the system roles
  of **all** the user's groups. If any of them is Admin, the user is an administrator.
* **Permissions in a project** = the actions the system capabilities grant in every project (`read_all` →
  `read` and `pull`, `push_all` → `push`, `manage_projects` → `manage`, and so on) **∪** the actions of every
  role the user holds in that project: the own membership and the memberships of the user's groups.
* **Ceiling**: if none of the user's system roles grants "Permissions by project role" (`member_write`),
  project roles give the user no more than `read` and `pull` (this is how Viewer works). "No system role" has
  this capability, so it has no ceiling.

The user page (`#/admin/users/{id}`) shows the user's role, groups, and effective permissions with the source
of each: own role, group so-and-so, project membership.

**Example.** Anna's own role is "No system role". She is in the group `ops` with the DevOps system role and in
the group `team-a`, which is a member of project `X` with the Developer role; Anna herself is not a member of `X`.

| What | From | Result |
|---|---|---|
| System capabilities | `no_role` ∪ DevOps (group `ops`) | all DevOps capabilities: creating projects, garbage collection, audit, managing all projects… |
| Actions in project `X` | DevOps in all projects ∪ `developer` (group `team-a`) | `read pull push delete scan policy members robots settings manage` |
| Actions in someone else's private project `Y` | DevOps in all projects | the same — from DevOps |

If Anna is removed from `ops`, she keeps `read pull push` in `X` (from `team-a`) and no longer sees the
private project `Y`.

### Guardrails

* **Last administrator.** The system can never be left without an administrator — whether by own role or
  through a group with the Admin role: demoting, deleting the user, removing them from the admin group,
  changing that group's role, and deleting it are refused (`409`).
* **The last project administrator** (a user or a non-empty group) is kept.
* **No escalation.** A holder of the "Users and roles" capability who is not an Admin can grant (to users,
  groups, in custom roles) only the capabilities and roles they hold themselves; only an administrator can
  assign the Admin role.
* A project role can be granted only if the granting user holds all of its actions in that project. Project
  robot permissions are likewise limited to the creator's own actions in the project.

## Signing in with Keycloak, GitLab, and LDAP

Configured in **Administration → Authentication** (Admin only). You can connect several providers.
Local users keep signing in with a password.

Before connecting OIDC, set `external_url` in the server configuration (`https://registry.example.com`):
the redirect URI is built only from it, never from the request's `Host` header. Without `external_url`, the
"Sign in with …" buttons show a "sign-in is not configured" error.

How it works:

* The web UI signs in via **sessions**: `POST /api/v1/auth/login` (login and password — local or LDAP)
  or the "Sign in with …" button (OpenID Connect). A session lives 12 hours after the last activity
  (`auth.session_ttl`), but no longer than 7 days; "Sign out" ends it on the server. The session is kept in an
  HttpOnly cookie shared by all tabs: a new tab or a browser restart needs no new sign-in, and signing out in one tab
  signs out the others.
* After signing in through a provider, the browser receives a **one-time code** (60 seconds), which the UI immediately
  exchanges for a session; the exchange works only in the browser where the sign-in was started. The server stores nothing for
  unfinished sign-ins — a flood of anonymous "Sign in with …" requests does not affect real users.
* An SSO user is created on **first sign-in** (without a password). The login is taken from a claim (Keycloak —
  `preferred_username`, GitLab — `nickname`). If that name is already taken by a local user or a user
  from another provider, the sign-in is rejected: a provider cannot "take over" an existing account.
  User names are case-insensitive (`Kate` and `kate` are the same name).
* **Who gets in.** By default, anyone who signs in at the provider gets the "default role" (Viewer) —
  and with it read access to internal projects. If the provider has open registration (gitlab.com, GitHub, Google,
  Keycloak with "User registration" enabled), restrict sign-in: **"Required groups"** (only a member of at least
  one of them can sign in) and/or the **default role "— deny access —"** (only those who
  match at least one mapping get in). The provider form warns about public providers without restrictions.
  Anyone who has left the required groups loses all sessions and their CLI secret on their next sign-in attempt.
* For docker / pip / composer / go, an SSO user needs a **CLI secret**: user menu → "CLI secret"
  → "Generate". The secret is shown once and is used instead of a password (`docker login -u <login>`).
  A new secret revokes the previous one. LDAP users can also use their domain password in the CLI.
  Issuing a secret requires confirmation: local and LDAP users enter their current password; Keycloak/GitLab
  users must have signed in through the provider no more than 10 minutes ago (otherwise "sign out and sign in again").
  This way a hijacked session cannot be turned into a long-lived secret.
* **Sessions and secrets on password change.** Changing your own password ends all your other sessions. A password reset
  by an administrator ends all of the user's sessions and revokes their CLI secret. In **Administration → Roles**
  each user has "End all sessions" and "Revoke CLI secret". An administrator does not set a password for an SSO/LDAP
  user — only via the "Make local" button on the "Users" page (the account
  is unlinked from the provider).
* **Group mapping** (the provider's "Test and groups" button): a row "group → system role and/or project
  + project role". On every sign-in:
  * system role = the highest of the matching rows (DevOps + InfoSec = DevSecOps); if none match — the provider's
    "default role" (Viewer by default). If the provider has no rows with a system
    role, the role is set only when the user is created and is then changed manually by an administrator;
  * membership in projects from the mappings is added, changed, and **removed** according to the current groups; members
    added manually are not affected (a manual role change "takes" the membership away from the provider).
  * groups are compared case-insensitively, a leading `/` (Keycloak full path) is dropped; GitLab paths
    are compared in full (`org/devops`), LDAP DNs in normalized form;
  * a mapping never demotes the **last administrator** (this is written to the log and the audit log).
* Only secure transport: an `http://` issuer (and addresses from discovery) and `ldap://` without StartTLS are rejected.
  For test environments there is an "Allow http:// / ldap:// without StartTLS" checkbox (`allow_insecure`) with a warning.
* When the Issuer URL, LDAP server address, or Bind DN changes, the secret must be entered again — the stored one is not sent
  to the new address.
* A disabled or deleted provider immediately blocks its users: sessions, CLI secrets, and sign-in
  stop working. All changes to providers, mappings, roles, and all sign-ins are written to the audit log.
* The client secret and the LDAP password are stored encrypted with the `secret_key` (`ANCHORAGE_SECRET_KEY`, otherwise the
  `secret.key` file next to the database) and are never returned via the API.

### Keycloak

1. In the realm, open **Clients → Create client**: Client type — OpenID Connect, Client ID — for example
   `anchorage`. Next: **Client authentication — On**, **Standard flow — On** (other flows can be turned off).
2. **Valid redirect URIs** — the address from Anchorage: create a provider with "+ Keycloak", and the form will show
   `https://registry.example.com/api/v1/auth/oidc/<id>/callback` with a copy icon.
   Web origins can be left empty.
3. **Credentials → Client secret** — copy it into the "Client secret" field.
4. Groups in the token: **Clients → anchorage → Client scopes → anchorage-dedicated → Configure a new mapper →
   Group Membership**. Name — `groups`, **Token Claim Name — `groups`**, Add to ID token — On, Add to userinfo —
   On. "Full group path" can stay enabled (`/devops` and `devops` will match).
5. In Anchorage: Issuer URL — `https://keycloak.example.com/realms/<realm>` (without `/.well-known/…`),
   Client ID, Client secret. The default claims work. Click "Test connection".
6. Add mappings, for example `devops → DevOps`, `security → InfoSec`, `team-payments → project
   payments, Developer`. Enable the provider.

### GitLab

1. **Admin Area → Applications → Add new application** (or at the group level: Settings → Applications).
   Name — Anchorage, Redirect URI (Callback URL) — the address from the Anchorage form, **Confidential — yes**,
   scopes: **`openid`, `profile`, `email`**.
2. Copy the **Application ID** into "Client ID" and the **Secret** into "Client secret".
3. Issuer URL — the GitLab address: `https://gitlab.example.com`. The login is taken from `nickname` (the GitLab user name).
4. Groups: GitLab returns full group paths (`group`, `group/subgroup`) in the `groups` claim of the UserInfo response —
   Anchorage requests it itself. Direct membership only — the `groups_direct` claim (present in the ID token).
5. Map by **full group paths**, for example `platform/devops → DevOps`. A top-level group without a
   path (`admins`) on public gitlab.com can belong to anyone — the form warns about this.
6. For **gitlab.com**, be sure to set "Required groups" (for example `my-org/anchorage-users`) or the default
   role "deny access": otherwise any gitlab.com user will be able to sign in.

### LDAP / Active Directory

1. "+ LDAP / Active Directory". Address — `ldaps://ldap.example.com:636` or `ldap://…:389` with StartTLS
   (`ldap://` without StartTLS only with the `allow_insecure` checkbox). "Do not verify certificate" — for test environments only
   (passwords can be intercepted).
2. **Bind DN / password** — a read-only service account (empty — anonymous search).
3. **User search base** and **filter**: OpenLDAP — `(&(objectClass=person)(uid={username}))`,
   Active Directory — `(&(objectClass=user)(sAMAccountName={username}))`, login attribute `sAMAccountName`.
   The login is substituted escaped (filter injection is impossible); an empty password is not accepted.
4. **Groups**: the user's `memberOf` attribute (AD, OpenLDAP with the memberof overlay) — you can map by the
   full DN (`cn=devops,ou=groups,dc=example,dc=com`), and by CN (`devops`) only for groups under the **"Group search
   base"** (`ou=groups,dc=example,dc=com`): a same-named `cn=admins` group from another OU will not match. Without a base,
   short names are not mapped (after upgrading, set a base or replace CNs with full DNs). Alternatively,
   **group search** with the filter `(member={dn})` / `(memberUid={username})`.
5. "Test connection" with a login shows the DN found, attributes, and groups; with a password it also tests sign-in.
6. Sign-in uses the regular sign-in form: local users are checked first, then the enabled LDAP providers
   (if one refuses — the name is taken or a required group is missing — the next one is checked).
   A local account with the same name cannot be opened with the LDAP password.

## Robot accounts for CI

Do not use your personal password in CI pipelines or on servers. That is what **robot accounts** are for — service
accounts with limited permissions and an expiration period.

### Creating a robot in the UI

1. Open the project → the **"Robots"** tab (visible to the project administrator).
2. In the **"New robot"** form below the list, enter a name (for example `ci`), a description, and an expiration period, check
   the "Project permissions", then click **"Create robot"**.
3. Copy the **secret** right away: it is shown **only once**. If you lose it, click **"New secret"** next to the robot
   (the old one stops working immediately) and update it in CI.

The robot row also has "Permissions" (edit permissions), "Disable" / "Enable", and "Delete" buttons.

By default a robot's full name looks like `robot$myproj+ci` (as in Harbor). This is the login; the secret is the
password. The creation form shows the full name for the current template right away, with a copy icon; every
name in the robot list has a copy button too.

* **Permissions**: `read`, `pull`, `push`, `delete`, `scan`. `pull` is enough for downloading; `docker push` needs
  `pull` and `push`. A robot cannot be granted `manage` — even a leaked token cannot change project settings.
* **Expiration**: in the UI — 7, 30 (the default), or 90 days, 1 year, or "Never expires".
  Via the [REST API](api) you can set any number of days from 1 to 36500 (`duration_days`, `-1` — never expires).
  An expired or disabled robot gets `401`. The expiration can only be extended via the API
  (`PUT …/robots/{id}` with `duration_days` — the period is counted again from the current moment); "New secret"
  does not change the expiration. In the UI, you can create a new robot instead of extending.
* **System robots** (`robot$<name>`) are created by an administrator ("Administration → System robots"):
  they can be granted permissions on several projects or on all of them at once — for example, for mirroring.

The `$` and `+` characters of the default name need care:

* in a shell, put the name in **single** quotes: `'robot$myproj+ci'`, otherwise `$myproj` will be expanded as a variable;
* GitLab CI variables expand `$`: write `robot$$myproj+ci` in `.gitlab-ci.yml`, or clear "Expand variable reference"
  of the variable in Settings → CI/CD → Variables;
* inside a URL (`https://login:password@host/...`), encode it: `robot%24myproj%2Bci`.

To avoid escaping names altogether, an administrator can change the template (see below), for example to
`robot-myproj-ci`. Ready-made `docker login` commands and a GitLab CI example for each template are in
["Connecting clients"](clients).

### Robot name template

"Administration → Settings → Robot name template" sets how **new** robots are named (the counterpart of Harbor's
"Robot Name Prefix"):

| Template | Project robot | System robot | Escaping |
|---|---|---|---|
| `robot$proj+name` (like Harbor, the default) | `robot$myproj+ci` | `robot$builder` | needed (`$`, `+`) |
| `robot-proj-name` | `robot-myproj-ci` | `robot-builder` | not needed |
| `robot_proj_name` | `robot_myproj_ci` | `robot_builder` | not needed |
| `robot.proj.name` | `robot.myproj.ci` | `robot.builder` | not needed |

A custom template is possible too: the **prefix** is 2–32 characters of lowercase Latin letters, digits, `.`, `_`,
`-`, starting with a letter and ending with `-`, `_`, `.` or `$` (for example `ci-`); the **project separator** is
`+` or 1 to 3 of `-`, `_`, `.`. The preview under the fields shows the resulting names.

Rules:

* **Existing robots keep their names and secrets** — a new template applies to new robots only. Old robots keep
  signing in with their previous names.
* A robot is identified by its **exact full name** in the database; the name is never split into parts. That is
  why the `-` separator is safe even though project names may contain hyphens: if two robots would get the same
  name (`robot-ab-cd-c` — robot `c` of project `ab-cd` and robot `cd-c` of project `ab`), the second one is not
  created (`409`).
* Robot and user names never overlap: a user cannot be created with a robot's name or with the robot prefix
  (the current one or `robot$`), a robot cannot take an existing user's name. A prefix that existing user names
  already start with cannot be saved (`409` listing those users).
* The **"Rename existing robots…"** button first shows a "Before → After" table (changing nothing), then, after a
  confirmation, renames every robot to the **saved** template. Secrets, permissions and expiry stay; every rename
  is audited (`rename_robot`). The old names stop working at once — update the logins in CI variables,
  `docker login` and `imagePullSecrets`. If any names conflict, nothing is renamed.

You can also create a robot via the API — see the example in ["Connecting clients"](clients).

## Quick start

In all examples, `ANCHORAGE_TOKEN` is the robot's secret (in CI — a secret variable).

### Docker

```bash
echo "$ANCHORAGE_TOKEN" | docker login registry.example.com -u 'robot$myproj+ci' --password-stdin

docker tag myapp:latest registry.example.com/myproj/myapp:1.0.0
docker push registry.example.com/myproj/myapp:1.0.0

docker pull registry.example.com/myproj/myapp:1.0.0
```

An image name always starts with the project name: `<host>/<project>/<repository>:<tag>`.

**Image repositories.** The «Images» tab lists repositories — one row per image name, like folders: the number
of images and tags, the total size, who pushed last and when, the vulnerabilities of the latest tagged image and
«max X» — the highest score across all images of the repository, plus the `docker pull` command with a copy
button. Search by name, sort by «Recently built» (the default: repositories with the most recent build first),
«By name» or «By size»; «Delete» deletes the whole repository. Click a name to
open the repository (`#/projects/<project>/images/<repository>`): one row per image (tag group), untagged images
are marked «untagged», with a tag search and a «Tagged only» checkbox.

**Multi-arch images.** Inside a repository a multi-arch image (`docker buildx build
--platform linux/amd64,linux/arm64 --push`) is one row: its platforms fold into one «N platforms» badge, tags, index digest, total size of its platforms and
vulnerabilities (the report of the `linux/amd64` platform). Untagged platforms and buildx auxiliary manifests
(provenance, SBOM, signatures) are not separate rows: expand the image row to see the «Platforms» table
(size, vulnerabilities, «Scan» for each), a collapsible «Layers» list per platform, and the auxiliary manifests
behind the «auxiliary manifests» link. Auxiliary manifests are not scanned.
For your own experiments you can sign in with your personal login: `docker login registry.example.com -u ivan`.

**Docker Desktop (macOS/Windows) and a local test environment.** Docker Desktop runs the daemon in a separate virtual
machine, so `localhost` for `docker push` is not always your computer:

* `localhost:8080` works if Anchorage is running **in Docker** with a published port
  (for example, via `docker compose up`);
* if Anchorage is running directly on your computer (`go run`, a binary), use an address reachable from the Docker VM,
  for example `host.docker.internal:8080` or the machine's network IP;
* by default, Docker uses HTTPS for all addresses except `localhost`/`127.0.0.0/8`. For an HTTP address
  other than `localhost`, add it to `insecure-registries` (Docker Desktop: Settings → Docker Engine;
  Linux: `/etc/docker/daemon.json`) and restart Docker:

  ```json
  { "insecure-registries": ["host.docker.internal:8080"] }
  ```

  This is for test environments only; the production Anchorage is available over HTTPS.

### Python: pip and twine

Publishing:

```bash
python -m build
export TWINE_REPOSITORY_URL=https://registry.example.com/repository/pypi/myproj/
export TWINE_USERNAME='robot$myproj+ci'
export TWINE_PASSWORD="$ANCHORAGE_TOKEN"
twine upload dist/*
```

Installing:

```bash
pip install --index-url "https://robot%24myproj%2Bci:${ANCHORAGE_TOKEN}@registry.example.com/repository/pypi/myproj/simple/" mypkg
```

A public project needs no login: `pip install --index-url https://registry.example.com/repository/pypi/myproj/simple/ mypkg`.
Persistent configuration via `pip.conf` or `~/.netrc` is described in ["Connecting clients"](clients).

### PHP: Composer

In your application's `composer.json`:

```json
{
    "repositories": [
        { "type": "composer", "url": "https://registry.example.com/repository/composer/myproj" }
    ]
}
```

Credentials (do not commit `auth.json`!):

```bash
composer config --global http-basic.registry.example.com 'robot$myproj+ci' "$ANCHORAGE_TOKEN"
composer require acme/widgets:^1.2
```

Publishing your own package — a zip archive with `composer.json` inside:

```bash
git archive --format=zip -o widgets.zip HEAD
curl -fsS -u 'robot$myproj+ci:'"$ANCHORAGE_TOKEN" -X PUT --data-binary @widgets.zip \
  "https://registry.example.com/repository/composer/myproj/upload?version=1.2.0"
```

#### Packagist proxy mode

If the project settings specify a **Packagist proxy URL** (`composer_proxy_url`, usually
`https://repo.packagist.org`), the project repository also becomes a caching proxy, as in Nexus:

* `composer require vendor/pkg` through Anchorage finds the package in Packagist if the project has no package of its own
  with that name;
* **your own packages are never mixed with Packagist**: if the project has at least one version of `acme/billing`
  that you uploaded, all versions of `acme/billing` come only from the project, and Packagist is not queried for that name.
  This way an `acme/billing 9.9.9` that someone publishes on Packagist will not end up in your builds
  (protection against dependency confusion). To reserve a name, it is enough to upload one version of it to the project.
  Versions of that name previously downloaded from Packagist are then no longer served by any link (including
  from an old `composer.lock`) — a build with an old lock file will get `404`; update it;
* the name reservation is **not removed** when you delete all your versions of the package: Packagist is still not
  queried for that name. If you really need to take the name from Packagist again, remove the reservation
  with `DELETE /repository/composer/<project>/reservations/<vendor>/<package>` (requires delete permission in the project;
  details in CLIENTS);
* on the first download of a version, Anchorage fetches the archive from Packagist, verifies the checksum, stores
  it in the project as a regular artifact, and (if "Automatically scan artifacts on upload" is enabled)
  scans it for vulnerabilities;
* subsequent downloads are served by Anchorage — fast, and even when Packagist is unavailable;
* downloaded packages are subject to the quota and the vulnerable-version blocking policy. If blocking downloads
  of vulnerable artifacts is enabled, the first download of a new version **waits for the scan result**: a vulnerable version
  immediately gets `412`. If the scan has not finished in time, Anchorage responds `503` with a `Retry-After` header —
  repeat `composer install` / `composer update` after the indicated number of seconds.

To make all dependencies go only through Anchorage, disable direct access to Packagist in `composer.json`:

```json
{
    "repositories": [
        { "type": "composer", "url": "https://registry.example.com/repository/composer/myproj" },
        { "packagist.org": false }
    ]
}
```

The proxy is enabled by the project administrator: the "Settings" tab → "Composer" section → the
**"Packagist proxy (Composer)"** field (the buttons below the field fill in allowed addresses). An empty value disables
the proxy. The address must be `https://` only, and the host must be in the list set by the server administrator
(`composer_proxy.allowed_hosts`, by default `repo.packagist.org`, `packagist.org`, `mirrors.tencent.com`);
otherwise saving returns `400` with the list of allowed hosts. If Packagist is unavailable and the package is not yet
in the cache, Anchorage responds `502` (or `504` if Packagist did not respond in time). The proxy ignores Packagist versions with unusual characters in the name (quotes, `$`, spaces,
etc. — this happens with git branch names): they are not in the version list and cannot be downloaded
(details in ["Connecting clients"](clients)).

### Go

```bash
go env -w GOPROXY='https://registry.example.com/repository/go/myproj,https://proxy.golang.org,direct'
go env -w GONOSUMDB='git.example.com/*'
```

It is more convenient to put the login and secret in `~/.netrc`:

```
machine registry.example.com
login robot$myproj+ci
password <secret>
```

Important: `go` sends the login and password **only over HTTPS**. Publishing a module is done with the `scripts/go-publish.sh` script;
details and the subtleties of `GOPRIVATE`/`GONOPROXY` are in ["Connecting clients"](clients).

### Node.js: npm, yarn, pnpm

A project's npm registry works with npm, yarn (v1 and berry) and pnpm. Vue packages are ordinary npm packages.
Credentials go into `.npmrc`: `_auth` is base64 of `user:password` (for a robot — `robot$myproj+ci:secret`);
`_authToken` accepts the same value (as Bearer):

```ini
# .npmrc in the project root
registry=https://registry.example.com/repository/npm/myproj/
//registry.example.com/repository/npm/myproj/:_auth=${ANCHORAGE_NPM_AUTH}
# or only your scope, everything else from registry.npmjs.org:
# @company:registry=https://registry.example.com/repository/npm/myproj/
```

```bash
export ANCHORAGE_NPM_AUTH=$(printf %s 'robot$myproj+ci:<secret>' | base64)
npm publish            # needs push; publishing the same version again — 409
npm install            # yarn v1 and pnpm read the same .npmrc
npm dist-tag add mylib@1.2.0 stable
npm unpublish mylib@1.1.0   # needs delete
```

`npm login --auth-type=legacy` checks the user name and password (like Basic) and writes a token to `~/.npmrc`.
If the project settings specify an **npm proxy** (`npm_proxy_url`, usually `https://registry.npmjs.org`),
packages missing from the project are requested from that registry, tarball links are rewritten to Anchorage,
the `integrity` (sha512) is verified on the first download and a copy is stored as a regular artifact (quota,
scanning, blocking of vulnerable versions). Names published in the project, and every package of their scope
(`@company/*`), are never requested from outside (dependency confusion protection). See
["Connecting clients"](clients) for details.

## Packages by ecosystem

The "Packages" section shows all PHP, Go, Python, and npm packages from the repositories you can read,
grouped by ecosystem: **PHP · Composer**, **Go**, **Python · PyPI**, **Node.js · npm**. A package with the same name from
several repositories is shown as a single row (listing the repositories). The «List» / «Grid» switch above the
list changes the view (the choice is remembered in the browser and goes into the link as `?view=grid`).

For each package you can see:

* the **latest version** (by the ecosystem's rules: PEP 440 for Python, normalized Composer versions,
  semver for Go and npm) and its scan result; **older versions** are collapsed under it (newest first);
* **who uses the package** — from two sources:
  * **downloads**: when a project robot downloads a package file (PyPI wheel/sdist, Composer dist, including
    via the Packagist proxy, Go `.zip`/`.mod`, npm tarball), the download is recorded against its project. Downloads by
    users and system robots are not tied to a project and are visible only in "Recent downloads"
    on the package page. Metadata requests (`simple`, `p2`, `@v/list`, `.info`) and `HEAD` are not counted.
    Recording is asynchronous and does not slow down the download; under overload, events are dropped (a counter in the log);
  * **images**: when a Docker image is scanned, Trivy also collects the list of packages inside the image
    (`composer.lock` / `vendor/composer/installed.json`, Go binaries and `go.mod`, installed
    Python packages, `poetry.lock`, `Pipfile.lock`). An image appears under "used by" if it contains a package with
    the same name — with the version found in the image, even if Anchorage does not have that version. The list
    is updated on every successful image scan, so enable auto-scan in service projects.

In the «Used in:» line images are grouped **by repository**: one chip per `project/image` with the package
versions inside and the number of builds that contain it; «outdated version» marks a repository where some
image has an older version. More than 10 chips are hidden behind the «N more» button.

The **Node.js · npm** page has a **Vue** filter: a package is marked Vue if it is `vue`, `@vue/*`, `nuxt`,
`nuxt-*`, `@nuxt/*`, if its latest version depends (`dependencies` / `peerDependencies`) on `vue` or `nuxt`,
or has the `vue` keyword. An npm package page shows the description, license, the dist-tags of each
repository, and the dependencies and peer dependencies of the latest version; images with npm packages show
up under "used by" just like PHP/Go/Python.

You see only what you can read: projects, images, and logins from other people's private projects are not
shown. "Recent downloads" are visible to those who have `read` on the package repository.

## Importing an image from Docker Hub and other registries

An image from a public (or private) registry can be put into a project **without docker on your machine**: the
server downloads and stores it itself — like `docker pull` + `docker tag` + `docker push`, only faster and
verified. You need the `push` right in the project (role Developer or higher, DevOps).

### How to import in the UI

1. Open a service project → the **"Images"** tab → the **"Import image"** button on the toolbar above the list.
2. Enter the source image in the **"Image"** field. All usual forms work:
   * `nginx:1.27` and `nginx` (this is Docker Hub, `docker.io/library/nginx`; no tag means `latest`);
   * `docker.io/bitnami/redis:7.4`;
   * `ghcr.io/org/app:v1.2.0` or by digest — `ghcr.io/org/app@sha256:…`;
   * `quay.io/prometheus/node-exporter:v1.8.2`, `registry.k8s.io/pause:3.10`, `mcr.microsoft.com/…`,
     `public.ecr.aws/…`, `gcr.io/…`.
   Below the field you see the registries the server allows imports from (`imports.allowed_registries`).
3. Click **"Inspect"**: Anchorage fetches the manifest and shows the digest, the approximate size and the list
   of platforms (`linux/amd64`, `linux/arm64/v8`, …). For a multi-platform image clear the platforms you do not
   need — the project gets an index with the selected ones only (provenance/SBOM attestations of the selected
   platforms are kept). Without "Inspect" every platform is imported.
4. Check **"Repository in the project"** (default: the image name — `nginx`, `bitnami/redis`, `org/app`) and
   **"Tag"** (default: the source tag).
5. For a **private** image open "Source registry credentials" and enter the user name and password (or a
   token: for GHCR a personal access token with `read:packages`, for Docker Hub an access token). They are used
   for this import only, never stored and never written to logs.
6. Tick **"Watch for new versions"** to be notified about new tags (see the next section) and, if you like,
   **"Import new versions automatically"**.
7. Click **"Import"**. "Recent imports" at the bottom of the window shows the state: queued → importing
   (progress in bytes and blobs) → done, or failed with the reason. You may close the window — the import goes
   on on the server. When it is done, the link leads to the image repository.

Then the image is pulled as usual:

```shell
docker pull registry.example.com/myproj/nginx:1.27
```

Good to know:

* Blobs the project already has are not downloaded again ("already stored"); identical blobs of different
  projects are stored once. Every blob is verified against its sha256 — a tampered or broken blob stops the
  import with an error.
* The project quota and the import size limit apply (`imports.max_bytes`, 10 GiB by default). If the image is
  larger, select fewer platforms.
* An imported image is no different from one pushed with `docker push`: tags, platforms, audit log (`push` for
  every manifest and a final "Image import" entry), scan on push if the project has it.
* Connections use https only and reach public addresses only (SSRF protection): internal networks,
  `localhost` and cloud metadata services are unreachable even if the registry is allowed.
* If the server restarts during an import, the job is marked failed ("interrupted") — start it again.

### Importing through the API

```shell
curl -u alice:PASSWORD -H 'Content-Type: application/json' \
  -X POST https://registry.example.com/api/v1/projects/myproj/imports \
  -d '{"source":"docker.io/library/nginx:1.27","target_repository":"nginx",
       "platforms":["linux/amd64","linux/arm64"],"watch":true}'
# → 202 {"id":7,"status":"queued",...}
curl -u alice:PASSWORD https://registry.example.com/api/v1/imports/7
```

Parameters and responses: [API](api), section "Image imports and version watches".

## Docker Hub proxy (pull-through cache)

A service project can fetch images it does not hold from Docker Hub (or another registry of
`imports.allowed_registries`) by itself, like a proxy cache in Harbor. It is off by default. Turn it on in the
project's "Settings" → "Docker: external registry proxy" → the "Fetch images missing from the project from an
external registry" checkbox and the registry; the project administrator may change project settings.

How it works:

- `docker pull registry.example.com/myproj/nginx:1.27`: if the project has no `nginx:1.27`, Anchorage imports
  `docker.io/library/nginx:1.27` and serves it. Official images by their short name (`nginx` = `library/nginx`),
  others with the organization: `myproj/bitnami/redis:7`.
- It is an ordinary import: listed among the imports on the "Images" tab, audited under the name of whoever
  pulled, counted in the quota, scanned when auto-scan is on, subject to cleanup.
- Only signed-in users and robots with `pull` in the project trigger a fetch; an anonymous pull of a public
  project gets `404` as before.
- Multi-platform images keep `linux/amd64` and `linux/arm64` (all platforms when neither is there).
- A fetched tag is not compared with the source again: `latest` stays what it was at the first pull. To get new
  versions, enable version watching with auto-import for the image.
- A pull waits for the import up to 15 minutes; if a huge image is not done by then, the pull gets `504`, the
  import goes on and a repeated pull serves the image. The upstream error is in the response text
  (`pull-through from docker.io: …`); an image missing upstream is `404 MANIFEST_UNKNOWN`.
- Docker Hub limits for anonymous pulls (by the server's IP) apply here too: popular images are downloaded once
  and then served by Anchorage.

## Watching for new versions

Anchorage can regularly check whether a **new version of an image or a package** is out and tell the team,
the security team and the person responsible for the project. The check runs every `watch.interval` (6 hours
by default, slightly spread), and each new version is notified **once**.

What counts as a new version:

* **Image, version tag** (`1.27`, `v2.3.1`, `1.27-alpine`) — the source registry has a newer tag **of the same
  shape**: for `1.27` — `1.28`, for `1.27.3` — `1.27.4` or `1.28.0`, for `1.27-alpine` — `1.28-alpine`.
  Pre-releases (`-rc1`, `-beta`) are ignored unless the current tag is a pre-release.
* **Image, floating tag** (`latest`, `stable`, `3`) — the tag points to another digest in the source registry
  (the image was rebuilt, e.g. with security fixes).
* **Package from a public registry** (PyPI, Packagist, npm, Go proxy; for projects with a Composer/npm proxy —
  the proxy URL) — a version newer than the one in the project (or the one given when the watch was created)
  is published.
* **Package published in Anchorage** — a shared (internal or public) package repository has a version newer
  than the one the project's robots download: "you use an outdated version".

### How to turn it on

* **When importing an image** — the "Watch for new versions" box (and "Import new versions automatically":
  then a new version is imported into the same repository right away, and the notification says so).
* **On an image repository page** (Images → repository) — the **"Watch for updates"** button: enter the source
  image with the current tag, e.g. `docker.io/library/nginx:1.27`. "Watch the tag itself for a new digest"
  selects the digest mode for `latest`-like tags.
* **On a package page** (Packages → ecosystem → package) — the **"New versions"** block → **"Watch"**: choose
  the project, the source ("Public registry (or the project's proxy)" or "Anchorage: new publications of the
  package") and, optionally, the current version.

Watches can be created by those with the `push` right in the project and by the InfoSec/DevSecOps roles (the
"Security policy" capability).

Where to see the result:

* on the image repository page and in the "New versions" block of a package — the **"New version 1.28 is
  available"** badge (or "Tag latest was updated in the source registry"), the time of the last check and the
  error if it failed; the "Check now" and "Stop watching" buttons;
* project → "Settings" → **"Responsible person and version watches"** — all watches of the project.

Through the API:

```shell
# watch nginx 1.27 from Docker Hub for the nginx repository of project myproj
curl -u alice:PASSWORD -H 'Content-Type: application/json' -X POST \
  https://registry.example.com/api/v1/projects/myproj/watches \
  -d '{"kind":"image","repository":"nginx","upstream":"docker.io/library/nginx:1.27"}'
# watch requests on pypi.org
curl -u alice:PASSWORD -H 'Content-Type: application/json' -X POST \
  https://registry.example.com/api/v1/projects/myproj/watches \
  -d '{"kind":"package","format":"pypi","name":"requests","current":"2.31.0"}'
# check now
curl -u alice:PASSWORD -X POST https://registry.example.com/api/v1/watches/3/check
```

### New version notifications: team, security, responsible person

New version messages use the same channels as vulnerability notifications (Telegram, Slack, Bitrix24,
webhook) — just subscribe a channel to the **"New image/package version"** event (`upstream_new_version`).

1. **The project team**: project → "Settings" → "Notifications" → add or edit a project channel and tick the
   "New image/package version" event.
2. **The security team (InfoSec / DevSecOps)**: the system administrator creates a **global channel** in
   "Administration" → "Notifications" (e.g. the security chat) and ticks "New image/package version". A global
   channel gets the events of every project that has "Also send to global channels" on (the default). There is
   no per-user channel: the InfoSec role grants rights, delivery goes to the team's chat or webhook.
3. **The responsible person**: project → "Settings" → "Responsible person and version watches" → enter the
   user name of the responsible person (a project administrator can change it). They are mentioned in every
   new version message ("Responsible: Olga Ivanova (@olga)"), and in webhooks in the `upstream.owner`,
   `owner_name`, `owner_email` fields (e.g. to assign a task).

The message contains the project, the image or package, the source, the "current → new" version (or the old and
new digest), a link to the version page in the source registry (Docker Hub, PyPI, npm, pkg.go.dev, Packagist)
and a link into Anchorage. The delivery log is the same as for the other notifications. How to create the channel
itself (a Telegram bot, a Slack Incoming Webhook, a Bitrix24 inbound webhook, your own signed webhook) is in
[«Vulnerability notifications»](#vulnerability-notifications), the "How to connect" list; the channel's test
button sends a test message right away.

## Vulnerability scanning and blocking

Anchorage checks artifacts for known vulnerabilities: packages against the [OSV.dev](https://osv.dev) database,
Docker images with the Trivy scanner. Results are shown on the artifact page: how many vulnerabilities of severity
`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, with fixed versions and links.

Settings are on the project's "Settings" tab, "Security" section:

* **"Automatically scan artifacts on upload"** (`auto_scan`) — every new artifact is queued
  for scanning automatically.
* Scans are started manually with the "Scan" button (on an artifact) and "Scan all" (on the "Images" and
  "Packages" tabs; it queues all of the project's artifacts, not only those shown on the tab) by roles with the `scan` permission (project administrator, maintainer) or a robot with `scan`.
* **"Block downloads of artifacts with vulnerabilities"** (`prevent_vulnerable`) with a "Vulnerability severity threshold"
  (`severity_threshold`: `LOW`, `MEDIUM`, `HIGH` — the default, `CRITICAL`): if the latest successful
  report contains vulnerabilities at or above the threshold, the download responds with **`412 Precondition Failed`**. Artifacts that
  have not been scanned yet can be downloaded (as in Harbor). The exception is the first download of a version through the Packagist
  proxy: it waits for the scan (see "Packagist proxy mode").

What to do on `412`: update the dependency or base image to a fixed version, upload a new version,
and download that. If the blocking needs to be lifted temporarily, ask the project administrator to change the threshold.

Details are in ["Vulnerability scanning"](scanning).

### CVSS score

Every vulnerability found has a **CVSS** score from 0 to 10 indicating how dangerous it is. The score comes from the
vulnerability database (NVD, GitHub Advisory, the CVSS vector from OSV). If a vulnerability has no score of its own, a
representative score by severity is shown (CRITICAL — 9.0, HIGH — 7.5, MEDIUM — 5.0, LOW — 2.5), marked "by severity".
In the image and package lists, the artifact's maximum score is shown next to the severity wax seals. Vulnerabilities
found before scores were introduced will get them after a rescan.

## Vulnerability notifications

Anchorage can notify **Telegram**, **Slack**, **Bitrix24**, or an arbitrary **webhook** when
scanning finds dangerous vulnerabilities and when a download is blocked by policy.

* **Project channels** are configured by the project administrator: the project's "Settings" tab → "Notifications".
* **Global channels** (for example, the security team's shared chat) are configured by the system administrator in the
  "Notifications" administration section. They receive events from all projects that have the
  "Also send to global channels" checkbox enabled (enabled by default).

A channel has:

* **CVSS threshold** (`min_score`, 7.0 by default) — only vulnerabilities with a score at or above the threshold
  are included in the message; if there are none, no message is sent.
* **Events**: "Vulnerabilities found" (after every scan, one message per report), "Download
  blocked" (no more than once an hour per artifact) and "New image/package version" (a watch found a new
  version — see [Watching for new versions](#watching-for-new-versions); the CVSS threshold does not apply).

The message contains: the project, the image or package, the number of vulnerabilities of each severity, the maximum score, the five most
dangerous CVEs, and a link to the artifact in Anchorage. The "Test" button sends a test message and immediately
shows the result; the delivery log (sent / error / skipped) is there as well. A project's log contains
only deliveries to the project's channels; deliveries to global channels (and their errors) are visible only to the administrator in the shared
log. The error text stores only the recipient's response status (for example `HTTP 403 Forbidden`); the response
body is not stored.

How to connect:

* **Telegram** — create a bot with [@BotFather](https://t.me/BotFather), add it to a chat or channel, and enter
  the bot token and the chat id (for example `-1001234567890`; for a forum topic, also the topic id).
* **Slack** — create an Incoming Webhook and paste its URL (`https://hooks.slack.com/services/...`).
* **Bitrix24** — "Developer resources" → "Other" → "Inbound webhook" with the `im` permission (chat and notifications); enter
  the webhook URL (`https://your-portal.bitrix24.ru/rest/1/key/`) and the dialog: `chat123` for a group chat or a user
  id.
* **Webhook** — Anchorage sends a `POST` with JSON (format in the [API](api)). Every delivery gets the header
  `X-Anchorage-Delivery: <uuid>` (the same for retries — use it to drop duplicates). If a
  secret is set, the request is signed (see below). Internal network addresses are forbidden by default (SSRF protection); the server
  administrator can allow them (`notifications.allow_private_webhooks`).

Tokens, secrets, values of additional webhook headers, and Slack and Bitrix24 webhook URLs are stored
encrypted and are not shown after saving: the field is displayed as "set". To replace a value,
enter a new one; an empty field keeps the previous one (for headers — an empty value after "Name:"). If a webhook's
recipient has changed (the scheme, host, or port of the URL), the signing secret and header values must be entered again —
otherwise saving is rejected (`400`), so that secrets are not sent to the new address.

### Verifying the webhook signature

The header is `X-Anchorage-Signature: t=<unix-time>,v1=<hex>`, where `hex` is HMAC-SHA256 keyed with the "secret" over
the string `<t>.<raw request body>`. The timestamp is signed together with the body, so an intercepted request cannot be
replayed later. The recipient must:

1. compute the HMAC of `t + "." + body` (the body is the bytes as received, without re-serializing the JSON);
2. compare it with `v1` **in constant time** (`hmac.Equal`, `hmac.compare_digest`);
3. reject the request if `t` differs from the current time by more than 5 minutes;
4. optionally, drop replays by `X-Anchorage-Delivery`.

Go (`notify.Verify` in the Anchorage source does the same):

```go
func verify(secret string, r *http.Request, body []byte) bool {
	var ts, sig string
	for _, p := range strings.Split(r.Header.Get("X-Anchorage-Signature"), ",") {
		k, v, _ := strings.Cut(p, "=")
		if k == "t" { ts = v } else if k == "v1" { sig = v }
	}
	t, err := strconv.ParseInt(ts, 10, 64)
	if err != nil || math.Abs(time.Since(time.Unix(t, 0)).Seconds()) > 300 {
		return false
	}
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(ts + "."))
	m.Write(body)
	got, _ := hex.DecodeString(sig)
	return hmac.Equal(got, m.Sum(nil))
}
```

Python:

```python
import hashlib, hmac, time

def verify(secret: bytes, header: str, body: bytes) -> bool:
    parts = dict(p.split("=", 1) for p in header.split(",") if "=" in p)
    ts, sig = parts.get("t", ""), parts.get("v1", "")
    if not ts.isdigit() or abs(time.time() - int(ts)) > 300:
        return False
    want = hmac.new(secret, ts.encode() + b"." + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(want, sig)
```

The old `sha256=<hex>` format (a signature of the body only) is no longer sent — update the verification on the
recipient side.

## Image cleanup

To keep the registry from growing indefinitely, Anchorage can automatically delete old versions of Docker images (like
retention in Harbor). The rule works separately for each repository in the project:

* **Keep, days** (`keep_days`) — images that have not been uploaded (and that no tag has been moved to)
  for longer than this period are deleted;
* **Minimum copies** (`keep_min`) — this many of the newest images are **always** kept, even if they are older than the period.
  For example, with "90 days, minimum 10", a repository that nobody has pushed to in a long time keeps its 10 latest
  versions;
* **Do not delete tags** (`exclude_tags`) — tag patterns; images with these tags are never deleted (`latest`,
  `release-*`, `v*.*`; `*` matches any characters).

Platform images of a multi-arch image are deleted only together with it (and only if they have no
tag of their own and are not used by another multi-arch image that is being kept); nested indexes are deleted
as a whole, with all levels. Signatures, attestations, and SBOMs do not count toward the "minimum copies" and are deleted
only together with their image: both those attached via `subject` (OCI referrers) and those stored by cosign under the old
tag scheme `sha256-<digest>.sig` / `.att` / `.sbom`. The signature of a kept image is never deleted; the signature of a
deleted image is kept only if it has a tag matching "Do not delete tags". **Cleanup does not touch packages (PyPI,
Composer, Go, npm).**

The global default rule is set by the system administrator (the "Settings" section; disabled by default).
In a project ("Settings" → "Image cleanup") you can choose: "as in global settings", "custom rule", or
"do not delete". The "Preview" button shows which images will be deleted and how much space will be freed —
without deleting anything. Cleanup runs automatically every `lifecycle_interval_hours` hours (once a
day by default); an administrator can start it manually (including a "dry run"). Every deletion is visible in the
audit log (`lifecycle_delete`). Disk space is freed after the next garbage collection.

## Vulnerability reports

The "Reports" section exports all vulnerabilities from the latest image or package scans to **CSV** (opens in
Excel with Russian locale settings without the import wizard) or JSON. You can filter by project, minimum CVSS
score, and severity; a per-artifact summary is shown before export. The report includes only projects that you
have access to.

## Overview statistics

Signed-in users see a «Statistics» block on the overview page with a «Day / Week / Month» switch (the choice is
remembered in the browser): downloads (count and volume), uploads (count and volume; images and packages
separately), unfinished image uploads (Docker upload sessions that ended without a blob or were abandoned, and
how many uploads are open now), and for administrators, DevOps, InfoSec and DevSecOps also requests and errors
(`5xx`; `4xx` rejections except the normal `401` on a separate line). Every tile has a small chart and the change
against the previous period (▲/▼) when that period has data. Whoever sees every project gets server-wide
totals, everybody else totals over the projects they can access. Statistics are kept for 30 days
(`stats.retention`), so by default the month is not compared with the previous one. The data is refreshed every
half minute; the API is `GET /api/v1/stats/overview`.

## Overview integrations

Below the statistics, signed-in users see an «Integrations» block — the notification channels (Telegram, Slack,
Bitrix24, webhook) with their delivery over the last 8 hours. Each card shows the channel's type, name and scope:
global channels of the security service are marked «Global», project ones carry the project name. When a channel
had at least one delivery failure in those 8 hours, its card turns red (the wax is used for danger only) and shows
the failure count and the last error text; healthy channels read «Delivering without failures», disabled ones
«disabled». Global integrations are shown to administrators (who also manage the global notification settings),
project ones to those who may access the project, as with the rest of the overview data. When there is nothing to
show, the block is omitted. The 8-hour window is counted from now; the API is `GET /api/v1/stats/integrations`.

## Interface: the «Seal» design

The web UI is styled as a dossier: every image and package sits on a "sheet" with a double rule on top.
The Anchorage mark is an anchor on a red wax seal (it is also the browser tab icon).

* **Themes.** Light is parchment and ink, dark is black paper with parchment text. The button in the top bar
  cycles: ◐ "System" (follows the OS, the default) → ☀ "Light" → ☾ "Dark"; the choice is remembered in this
  browser.
* **Colour.** Red ("wax") means danger only: critical vulnerabilities, delete buttons, errors. The primary
  button is ink (dark on the light theme, parchment on the dark one).
* **Vulnerabilities are wax seals.** An image or package has four seals in a fixed order
  Critical · High · Medium · Low (Unknown fifth, when present) with the number of findings inside; an empty
  outlined seal is a zero. The colour is backed up by the order, a tooltip and the "C · H · M · L" legend in
  the column header, and screen readers hear the full text ("Vulnerabilities: Critical 2, High 5, …"). Next to
  them, «max X» is the highest CVSS score.
* **Navigation.** Sidebar sections have icons; the current section is marked with a black ribbon bookmark at
  the right edge of the sidebar. Project tabs have icons too.
* **Fonts.** Page titles and the name are set in Spectral SC (SIL OFL licence, the files are built into the
  service), everything else in the system font.
* **Accessibility.** Text contrast is at least 4.5:1 and field borders at least 3:1 in both themes. With
  "Increase contrast" the double rule becomes solid and dividers get darker; with "Reduce motion" animations
  (including the button press) are off; in Windows high contrast mode the seals are drawn as outlines.

## Log retention

The system administrator sets how many days to keep audit log records (365 by default), scan reports
(180), and the notification log (90); 0 means keep forever. The latest report of each artifact (and the latest successful one)
is never deleted. The audit log has filters: actions or sign-ins, user, action, text,
period.

## Quotas

Every project has a storage quota (the "Settings" tab → "Quota"):
**default**, the server quota of 100 GiB (`projects.default_quota_bytes`), **custom**, a size in GiB,
or **unlimited**. In the API `quota_bytes`: `0` is the default quota, a positive value a custom one in bytes,
`-1` unlimited; the quota in force is `effective_quota_bytes` (`0` means unlimited). The current usage is shown in the project header next to the artifact count. If an upload would exceed the quota, Anchorage responds with **`413`**, and the artifact is not saved.
Delete old versions (requires the `delete` permission) or ask an administrator to increase the quota.
For Docker, space from deleted images is freed after garbage collection, which an administrator runs.

## Limits and quotas

An administrator changes limits at run time, without a server restart, on the "Administration" → "Settings" →
"Limits and quotas" page. It sets:

- request limits per IP and per user or robot;
- the number of concurrent image uploads;
- the default project quota;
- an emergency switch-off of the limits.

An empty field is the server configuration value, `-1` means no limit. Under each field you see the value in force,
and at the top how many requests were refused since start.

A project can override limits in its settings ("Project limits"): requests to this project's registry and packages
and Docker upload sessions. For example, a project with dozens of services built in parallel can get a higher
upload session limit. Everybody who sees the project settings sees the section; only administrators and DevOps
change it. If `docker push` gets `toomanyrequests`, the error text names the limit that refused it.

## Database: SQLite or PostgreSQL

This concerns server administrators only. By default metadata lives in an SQLite file next to
`secret.key`, which is enough for a single server. On Kubernetes without a persistent local volume
(or with local-path, which pins the pod to a node) use PostgreSQL: `ANCHORAGE_DB_DRIVER=postgres`,
`ANCHORAGE_DB_DSN=postgres://…` and, mandatory, `ANCHORAGE_SECRET_KEY`. An existing database is
moved with `anchorage migrate-db --from sqlite:… --to postgres:…`. Details, backups and a Docker
Compose example: "Storage and S3", section "Metadata database".
Optional Redis (`ANCHORAGE_REDIS_URL`) keeps sessions and a record cache so the database is read less often;
without it everything works as before — see the same document, "Redis: sessions and cache".

## FAQ and common errors

| Code / message | What it means | What to do |
|---|---|---|
| `401 Unauthorized` | No login, wrong password or secret, robot disabled or expired. An anonymous user also gets `401` for a private project | Check the login (robot name in single quotes), the secret, and the robot's expiration |
| `403 Forbidden` | You can see the project but lack permissions for the action (for example, a guest doing `push`) | Ask the project administrator to raise your role or grant the robot the permission |
| `404 Not Found` | No such project, package, or version, **or** you have no access to a private project | Check the project name and URL; make sure you have been added to the project |
| `409 Conflict` | This version already exists (versions are immutable); the project, group, or robot name is taken | Bump the version number or delete the old one |
| `412 Precondition Failed` | The download is blocked by the vulnerability policy | See "Vulnerability scanning and blocking" |
| `413 Payload Too Large` | The project quota is exceeded | Delete old versions or ask for a larger quota |
| `503 Service Unavailable` + `Retry-After` (Composer or npm proxy) | A new version was downloaded from Packagist or npmjs, but the scan has not finished yet, and the project blocks vulnerable artifacts | Retry after the indicated number of seconds |
| `429 Too Many Requests` | Too many failed sign-in attempts from your address, or too many concurrent Docker uploads | Wait (the `Retry-After` header tells you how many seconds) and check your password |
| `server gave HTTP response to HTTPS client` | Docker uses HTTPS, but the server responds over HTTP | Use the HTTPS address of Anchorage; for a test environment, add the address to `insecure-registries` (see "Docker Desktop") |
| `refusing to pass credentials to insecure URL` (Go) | `go` does not send a password over HTTP | Use the HTTPS address |

**Where can I see who did what?** A project administrator sees the "Recent events" block at the bottom of the
"Settings" tab (uploads, deletions, changes to settings, members, and robots); the system administrator sees the shared
log at "Administration → Audit".

**Only the sign-in window opens.** Since v0.1.0 the web UI and the REST API require signing in (public images
and packages are still downloaded without it). Sign in; if anonymous browsing of public projects is needed, the
server administrator enables `ui.anonymous_browse: true` (`ANCHORAGE_UI_ANONYMOUS_BROWSE=true`).

**I had to sign in again after an upgrade.** This happens when a release changes how sessions are stored (for
example, the upgrade to v0.0.2 — a cookie shared by all tabs and sessions in Redis): sign in once, after that the
session is shared by all tabs. Such changes are listed in `CHANGELOG.md` (in Russian), the «Важно при обновлении» (upgrade notes) part of each version.

**I don't see a project in the list.** Most likely it is private and you have not been added to it. Contact the project administrator.

**A robot stopped working.** Check the "Status" and "Expires" columns on the "Robots" tab: by default robots
live 30 days. Enable a disabled robot with the "Enable" button. For an expired one, extend it via the API
(`duration_days`) or create a new robot; "New secret" does not extend the expiration. If an administrator
renamed the robots to a new name template, the old name gets `401` — take the new one from the robot list
(the `rename_robot` audit entry) and update the CI variable; the secret is unchanged.

**How do I find a package if I don't know the project?** Open "Artifact search" in the sidebar: it searches all
projects available to you. The project list in the sidebar can be filtered with the "Find project" field (the `/` key).
