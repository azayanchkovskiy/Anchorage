# Configuring Anchorage clients

Below, `registry.example.com` is the Anchorage address (the `external_url` value) and `myproj` is the project name.
All examples use **robot accounts**: service accounts for CI and developer machines.
`$ANCHORAGE_TOKEN` is the robot secret (a masked variable in CI), `PASSWORD` / `$ADMIN_PASSWORD` is a user's
password; never put real values into files or the repository.

## 0. Robot account

A project robot is created by a project administrator (the Project Admin role) via the REST API or the UI:

```bash
curl -u "admin:$ADMIN_PASSWORD" -X POST https://registry.example.com/api/v1/projects/myproj/robots \
  -H 'Content-Type: application/json' \
  -d '{"name":"ci","description":"CI pipeline","duration_days":90,
       "permissions":[{"project":"myproj","actions":["pull","push"]}]}'
# => {"id":1,"name":"robot$myproj+ci","secret":"...","expires_at":"..."}
```

The secret is shown **only once**. By default a robot's name has the form `robot$<project>+<name>` (a system
robot's — `robot$<name>`); an administrator can change the template, see below. The `$` and `+` characters of the
default name:

* in a shell, always put the name in single quotes: `'robot$myproj+ci'` (otherwise `$myproj` is expanded as a variable);
* inside a URL (`https://user:pass@host/...`), encode them: `$` → `%24`, `+` → `%2B`, i.e. `robot%24myproj%2Bci`.
  Encode special characters in the secret (`/`, `:`, `@`, `%`) the same way.

The `pull` action is enough to read packages, `push` is needed to publish, and `delete` to delete.

**Shared package repositories.** A project robot of a **service project** (`kind: service`) can read and
download (`read`, `pull`) packages from any **internal** package repository (`kind: packages`,
`internal: true`), such as `shared`, without additional permissions: in the service's CI, use the same robot for `pip` / `composer` / `go`
as for `docker push` (the addresses are `/repository/<format>/shared/...`).
The robot cannot publish to such a repository, and private package repositories and other projects are not accessible to it.
Downloads by such a robot are attributed to its project (the "Packages" → "Used by" section of the UI).
Anonymous access (without credentials) is allowed only for `pull` from **public** projects; for private
projects Anchorage responds with `401` and the `WWW-Authenticate: Basic realm="Anchorage"` header.

The existence of a private project is not disclosed. An anonymous user gets `401` with a Basic challenge for both a private
and a nonexistent project. An authenticated user or robot without access to the project gets `404`,
as for a nonexistent one. Only someone who can see the project (`read` or `pull`) but lacks the required
action gets `403`, for example a guest trying to upload.

Response codes common to all formats: `409` — this file/version already exists (versions are immutable; delete it first),
`412` — the download is blocked by the project's vulnerability policy, `413` — the project quota is exceeded,
`400` — an invalid name, version or file name (including ones containing `..`).

### Robot name in CI variables

The name template is set by an administrator: "Administration → Settings → Robot name template"
(`robot_name_prefix` / `robot_name_separator` in the [REST API](api)). Presets:

| Template | Name of robot `ci` of project `myproj` | Escaping |
|---|---|---|
| `robot$proj+name` (like Harbor, the default) | `robot$myproj+ci` | `'…'` in a shell, `$$` in GitLab CI, `%24…%2B` in a URL |
| `robot-proj-name` | `robot-myproj-ci` | not needed |
| `robot_proj_name` | `robot_myproj_ci` | not needed |
| `robot.proj.name` | `robot.myproj.ci` | not needed |

A new template applies to **new** robots; existing ones keep their names (a separate button renames them — then
update the CI variables). The exact name is always shown in the UI (the copy icon ⧉) and in the `name` field of
the API response. The examples below use the default name `robot$myproj+ci` — substitute yours.

`docker login` for each template (the secret comes from a variable and stays out of the shell history):

```bash
# robot$proj+name (the default): the name in single quotes
echo "$ANCHORAGE_TOKEN" | docker login registry.example.com -u 'robot$myproj+ci' --password-stdin
# robot-proj-name
echo "$ANCHORAGE_TOKEN" | docker login registry.example.com -u robot-myproj-ci --password-stdin
# robot_proj_name
echo "$ANCHORAGE_TOKEN" | docker login registry.example.com -u robot_myproj_ci --password-stdin
# robot.proj.name
echo "$ANCHORAGE_TOKEN" | docker login registry.example.com -u robot.myproj.ci --password-stdin
# system robot builder: robot$builder, robot-builder, robot_builder, robot.builder
```

Keep the name and the secret in CI variables and pass them to commands in **double** quotes: a shell does not
expand a variable's value again, so `"$ANCHORAGE_USER"` is safe even for `robot$myproj+ci`. An example for GitLab
CI (the `ANCHORAGE_USER` and `ANCHORAGE_TOKEN` variables are in Settings → CI/CD → Variables, the token is Masked):

```yaml
build:
  image: docker:27
  services: [docker:27-dind]
  script:
    - echo "$ANCHORAGE_TOKEN" | docker login registry.example.com -u "$ANCHORAGE_USER" --password-stdin
    - docker build -t "registry.example.com/myproj/myapp:$CI_COMMIT_SHORT_SHA" .
    - docker push "registry.example.com/myproj/myapp:$CI_COMMIT_SHORT_SHA"
```

GitLab itself expands `$` in variable values: `robot$myproj+ci` turns into `robot+ci`. For a name with `$`, clear
**Expand variable reference** of the variable (the value is taken as is) or, if the name is set in the
`variables:` of `.gitlab-ci.yml`, double the sign: `ANCHORAGE_USER: "robot$$myproj+ci"`. With the
`robot-proj-name`, `robot_proj_name`, `robot.proj.name` templates none of this is needed.

Step by step for GitLab CI without escaping (the `robot-proj-name` template):

1. An Anchorage administrator selects "Administration → Settings → Robot name template" → `robot-proj-name`
   (new robots get names like `robot-myproj-ci`; existing ones can be renamed with the
   "Rename existing robots…" button).
2. A project administrator creates the robot `ci` (the "Robots" tab, `pull` and `push` permissions) and copies
   the name and the secret.
3. In GitLab: Settings → CI/CD → Variables → `ANCHORAGE_USER` = `robot-myproj-ci` (no flags needed),
   `ANCHORAGE_TOKEN` = the secret (Masked, Protected).
4. The pipeline is the same as above; the name can also be set right in `.gitlab-ci.yml`:

```yaml
variables:
  ANCHORAGE_USER: robot-myproj-ci        # no $ — nothing to escape
build:
  image: docker:27
  services: [docker:27-dind]
  script:
    - echo "$ANCHORAGE_TOKEN" | docker login registry.example.com -u "$ANCHORAGE_USER" --password-stdin
    - docker build -t "registry.example.com/myproj/myapp:$CI_COMMIT_SHORT_SHA" .
    - docker push "registry.example.com/myproj/myapp:$CI_COMMIT_SHORT_SHA"
```

With the default template the same line is `ANCHORAGE_USER: "robot$$myproj+ci"`. Names without `$` and `+`
need no encoding in URLs (pip, go) either: `https://robot-myproj-ci:${ANCHORAGE_TOKEN}@registry.example.com/...`.

---

## 1. Python: pip / twine

| Purpose | URL |
|---|---|
| Index for pip (PEP 503/691) | `https://registry.example.com/repository/pypi/myproj/simple/` |
| Upload (twine) | `https://registry.example.com/repository/pypi/myproj/` (or `.../legacy/`) |
| JSON API | `https://registry.example.com/repository/pypi/myproj/pypi/<name>/json` |

### Publishing with twine — `~/.pypirc`

```ini
[distutils]
index-servers =
    anchorage

[anchorage]
repository = https://registry.example.com/repository/pypi/myproj/
username = robot$myproj+ci
password = <secret>
```

```bash
python -m build
twine upload -r anchorage dist/*
```

In CI, environment variables are more convenient than a file:

```bash
export TWINE_REPOSITORY_URL=https://registry.example.com/repository/pypi/myproj/
export TWINE_USERNAME='robot$myproj+ci'
export TWINE_PASSWORD="$ANCHORAGE_TOKEN"
twine upload dist/*
```

Uploading a file that already exists returns `409 Conflict` (as on PyPI). Names are normalized
according to PEP 503 (`My_Package` → `my-package`). If `sha256_digest` is provided, it is checked against the content.

### Installing with pip — `pip.conf`

File: `~/.config/pip/pip.conf` (Linux/macOS), `%APPDATA%\pip\pip.ini` (Windows) or `/etc/pip.conf`.

```ini
[global]
index-url = https://robot%24myproj%2Bci:<secret>@registry.example.com/repository/pypi/myproj/simple/
```

Or for a one-off run / in CI:

```bash
pip install --index-url "https://robot%24myproj%2Bci:${ANCHORAGE_TOKEN}@registry.example.com/repository/pypi/myproj/simple/" mypkg
# or
export PIP_INDEX_URL="https://robot%24myproj%2Bci:${ANCHORAGE_TOKEN}@registry.example.com/repository/pypi/myproj/simple/"
```

Instead of putting credentials in the URL, you can store them in `~/.netrc` (pip reads it):

```
machine registry.example.com
login robot$myproj+ci
password <secret>
```

Notes:

* `extra-index-url` (mixing with pypi.org) exposes you to *dependency confusion*; it is safer to keep
  all internal packages in one index and pin hashes (`pip install --require-hashes`).
* If Anchorage runs over plain HTTP, add `trusted-host = registry.example.com` to `[global]`.
* Deleting a version: `curl -u 'robot$myproj+ci:<secret>' -X DELETE https://registry.example.com/repository/pypi/myproj/packages/<name>/<version>`
  (requires the `delete` action).

---

## 2. PHP: Composer

| Purpose | URL |
|---|---|
| Repository (composer v2) | `https://registry.example.com/repository/composer/myproj` |
| Zip upload | `PUT .../repository/composer/myproj/upload?version=1.2.0` or `PUT .../packages/<vendor>/<package>/<version>` |
| Deleting a version | `DELETE .../repository/composer/myproj/packages/<vendor>/<package>/<version>` |
| Releasing a name reservation (proxy mode) | `DELETE .../repository/composer/myproj/reservations/<vendor>/<package>` — see "Packagist proxy" |

### Adding the repository — the project's `composer.json`

```json
{
    "repositories": [
        { "type": "composer", "url": "https://registry.example.com/repository/composer/myproj" }
    ],
    "require": {
        "acme/widgets": "^1.2"
    }
}
```

Composer will request `packages.json` on its own, followed by the `p2/<vendor>/<package>.json` metadata
(for dev versions, `p2/<vendor>/<package>~dev.json`). If packages must come *only* from Anchorage,
add `{"packagist.org": false}` to `repositories`.

### Credentials — `auth.json`

Next to `composer.json` (do not commit it!) or globally in `~/.composer/auth.json` (`$COMPOSER_HOME/auth.json`):

```json
{
    "http-basic": {
        "registry.example.com": {
            "username": "robot$myproj+ci",
            "password": "<secret>"
        }
    }
}
```

The same with a single command: `composer config --global http-basic.registry.example.com 'robot$myproj+ci' "$ANCHORAGE_TOKEN"`.
In CI, you can pass the whole JSON via the `COMPOSER_AUTH` variable.

When working over plain HTTP, add `"secure-http": false` to the project's `config`.

### Publishing a package

The archive must contain `composer.json` at the root or in a single top-level folder (like a GitHub zipball).
The `name` field is required; the version is taken from the URL, then from `?version=`, then from the `version` field in `composer.json`.

```bash
composer archive --format=zip --file=widgets          # or: git archive --format=zip -o widgets.zip HEAD
curl -fsS -u 'robot$myproj+ci:'"$ANCHORAGE_TOKEN" -X PUT --data-binary @widgets.zip \
  "https://registry.example.com/repository/composer/myproj/upload?version=1.2.0"
```

In the metadata, `dist.shasum` is the archive's SHA-1 and `dist.url` is an absolute link based on `external_url`
(make sure `external_url` matches the address clients use to reach Anchorage).

### Packagist proxy mode (caching proxy, as in Nexus)

If the project has a "Packagist proxy (Composer)" URL set, the project's Composer repository becomes both a
hosted repository and a caching proxy for the upstream repository (usually `https://repo.packagist.org`).
It is enabled in the UI (project settings) or via the API (requires the Project Admin role):

```bash
curl -fsS -u admin:<password> -X PUT -H 'Content-Type: application/json' \
  -d '{"composer_proxy_url":"https://repo.packagist.org"}' \
  https://registry.example.com/api/v1/projects/myproj
```

An empty string (`"composer_proxy_url":""`) disables the proxy, and the repository works as hosted-only again.

The project's `composer.json`: all traffic goes through Anchorage, direct access to packagist.org is disabled:

```json
{
    "repositories": [
        { "type": "composer", "url": "https://registry.example.com/repository/composer/myproj" },
        { "packagist.org": false }
    ]
}
```

How it works:

* In proxy mode, `packages.json` **does not contain** `available-packages` (otherwise Composer would only ask for
  the packages listed there), so Composer requests `p2/<vendor>/<package>.json` for any package.
* **Your own (hosted) packages take precedence over upstream, always and entirely.** If the `vendor/package` name in the project
  has at least one version uploaded by you (not fetched through the proxy), Anchorage serves **only** your
  versions of that package and does not query upstream for it: upstream versions are not mixed in, even with different
  numbers, and `proxy-dist/<vendor>/<package>/...` responds with `404` for versions that are not among yours.
  Versions of such a name previously cached from upstream are hidden as well, in `p2`, in `proxy-dist` and in
  `dist/<vendor>/<package>/<version>.zip` (such a link could remain in an old `composer.lock`): they get `404`.
  This protects against dependency confusion: an attacker cannot publish `acme/billing 1.99.0` to Packagist
  and substitute it for your internal `acme/billing ^1.0`. The same is described in the user guide (GUIDE).
* **The name stays reserved even after all your versions are deleted.** Otherwise, cleaning up old versions would silently
  hand the name back to upstream. Until the reservation is released, `p2` responds with `404` for that name, upstream is not
  queried, and versions cached from it are not served. To release the reservation (requires delete permission in the project;
  the name must have no uploaded versions left, otherwise `409`; audit event `composer_release_name`):

  ```sh
  curl -u "admin:$ADMIN_PASSWORD" -X DELETE https://registry.example.com/repository/composer/myproj/reservations/acme/billing
  ```

  The response is `204`, or `404` if the name was not reserved. The reservation is also removed together with the project.
* `p2/...json` (and `~dev.json`) for all other names: Anchorage fetches `<upstream>/p2/<vendor>/<package>.json`,
  expands the minified Composer 2 format (`"minified":"composer/2.0"`, `__unset`), merges it
  with versions already cached from upstream (those win when versions match), and serves
  non-minified JSON. For upstream versions, `dist.url` is rewritten to
  `.../repository/composer/myproj/proxy-dist/<vendor>/<package>/<version>.zip`
  (`shasum`/`reference` are preserved), and `source` is kept, so `--prefer-source` goes directly to git.
* **Upstream versions are accepted only from a safe alphabet**: `version` and `version_normalized` must be
  `[A-Za-z0-9._+-]` (the first character is a letter or digit, up to 128 characters, no `..` and no trailing dot); `/` is allowed only
  in `dev-…` branch names (`dev-feature/x`, no empty segments). Other versions (for example, a
  `dev-x'$(id)'` branch that a package author could create on Packagist) are not included in `p2`, and `proxy-dist` responds
  with `404` for them without querying upstream; one warning per package is logged. This keeps shell characters out of URLs, storage keys
  and "How to download" commands. Uploaded (hosted) versions already go through
  stricter validation.
* The `p2` response is cached ready-made and served with `ETag` and `Last-Modified`; `If-None-Match` /
  `If-Modified-Since` get `304`, and with `Accept-Encoding: gzip` (Composer always sends it) the response is compressed.
  The cache is invalidated when a version is uploaded, deleted or cached, and when upstream data changes.
  `Last-Modified` never decreases: it is the maximum of the last change time of the name's versions in the
  project (upload, deletion, caching), the time upstream or the project name changed, and the upstream `Last-Modified`.
  Therefore, after a version is deleted, `If-Modified-Since` gets `200` with the new list. While the latest
  change happened within the current second, `Last-Modified` is not sent (the header has 1 s precision), and the client
  re-fetches the full response.
* Upstream metadata is cached in memory (LRU, at most 64 MiB per process together with ready-made responses)
  and in blob storage (`proxy/composer/<project>/p2/...`) for 10 minutes, and then revalidated with a request
  using `If-Modified-Since` (304 extends the cache). Concurrent requests for the same package result in a single request
  to upstream. If upstream is unavailable, a stale copy is served (with a warning in the log); if there is no copy,
  only cached versions are served, or `502`. An upstream `404` is remembered only in memory for 5 minutes
  and is not written to blob storage. The project's metadata cache is deleted together with the project.
* `proxy-dist/...zip`: on the first request, the archive is downloaded from upstream (https only, up to 5 redirects,
  timeouts for connection, TLS and response headers; the body may take as long as needed while
  data keeps flowing, and the transfer is aborted if no byte arrives for 60 s; the size limit is the same as for uploads), its SHA-1 is verified
  (if upstream provided `shasum`; on mismatch, `502` and nothing is saved), and it is saved as a
  regular composer artifact of the project: the quota applies (`413`), auditing and scan-on-push are performed,
  the metadata contains `"proxied":true`, `upstream`, and the author is `proxy:<upstream host>` (who triggered the download is recorded in
  the `proxy_fetch` audit entry). Subsequent requests are served from storage without querying upstream,
  and the vulnerability policy applies as for hosted packages (`412`). Concurrent first requests for the same
  version download it only once. Cached versions appear in the UI/API as regular artifacts; they can be
  scanned and deleted.
* **"Prevent downloading artifacts with vulnerabilities" also applies to the first download.** If the project has
  `prevent_vulnerable` enabled, a version fetched through the proxy that has no successful scan yet is scanned
  synchronously (up to 90 s) and only then served, or blocked with `412`. If the scan does not finish in time or fails
  (for example, OSV is unavailable), the response is `503` with `Retry-After: 30`: the archive stays in storage, the scan
  continues, and you should retry `composer install` later. The reason (the scanner's error text) is written only to the server
  log and is not returned to the client. When the server shuts down, waiting for the scan is interrupted immediately (`503`) rather than
  holding up the shutdown. If the scanner is disabled in the configuration
  (`scanner.enabled: false`), versions are served without checking, and a warning is logged.
* Dev versions (`dev-*`, `*-dev`) follow their branch: if `dist.reference` or `shasum` of a version changed upstream
  (a new commit), `p2` shows the new commit, and `proxy-dist` downloads the archive again and replaces
  the cached copy (audit event `proxy_refresh`). Stable versions are immutable.

Security and limitations:

* A download from upstream can be triggered by **anyone with pull** on the project; for a public project,
  by anonymous users as well (like a Nexus proxy repository). This means outsiders can fill
  storage (within the project quota) with arbitrary upstream packages. For a proxy, a
  private project with a quota is recommended.
* Connections to upstream and dist URLs (including redirects) are allowed only to public addresses:
  loopback, private networks (10/8, 172.16/12, 192.168/16, fc00::/7), link-local (169.254/16, fe80::/10),
  CGNAT, deprecated site-local (fec0::/10) and IPv4-compatible (::/96) addresses, and for IPv6 everything outside
  2000::/3, are blocked at connection time (protection against SSRF and DNS rebinding).
  The `HTTP(S)_PROXY` variables are not used for these requests.
* Upstream must serve metadata at the `/p2/%package%.json` path (as Packagist does); `metadata-url`
  from the upstream `packages.json` is not read. Private upstreams with authentication are not supported.
* Packages without a zip `dist` (only `source`) are not downloaded through `proxy-dist`; Composer will fetch them from git.

---

## 3. Go: GOPROXY

| Purpose | URL |
|---|---|
| GOPROXY | `https://registry.example.com/repository/go/myproj` |
| Upload | `PUT .../repository/go/myproj/<module>/@v/<version>.zip` |
| Delete | `DELETE .../repository/go/myproj/<module>/@v/<version>` |

Module paths in URLs are encoded according to GOPROXY rules: an uppercase letter → `!` + lowercase
(`github.com/Azure/x` → `github.com/!azure/x`). The `go` tool does this itself.

### Configuration

```bash
go env -w GOPROXY='https://robot%24myproj%2Bci:<secret>@registry.example.com/repository/go/myproj,https://proxy.golang.org,direct'
# do not check private modules against the public sumdb (sum.golang.org knows nothing about them):
go env -w GONOSUMDB='git.example.com/*,example.com/internal/*'
```

It is better not to keep the secret in `GOPROXY` but to put it in `~/.netrc` (used by `go` by default,
see `GOAUTH=netrc` in Go 1.24+):

```
machine registry.example.com
login robot$myproj+ci
password <secret>
```

and then `GOPROXY=https://registry.example.com/repository/go/myproj,https://proxy.golang.org,direct`.

Important details:

* **`GOPRIVATE`** sets the defaults for both `GONOSUMDB` *and* `GONOPROXY`. Modules matching `GONOPROXY`
  are downloaded directly from the VCS, bypassing Anchorage. If private modules must go through Anchorage, use
  `GONOSUMDB` (as above), or with `GOPRIVATE=...` explicitly set `GONOPROXY=none`.
* **HTTPS only for credentials.** `go` refuses to send a login/password to an `http://` proxy
  ("refusing to pass credentials to insecure URL"). Over plain HTTP, only anonymous access to a public project works.
  The `GOFLAGS=-insecure` flag was removed from Go (1.17+); `GOINSECURE` only affects direct downloads from the VCS, not GOPROXY.
* The `,` separator in `GOPROXY` falls through to the next proxy only on `404/410`; `|` does so on any error.
  Anchorage responds with `404` for unknown modules. An authenticated client without access
  to the project gets the same `404`, and `go` then silently moves on to the next proxy. An anonymous user requesting a private or nonexistent project
  gets `401`, and a client with `pull` but without `push` gets `403` when uploading. On `401` and `403`, `go` stops.

### Proxy mode

By default a project serves only the modules uploaded to it. Enable the **Go module proxy** in the project settings
(the "Go" section, field `go_proxy_url`, usually `https://proxy.golang.org`; allowed hosts — the server's
`go_proxy.allowed_hosts`). Modules missing from the project are then taken from that proxy: `@v/list` and `@latest`
are cached for a few minutes, `.info` and `.mod` are fetched once (they are immutable), and a `.zip` is downloaded on
the first request, verified (module zip format, size limits, the `go.mod` inside matches the upstream `.mod`), stored
in the project as a regular artifact (quota, scanning, `prevent_vulnerable`) and served by Anchorage from then on —
also while the upstream is unreachable. `GOPROXY` can point to Anchorage alone:

```bash
go env -w GOPROXY='https://registry.example.com/repository/go/myproj'
# do not check the project's private modules against the public sumdb; public ones are checked as usual:
go env -w GONOSUMDB='git.example.com/*,example.com/internal/*'
go env -w GONOPROXY=none   # if GOPRIVATE is set: private modules go through Anchorage too
```

* **Dependency confusion protection.** A module path with at least one uploaded (not proxied) version in the
  project, and the paths below it (`example.com/internal/lib/sub` when `example.com/internal/lib` is uploaded), are
  never requested from the upstream: only the uploaded versions are served.
* **Checksums.** Anchorage does not check downloaded modules against `sum.golang.org`: the `go` command does that
  itself via `GOSUMDB` (default `sum.golang.org`) and `go.sum`. So do not disable `GOSUMDB` for public modules —
  exclude only private ones with `GONOSUMDB` / `GOPRIVATE`.
* Responses: `404` — the module or version was not found (upstream included), `502` / `504` — the upstream is
  unreachable or returned an invalid archive. Queries such as `@v/master.info` (branches and commits instead of
  versions) are not resolved: use a version or a pseudo-version.

### Publishing a module

The module zip must contain files prefixed with `<module>@<version>/`. Anchorage checks:

* the prefix;
* semver (`vX.Y.Z[-pre][+incompatible]`);
* that the major version matches the path (`/v2`, etc.);
* the `module` directive in `go.mod`, if `go.mod` is present in the archive.

If there is no `go.mod` in the archive (an old module without go.mod), the upload is accepted. For `.mod`, the server synthesizes
`module <module>`, just as `go` itself does. The script below always requires `go.mod` in the module directory.
The ready-made script builds an archive from the module directory (excluding `.git`, `vendor/` and nested modules) and uploads it:

```bash
ANCHORAGE_USER='robot$myproj+ci' ANCHORAGE_TOKEN="$ANCHORAGE_TOKEN" \
  scripts/go-publish.sh https://registry.example.com/repository/go/myproj v1.4.0 ./path/to/module
```

Versions are immutable: uploading the same version again returns `409` (otherwise consumers' go.sum would break).

---

## 4. Docker / OCI

```bash
# log in (the secret is read from stdin so it does not end up in the shell history)
echo "$ANCHORAGE_TOKEN" | docker login registry.example.com -u 'robot$myproj+ci' --password-stdin

# image name: <host>/<project>/<repository>:<tag>
docker tag myapp:latest registry.example.com/myproj/myapp:1.0.0
docker push registry.example.com/myproj/myapp:1.0.0

docker pull registry.example.com/myproj/myapp:1.0.0
```

* Without TLS, add the host to `/etc/docker/daemon.json` → `{"insecure-registries": ["registry.example.com:8080"]}`
  and restart dockerd (for test environments only).
* In Kubernetes, use the secret `kubectl create secret docker-registry anchorage --docker-server=registry.example.com
  --docker-username='robot$myproj+ci' --docker-password="$ANCHORAGE_TOKEN"` and `imagePullSecrets`.
* A robot needs the `pull` action for `docker pull`, and `pull` and `push` for `docker push`.
* An image from Docker Hub, GHCR, Quay and other registries can be put into a project without a local docker —
  by a server-side import («Images» → «Import image» or `POST /api/v1/projects/myproj/imports`), see the user
  guide, section "Importing an image from Docker Hub and other registries".
* Turn on the Docker Hub proxy in the project ("Settings" → "Docker: external registry proxy"), and
  `docker pull registry.example.com/myproj/nginx:1.27` fetches the image from Docker Hub by itself when the
  project lacks it — a replacement for direct Docker Hub pulls in CI (its limits and outages stop hurting).

## 5. Node.js: npm / yarn / pnpm

Registry: `https://registry.example.com/repository/npm/myproj/` (with the trailing `/`). Works with npm, yarn v1,
yarn berry and pnpm; Vue packages are ordinary npm packages. For CI create a robot with `pull` (install) or
`pull` + `push` (publish).

### `.npmrc`

```ini
# the whole registry through Anchorage (with the npmjs proxy in the project — public packages too)
registry=https://registry.example.com/repository/npm/myproj/
//registry.example.com/repository/npm/myproj/:_auth=${ANCHORAGE_NPM_AUTH}

# or only your scope through Anchorage, everything else from registry.npmjs.org
@company:registry=https://registry.example.com/repository/npm/myproj/
```

```bash
# _auth — base64 of "user:password" (Basic); _authToken with the same value is accepted too (Bearer)
export ANCHORAGE_NPM_AUTH=$(printf %s 'robot$myproj+ci:<secret>' | base64)
npm install
npm publish                      # one version at a time, a repeat — 409
npm dist-tag add @company/ui@1.2.0 stable
npm deprecate @company/ui@1.0.0 "use 1.2"
npm unpublish @company/ui@1.1.0  # needs delete
npm audit                        # OSV advisories through Anchorage
```

`npm login --registry=… --auth-type=legacy` asks for the user name and password, checks them and stores a token
(base64 `user:password`) in `~/.npmrc`. Web login (`--auth-type=web`) is not supported — npm falls back to the
user name and password by itself.

### yarn and pnpm

pnpm and yarn v1 read `.npmrc`. For yarn berry (2+) — `.yarnrc.yml`:

```yaml
npmRegistryServer: "https://registry.example.com/repository/npm/myproj/"
npmAlwaysAuth: true
npmAuthIdent: "${ANCHORAGE_NPM_IDENT}"   # "user:password" or "robot$myproj+ci:<secret>"
# only for a scope:
# npmScopes:
#   company:
#     npmRegistryServer: "https://registry.example.com/repository/npm/myproj/"
#     npmAuthIdent: "${ANCHORAGE_NPM_IDENT}"
```

### npmjs proxy

Enable the **npm proxy** in the project settings (`npm_proxy_url`, usually `https://registry.npmjs.org`; allowed
hosts — the server's `npm_proxy.allowed_hosts`). Packages missing from the project come from there: the packument
is cached for 2 minutes (the last copy is served while the upstream is down), tarball links point to Anchorage,
a tarball is checked against its `integrity` on the first download and stored as a regular artifact (quota,
scanning, blocking of vulnerable versions; with `prevent_vulnerable` the first download waits for the scan). Names
published in the project and every package of their scope are never requested from outside — unpublish the whole
package (`npm unpublish <name> --force`) for the name to be proxied again.

Dependency scanning: the versions from `npm-shrinkwrap.json` / `package-lock.json` inside the tarball and the
dependencies with an exact version are checked. `npm publish` does not put `package-lock.json` into the package —
publish an `npm-shrinkwrap.json` for a full check.

## 6. Terraform (modules)

Anchorage implements the **Terraform Module Registry Protocol**. A module address is
`<host>/<project>/<name>/<system>`, where `<project>` is the Anchorage project (the namespace), `<name>` is the
module name and `<system>` is the target system (`aws`, `gcp`, `yandex`, etc.). Providers (the Provider Registry)
are not supported yet.

### Using a module

```hcl
module "vpc" {
  source  = "registry.example.com/myproj/vpc/aws"
  version = "~> 1.0"
}
```

`terraform init` discovers the registry through `https://registry.example.com/.well-known/terraform.json`.

A private project requires a login — set a token in `~/.terraformrc` (or `TF_TOKEN_registry_example_com`):

```hcl
credentials "registry.example.com" {
  # a user's "login:password" or a robot's "robot$myproj+ci:<secret>" with the pull right
  token = "robot$myproj+ci:<secret>"
}
```

From a trusted network (`access.trusted_pull_networks`) private modules are pulled without any token.

### Publishing a version

Uploading is not part of the Terraform protocol (it is read-only); Anchorage accepts a `.tar.gz` with the module
contents just like the other formats. Versions are immutable.

```bash
# an archive with the module files (*.tf at the archive root)
tar czf vpc-aws-1.0.0.tar.gz -C path/to/module .

curl -u 'robot$myproj+ci:<secret>' --data-binary @vpc-aws-1.0.0.tar.gz \
  -X PUT https://registry.example.com/repository/terraform/v1/modules/myproj/vpc/aws/1.0.0
# => 201 {"name":"vpc","system":"aws","version":"1.0.0"}
```

The version is semantic (`MAJOR.MINOR.PATCH`, no leading `v`). Deletion is a `DELETE` of the same address (the
`delete` right).
