<p align="center"><img src="docs/assets/logo.svg" alt="Anchorage" width="96" height="96"></p>

<p align="center"><a href="README.md">Русский</a> · <b>English</b></p>

# Anchorage

A unified artifact registry for **Docker/OCI images** and **PHP (Composer)**, **Go (GOPROXY)**,
**Python (PyPI)**, **Node.js (npm, Vue included)** packages and **Terraform (modules)** — metadata in SQLite or
PostgreSQL, content on the filesystem, **S3** (AWS, MinIO, any S3-compatible store), SMB or NFS.

Current version — **v0.6.0**. What's new — [CHANGELOG.md](CHANGELOG.md); overview for managers and engineers —
[docs/en/ABOUT.md](docs/en/ABOUT.md).

Official image on Docker Hub: [`azayanchkovskiy/anchorage`](https://hub.docker.com/r/azayanchkovskiy/anchorage)
(`linux/amd64`, `linux/arm64`).

## Interface

<p align="center">
  <img src="docs/assets/screenshots/dashboard.png" alt="Overview: metrics, projects and packages by language" width="100%">
</p>
<p align="center">
  <img src="docs/assets/screenshots/docs.png" alt="Built-in documentation" width="49%">
  &nbsp;
  <img src="docs/assets/screenshots/login.png" alt="Sign in: user, SSO or robot account" width="49%">
</p>

<p align="center"><em>Overview with metrics and projects · built-in documentation · sign in (login, SSO/LDAP or robot account)</em></p>

## Features
- **Projects** — artifact isolation, public/private, storage quotas.
- **Roles**: `project_admin`, `maintainer`, `developer`, `guest`, `limited_guest`; plus system administrators.
- **Robot (service) accounts**: project robots `robot$<project>+<name>` and system robots `robot$<name>`,
  granular permissions (`read, pull, push, delete, scan`), expiry, secret rotation, disabling.
  Project administration (settings, members, robots, deletion) is never available to robots — only to users.
- **Vulnerability scanning**: OSV.dev for PyPI/Composer/Go/npm (dependencies included, `npm audit`), Trivy for
  images; scan-on-push, manual runs, blocking downloads of artifacts above a severity threshold (HTTP 412).
- **Docker Registry v2 / OCI Distribution**: chunked/monolithic upload, cross-repo mount, manifest list / OCI
  index, referrers API, garbage collection.
- **PyPI** (twine upload, PEP 503/691 simple index, JSON API), **Composer v2** (packages.json, p2 metadata,
  dist zip), **Go module proxy** (list/info/mod/zip/@latest, upload), **npm registry** (npm / yarn v1 and berry /
  pnpm: publish, dist-tags, deprecate, unpublish, `npm login`, caching proxy for registry.npmjs.org, Vue package filter).
- **Terraform (modules)** — the Module Registry Protocol: service discovery (`/.well-known/terraform.json`), list
  versions, source hand-off (`X-Terraform-Get`), publish and delete a version; a module address is
  `<host>/<project>/<name>/<system>`. Providers are not supported yet.
- **Image import** from Docker Hub, GHCR, Quay, registry.k8s.io and others by URL — in the UI or via the API, with
  no docker on the user's machine (platform selection, sha256 verification, quotas, SSRF protection).
- **Version watch** for images and packages, with notifications to project channels, security (global channels)
  and the project owner; optional auto-import of a new version.
- **Notifications** to Telegram, Slack, Bitrix24 and webhooks (HMAC-signed): found vulnerabilities, blocked
  downloads, new versions.
- **Robot name template** (`robot$proj+name`, `robot-proj-name`, `robot_proj_name`, `robot.proj.name` or custom) —
  no `$` escaping in CI; renaming of existing robots with preview and audit.
- **Dashboard statistics** by day / week / month (downloads, uploads, errors), kept for 30 days.
- Sign-in: local users, Keycloak and GitLab (OIDC), LDAP / AD; the web UI requires login
  (`ui.anonymous_browse` re-enables anonymous browsing), public artifacts download without login.
- **Trusted networks for pulling private repositories without auth** (`access.trusted_pull_networks`):
  requests from the listed subnets (CIDR) get anonymous `read`/`pull` even on private projects — handy for an
  internal network and CI without handing out secrets; `push`, delete and management still require login.
- **IP flood ban** (`limits.ban`): sliding windows (e.g. 5 and 10 minutes) each with its own threshold, a ban for
  a configured duration, and a subnet whitelist; runs before authentication and replies `429 Too Many Requests`.
  Off by default (mind shared NAT — keep it in the whitelist). Behind a reverse proxy it honors
  `server.trusted_proxies`, and `/healthz` is never counted or banned.
- Optional **Redis** for sessions and record caching; **PostgreSQL** for stateless deployments.
- REST API `/api/v1`, search across all projects, audit log, built-in web UI in English and Russian.
- "Wax seal" visual theme: an anchor on a red wax seal, light (parchment and ink) and dark themes, vulnerabilities
  shown as wax seals with a finding count; red is reserved for danger. Logos in `docs/assets/`
  (`logo.svg`, `logo-mark.svg`, `logo.png`, `logo-avatar.png` for the project avatar).

## Quick start
```bash
make build && ANCHORAGE_ADMIN_PASSWORD='<strong-password>' ./bin/anchorage -config config.example.yaml
```
or with Docker (see the "Docker" section below):
```bash
cp .env.example .env   # set ANCHORAGE_ADMIN_PASSWORD and S3_SECRET_KEY
docker compose up -d --build
```
UI: http://localhost:8080 (login `admin`, password from `ANCHORAGE_ADMIN_PASSWORD`).
There is no default password. If none is set on first start (a binary without `ANCHORAGE_ADMIN_PASSWORD` and an
empty `admin.password`), the server generates a random one and prints it once to the log
(`level=WARN msg="bootstrap admin created with a GENERATED password..."`). Sign in and change it.
`docker compose` will not start without `ANCHORAGE_ADMIN_PASSWORD` (and `S3_SECRET_KEY` for the S3 stack).

Usage example (`$ADMIN_PASSWORD` — the admin password, `$ANCHORAGE_TOKEN` — the robot secret from the `secret`
field of its creation response; it is shown only once):
```bash
# project and robot account
curl -u "admin:$ADMIN_PASSWORD" -H 'Content-Type: application/json' -X POST localhost:8080/api/v1/projects \
  -d '{"name":"team","auto_scan":true}'
curl -u "admin:$ADMIN_PASSWORD" -H 'Content-Type: application/json' -X POST localhost:8080/api/v1/projects/team/robots \
  -d '{"name":"ci","duration_days":-1,"permissions":[{"project":"team","actions":["pull","push"]}]}'
# docker
echo "$ANCHORAGE_TOKEN" | docker login localhost:8080 -u 'robot$team+ci' --password-stdin
docker push localhost:8080/team/app:1.0
# python
TWINE_USERNAME='robot$team+ci' TWINE_PASSWORD="$ANCHORAGE_TOKEN" \
  twine upload --repository-url http://localhost:8080/repository/pypi/team/ dist/*
pip install --index-url "http://robot%24team%2Bci:${ANCHORAGE_TOKEN}@localhost:8080/repository/pypi/team/simple/" mypkg
# go
GOPROXY="https://robot%24team%2Bci:${ANCHORAGE_TOKEN}@registry.example.com/repository/go/team" go get example.com/mod@v1.0.0
# node.js (npm / yarn / pnpm; Vue packages are plain npm packages)
npm config set //localhost:8080/repository/npm/team/:_auth "$(printf %s "robot\$team+ci:$ANCHORAGE_TOKEN" | base64)"
npm publish --registry http://localhost:8080/repository/npm/team/
```

## Running behind a reverse proxy
Behind nginx, Traefik, an ingress or a load balancer, set two options:
- `external_url` (`ANCHORAGE_EXTERNAL_URL`) — the public address the browser sees, e.g.
  `https://registry.example.com`. It is used to build links in PyPI/Composer indexes and the `Location` header in
  the Docker API. CSRF protection compares it against the `Origin` header. If the proxy rewrites `Host` (nginx does
  by default) and `external_url` does not match the public address, the web UI returns `403` on every change.
- `server.trusted_proxies` (`ANCHORAGE_TRUSTED_PROXIES`, comma-separated CIDRs) — the proxy addresses. Only for
  requests from them is the client IP taken from `X-Forwarded-For` (the right-most address not in the list) or
  `X-Real-IP`. From other peers these headers are ignored. The proxy must **append** the client address to
  `X-Forwarded-For` (nginx: `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`).

If `trusted_proxies` is unset while the server sits behind a proxy, all clients look like one IP (the proxy's) to
the brute-force protection. An attacker could then delay sign-in for a specific user (up to 5 minutes) and exhaust
that IP's shared failure budget. Robots are not blocked, and already-signed-in clients keep working from the auth
cache. Details — [docs/en/API.md](docs/en/API.md), "Authentication".

## Docker

| File | Purpose |
|---|---|
| `Dockerfile` | multi-stage build: `deps` → `test` → `build` (cross-compilation, no CGO) → `alpine` + Trivy (pinned version, sha256 verification), runs as a non-root user, `/healthz` healthcheck |
| `docker-compose.yml` | Anchorage + SeaweedFS (S3), the bucket is created automatically |
| `docker-compose.fs.yml` | a single container, blobs on the `/data` volume |
| `docker-compose.postgres.yml` | add-on to `docker-compose.yml`: metadata in PostgreSQL, Anchorage keeps no local state (`make compose-pg-up`) |
| `docker-compose.redis.yml` | optional add-on: Redis for sessions and record caching (`make compose-redis-up`; see "Redis: sessions and cache" in docs/en/STORAGE.md) |
| `.env.example` | all stack variables; external S3 (AWS, any S3-compatible store) via `ANCHORAGE_S3_*` |

```bash
make docker                          # anchorage:latest image (version from git describe)
make docker-test                     # go vet + go test inside the build
docker build --build-arg INSTALL_TRIVY=false -t anchorage:slim .
docker buildx build --platform linux/amd64,linux/arm64 -t registry.example.com/anchorage:1.0 --push .

make compose-up                      # S3 stack (needs .env)
make compose-fs-up                   # without S3
docker compose up -d --build --no-deps anchorage   # Anchorage only + external S3 from .env
```

Data: volume `anchorage-data` (SQLite, and blobs in the `fs` variant), `seaweedfs-data` (S3 objects)
and `postgres-data` (PostgreSQL variant).

### Metadata database
By default — SQLite (`ANCHORAGE_DB_PATH`, the file and `secret.key` on a local volume). Without a local volume
(Kubernetes, local-path, multiple nodes) — PostgreSQL: `ANCHORAGE_DB_DRIVER=postgres`,
`ANCHORAGE_DB_DSN=postgres://user:pass@host:5432/anchorage?sslmode=require` and a required `ANCHORAGE_SECRET_KEY`.
Migrating an existing database: `anchorage migrate-db --from sqlite:/data/anchorage.db --to postgres:<dsn>`
(move the key from the old `secret.key` into `ANCHORAGE_SECRET_KEY`). SQLite on local-path means a single replica
pinned to a node; PostgreSQL is recommended for Kubernetes. Details and backups —
[docs/en/STORAGE.md](docs/en/STORAGE.md#metadata-database-sqlite-or-postgresql).
The `minio/minio` image is no longer published on Docker Hub, so the local S3 in compose is SeaweedFS
(`chrislusf/seaweedfs:4.47`); an existing MinIO can be connected via `ANCHORAGE_S3_*`.

## Deployment
The image is built from `Dockerfile` (`make docker` or `docker buildx build`); the official image is
[`azayanchkovskiy/anchorage`](https://hub.docker.com/r/azayanchkovskiy/anchorage) on Docker Hub.
- **Releases are tagged `vX.Y.Z`**: build and roll out the `anchorage:vX.Y.Z` image.
- The web UI requires login by default (`ANCHORAGE_UI_ANONYMOUS_BROWSE=false`).
- Metadata — SQLite on a persistent volume (one replica, `strategy: Recreate`). For several replicas or a
  volumeless deployment switch to PostgreSQL (`ANCHORAGE_DB_DRIVER`/`ANCHORAGE_DB_DSN`, see "Metadata database").
- Blobs — a local volume or S3 (`ANCHORAGE_S3_*`); SMB and NFS are also supported.
- Secrets (`ANCHORAGE_ADMIN_PASSWORD`, `ANCHORAGE_SECRET_KEY`, `ANCHORAGE_S3_*`) are set via environment variables
  or a Secret.
- Only administrators create projects: `ANCHORAGE_PROJECT_CREATION=admin_only`.

## Documentation
| File | Contents |
|---|---|
| [CHANGELOG.md](CHANGELOG.md) | version history and what matters when upgrading |
| [docs/en/ABOUT.md](docs/en/ABOUT.md) | about the project: the problem it solves, strengths, formats, features, roadmap |
| [docs/en/GUIDE.md](docs/en/GUIDE.md) | user guide: projects, roles, robots, image import, version watch, notifications |
| [docs/en/CLIENTS.md](docs/en/CLIENTS.md) | configuring docker, pip/twine, composer, go, npm/yarn/pnpm |
| [docs/en/API.md](docs/en/API.md) | REST API reference |
| [docs/en/SCANNING.md](docs/en/SCANNING.md) | scanners, policies, Trivy |
| [docs/en/STORAGE.md](docs/en/STORAGE.md) | FS and S3, key layout, IAM policy; metadata database SQLite / PostgreSQL; Redis: sessions and cache |
| [config.example.yaml](config.example.yaml) | example configuration with every option and `ANCHORAGE_*` variable |

The same documents (except CHANGELOG) are available in the web UI under "Documentation" in the sidebar; the Russian
versions live at the repository root of `docs/`.

## Development
```bash
make test       # go test ./...
make test-race  # go test -race ./...
make lint       # go vet
```
S3 tests run when `ANCHORAGE_TEST_S3_ENDPOINT`, `_ACCESS_KEY`, `_SECRET_KEY`, `_BUCKET` are set; the real OSV test —
when `ANCHORAGE_TEST_OSV=1`; SMB tests — when `ANCHORAGE_TEST_SMB_HOST`, `_PORT`, `_SHARE`, `_USER`, `_PASSWORD` are set.
PostgreSQL: `internal/store` tests additionally run on PostgreSQL when `ANCHORAGE_TEST_PG_DSN` is set (each test in its
own schema); the whole suite on PostgreSQL — `make test-pg`
(`docker run -d --rm --name anchorage-pgtest -e POSTGRES_PASSWORD=test -p 55432:5432 postgres:17`).
Redis: `make test-redis` runs the whole suite with a Redis cache (in-process miniredis) on every test store.
