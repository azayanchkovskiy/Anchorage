# About

**Anchorage** is the company's internal artifact registry: one place for Docker images and packages, with
vulnerability scanning, access roles, service accounts for CI, image imports from external registries,
new-version watches and notifications.

The current version is **v0.4.1** (shown at the bottom of the sidebar). The change history is `CHANGELOG.md`
in the repository.

The goal is one tool for all of the company's artifacts that is easy to deploy, makes sense to developers and
shows right away where each dependency is used and how secure it is. Technically it is a single Go binary:
metadata lives in SQLite or PostgreSQL, content in S3, SMB, NFS or on disk, Redis is optional.

---

## In short, for managers

- **One service instead of two.** Images and packages of five ecosystems in one place, with the same
  permissions and audit.
- **Security out of the box.** Every image and package is checked for known vulnerabilities; dangerous ones
  can be blocked from download; the security team gets notifications and exports for reports.
- **Dependency control.** You can see which service uses which package and where versions are outdated; new
  versions of external images and packages are announced to the team, the security team and the project's
  responsible person.
- **Simple operations.** One container, deployment by a `vX.Y.Z` tag, rollback by re-running the previous
  tag's deployment, a daily backup.

## What problem it solves

Every development team builds services from two kinds of artifacts: its own Docker images and third-party
packages (PyPI, Composer, Go, npm). Usually several separate systems are kept for this: one registry for images and
one or more for packages. This leads to typical problems:

- **Several systems, several of everything.** Each has its own users, roles, CI service accounts, scanning,
  cleanup rules, quotas, backups and upgrades. Permissions drift apart, audit is scattered, operations cost
  twice as much.
- **Packages are checked less than images.** Images get scanned, but packages that developers and CI pull
  straight from pypi.org, packagist.org or registry.npmjs.org are often checked by nobody — a vulnerable or
  malicious dependency gets into the build without a trace.
- **Internal package substitution (dependency confusion).** If someone publishes an internal package name on
  a public registry, the package manager may pick that version instead of yours.
- **Dependence on external registries.** Docker Hub limits and public registry outages break CI builds.
- **Nobody knows who uses what.** When a vulnerability is found in a library, it is hard to say which services
  and images contain it and who has to upgrade.
- **Storage grows unchecked.** Old images pile up until the disk runs out.

Anchorage covers this with one service: images and packages of five ecosystems live in one model of projects,
roles and robot accounts; everything uploaded or downloaded through a proxy is scanned, and dangerous
artifacts can be blocked from download; your package names are protected from substitution; external images
are imported by reference or fetched from Docker Hub at the first pull, and Composer and npm packages and Go
modules are cached by proxies; for every package you can see
which services and images use it; quotas and cleanup rules keep storage under control.

## Strengths

**One service for everything**
- **A single Go binary.** Runs as one container, with no JVM and no set of helper services; PostgreSQL and
  Redis are added only when needed.
- **Images and packages in one model.** Docker/OCI, PyPI, Composer, Go and npm share the same projects,
  roles, robots, quotas and audit.
- **Any storage, switched on the fly.** S3, SMB, NFS or disk; the storage is changed in the admin UI and data
  moves in the background without downtime.

**Security**
- **Scanning of images and packages alike.** Trivy for images, OSV.dev for packages and their dependencies;
  download blocking above a threshold (`412`).
- **Blocking already on the first download through a proxy.** A new version from Packagist, npmjs or
  proxy.golang.org is checked first and only then served — a vulnerable one never gets into a
  build.
- **Dependency confusion protection with no setup.** If a package or module name is uploaded to Anchorage, the
  proxy never asks the external registry for it.
- **Secure by default.** Strict CSP, CSRF protection, password brute-force and SSRF protection, encrypted
  secrets in the database, request limits, archive bomb protection; a security regression test suite.

**Independence from external registries**
- **Docker Hub proxy (pull-through cache).** A `docker pull` of an image the project lacks fetches it from
  Docker Hub and keeps it — Docker Hub limits and outages no longer break CI.
- **Caching package proxies** for Composer, npm and Go modules: anything downloaded once is served locally,
  even when the external registry is down.
- **Image import by reference** from Docker Hub, GHCR, Quay and other registries right in the UI, with no
  docker on the user's side: platform choice, sha256 verification, progress.

**Dependency control**
- **You can see who uses what.** For every package: which services download it, which images contain it (from
  the Trivy bill of materials) and where the version is outdated.
- **New-version watches.** A new tag of an external image or a new package version is announced in Telegram,
  Slack, Bitrix24 or a webhook to the project's responsible person; optionally with automatic import.
- **Notifications for the security team** about found vulnerabilities and blocked downloads, reports in CSV
  and JSON.

**Easy operations**
- **Limits and quotas are changed in the UI on the fly.** Request limits, concurrent uploads, upload sessions
  and the default quota — globally and per project, without a restart; you can see how many requests were
  refused and why.
- **A default project quota** (100 GiB) and cleanup rules "keep N days, but at least K latest" with a preview —
  storage does not grow unchecked.
- **CI-friendly robot names.** A name template (`robot-project-name` and others) with no `$` escaping; existing
  robots can be renamed with a preview and audit.
- **Sign-in via Keycloak, GitLab and LDAP / Active Directory** with group mapping and roles that match real
  teams: Admin, DevOps, InfoSec, DevSecOps, Developer, Viewer.
- **Release by tag, simple rollback.** Deployment to Kubernetes by a `vX.Y.Z` tag with an automatic check,
  rollback by redeploying the previous tag, a daily database backup.
- **Interface and documentation in Russian and English,** with the guide built into the product.

## Formats

| Format | Clients | Address |
|---|---|---|
| Docker / OCI | `docker`, `buildx`, `podman`, Kubernetes | `registry.example.com/<project>/<image>:<tag>` |
| Python · PyPI | `pip`, `twine`, `poetry` | `/repository/pypi/<project>/simple/` |
| PHP · Composer | `composer` (v2), Packagist proxy | `/repository/composer/<project>` |
| Go | `go` (GOPROXY) | `/repository/go/<project>` |
| Node.js · npm (including Vue) | `npm`, `yarn` (v1 and berry), `pnpm`, registry.npmjs.org proxy | `/repository/npm/<project>/` |
| Terraform (modules) | `terraform` (Module Registry) | `<host>/<project>/<name>/<system>` |

Step-by-step setup of every client: ["Connecting clients"](clients).

## Features

### Artifact storage
- **Docker / OCI** — the full Registry API v2: chunked uploads, cross-repository mounts, multi-arch images
  (manifest list / OCI index), referrers API, tag and image deletion, garbage collection.
- The «Images» tab shows **repositories as folders** (number of images and tags, size, last build,
  vulnerabilities, the `docker pull` command), with images, platforms and layers inside; recently built first
  by default.
- **PyPI** (twine, PEP 503/691, JSON API), **Composer v2** (zip, caching Packagist proxy), **Go** (GOPROXY,
  module uploads), **npm** (publish, dist-tags, deprecate, unpublish, `npm login`, `npm audit`, npmjs proxy).
- Service projects (images) and shared package repositories, project groups, quotas, immutable package versions.
- Dependency confusion protection: if a package name is published here, the Packagist and npmjs proxies are
  not used for it.
- Old image cleanup: "keep N days, but at least the last K", with a preview; the rule can be scoped to tags
  (for example rotate only `*dev*`, `team-dev*`), leaving the other images untouched.

### Security and scanning
- Scan on push and on demand: **Trivy** for images, **OSV.dev** for packages and their dependencies
  (PyPI, Composer, Go, npm).
- Vulnerabilities are **wax seals** Critical · High · Medium · Low with the number of findings, a CVSS score
  for each vulnerability and the maximum for the artifact.
- Blocking downloads of artifacts with vulnerabilities above a threshold (`412`), including the first
  download through a proxy.
- Image contents (SBOM from Trivy): which packages are in which image; «Used in» groups images by repository.
- Vulnerability reports in CSV (for Excel) and JSON; an audit log of actions and sign-ins.
- Protection: CSRF, password brute-force throttling that understands reverse proxies, a strict CSP, SSRF
  protection in proxies and imports, secrets encrypted in the database.

### Access, roles and robots
- Project visibility: private, internal (all employees can read without membership), public.
- Project roles (Project Admin, Maintainer, Developer, Guest, Limited Guest) and system roles:
  Admin, DevOps, InfoSec, DevSecOps, Developer, Viewer.
- Sign-in: local users, Keycloak and GitLab (OIDC), LDAP / Active Directory with group mapping; a CLI secret
  for SSO users. The web UI opens only after signing in (anonymous browsing of public projects is turned on with
  `ui.anonymous_browse`); public artifacts are downloaded without signing in.
- Project and system **robot accounts**: `read`, `pull`, `push`, `delete`, `scan` permissions, expiry, secret
  rotation. **Robot name template** — `robot$proj+name`, `robot-proj-name`, `robot_proj_name`,
  `robot.proj.name` or a custom one: no `$` escaping in CI; renaming of existing robots with a preview and
  an audit trail.

### Imports and version watches
- **Image import by reference** from Docker Hub, GHCR, Quay, registry.k8s.io, gcr.io, MCR, ECR Public — in the UI
  («Images» → «Import image») or through the API, with no docker on the user's machine: platform selection,
  credentials for private images (never stored), sha256 verification, layer deduplication, quotas, progress.
- **New-version watches** for images (a newer tag of the same shape or a new digest of `latest`) and packages
  (PyPI, Packagist, npm, Go proxy and new publications in Anchorage itself); optional automatic import.

### Notifications
- **Telegram**, **Slack**, **Bitrix24** and **webhook** (HMAC-signed) channels — per project (the team) and
  global (the security team), with a delivery log and a test message.
- Events: vulnerabilities found (with a CVSS threshold), download blocked, **new image/package version**
  mentioning the project's **responsible person**.

### Statistics
- The overview page shows downloads, uploads, incomplete image uploads and, for administrators and security,
  requests and errors for a day, a week and a month, with sparklines and a comparison with the previous
  period; kept for 30 days.
- For each package — who downloads it and which images contain it, with an «outdated version» mark.

### Storage
- Content: S3 (AWS, MinIO, SeaweedFS, Yandex, K2), SMB (built-in client), NFS (a mounted volume) or disk;
  configured in the admin area, switching with background data migration and no downtime.
- Metadata: SQLite (a file next to the service) or PostgreSQL (no local state, for Kubernetes); migration with
  the `anchorage migrate-db` command.
- Optional Redis for sessions and a record cache — the database is read less often, and a Redis restart signs
  nobody out.

### Operations
- A Docker image with built-in Trivy, docker-compose with SeaweedFS (S3), variants without S3, with PostgreSQL and
  with Redis.
- Deployment to Kubernetes by a `vX.Y.Z` tag (GitLab CI), automatic post-deployment checks, a daily database
  backup to S3, a clear rollback to the previous tag.
- Retention of the audit log, scan reports and the notification log; periodic garbage collection.
- A web UI in Russian and English with built-in documentation; the «Seal» design: an anchor on a red wax
  seal, light (parchment and ink) and dark themes, red only for danger, text contrast of at least 4.5:1.
- About 270 test functions (many table-driven), run under the race detector; every stage went through a
  separate review (the log is `docs/REVIEW.md` in the repository).

---

## What is planned

| Feature | Why |
|---|---|
| A PyPI proxy | A pypi.org cache with package checks on the first download (proxies for Composer, npm, Go and Docker Hub already exist) |
| Group repositories | One address on top of your own packages and proxies |
| Replication between instances (push) | A standby registry, separate sites |
| Immutable tags | Prevent overwriting release tags |
| CVE allowlist with an expiry | Deliberate exceptions to the blocking policy |
| SBOM export (CycloneDX, SPDX) | For software supply chain audits |
| cosign / notation signatures and a "signed only" policy | Supply chain protection |
| Pluggable scanners | Your own or a commercial scanner |
| Multiple replicas | High availability (PostgreSQL and Redis are already supported; quotas and background jobs still have to move out of the process) |
| Prometheus metrics | Monitoring and alerts |
| Permissions on part of a project (by path) | In case access inside a project is needed |

---

## Where to read more

- [User guide](guide) — concepts, roles, robots, quick start, image imports, version watches and
  notifications, statistics, common errors.
- [Connecting clients](clients) — docker (including robot sign-in with any name template and GitLab CI),
  pip/twine, composer, go, npm/yarn/pnpm.
- [Vulnerability scanning](scanning) — scanners, policies, Trivy.
- [Storage and S3](storage) — S3, SMB, NFS, PostgreSQL, Redis, backup and restore.
- [REST API](api) — reference for automation.
- In the repository: `CHANGELOG.md` (version history), `docs/OPERATIONS.md` (tag deployments, rollback, a
  reference of all settings), `config.example.yaml` (a configuration example).
