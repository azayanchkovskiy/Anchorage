# Vulnerability scanning

Anchorage checks artifacts for known vulnerabilities (CVE/GHSA/OSV), following the Harbor model:
scanners are pluggable, reports are stored in the database, and a project policy can block
downloads of vulnerable artifacts. Code: `internal/scan`; tables: `scan_reports` and `vulnerabilities`
(`internal/store/scan.go`, migration 400), image package inventories: `image_packages` and
`image_inventories` (migrations 401–402), CVSS scores: the `vulnerabilities.score`,
`vulnerabilities.score_source` and `scan_reports.max_score` columns (migration 501, `internal/store/ops_scores.go`).

## Scanners

| Scanner | Formats | Data source |
|---|---|---|
| `osv` | `pypi`, `composer`, `go`, `npm` — the package itself and its pinned dependencies | The [OSV.dev](https://osv.dev) API (`scanner.osv_url`, default `https://api.osv.dev`) |
| `trivy` | `docker` (OCI/Docker images, multi-platform included) | [Trivy](https://trivy.dev), an external binary (already installed in the Anchorage Docker image) |

An artifact is scanned by the first scanner that supports its format. Artifacts in other
formats get a report with status `error` ("no scanner supports format …").

### OSV (packages)

1. The package itself: `POST {osv_url}/v1/query` with `{"package":{"name","ecosystem"},"version"}`,
   with pagination support (`next_page_token`).
   * PyPI — the name is normalized per PEP 503 (`Jinja2` → `jinja2`), ecosystem `PyPI`;
   * Composer — `vendor/package` in lower case, a leading `v` in the version is dropped, ecosystem `Packagist`;
   * Go — the module path, the version always has a `v` (`1.0.0` → `v1.0.0`), ecosystem `Go`;
   * npm — the name as is (`@scope/name`), a leading `v` in the version is dropped, ecosystem `npm`.
2. Dependencies (only those pinned to exact versions, at most 5000 per artifact):
   * PyPI — `requires_dist` from the artifact metadata (or `Requires-Dist` from the `METADATA` of a `.whl` wheel);
     only requirements of the form `name==1.2.3` are considered (environment markers are ignored);
   * Composer — the `require` section of `composer.json` (artifact metadata or the `composer.json` inside the zip),
     exact versions only; `php`, `ext-*`, `lib-*` and `require-dev` are skipped;
   * Go — `require` directives from `go.mod` (the artifact's `<version>.mod` file, or the `go.mod` at the root of the module zip),
     including `// indirect`;
   * npm — the versions pinned by `npm-shrinkwrap.json` (or `package-lock.json`) at the root of the package
     tarball (`lockfileVersion` 1–3, without `dev` dependencies, links and git/file/URL versions; `npm:real@1.2.3`
     aliases are resolved), plus `dependencies` / `optionalDependencies` declared with an exact version (`"1.2.3"`).
     Ranges (`^1.2.0`, `~1.0`) are not resolved and not scanned: the lock file is recorded in the version metadata
     (`locked_dependencies`) on publish. A plain `npm publish` does not put `package-lock.json` into the tarball —
     to scan the whole tree, publish an `npm-shrinkwrap.json` (`npm shrinkwrap`).

   Dependencies are checked in batches via `POST /v1/querybatch` (500 queries per batch, with `next_page_token`);
   the details of each vulnerability come from `GET /v1/vulns/{id}`. Details are cached in memory
   (taking the `modified` field into account).
3. Severity:
   * `database_specific.severity` (GHSA format: `LOW`, `MODERATE`→`MEDIUM`, `HIGH`, `CRITICAL`);
   * otherwise, the base score from the `severity[]` vector (`CVSS_V3` — a built-in CVSS v3.0/3.1 calculator,
     `CVSS_V2` — a v2 calculator, capped at `HIGH`): `CRITICAL` ≥ 9.0, `HIGH` ≥ 7.0, `MEDIUM` ≥ 4.0, `LOW` > 0;
   * otherwise, `affected[].ecosystem_specific.severity` / `affected[].database_specific.severity`;
   * records without a rating (often `PYSEC-*`, `GO-*`) inherit the severity and the CVSS score of an alias
     (`GHSA-*`) from the same report;
   * otherwise, `UNKNOWN`.
4. Fixed version: all `affected[].ranges[].events[].fixed` values for this package, comma-separated
   (`GIT` ranges — commit hashes — are ignored).
   Link: `https://osv.dev/vulnerability/<id>`. Withdrawn (`withdrawn`) records are skipped.

`npm audit` works through the Anchorage registry: `POST /repository/npm/{project}/-/npm/v1/security/advisories/bulk`
(body `{"name":["version",...]}`, gzip allowed) answers with OSV advisories in the npm format (`severity`
`low|moderate|high|critical`, `vulnerable_versions` — a semver range from `affected[].ranges`, `cvss`, `cwe`).
Requires `pull` on the project; with the scanner disabled — `503`, with OSV unreachable — `502`.

### CVSS score

Every finding has a `score` — the CVSS base score 0–10 (`null` when unknown) — and a `score_source`
telling where it came from. A report has `max_score` — the highest score among its findings.

* OSV: the highest score of the `CVSS_V3` vectors (`score_source: "cvss_v3"`), otherwise of `CVSS_V2` (`"cvss_v2"`),
  otherwise the numeric GHSA score in `database_specific` (`cvss.score` or `cvss_score`, `"ghsa"`). CVSS v4
  vectors are not computed.
* Trivy: from the finding's `CVSS` object — the `V3Score` of vendor `nvd`, then `ghsa`, then the other vendors
  alphabetically; then a score computed from `V3Vector`; then `V40Score`; then `V2Score`. `score_source` is
  the vendor name (`nvd`, `ghsa`, `redhat`…).
* When there is no score but the level is known, a representative score of the level is used: `CRITICAL` 9.0,
  `HIGH` 7.5, `MEDIUM` 5.0, `LOW` 2.5 (`score_source: "severity"`; the UI shows it as "≈ 7.5").
  `UNKNOWN` gets no score.

The severity level (and so the pull-blocking policy) does not depend on the score — it is determined as
described above. The score is used for sorting and the `min_score` filter.

### Trivy (images)

Anchorage reconstructs the image from the blob store as an OCI image layout in a temporary directory
(`oci-layout`, `index.json`, `blobs/sha256/*`) and runs:

```
trivy image --input <dir> --format json --output <file> --quiet --skip-db-update=false --scanners vuln --list-all-pkgs
```

From the output it takes `Results[].Vulnerabilities[]` (`VulnerabilityID`, `PkgName`, `InstalledVersion`,
`FixedVersion`, `Severity`, `Title`, `PrimaryURL`, `CVSS`). When `PrimaryURL` is empty the link is
`https://avd.aquasec.com/nvd/<id>`.

Language packages from `Results[].Packages[]` go into the image inventory (at most 20,000 per image):
PHP (`composer`), Go (`gomod`, `gobinary`), Python (`pip`, `pipenv`, `poetry`, `python-pkg`, `uv`) and
Node.js (`npm`, `node-pkg`, `yarn`, `pnpm`, `bun`, ecosystem `node`). So a package page shows the images
that contain it.

* The manifest is read from the blob store under the key `docker/blobs/sha256/<2 chars>/<hex>` of the manifest
  digest (this is how the docker module stores them), and its content is verified against the digest.
* The Trivy report is written to a file in the temporary directory and parsed as a stream (only the
  vulnerabilities and packages are kept in memory, not the whole JSON — with `--list-all-pkgs` it exceeds
  64 MiB for large images). A report larger than `scanner.trivy_max_report_bytes` (1 GiB by default) is not
  parsed: the scan is rerun without `--list-all-pkgs`, the vulnerabilities are kept and the package inventory
  is marked incomplete.
* **Multi-platform images** (image index / manifest list). Every platform manifest is a separate artifact
  with its own report: with `docker buildx build --push` (and on import) the platform manifests are uploaded
  by digest before the index and, with `auto_scan`, each of them is scanned on its own; manually — with
  «Scan» on the platform row. Scanning the index itself scans the `linux/amd64` child manifest, or the first
  image if there is none; the index's report is the report of that platform, it is the one shown in the image
  list and the one the policy checks on a pull by the index tag.
* **Never scanned** (not on push, not by «Scan all», not manually — the API answers `409`) are manifests
  that are not container images: buildx/BuildKit attestation manifests (provenance, SBOM;
  `application/vnd.in-toto+json` layers, platform `unknown/unknown`, the `vnd.docker.reference.type`
  annotation), OCI referrers (`subject`: signatures, SBOMs) and any other OCI artifact — `artifactType` set,
  a config that is not an image config, or a layer that is not a tarball (Helm charts, JSON). The decision
  is made from the manifest itself, so it also holds for children pushed before their index. Such entries
  are also skipped when a platform of an index is picked. Migration 403 deletes the old «scan error» reports
  of such manifests.
* If Trivy is not found (`scanner.trivy_path` or `trivy` in `PATH`), the report gets status `error`
  with the text `trivy not installed`; the server keeps running.

#### Installing Trivy

Trivy is already part of the Anchorage Docker image: the `Dockerfile` installs a pinned release
(`TRIVY_VERSION=0.75.0`) verifying its sha256 against the release checksums file, the database cache is
`TRIVY_CACHE_DIR=/data/trivy-cache` (on the `/data` volume), and the `docker-compose*.yml` files set
`ANCHORAGE_SCANNER_TRIVY_PATH=/usr/local/bin/trivy`. Build arguments: `INSTALL_TRIVY=false` — an image
without Trivy, `TRIVY_VERSION` — another release, `TRIVY_SHA256` — the expected sha256 of the archive for
a fully pinned build.

Running without Docker:

```sh
# macOS
brew install trivy
# Debian/Ubuntu
sudo apt-get install wget gnupg
wget -qO - https://aquasecurity.github.io/trivy-repo/deb/public.key | sudo gpg --dearmor -o /usr/share/keyrings/trivy.gpg
echo "deb [signed-by=/usr/share/keyrings/trivy.gpg] https://aquasecurity.github.io/trivy-repo/deb generic main" | sudo tee /etc/apt/sources.list.d/trivy.list
sudo apt-get update && sudo apt-get install trivy
# universal install script (pinned version)
curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b /usr/local/bin v0.75.0
# a custom image based on anchorage:slim (built with INSTALL_TRIVY=false):
#   COPY --from=aquasec/trivy:0.75.0 /usr/local/bin/trivy /usr/local/bin/trivy
```

On the first scan Trivy downloads its vulnerability database (access to `ghcr.io`/`mirror.gcr.io` is required);
in an air-gapped network, set a mirror with the `TRIVY_DB_REPOSITORY` / `TRIVY_JAVA_DB_REPOSITORY` variables
and a cache directory with `TRIVY_CACHE_DIR` — they are passed to the Trivy process from the Anchorage environment.

## Configuration

```yaml
scanner:
  enabled: true                 # ANCHORAGE_SCANNER_ENABLED
  workers: 2                    # ANCHORAGE_SCANNER_WORKERS — number of parallel scans (at least 1)
  osv_url: https://api.osv.dev  # ANCHORAGE_SCANNER_OSV_URL — a mirror/proxy can be used
  trivy_path: ""                # ANCHORAGE_SCANNER_TRIVY_PATH — path to trivy (empty: looked up in PATH)
  trivy_max_report_bytes: 0     # ANCHORAGE_SCANNER_TRIVY_MAX_REPORT_BYTES — trivy report size limit (0 = 1 GiB)
```

With `enabled: false` scans are not queued, and a manual run returns `503`.

Scanning on upload is turned on in the project settings: `auto_scan` (off by default),
see ["Queue and reports"](#queue-and-reports).

## Queue and reports

* A scan is queued on push if the project has `auto_scan` enabled (scan-on-push), or manually via
  the API / the «Scan» and «Scan all» buttons. A push is any stored artifact: `docker push` (every
  manifest, including the platform manifests of a multi-platform image), a PyPI/Composer/Go/npm package
  upload, a version cached by the Composer/npm proxy, and an
  [image import from an external registry](GUIDE.md#importing-an-image-from-docker-hub-and-other-registries) —
  imported manifests are stored the same way as with `docker push` and, with `auto_scan`, are scanned right away.
  A report with status `pending` is created immediately, so the UI shows "queued".
* While an artifact has a `pending` report, repeated requests do not create a new one (deduplication).
* Statuses: `pending` → `running` → `success` | `error`. A report stores a `summary`
  (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `UNKNOWN` → count), `max_score` and the list of vulnerabilities.
* The queue is bounded (256); if it is full, the report stays `pending` in the database and is picked up
  by a periodic sweeper (every 15 s). After a restart, reports stuck in `running`
  go back to `pending` and are scanned again.
* A single scan times out after 15 minutes. The 5 most recent completed reports are kept for each artifact.

## Policy: "prevent pulling vulnerable artifacts"

Project settings (as in Harbor):

* `prevent_vulnerable` — enable blocking;
* `severity_threshold` — the threshold: `LOW` | `MEDIUM` | `HIGH` (default) | `CRITICAL`.

Order: `UNKNOWN < LOW < MEDIUM < HIGH < CRITICAL`. Before serving a manifest or package file, the modules
call `CheckPull`: it takes the latest **successful** report, and if it contains vulnerabilities with
severity ≥ the threshold, the download is blocked with `412 Precondition Failed`
(`artifact blocked by vulnerability policy: N vulnerabilities >= HIGH`); if notifications are configured,
a blocked-download event is sent.
Unscanned artifacts (or ones with only failed reports) are allowed, just as in Harbor.
If the database cannot be read, access is denied (fail closed).

**Composer and npm proxies.** A version the proxy downloads from the upstream repository for the first
time has not been scanned yet, so by the rule above it would be served. That is why, with
`prevent_vulnerable`, the first download of a cached version without a successful report waits for a
synchronous scan (up to 90 s, bypassing the queue). If the scan does not finish in time or fails, the
client gets `503 Service Unavailable` with `Retry-After: 30`, and the scan goes on in the background — a
retry gets the file or `412`. With scanning disabled (`scanner.enabled: false`) the version is served
unchecked and a warning is logged once.

## REST API

All responses are JSON. Authentication is the same as for the rest of the API (Basic / Bearer robot).

| Method and path | Permission | Description |
|---|---|---|
| `POST /api/v1/artifacts/{id}/scan` | `scan` in the artifact's project | Queue a scan → `202` + report; `409` — the manifest is not an image |
| `GET /api/v1/artifacts/{id}/vulnerabilities` | `read` | Latest report and vulnerabilities |
| `POST /api/v1/projects/{name}/scan` | `scan` in the project | Scan all artifacts in the project (except non-images) → `202 {"queued": N}` |
| `GET /api/v1/scanners` | any authenticated user | List of scanners and their availability |

The `scan` permission is held by the Project Admin and Maintainer roles, and by robot accounts with the `scan` action.
Manual runs are written to the audit log (action `scan`). An anonymous request to a restricted resource gets
`401`, a user without access to the project gets `404`, and one with read access but without the `scan` permission gets `403`.

### Example

```sh
curl -u admin:<password> -X POST http://localhost:8080/api/v1/artifacts/42/scan
# {"id":7,"artifact_id":42,"scanner":"osv","status":"pending","created_at":"...","summary":{},"max_score":null}

curl -u admin:<password> 'http://localhost:8080/api/v1/artifacts/42/vulnerabilities?min_severity=HIGH'
```

```json
{
  "report": {"id": 7, "artifact_id": 42, "scanner": "osv", "status": "success",
             "created_at": "...", "started_at": "...", "finished_at": "...",
             "summary": {"CRITICAL": 1, "HIGH": 3, "MEDIUM": 9, "LOW": 0, "UNKNOWN": 0},
             "max_score": 9.8},
  "vulnerabilities": [
    {"id": "GHSA-462w-v97r-4m45", "package": "jinja2", "installed_version": "2.4.1",
     "fixed_version": "2.10.1", "severity": "HIGH",
     "title": "Jinja2 sandbox escape via string formatting",
     "url": "https://osv.dev/vulnerability/GHSA-462w-v97r-4m45",
     "score": 7.5, "score_source": "ghsa"}
  ]
}
```

Filters: `?severity=HIGH,CRITICAL` — an exact list of levels, `?min_severity=MEDIUM` — this level or higher,
`?min_score=7` — a CVSS score of at least this value (findings without a score are dropped). Findings are
sorted by severity, then by score (highest first).
If the latest report is still `pending`/`running` or has failed, the response also includes
`last_success` — the latest successful report, which is where `vulnerabilities` come from.
Before the first scan `report` is `null`.

`GET /api/v1/scanners`:

```json
{"enabled": true, "workers": 2, "scanners": [
  {"name": "osv", "formats": ["pypi","composer","go","npm"], "available": true, "checked_at": "..."},
  {"name": "trivy", "formats": ["docker"], "available": false, "error": "trivy not installed", "checked_at": "..."}
]}
```

Scanner status is cached for one minute.

## For developers of other modules

* `app.Deps.OnPush(ctx, project, artifact)` — call it after an artifact is stored: it writes the audit entry
  and queues a scan when `auto_scan` is on.
* `store.LatestScanReports(ctx, ids)` — latest reports for a list of artifacts (for lists in the API/UI).
* `store.LatestScanReport` / `LatestScanReportWithStatus` / `ListVulnerabilities` — details.
* `scan.Service.Schedule(ctx, artifactID)` — synchronously create/get a pending report.
* `scan.Service.ScanNow(ctx, artifactID)` — scan right away and wait for the result (Composer/npm proxies).
* Tests: `go test -race ./internal/scan/...`; a request to the real api.osv.dev:
  `ANCHORAGE_TEST_OSV=1 go test -run TestRealOSV -v ./internal/scan/`.
