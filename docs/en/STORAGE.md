# Blob storage

Anchorage keeps metadata (projects, users, artifacts, scan results, image imports, statistics)
in SQLite or PostgreSQL (see ["Metadata database"](#metadata-database-sqlite-or-postgresql)),
and artifact content (image layers and manifests, package files) in blob storage.
The following drivers are supported:

| Driver      | Type | When to use |
|--------------|-----|--------------------|
| Local disk | `filesystem` | a single instance, a local disk or an attached volume (PVC) |
| S3           | `s3`  | AWS S3, MinIO, Yandex Object Storage, VK Cloud, Selectel, Ceph RGW, Cloudflare R2 and other S3-compatible services |
| SMB          | `smb` | a Windows Server / Samba / NAS shared folder; the client is built into Anchorage, nothing needs to be mounted |
| NFS          | `nfs` | an NFS export mounted into the container (a Docker volume or fstab on the host) |

Storage backends are configured in the web UI: **Administration → Storage** (or via the
REST API, see below). The `storage` section of the YAML (`config.example.yaml`) and the `ANCHORAGE_*`
environment variables define the **first-run** storage (`storage.driver` is only `filesystem` or `s3`;
SMB and NFS are added in the UI); environment variables take precedence over the file. Step-by-step
instructions: [enabling S3](#enabling-s3-step-by-step), [PostgreSQL](#connecting-postgresql),
[moving from SQLite to PostgreSQL](#moving-from-sqlite-to-postgresql), [Redis](#enabling-redis),
[backups](#backup-and-restore).

## Where settings are stored and what takes precedence

- On first run (the `storage_backends` table is empty), the storage from `storage` / `ANCHORAGE_*`
  is written to the database as the active "Primary (from configuration)" backend. For existing
  installations nothing changes after an upgrade.
- From then on **the database takes precedence over the configuration**: the backend marked as active
  in "Administration → Storage" is used. If `storage` / `ANCHORAGE_*` change later, the server
  logs a warning and keeps working with the storage from the database.
- `storage.lock: true` / `ANCHORAGE_STORAGE_LOCK=1` pins the storage to the configuration:
  the `storage` section is used, switching from the UI and API is disabled (`409`), and the page
  shows storage backends for viewing and testing only. This is handy when storage is managed
  exclusively through deployment (Helm, Ansible).
- Secrets (S3 secret key, SMB password) are stored in the database encrypted (AES-256-GCM, with the key
  taken from `ANCHORAGE_SECRET_KEY` or a `secret.key` file next to the DB) and are never returned by the API:
  the response contains only `"secrets": {"password": {"set": true}}`. When editing settings, an empty
  secret means "keep the existing one", but only as long as where it is sent and as whom does not
  change: if you change the endpoint, bucket, region, access key or HTTPS (S3), or the server,
  port, share, domain or user (SMB), the saved secret is not reused,
  and both saving and "Test connection" respond with `400` asking you to enter the secret again.
  To remove a saved secret (for example, for SMB guest access), use the "Remove
  saved value" checkbox in the form (`"clear_secrets": ["password"]` in the API).
- An `ANCHORAGE_SECRET_KEY` shorter than 32 bytes works, but a warning is logged,
  and the "Storage" page shows a banner (`secret_key_weak` in `GET /api/v1/admin/storage`).
  The `secret.key` file is created atomically (temporary file → fsync → hard link); permissions broader than
  `0600` are tightened to `0600` at startup with a warning. The database is created with
  `0600` permissions (`-wal`/`-shm` as well), and the DB directory, if Anchorage creates it, with `0700`.

### Restrictions for storage backends added in the UI

| Parameter | Env | Default | What it does |
|----------|-----|--------------|------------|
| `storage.allowed_fs_roots` | `ANCHORAGE_STORAGE_FS_ROOTS` (comma-separated) | empty — any directory | "Local disk" directories must be inside these directories |
| `storage.allow_private_endpoints` | `ANCHORAGE_STORAGE_ALLOW_PRIVATE_ENDPOINTS` | `false` | allow S3/SMB on link-local and cloud metadata addresses |
| `storage.allow_ambient_credentials` | `ANCHORAGE_STORAGE_ALLOW_AMBIENT_CREDENTIALS` | `false` | allow S3 without keys (AWS_*, `~/.aws/credentials`, IAM role) |

- The local disk directory and the NFS mount point must be an absolute path, not `/`, not the
  database / `secret.key` / Trivy cache directory (`TRIVY_CACHE_DIR`, by default `<cache>/trivy`), not
  a parent of them, and not inside the Trivy cache. Symbolic links are resolved before comparison.
  A subdirectory of the data directory (`/data/blobs` next to `/data/anchorage.db`) is allowed. The same
  checks apply to `storage.filesystem.root` from the configuration and to the active storage at
  startup: the server will not start if blobs point to the DB directory.
- The S3 endpoint and SMB server cannot point to `169.254.0.0/16`, `fe80::/10`,
  `fd00:ec2::254`, `100.100.100.200` (both the literal and the address after DNS resolution are checked, on every
  connection). RFC 1918 private networks (`10.0.0.0/8`, `192.168.0.0/16`…) are allowed: MinIO and NAS
  inside the network are the usual case.
- S3 added from the UI requires an access key and a secret key; keys from the environment/IAM role only work
  with `allow_ambient_credentials: true`. Storage from the `storage` section of the configuration (including
  the imported "Primary (from configuration)" backend, as long as its address has not changed) is not
  affected by these restrictions.
- The "Test connection" response and the audit log do not contain the server's response body: for S3 errors only
  the HTTP status and the S3 error code with an explanation are included; other messages are truncated to 300 characters.

## File system

```yaml
storage:
  driver: filesystem
  filesystem:
    root: /data/blobs
```

Env: `ANCHORAGE_STORAGE_DRIVER=filesystem`, `ANCHORAGE_STORAGE_FS_ROOT=/data/blobs`.

- The directory is created automatically.
- Writes are atomic: data is written to a temporary `.upload-*` file next to the target and then
  renamed, so readers never see a partially written blob.
- Keys containing `..` are rejected; escaping `root` is impossible.
- Backup: copy `root`, the DB file (`database.path`) and the `secret.key` next to it,
  preferably with the server stopped or using a volume snapshot (see
  ["Backup and restore"](#backup-and-restore)).

## S3

| Parameter        | Env                          | Description |
|-----------------|------------------------------|----------|
| `endpoint`      | `ANCHORAGE_S3_ENDPOINT`      | `host[:port]` without a scheme |
| `region`        | `ANCHORAGE_S3_REGION`        | bucket region |
| `bucket`        | `ANCHORAGE_S3_BUCKET`        | bucket name |
| `access_key`    | `ANCHORAGE_S3_ACCESS_KEY`    | access key |
| `secret_key`    | `ANCHORAGE_S3_SECRET_KEY`    | secret key |
| `prefix`        | `ANCHORAGE_S3_PREFIX`        | optional key prefix inside the bucket |
| `use_ssl`       | `ANCHORAGE_S3_USE_SSL`       | HTTPS (`true` for clouds); `false` by default without a config file |
| `path_style`    | `ANCHORAGE_S3_PATH_STYLE`    | path-style addressing (`true` for MinIO, SeaweedFS); `false` by default |
| `create_bucket` | `ANCHORAGE_S3_CREATE_BUCKET` | create the bucket at startup if it does not exist; `false` by default |
| `download_limit` | `ANCHORAGE_S3_DOWNLOAD_LIMIT` | Concurrent layer reads per replica. Defaults to `0` (disabled) |
| `download_queue` | `ANCHORAGE_S3_DOWNLOAD_QUEUE` | Waiting requests. Defaults to `64`. Set to `0` to reject immediately when busy |
| `download_wait` | `ANCHORAGE_S3_DOWNLOAD_WAIT` | Maximum queue wait. A positive duration, default `15s` |

To try four concurrent downloads, set `ANCHORAGE_S3_DOWNLOAD_LIMIT=4` and restart Anchorage. To disable the limit, set it back to `0` and restart. Anchorage reads these three settings on every startup, including installations with storage configured through the UI.

Projects share the limit on each replica. Two replicas with a limit of four allow up to eight such reads in total. Slow clients hold slots until the transfer ends and can delay other projects. A full queue or an expired wait produces HTTP 429 with `Retry-After: 1`. Look for `S3 layer downloads` in the logs. The `active` and `queued` fields show current counts. The `waited_total` and `rejected_total` counters track requests queued and rejected since startup. Requests trigger logs at most once per minute for rejections and once per minute for other requests.

The limit applies to full Docker blob GETs of 1 MiB or more served directly from S3. HEAD, Range, conditional requests, push, npm and reads during storage migration follow their usual paths.

The default region is `us-east-1`. Boolean variables accept `true`/`false`/`1`/`0`.

Driver behavior:

- The bucket's existence is checked at startup. If the bucket does not exist and `create_bucket: false`,
  the server exits with an error (fail fast) instead of failing on the first push.
- If `access_key`/`secret_key` are empty, the standard AWS sources are used:
  `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY`, `~/.aws/credentials`, the instance IAM role (EC2/ECS).
  This applies to storage from the configuration; S3 backends added in the UI require
  `storage.allow_ambient_credentials: true` (see above).
- The bucket name is validated against S3 rules: 3–63 characters, lowercase letters, digits, `.` and `-`,
  starts and ends with a letter or digit, not an IP address.
- Uploads are streamed (multipart, 16 MiB parts), and the size does not need to be known in advance,
  so large image layers are not buffered entirely in memory. For incomplete multipart uploads,
  an `AbortIncompleteMultipartUpload` lifecycle rule is recommended (for example, 1 day).
- `prefix` lets you keep several installations in one bucket: an object is stored
  as `<prefix>/<key>`. Leading and trailing `/` in the prefix are ignored.

### Enabling S3 step by step

**A new installation** (the database is still empty) only needs S3 in the configuration or environment:

1. Create a private bucket and an access key with the permissions from the [example IAM policy](#example-iam-policy-aws)
   (or set `ANCHORAGE_S3_CREATE_BUCKET=true` if the key may create buckets).
2. Set the variables (or the `storage` section in YAML, as in the examples below):

   ```bash
   ANCHORAGE_STORAGE_DRIVER=s3
   ANCHORAGE_S3_ENDPOINT=storage.yandexcloud.net     # host[:port] without https://
   ANCHORAGE_S3_REGION=ru-central1
   ANCHORAGE_S3_BUCKET=my-anchorage
   ANCHORAGE_S3_ACCESS_KEY=<access key>
   ANCHORAGE_S3_SECRET_KEY=<secret key>
   ANCHORAGE_S3_USE_SSL=true
   ANCHORAGE_S3_PATH_STYLE=false                     # true for MinIO/SeaweedFS/Ceph
   ANCHORAGE_S3_PREFIX=                              # optional, e.g. prod
   ```

3. Start Anchorage. The bucket is checked at startup; on first run this storage is written to the
   database as "Primary (from configuration)". With Docker Compose (`docker-compose.yml`) these
   variables come from `.env`; for an external S3 run only the Anchorage service:
   `docker compose up -d --build --no-deps anchorage`.

**An existing installation** (blobs are already on disk or in another S3): environment variables no
longer change the storage, because the database takes precedence over the configuration. Switch in the UI:

1. **Administration → Storage → Add → S3**: endpoint, region, bucket, keys, HTTPS, path-style.
2. "Test connection" writes, reads, lists and deletes a probe object.
3. "Make active" migrates all objects to S3 in the background and switches over atomically
   (see ["Switching and data migration"](#switching-and-data-migration)).
4. Once you are sure everything works, delete the old data manually — Anchorage does not clean it up.

If storage must be managed only through deployment, also set `ANCHORAGE_STORAGE_LOCK=true`: the
`ANCHORAGE_S3_*` variables are then always used and switching in the UI is disabled. Data is not
migrated in that case — copy it beforehand (["Manual migration"](#manual-migration)).

### AWS S3

```yaml
storage:
  driver: s3
  s3:
    endpoint: s3.amazonaws.com        # or s3.eu-central-1.amazonaws.com
    region: eu-central-1
    bucket: my-anchorage
    access_key: AKIA...               # or empty + IAM role
    secret_key: ...
    use_ssl: true
    path_style: false
```

### MinIO

```yaml
storage:
  driver: s3
  s3:
    endpoint: minio:9000
    region: us-east-1
    bucket: anchorage
    access_key: anchorage
    secret_key: <secret key>
    use_ssl: false                    # true if MinIO is behind TLS
    path_style: true
    create_bucket: true
```

A ready-made Anchorage + S3 setup is described in `docker-compose.yml`. The `minio/minio` image is no longer
published on Docker Hub, so the compose file uses SeaweedFS (`chrislusf/seaweedfs`),
an S3-compatible storage; Anchorage creates the bucket itself (`ANCHORAGE_S3_CREATE_BUCKET=true`).
SeaweedFS access keys are taken from `S3_ACCESS_KEY` / `S3_SECRET_KEY` in `.env`.
The `-volume.max` and `-master.volumeSizeLimitMB` flags matter for SeaweedFS: each bucket needs
its own volumes, and with the default settings on a small disk, writes to a new bucket fail with 500.

### Yandex Object Storage

Create a service account with the `storage.editor` role (or `storage.uploader` + `storage.viewer`
on the bucket) and a static access key.

```yaml
storage:
  driver: s3
  s3:
    endpoint: storage.yandexcloud.net
    region: ru-central1
    bucket: my-anchorage
    access_key: YCAJ...
    secret_key: YC...
    use_ssl: true
    path_style: false
```

### Other S3-compatible services

| Provider         | `endpoint`                                  | `region`       | `path_style` |
|-------------------|---------------------------------------------|----------------|--------------|
| VK Cloud          | `hb.ru-msk.vkcloud-solutions.ru`            | `ru-msk`       | `false` |
| Selectel          | `s3.ru-1.storage.selcloud.ru`               | `ru-1`         | `true`  |
| Cloudflare R2     | `<account_id>.r2.cloudflarestorage.com`     | `auto`         | `true`  |
| Ceph RGW / SeaweedFS / Garage | gateway address                     | any, usually `us-east-1` | `true` |

Check addresses and regions in your provider's documentation. If the provider does not support
virtual-host addressing, or the bucket name contains dots and TLS is used, enable `path_style: true`.

## Key layout

Keys are relative paths separated by `/`; they are the same for all drivers (on disk and in NFS, a path
relative to the directory; in S3, the object name after `prefix`; in SMB, a path inside the share directory
with `\` instead of `/`).

| Key | Contents |
|------|-----------|
| `docker/blobs/sha256/<2 chars>/<digest-hex>` | image layers and configs, manifests (content-addressable, deduplicated across projects) |
| `docker/uploads/<uuid>/<seq>` | incomplete blob uploads: each PATCH/PUT chunk is a separate object, `<seq>` is the 8-digit zero-padded chunk number (`00000000`, `00000001`, …); when the upload completes, the chunks are concatenated into `docker/blobs/...` and deleted. An image import from an external registry writes every layer the same way — through an upload session (a single chunk `00000000`) that is then moved to `docker/blobs/...` |
| `packages/<format>/<project>/<name>/<version>/<filename>` | package files: `format` is `pypi`, `composer`, `go`, `npm` |
| `proxy/composer/<project>/p2/<vendor>/<package>.json` (and `~dev.json`) | Packagist proxy metadata cache (mutable; rebuilt from upstream) |
| `proxy/npm/<project>/packuments/<name>.json` | npm proxy packument cache (`@scope%2fname` → `@scope_2fname`; mutable) |
| `.anchorage-probe/<random>` | the "Test connection" probe object, deleted right away |

How `<name>`, `<version>` and `<filename>` are formed in `packages/...`:

| Format | `<name>` | `<version>` | `<filename>` |
|--------|----------|-------------|--------------|
| `pypi` | normalized name (PEP 503: lowercase, `-`) | version as uploaded | name of the uploaded file (sdist/wheel) |
| `composer` | `vendor/package` (two path segments) | version as uploaded (not normalized) | `<package>-<version>.zip` — without the vendor |
| `go` | module path with case-escaping: each uppercase letter → `!` + lowercase (`github.com/Azure/x` → `github.com/!azure/x`) | version with the same case-escaping (`v1.0.0-RC1` → `v1.0.0-!r!c1`) | two files: `<version>.zip` and `<version>.mod` (the file name uses the original version without escaping) |
| `npm` | package name as is; a scoped package is two segments (`@scope/name`) | version as published | `<name>-<version>.tgz` — without the scope |

Composer versions cached by the proxy that contain `/` (`dev-feature/x`) are encoded in the key and
the file name (`dev-feature%2Fx`).

Examples:

```
docker/blobs/sha256/4f/4f3a9c...e1
docker/uploads/2b6c1f0e-.../00000000
docker/uploads/2b6c1f0e-.../00000001
packages/pypi/team-a/requests/2.32.3/requests-2.32.3-py3-none-any.whl
packages/composer/team-a/acme/logger/1.4.0/logger-1.4.0.zip
packages/go/team-a/example.com/mod/v1.2.0/v1.2.0.zip
packages/go/team-a/example.com/mod/v1.2.0/v1.2.0.mod
packages/go/team-a/github.com/!azure/sdk/v0.1.0-!r!c1/v0.1.0-RC1.zip
packages/npm/team-a/left-pad/1.3.0/left-pad-1.3.0.tgz
packages/npm/team-a/@acme/ui/2.0.1/ui-2.0.1.tgz
proxy/npm/team-a/packuments/@acme_2fui.json
```

For Docker, the project quota (`quota_bytes`) counts each project blob once: blobs
linked to the project's repositories (including those without a manifest yet), the manifests themselves, and the bytes of
incomplete uploads (uploads with no activity for more than 24 h are not counted and are removed by GC).
Objects in `docker/blobs/` not referenced by any manifest and abandoned `docker/uploads/` are removed by GC
(`docker.GC`, periodically via `docker.RunGC`). Upload sessions that never received a single byte are removed by GC
after 10 minutes of inactivity (`docker.EmptyUploadMaxAge`). Repository links to a blob that
no manifest of that repository references (a mount without a manifest, a push that failed on the manifest)
are removed by GC after `docker.GCBlobGracePeriod` (1 h), even if the blob itself is needed by other projects.
Links to blobs missing from storage are removed the same way. GC first deletes the DB rows, then
the objects, and stops at the next item when the context is cancelled, so an interrupted GC
does not leave links to deleted blobs.

When a manifest is deleted (via `/v2` or the REST API), the repository's links to its config and layers
are removed unless another manifest of the same repository uses them (the
`docker_unlink_deleted_manifest` trigger). As a result, a deleted image immediately stops counting toward the quota,
even if its layers remain in storage because of other projects. When an index (multi-arch) is deleted,
its untagged child manifests that are not part of another index
of this repository are deleted along with it (the `docker_delete_index_children` trigger).

Concurrent uploads cannot jointly exceed the quota. Incoming bytes are reserved in advance
in process memory (`store.QuotaLedger`) under a project lock. The check uses the formula
"usage + reservations + new bytes ≤ quota". How bytes are reserved:

- a PATCH, monolithic POST or final PUT with a known `Content-Length` reserves the entire size
  before reading the body, or gets 413 immediately;
- a streamed body without `Content-Length` reserves space in 1 MiB increments (`docker.ReserveStep`)
  or for the entire remainder, and is cut off with a 413 response when the quota is exhausted;
- a package upload reserves the size of the files saved to a temporary file before writing to storage.

A reservation is released once the bytes are recorded in the DB, as well as on error or cancellation. Reservations apply
only within a single Anchorage process. Assembling a blob from chunks in storage is done
without the project lock (the upload's bytes keep counting toward the quota in the meantime); only the quota check
and writing the link happen under the lock. Locks are per project and are taken only
when a quota is set. A single user or robot can hold no more than 64 upload sessions in a project
(`docker.MaxPrincipalUploads`), and the whole project no more than 512 (`docker.MaxProjectUploads`).
Sessions active within the last 10 minutes are counted (`docker.UploadSessionWindow`); an ongoing PATCH
marks its session as active once a minute. When the limit is exceeded, the server responds with 429 `TOOMANYREQUESTS`. Image imports
use the same upload sessions, so the same limits and the quota apply to them. A single package file is limited to 2 GiB (`pkgutil.MaxUpload`).

## Example IAM policy (AWS)

Minimal permissions for the `my-anchorage` bucket (if `prefix` is used, you can add it
to the object resources and to the `s3:prefix` condition). `s3:CreateBucket` is only needed with
`create_bucket: true`.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AnchorageBucket",
      "Effect": "Allow",
      "Action": [
        "s3:ListBucket",
        "s3:GetBucketLocation",
        "s3:ListBucketMultipartUploads"
      ],
      "Resource": "arn:aws:s3:::my-anchorage"
    },
    {
      "Sid": "AnchorageObjects",
      "Effect": "Allow",
      "Action": [
        "s3:GetObject",
        "s3:PutObject",
        "s3:DeleteObject",
        "s3:AbortMultipartUpload",
        "s3:ListMultipartUploadParts"
      ],
      "Resource": "arn:aws:s3:::my-anchorage/*"
    }
  ]
}
```

The same policy works for MinIO (`mc admin policy create local anchorage policy.json`,
then `mc admin policy attach local anchorage --user anchorage`).

Recommendations:

- The bucket should be private: Anchorage checks permissions and serves content itself,
  direct public access to objects is not needed.
- Enable server-side encryption (SSE-S3/SSE-KMS) at the bucket level.
- Bucket versioning is optional; if it is enabled, configure deletion of old versions,
  otherwise deleted blobs will keep taking up space.

## SMB

Anchorage connects to the shared folder itself (a pure Go SMB2/3 client, `github.com/hirochachacha/go-smb2`):
no kernel support or `mount.cifs` is needed, and the container runs without privileges or `CAP_SYS_ADMIN`.

| Field | Description |
|------|----------|
| Server (`host`) | name or IP, without `\\` or a path |
| Port (`port`) | usually `445` (NetBIOS port 139 is not supported) |
| Share (`share`) | share name from `\\server\share` |
| Directory (`path`) | optional directory inside the share, created automatically |
| Domain (`domain`) | AD domain or workgroup, can be empty |
| User / password | NTLM; for guest access, use the `guest` user |

Driver behavior:

- A pool of up to 8 SMB sessions (one TCP connection each). A session that has been idle for more than a minute
  is checked before use; a broken session (the server rebooted, a timeout expired)
  is closed, and the operation is retried once on a new one. Data transfer during writes
  is not retried: the client gets an error and retries the upload itself.
- Writing a new object is atomic: data is written to a temporary `.upload-*` file and
  renamed. **Overwriting an existing key is not atomic**: SMB does not replace a file on
  rename, so the old object is deleted first. Between the deletion and the rename,
  a reader will get "not found", and if a failure occurs at that moment the key will be lost (the data will remain in
  `.upload-*`). Only mutable keys are overwritten — the Composer/npm proxy metadata cache
  (`proxy/...`), which is downloaded again from upstream; blobs and package files are never overwritten.
- Read, write, delete and directory-creation permissions are required on the selected folder.
- SMB 3 with server-side encryption and a dedicated account are recommended.

## NFS

NFS is used as a mounted directory: Anchorage works with it like a local disk,
while the export is mounted by Docker (or the host OS). Before connecting and on every startup, Anchorage
**checks the mount** so that blobs do not end up in the container layer if the volume failed to mount:

1. the directory exists and is a directory;
2. the file system it resides on is `nfs`/`nfs4` (according to `/proc/self/mountinfo`; outside Linux,
   at least that the directory is a mount point, i.e. its device ID differs from the parent's);
   if the mount source differs from the specified server and export, a warning is issued;
3. a probe file can be written to, read from and deleted in the directory.

Fields: NFS server, export, mount options (default `nfsvers=4,rw`), mount point
in the container (for example `/data/nfs`). The server is a host name or IP (IPv6 can be given
in `[brackets]`), without spaces, `,`, `#`, `:` or a leading `-`; the export and mount point are
absolute paths without spaces or `,` (the mount point also without `:`), so that the generated
snippets cannot be "broken" by a field value. In the `mount` command, `--` precedes the paths. The page generates a
docker-compose snippet, an fstab line and a `mount` command with copy buttons, plus a
"Check mount" button.

Docker volume (mounted by the Docker daemon, the container needs no privileges):

```yaml
services:
  anchorage:
    volumes:
      - type: volume
        source: anchorage-nfs
        target: "/data/nfs"

volumes:
  anchorage-nfs:
    driver: local
    driver_opts:
      type: nfs
      o: "addr=10.0.0.5,nfsvers=4,rw"
      device: ":/export/anchorage"
```

Mounting on the host (`/etc/fstab`), then bind-mounting into the container (`- /mnt/anchorage:/data/nfs`):

```
10.0.0.5:/export/anchorage  /mnt/anchorage  nfs4  nfsvers=4,rw,_netdev  0  0
```

On the server, the export must allow writes for the user Anchorage runs as
(an unprivileged user in the image): set the directory owner or use
`all_squash,anonuid=…,anongid=…`; with `root_squash` and a root owner, writes will fail.

## Connection test

The "Test connection" button (`POST /api/v1/admin/storage/backends/{id}/test`, or for an unsaved
form `POST /api/v1/admin/storage/test`) connects to the storage and writes, reads,
lists and deletes a probe object `.anchorage-probe/<random>`; the report contains the steps, the average
operation latency and a clear description of the error (wrong password, missing bucket, server unreachable…).

## Switching and data migration

"Make active" starts a background migration (only one at a time):

1. Anchorage enters dual mode: reads go to the new storage first and, if the object is missing,
   to the current one; writes and deletes go to both; listing returns the union. The registry works
   as usual, and uploads during the migration are not lost.
2. All objects of the current storage are copied to the new one (4 threads). An image layer
   (`docker/blobs/sha256/…`, where the key equals the content hash) that already exists in the new
   storage with the same size is skipped, so the migration can be cancelled and started
   again, and after a server restart it resumes on its own (the state is kept in the
   `storage_migrations` table). Other keys (package files, proxy cache, upload chunks) are always copied:
   a stale copy of the same size must not survive the migration. Foreign objects with keys
   that Anchorage does not use (`..`, `\`; for example, other applications in a shared bucket)
   are skipped with a warning in the log and remain only in the old storage.
3. After copying (and re-checking the listing), Anchorage atomically switches to the new
   storage and marks it as active in the database. The old storage **is not cleaned up**: delete its
   data manually once you are sure everything is in order.

If even one object fails to copy, the migration ends with an error and the previous
storage remains active. Cancelling (`POST /api/v1/admin/storage/migration/cancel`) also
keeps the previous storage; what has already been copied stays in the new one.

"Without migration…" (`{"migrate": false}`) switches immediately, but only if the new storage already
contains all objects of the current one (for example, the same bucket with different access keys or the same
folder attached differently): Anchorage compares object listings and sizes and responds with `409` if
anything is missing or a size differs. If the switch record could not be saved,
the job is marked `failed` (rather than staying `running`). To simply change the keys or password
of the active storage, edit it: the new settings take effect right after a successful
connection. If an edit to the active storage changes its location (a different directory, bucket,
prefix, server), Anchorage likewise checks that all objects are already there, and otherwise responds with
`409`. To relocate, add a new storage backend and use "Make active" with migration.

Progress is measured by object count; the active storage size shown on the page is an estimate based on
metadata in the database (layers, manifests, package files), without a full listing.

All actions are written to the audit log: `storage_backend_create|update|delete|test`, `storage_migration_start`,
`storage_migration_cancel`, `storage_activate`.

### REST API (system administrators only)

| Method and path | Description |
|--------------|----------|
| `GET /api/v1/admin/storage` | storage backends, the active one, size, last migration |
| `POST /api/v1/admin/storage/backends` | create: `{"kind":"smb","name":"NAS","config":{...}}` |
| `PUT /api/v1/admin/storage/backends/{id}` | update: `{"name":..., "config":{...}, "clear_secrets":["password"]}` |
| `DELETE /api/v1/admin/storage/backends/{id}` | delete the settings (not of the active one; data is not touched) |
| `POST /api/v1/admin/storage/backends/{id}/test` | test the connection (`{"mount_only":true}` checks only the NFS mount) |
| `POST /api/v1/admin/storage/test` | test unsaved settings `{"id"?, "kind", "config", "mount_only"?}` |
| `POST /api/v1/admin/storage/backends/{id}/activate` | `{"migrate":true}` (default) — with migration; `false` — without migration |
| `GET /api/v1/admin/storage/migration` | progress: `total`, `copied`, `skipped`, `failed`, `bytes`, `state` |
| `POST /api/v1/admin/storage/migration/cancel` | cancel the migration |

`config` fields: S3 — `endpoint, region, bucket, prefix, access_key, secret_key, use_ssl,
path_style, create_bucket`; SMB — `host, port, share, path, domain, user, password`;
NFS — `server, export, options, mount_path`; disk — `root`.

### Manual migration

The key layout is the same for all drivers, so you can also copy the tree yourself:

```sh
# filesystem -> S3 (MinIO client)
mc mirror /data/blobs local/anchorage/<prefix>
# or AWS CLI
aws s3 sync /data/blobs s3://my-anchorage/<prefix>
```

Then add the storage backend and click "Without migration…": Anchorage will verify the objects and switch over.

## Metadata database: SQLite or PostgreSQL

Blobs live in the storage described above; metadata lives in a database: users, groups, projects with
their members and owners (`project_owners`), robot accounts, web UI sessions, artifacts, tags and blob
links, Docker upload sessions (`docker_uploads`), scan reports and vulnerabilities, image package
inventories, image import jobs (`image_imports`), upstream watches (`upstream_watches`), hourly
statistics (`stats_hourly`), settings, identity providers, notification channels, storage settings
(`storage_backends`, `storage_migrations`) and the audit log. Two databases are supported:

| | SQLite (default) | PostgreSQL |
|---|---|---|
| Settings | `database.path` / `ANCHORAGE_DB_PATH` (default `data/anchorage.db`, `/data/anchorage.db` in the Docker image) | `database.driver: postgres` / `ANCHORAGE_DB_DRIVER=postgres`, `database.dsn` / `ANCHORAGE_DB_DSN` |
| Written to the local disk | the database file (`-wal`, `-shm`) and `secret.key` next to it | nothing (with S3/SMB/NFS blobs) |
| `secret_key` | optional: without it `secret.key` is created next to the database | **required**, otherwise the server does not start |
| Replicas | one, bound to the volume | one for now; schema and transactions are ready for more (see below) |
| When to choose | a single server, Docker Compose, test setups | Kubernetes without a persistent local volume, managed databases, shared backups |

The schema is the same: migrations are registered by version and produce an equivalent schema
on PostgreSQL (triggers in PL/pgSQL, case-insensitive name uniqueness via `lower()` indexes,
text columns with byte-wise `COLLATE "C"` ordering like SQLite). Migrations run on start, also
when several instances start at once.

### Connecting PostgreSQL

For a **new installation** (for an existing SQLite database see [the migration](#moving-from-sqlite-to-postgresql)):

1. Create a user and an empty database it owns (it creates tables, functions and triggers):

   ```sql
   CREATE USER anchorage WITH PASSWORD '<password>';
   CREATE DATABASE anchorage OWNER anchorage;
   ```

2. Generate the secret encryption key and keep it with your database backups:
   `openssl rand -base64 32`.
3. Set the configuration (or the environment variables from the comments) and start Anchorage —
   the schema is created automatically:

   ```yaml
   secret_key: "<key from openssl rand -base64 32>"   # ANCHORAGE_SECRET_KEY
   database:
     driver: postgres                                 # ANCHORAGE_DB_DRIVER
     dsn: "postgres://anchorage:<password>@db.example.com:5432/anchorage?sslmode=require"   # ANCHORAGE_DB_DSN
   ```

The DSN is a URL or a `key=value` string (`host=db user=anchorage password=<password> dbname=anchorage sslmode=require`);
special characters of the password are URL-encoded (`@` → `%40`). PostgreSQL 14+ works (tested with 14 and 17).
The connection pool holds up to 25 connections. `search_path` in the DSN selects a schema if the database is shared.

Docker Compose: the `docker-compose.postgres.yml` overlay on top of the main file (PostgreSQL 17 in a container,
blobs in S3):

```bash
# in .env:
#   POSTGRES_PASSWORD=change-me-pg
#   ANCHORAGE_SECRET_KEY=<output of openssl rand -base64 32>
docker compose -f docker-compose.yml -f docker-compose.postgres.yml up -d --build   # or make compose-pg-up
```

### Kubernetes

- **SQLite + local-path** (or any RWO volume): the database lives on one node's volume. The pod
  is pinned to that node, exactly one replica, `strategy: Recreate`; losing the node loses the
  database (unless backed up). Never run two replicas on one SQLite file.
- **PostgreSQL (recommended)**: Anchorage needs no PVC — metadata in PostgreSQL, blobs in S3
  (or SMB/NFS). The pod can be rescheduled to any node. Keep `ANCHORAGE_SECRET_KEY` and
  `ANCHORAGE_DB_DSN` in a Secret. If the image includes Trivy, point `TRIVY_CACHE_DIR` to an
  `emptyDir` or a separate volume — otherwise the Trivy database is downloaded into `/data/trivy-cache`
  in the container layer.
- Several replicas: transactions are serialized with a PostgreSQL advisory lock and migrations
  are safe on concurrent start. Some state is still per process, though: quota reservations
  during uploads (`QuotaLedger`), login throttling, the Basic authentication cache (30 s; the
  record cache and sessions in Redis are shared, see ["Redis: sessions and cache"](#redis-sessions-and-cache)),
  the download statistics queue, background jobs (GC, scanner, image imports, notifications, cleanup).
  So run **one replica** for now (`RollingUpdate` is fine); horizontal scaling is a separate task.

### Backup and restore

What to keep to restore Anchorage completely:

| What | Where | How |
|---|---|---|
| Metadata | the SQLite file (`database.path`) or the PostgreSQL database | `sqlite3 .backup` / `pg_dump` |
| Secret key | `secret.key` next to the SQLite file **or** the value of `ANCHORAGE_SECRET_KEY` | a file copy / a secret store |
| Blobs | the active storage: directory, S3 bucket, SMB share, NFS export | volume snapshot, `aws s3 sync` / `mc mirror`, `rsync` |

Without the secret key the database restores, but stored secrets (SSO, LDAP, S3/SMB storage keys) cannot
be decrypted and have to be entered again. The active storage settings are kept in the database
(`storage_backends`), so a restored database looks for blobs where they were before.

Order: **metadata first, then blobs** (blobs uploaded after the database snapshot just become garbage
and are removed by GC). Do not take snapshots while garbage collection runs (`gc.interval`, once every
24 h by default): GC deletes blobs no longer referenced by the database. Bucket versioning or volume
snapshots protect against this.

**SQLite.** The database runs in WAL mode: copying the file while running without `-wal` is not safe.
Either stop the service or take an online copy:

```bash
# while running (needs sqlite3 on the host that holds the file)
sqlite3 /data/anchorage.db ".backup '/backup/anchorage.db'"
cp /data/secret.key /backup/secret.key

# Docker Compose: stop, copy out of the volume, start
docker compose stop anchorage
docker compose cp anchorage:/data/anchorage.db ./backup/anchorage.db
docker compose cp anchorage:/data/secret.key ./backup/secret.key
docker compose start anchorage
```

Restore: stop Anchorage, put `anchorage.db` and `secret.key` back (delete the `-wal`/`-shm` files of the
current database), check the owner (the user Anchorage runs as) and start it. With Docker Compose:

```bash
docker compose stop anchorage
docker compose run --rm --no-deps --user root --entrypoint sh -v "$PWD/backup:/backup:ro" anchorage -c \
  'cp /backup/anchorage.db /backup/secret.key /data/ && rm -f /data/anchorage.db-wal /data/anchorage.db-shm &&
   chown anchorage:anchorage /data/anchorage.db /data/secret.key && chmod 600 /data/anchorage.db /data/secret.key'
docker compose start anchorage
```

**PostgreSQL.**

```bash
pg_dump -Fc -h db.example.com -U anchorage -d anchorage -f anchorage.dump
# Docker Compose with docker-compose.postgres.yml:
docker compose -f docker-compose.yml -f docker-compose.postgres.yml exec -T postgres \
  pg_dump -Fc -U anchorage -d anchorage > anchorage.dump

# restore: stop Anchorage, then
pg_restore -h db.example.com -U anchorage -d anchorage --clean --if-exists --no-owner anchorage.dump
```

The managed database's tools (PITR, snapshots) work too. Store `ANCHORAGE_SECRET_KEY` separately and
safely (a Secret, a password manager): set the same key when restoring.

**Blobs in S3.** Blob keys are immutable, so the copy is incremental:

```bash
# back up the bucket (with the prefix, if one is set)
aws s3 sync s3://my-anchorage/<prefix> ./blobs-backup        # or: mc mirror s3/my-anchorage/<prefix> ./blobs-backup
# restore into the same bucket and prefix
aws s3 sync ./blobs-backup s3://my-anchorage/<prefix>
```

For `filesystem`/NFS — a volume snapshot or `rsync -a /data/blobs/ /backup/blobs/`; for SMB — the NAS tools.
Restore blobs to the same location recorded in the database. If the location differs, edit the storage
in "Administration → Storage" after the start (Anchorage checks that all objects are there) or set it
in the configuration with `storage.lock: true`.

### Moving from SQLite to PostgreSQL

`anchorage migrate-db` copies all metadata from one database to another. Step by step:

1. Stop Anchorage and back up `anchorage.db` and `secret.key`
   (see [above](#backup-and-restore)).
2. Create an empty PostgreSQL database (["Connecting PostgreSQL"](#connecting-postgresql), step 1).
   **Do not start** Anchorage on it before the migration: the first start creates the administrator,
   and the database is no longer empty.
3. Work out the secret key: if `secret_key` was never set, it is **the content of the `secret.key`
   file** next to the old database (`cat /data/secret.key`); if it was set, use the same key. Without it
   stored SSO/LDAP/storage secrets cannot be decrypted.
4. Copy the metadata with the same binary/image you will run afterwards:

   ```bash
   anchorage migrate-db --from sqlite:/data/anchorage.db \
     --to 'postgres:postgres://anchorage:<password>@db:5432/anchorage?sslmode=disable'
   ```

5. Set `ANCHORAGE_SECRET_KEY` (step 3), `ANCHORAGE_DB_DRIVER=postgres`, `ANCHORAGE_DB_DSN` and start
   Anchorage. Blob storage does not change; keep the old SQLite file until you have verified the result.

The same with Docker Compose:

```bash
docker compose stop anchorage
docker compose cp anchorage:/data/anchorage.db ./backup/anchorage.db
docker compose cp anchorage:/data/secret.key ./backup/secret.key
# in .env: POSTGRES_PASSWORD=change-me-pg and ANCHORAGE_SECRET_KEY=<content of ./backup/secret.key>
docker compose -f docker-compose.yml -f docker-compose.postgres.yml up -d postgres
docker compose -f docker-compose.yml -f docker-compose.postgres.yml run --rm --entrypoint sh anchorage \
  -c 'anchorage migrate-db --from sqlite:/data/anchorage.db --to "postgres:$ANCHORAGE_DB_DSN"'
docker compose -f docker-compose.yml -f docker-compose.postgres.yml up -d    # or make compose-pg-up
```

The command applies pending migrations to both databases, refuses to write into a non-empty database
or one with a different set of migrations, copies all tables in one transaction (parents before
children, triggers disabled during the copy), advances the ID sequences and compares row counts; it
prints the number of rows per table. The reverse direction (`--from postgres:… --to sqlite:…`) works too.

## Redis: sessions and cache

Redis is optional. Without `redis.url` everything works as before: sessions and records are read
from the metadata database. With Redis:

- **Web UI sessions** are written both to the database and to Redis (key: the token's SHA-256,
  TTL: until the session ends — 12 h sliding (`auth.session_ttl` / `ANCHORAGE_SESSION_TTL`), at most 7 days after sign-in) and looked up in Redis
  first. The database remains the source of truth: sessions created before Redis was enabled keep
  working, restarting or flushing Redis signs nobody out, the session list and "End all sessions"
  work on the database. Logout, "End all sessions", a password change, converting a user to local,
  deleting a user or an identity provider delete the sessions from the database and immediately
  invalidate their copies in Redis.
- **Record cache** (cache-aside): users by ID/name (without password and CLI secret hashes),
  projects by name/ID and their list, project counts per group, groups, member roles (including
  "not a member", for `auth.Can`), member lists and a user's projects, robot accounts, global
  settings (the UI language in `/api/v1/systeminfo`), whether identity providers are enabled.
  Artifacts, tags, scans and statistics are not cached.

```yaml
redis:
  url: "redis://:password@redis.example.com:6379/0"   # rediss://… for TLS; ANCHORAGE_REDIS_URL
  key_prefix: "anchorage:"                           # ANCHORAGE_REDIS_KEY_PREFIX
cache:
  enabled: true    # false: only sessions in Redis; ANCHORAGE_CACHE_ENABLED
  ttl: "5m"        # ANCHORAGE_CACHE_TTL
```

Special characters of the password are URL-encoded (`@` → `%40`, `/` → `%2F`). `cache.enabled` defaults
to `true` when `redis.url` is set; `cache.ttl` must be at least `1s`.

### Enabling Redis

**Docker Compose**: the `docker-compose.redis.yml` overlay (Redis 7 without persistence, `maxmemory`
256 MB — `REDIS_MAXMEMORY`, `allkeys-lru`, password from `REDIS_PASSWORD`, the port is not published):

1. In `.env` set `REDIS_PASSWORD=change-me-redis` (replace it with your own password); optionally
   `ANCHORAGE_REDIS_KEY_PREFIX`, `ANCHORAGE_CACHE_ENABLED`, `ANCHORAGE_CACHE_TTL`, `REDIS_MAXMEMORY`.
2. Start it and check that the log contains `redis connected`:

   ```bash
   docker compose -f docker-compose.yml -f docker-compose.redis.yml up -d --build   # or make compose-redis-up
   # together with PostgreSQL:
   docker compose -f docker-compose.yml -f docker-compose.postgres.yml -f docker-compose.redis.yml up -d --build
   docker compose -f docker-compose.yml -f docker-compose.redis.yml logs anchorage | grep -i redis
   ```

**An external Redis** (a managed service or a separate server):

1. Protect Redis with a password (`requirepass`; for an ACL user — `redis://<user>:<password>@…`) and
   network rules, with TLS (`rediss://`) between hosts.
2. Set the Anchorage environment variables (or the `redis` / `cache` sections in YAML above) and restart it:

   ```bash
   ANCHORAGE_REDIS_URL='redis://:<password>@redis.example.com:6379/0'   # rediss://… for TLS
   ANCHORAGE_REDIS_KEY_PREFIX=anchorage:                               # a distinct prefix per installation
   ANCHORAGE_CACHE_ENABLED=true                                        # false: only sessions in Redis
   ANCHORAGE_CACHE_TTL=5m
   ```

3. The log should show `redis connected`; if Redis is unreachable at startup it shows `redis unreachable
   at startup`, and Anchorage works from the database until Redis answers.

To turn Redis off, remove `redis.url` / `ANCHORAGE_REDIS_URL` and restart Anchorage: sessions are kept in
the database, so nobody is signed out. Redis needs no backup.

**Consistency.** Every write (creating, changing and deleting users, projects, groups, members,
robots, settings, providers, changing a project's kind and visibility, cleaning robot permissions
when a project is deleted, IdP group sync) bumps the version of its key namespace in Redis
(`<prefix>ns:<name>`) after its transaction committed, and record keys contain that version. So the
change is visible to the very next request on every instance, and a value read from the database
concurrently with the write lands under the old version and is never read. Versions have no TTL; if
Redis evicts one anyway, it is recreated with a larger value. The record TTL (`cache.ttl`) only
bounds the worst case. Every server start drops the whole cache (a global "epoch").

**Redis failure.** Requests do not fail: after a Redis error the instance leaves Redis alone for
5 seconds and reads the database, logging a `redis unavailable` warning at most once a minute. If
a write happened meanwhile, its invalidation may not have reached Redis: the instance does not use
the cache until it has dropped it completely. Redis being unreachable at startup does not prevent
the start either.

**Security.** Password and CLI secret hashes never reach Redis (a password at sign-in is always
checked against the database). Robot secret hashes (SHA-256 of 192-bit random values) and session
token hashes are in Redis — authentication without the database needs them. So Redis must be
reachable by Anchorage only: a password (`requirepass`), a private network, TLS (`rediss://`)
between hosts; do not publish its port. With `key_prefix` several installations can share one Redis.

**Effect.** A typical web UI project page load (systeminfo, me, projects, groups, ecosystems, the
project, its members) makes 58 database reads without Redis and 15 with a warm cache (−74%;
`TestRedisPageLoadDatabaseReads`). The remaining reads are artifact data (usage, counts, packages).

To run the whole test suite with the cache attached to every test store: `make test-redis`.
