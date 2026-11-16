# Сканирование уязвимостей

Anchorage проверяет артефакты на известные уязвимости (CVE/GHSA/OSV), по модели Harbor:
сканеры подключаемые, отчёты хранятся в базе, а политика проекта может запретить
скачивание уязвимых артефактов. Код — `internal/scan`, таблицы — `scan_reports` и `vulnerabilities`
(`internal/store/scan.go`, миграция 400), состав пакетов образов — `image_packages` и
`image_inventories` (миграции 401–402), оценки CVSS — колонки `vulnerabilities.score`,
`vulnerabilities.score_source` и `scan_reports.max_score` (миграция 501, `internal/store/ops_scores.go`).

## Сканеры

| Сканер | Форматы | Источник данных |
|---|---|---|
| `osv` | `pypi`, `composer`, `go`, `npm` — сам пакет и его зафиксированные зависимости | API [OSV.dev](https://osv.dev) (`scanner.osv_url`, по умолчанию `https://api.osv.dev`) |
| `trivy` | `docker` (образы OCI/Docker, в том числе multi-platform) | [Trivy](https://trivy.dev), внешний бинарник (в Docker-образе Anchorage уже установлен) |

Для артефакта используется первый сканер, который поддерживает его формат. Артефакты других
форматов получают отчёт со статусом `error` («no scanner supports format …»).

### OSV (пакеты)

1. Сам пакет: `POST {osv_url}/v1/query` с `{"package":{"name","ecosystem"},"version"}`,
   с поддержкой постраничной выдачи (`next_page_token`).
   * PyPI — имя нормализуется по PEP 503 (`Jinja2` → `jinja2`), экосистема `PyPI`;
   * Composer — `vendor/package` в нижнем регистре, ведущая `v` у версии отбрасывается, экосистема `Packagist`;
   * Go — путь модуля, версия всегда с `v` (`1.0.0` → `v1.0.0`), экосистема `Go`;
   * npm — имя как есть (`@scope/name`), ведущая `v` у версии отбрасывается, экосистема `npm`.
2. Зависимости (только с точно зафиксированными версиями, не больше 5000 на артефакт):
   * PyPI — `requires_dist` из метаданных артефакта (или `Requires-Dist` из `METADATA` колеса `.whl`),
     учитываются только требования вида `name==1.2.3` (маркеры окружения игнорируются);
   * Composer — секция `require` из `composer.json` (метаданные артефакта или `composer.json` в zip),
     только точные версии; `php`, `ext-*`, `lib-*` и `require-dev` пропускаются;
   * Go — директивы `require` из `go.mod` (файл `<version>.mod` артефакта, либо `go.mod` в корне zip модуля),
     включая `// indirect`;
   * npm — версии, зафиксированные в `npm-shrinkwrap.json` (или `package-lock.json`) в корне тарбола пакета
     (`lockfileVersion` 1–3, без `dev`-зависимостей, ссылок, git/file/URL-версий; псевдонимы `npm:real@1.2.3`
     раскрываются), плюс зависимости `dependencies` / `optionalDependencies` с точной версией (`"1.2.3"`).
     Диапазоны (`^1.2.0`, `~1.0`) не разрешаются и не проверяются: lock-файл записывается при публикации
     в метаданные версии (`locked_dependencies`). Обычный `npm publish` не кладёт `package-lock.json` в тарбол —
     чтобы проверялось всё дерево, публикуйте `npm-shrinkwrap.json` (`npm shrinkwrap`).

   Зависимости проверяются пакетно через `POST /v1/querybatch` (по 500 запросов, с `next_page_token`),
   детали каждой уязвимости — `GET /v1/vulns/{id}`. Детали кешируются в памяти
   (с учётом поля `modified`).
3. Серьёзность (severity):
   * `database_specific.severity` (формат GHSA: `LOW`, `MODERATE`→`MEDIUM`, `HIGH`, `CRITICAL`);
   * иначе — базовая оценка из вектора `severity[]` (`CVSS_V3` — встроенный калькулятор CVSS v3.0/3.1,
     `CVSS_V2` — калькулятор v2, максимум `HIGH`): `CRITICAL` ≥ 9.0, `HIGH` ≥ 7.0, `MEDIUM` ≥ 4.0, `LOW` > 0;
   * иначе — `affected[].ecosystem_specific.severity` / `affected[].database_specific.severity`;
   * записи без оценки (часто `PYSEC-*`, `GO-*`) наследуют серьёзность и оценку CVSS алиаса (`GHSA-*`)
     из того же отчёта;
   * иначе `UNKNOWN`.
4. Исправленная версия — все значения `affected[].ranges[].events[].fixed` для этого пакета через запятую
   (диапазоны типа `GIT` — хеши коммитов — не учитываются).
   Ссылка — `https://osv.dev/vulnerability/<id>`. Отозванные (`withdrawn`) записи пропускаются.

`npm audit` работает через реестр Anchorage: `POST /repository/npm/{project}/-/npm/v1/security/advisories/bulk`
(тело `{"имя":["версия",...]}`, в том числе gzip) отвечает рекомендациями OSV в формате npm (`severity`
`low|moderate|high|critical`, `vulnerable_versions` — диапазон semver из `affected[].ranges`, `cvss`, `cwe`).
Нужно право `pull` на проект; при выключенном сканере — `503`, при недоступном OSV — `502`.

### Оценка CVSS

У каждой найденной уязвимости есть поле `score` — базовая оценка CVSS 0–10 (`null`, если неизвестна) —
и `score_source` — откуда она взята. У отчёта есть `max_score` — наибольшая оценка среди его уязвимостей.

* OSV: наибольшая оценка из векторов `CVSS_V3` (`score_source: "cvss_v3"`), иначе из `CVSS_V2` (`"cvss_v2"`),
  иначе числовая оценка GHSA из `database_specific` (`cvss.score` или `cvss_score`, `"ghsa"`). Векторы
  CVSS v4 не вычисляются.
* Trivy: из объекта `CVSS` находки — `V3Score` поставщика `nvd`, затем `ghsa`, затем остальных по алфавиту;
  затем оценка, вычисленная по `V3Vector`; затем `V40Score`; затем `V2Score`. `score_source` — имя
  поставщика (`nvd`, `ghsa`, `redhat`…).
* Если оценки нет, но уровень известен, ставится представительная оценка уровня: `CRITICAL` 9.0,
  `HIGH` 7.5, `MEDIUM` 5.0, `LOW` 2.5 (`score_source: "severity"`; в интерфейсе показывается как «≈ 7.5»).
  У `UNKNOWN` оценки нет.

Уровень серьёзности (а значит, и политика запрета pull) от оценки не зависит — он определяется, как
описано выше. Оценка нужна для сортировки и фильтра `min_score`.

### Trivy (образы)

Anchorage восстанавливает образ из хранилища блобов в виде OCI image layout во временном каталоге
(`oci-layout`, `index.json`, `blobs/sha256/*`) и запускает:

```
trivy image --input <каталог> --format json --output <файл> --quiet --skip-db-update=false --scanners vuln --list-all-pkgs
```

Из вывода берутся `Results[].Vulnerabilities[]` (`VulnerabilityID`, `PkgName`, `InstalledVersion`,
`FixedVersion`, `Severity`, `Title`, `PrimaryURL`, `CVSS`). Если `PrimaryURL` пуст, ссылка —
`https://avd.aquasec.com/nvd/<id>`.

Пакеты языков из `Results[].Packages[]` попадают в инвентарь образа (не больше 20 000 на образ):
PHP (`composer`), Go (`gomod`, `gobinary`), Python (`pip`, `pipenv`, `poetry`, `python-pkg`, `uv`) и
Node.js (`npm`, `node-pkg`, `yarn`, `pnpm`, `bun`, экосистема `node`). Поэтому на странице пакета видно,
какие образы его содержат.

* Манифест читается из блоб-хранилища по ключу `docker/blobs/sha256/<2 символа>/<hex>` дайджеста
  манифеста (так их сохраняет docker-модуль), содержимое сверяется с дайджестом.
* Отчёт Trivy пишется в файл во временном каталоге и разбирается потоково (в память попадают только
  уязвимости и пакеты, а не весь JSON — у больших образов с `--list-all-pkgs` он больше 64 МиБ). Отчёт
  больше `scanner.trivy_max_report_bytes` (по умолчанию 1 ГиБ) не разбирается: скан повторяется без
  `--list-all-pkgs`, уязвимости сохраняются, состав пакетов помечается неполным.
* **Multi-platform образы** (image index / manifest list). Каждый манифест платформы — отдельный артефакт
  со своим отчётом: при `docker buildx build --push` (и при импорте) платформенные манифесты загружаются
  по дайджесту раньше индекса и при `auto_scan` сканируются каждый сам по себе; вручную — кнопкой
  «Сканировать» в строке платформы. Скан самого индекса сканирует дочерний манифест `linux/amd64`, а если
  его нет — первый образ; отчёт индекса — это отчёт этой платформы, он показан в списке образов и по нему
  же проверяется политика при pull по тегу индекса.
* **Не сканируются никогда** (ни при push, ни «Сканировать всё», ни вручную — API отвечает `409`)
  манифесты, которые не являются образами контейнеров: attestation-манифесты buildx/BuildKit (provenance,
  SBOM; слои `application/vnd.in-toto+json`, платформа `unknown/unknown`, аннотация
  `vnd.docker.reference.type`), OCI referrers (`subject`: подписи, SBOM), а также любые OCI-артефакты —
  задан `artifactType`, config не image config, или слой не tar (Helm-чарты, JSON). Решение принимается
  по самому манифесту, поэтому работает и для дочерних манифестов, загруженных раньше индекса. При выборе
  платформы индекса такие записи тоже пропускаются. Миграция 403 удаляет старые отчёты «ошибка
  сканирования» таких манифестов.
* Если Trivy не найден (`scanner.trivy_path` или `trivy` в `PATH`), отчёт получает статус `error`
  с текстом `trivy not installed`; сервер продолжает работать.

#### Установка Trivy

В Docker-образ Anchorage Trivy уже входит: `Dockerfile` ставит закреплённый релиз
(`TRIVY_VERSION=0.75.0`) с проверкой sha256 по checksums-файлу релиза, кеш базы — `TRIVY_CACHE_DIR=/data/trivy-cache`
(на томе `/data`), а `docker-compose*.yml` задают `ANCHORAGE_SCANNER_TRIVY_PATH=/usr/local/bin/trivy`.
Аргументы сборки: `INSTALL_TRIVY=false` — образ без Trivy, `TRIVY_VERSION` — другой релиз,
`TRIVY_SHA256` — ожидаемый sha256 архива для полностью закреплённой сборки.

Для запуска без Docker:

```sh
# macOS
brew install trivy
# Debian/Ubuntu
sudo apt-get install wget gnupg
wget -qO - https://aquasecurity.github.io/trivy-repo/deb/public.key | sudo gpg --dearmor -o /usr/share/keyrings/trivy.gpg
echo "deb [signed-by=/usr/share/keyrings/trivy.gpg] https://aquasecurity.github.io/trivy-repo/deb generic main" | sudo tee /etc/apt/sources.list.d/trivy.list
sudo apt-get update && sudo apt-get install trivy
# универсальный скрипт (закреплённая версия)
curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b /usr/local/bin v0.75.0
# собственный образ на основе anchorage:slim (собран с INSTALL_TRIVY=false):
#   COPY --from=aquasec/trivy:0.75.0 /usr/local/bin/trivy /usr/local/bin/trivy
```

При первом скане Trivy скачивает свою базу уязвимостей (нужен доступ к `ghcr.io`/`mirror.gcr.io`);
в закрытом контуре задайте зеркало через переменные `TRIVY_DB_REPOSITORY` / `TRIVY_JAVA_DB_REPOSITORY`
и каталог кеша `TRIVY_CACHE_DIR` — они передаются процессу Trivy из окружения Anchorage.

## Конфигурация

```yaml
scanner:
  enabled: true                 # ANCHORAGE_SCANNER_ENABLED
  workers: 2                    # ANCHORAGE_SCANNER_WORKERS — число параллельных сканов (минимум 1)
  osv_url: https://api.osv.dev  # ANCHORAGE_SCANNER_OSV_URL — можно указать зеркало/прокси
  trivy_path: ""                # ANCHORAGE_SCANNER_TRIVY_PATH — путь к trivy (пусто — ищется в PATH)
  trivy_max_report_bytes: 0     # ANCHORAGE_SCANNER_TRIVY_MAX_REPORT_BYTES — предел отчёта trivy (0 = 1 ГиБ)
```

При `enabled: false` сканы не ставятся в очередь, ручной запуск отвечает `503`.

Сканирование при загрузке включается в настройках проекта: `auto_scan` (по умолчанию выключено),
см. [«Очередь и отчёты»](#очередь-и-отчёты).

## Очередь и отчёты

* Скан ставится в очередь при push, если у проекта включён `auto_scan` (scan-on-push), или вручную
  через API / кнопками «Сканировать» и «Сканировать всё». Push — это любое сохранение артефакта:
  `docker push` (каждый манифест, в том числе платформенные манифесты multi-platform образа),
  загрузка пакета PyPI/Composer/Go/npm, кеширование версии прокси Composer/npm, а также
  [импорт образа из внешнего реестра](GUIDE.md#импорт-образа-из-docker-hub-и-других-реестров) — импортированные манифесты сохраняются так же, как
  при `docker push`, и при `auto_scan` сканируются сразу.
  Сразу создаётся отчёт со статусом `pending`, поэтому UI видит «в очереди».
* Пока для артефакта есть `pending`-отчёт, повторные запросы не создают новый (дедупликация).
* Статусы: `pending` → `running` → `success` | `error`. В отчёте хранится сводка `summary`
  (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `UNKNOWN` → количество), `max_score` и список уязвимостей.
* Очередь ограничена (256); если она заполнена, отчёт остаётся `pending` в базе и его подбирает
  периодический «подметальщик» (каждые 15 с). После перезапуска отчёты, зависшие в `running`,
  возвращаются в `pending` и сканируются заново.
* Таймаут одного скана — 15 минут. Для каждого артефакта хранятся 5 последних завершённых отчётов.

## Политика «запрет pull уязвимых артефактов»

Настройки проекта (как в Harbor):

* `prevent_vulnerable` — включить запрет;
* `severity_threshold` — порог: `LOW` | `MEDIUM` | `HIGH` (по умолчанию) | `CRITICAL`.

Порядок: `UNKNOWN < LOW < MEDIUM < HIGH < CRITICAL`. Перед отдачей манифеста/файла пакета модули
вызывают `CheckPull`: берётся последний **успешный** отчёт, и если в нём есть уязвимости с
серьёзностью ≥ порога — скачивание блокируется ответом `412 Precondition Failed`
(`artifact blocked by vulnerability policy: N vulnerabilities >= HIGH`); если настроены уведомления,
отправляется событие о заблокированном скачивании.
Непросканированные артефакты (или только с ошибочными отчётами) разрешены — так же, как в Harbor.
Если базу не удалось прочитать, доступ запрещается (fail closed).

**Прокси Composer и npm.** Версия, которую прокси впервые скачивает из внешнего репозитория, ещё не
просканирована, и по правилу выше её бы отдали. Поэтому при `prevent_vulnerable` первая отдача
кешированной версии без успешного отчёта ждёт синхронный скан (до 90 с, мимо очереди). Если скан не
успел или завершился ошибкой, клиент получает `503 Service Unavailable` с `Retry-After: 30`, а скан
продолжается в фоне — повторный запрос получит файл или `412`. Если сканирование выключено
(`scanner.enabled: false`), версия отдаётся без проверки, а в лог один раз пишется предупреждение.

## REST API

Все ответы — JSON. Аутентификация — как во всём API (Basic / Bearer robot).

| Метод и путь | Право | Описание |
|---|---|---|
| `POST /api/v1/artifacts/{id}/scan` | `scan` в проекте артефакта | Поставить скан в очередь → `202` + отчёт; `409` — манифест не является образом |
| `GET /api/v1/artifacts/{id}/vulnerabilities` | `read` | Последний отчёт и уязвимости |
| `POST /api/v1/projects/{name}/scan` | `scan` в проекте | Просканировать все артефакты проекта (кроме не-образов) → `202 {"queued": N}` |
| `GET /api/v1/scanners` | любой аутентифицированный | Список сканеров и их доступность |

Право `scan` есть у ролей Project Admin и Maintainer, а также у robot-аккаунтов с действием `scan`.
Ручные запуски пишутся в аудит-лог (действие `scan`). Анонимный запрос к закрытому ресурсу получает
`401`, пользователь без доступа к проекту — `404`, с доступом на чтение, но без права `scan` — `403`.

### Пример

```sh
curl -u admin:<пароль> -X POST http://localhost:8080/api/v1/artifacts/42/scan
# {"id":7,"artifact_id":42,"scanner":"osv","status":"pending","created_at":"...","summary":{},"max_score":null}

curl -u admin:<пароль> 'http://localhost:8080/api/v1/artifacts/42/vulnerabilities?min_severity=HIGH'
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

Фильтры: `?severity=HIGH,CRITICAL` — точный список уровней, `?min_severity=MEDIUM` — не ниже уровня,
`?min_score=7` — оценка CVSS не ниже значения (уязвимости без оценки отбрасываются). Уязвимости
отсортированы по серьёзности, затем по оценке (по убыванию).
Если последний отчёт ещё `pending`/`running` или завершился ошибкой, в ответ добавляется
`last_success` — последний успешный отчёт, из которого и берутся `vulnerabilities`.
До первого скана `report` равен `null`.

`GET /api/v1/scanners`:

```json
{"enabled": true, "workers": 2, "scanners": [
  {"name": "osv", "formats": ["pypi","composer","go","npm"], "available": true, "checked_at": "..."},
  {"name": "trivy", "formats": ["docker"], "available": false, "error": "trivy not installed", "checked_at": "..."}
]}
```

Состояние сканеров кешируется на минуту.

## Для разработчиков других модулей

* `app.Deps.OnPush(ctx, project, artifact)` — вызывать после сохранения артефакта: пишет аудит и ставит
  скан в очередь при `auto_scan`.
* `store.LatestScanReports(ctx, ids)` — последние отчёты для списка артефактов (для списков в API/UI).
* `store.LatestScanReport` / `LatestScanReportWithStatus` / `ListVulnerabilities` — детали.
* `scan.Service.Schedule(ctx, artifactID)` — синхронно создать/получить pending-отчёт.
* `scan.Service.ScanNow(ctx, artifactID)` — просканировать сразу и дождаться результата (прокси Composer/npm).
* Тесты: `go test -race ./internal/scan/...`; запрос к настоящему api.osv.dev —
  `ANCHORAGE_TEST_OSV=1 go test -run TestRealOSV -v ./internal/scan/`.
