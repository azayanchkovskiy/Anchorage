<p align="center"><img src="docs/assets/logo.svg" alt="Anchorage" width="96" height="96"></p>

<p align="center"><b>Русский</b> · <a href="README.en.md">English</a></p>

# Anchorage

Единый реестр артефактов: Docker/OCI-образы и пакеты
**PHP (Composer)**, **Go (GOPROXY)**, **Python (PyPI)**, **Node.js (npm, включая Vue)**, **Terraform (модули)** — метаданные в SQLite
или PostgreSQL, содержимое в файловой системе, **S3** (AWS, MinIO, Yandex Object Storage, K2 и др.), SMB или NFS.

Текущая версия — **v0.6.0**. Что нового — [CHANGELOG.md](CHANGELOG.md); обзор для менеджеров и инженеров —
[docs/ABOUT.md](docs/ABOUT.md).

## Интерфейс

<p align="center">
  <img src="docs/assets/screenshots/dashboard.png" alt="Обзор: статистика, проекты и пакеты по языкам" width="100%">
</p>
<p align="center">
  <img src="docs/assets/screenshots/docs.png" alt="Встроенная документация" width="49%">
  &nbsp;
  <img src="docs/assets/screenshots/login.png" alt="Вход: пользователь, SSO или robot-аккаунт" width="49%">
</p>

<p align="center"><em>Обзор с метриками и проектами · встроенная документация · вход (логин, SSO/LDAP или robot-аккаунт)</em></p>

## Возможности
- **Проекты** — изоляция артефактов, public/private, квоты на объём.
- **Роли (как в Harbor)**: `project_admin`, `maintainer`, `developer`, `guest`, `limited_guest`; системные администраторы.
- **Сервисные (robot) аккаунты**: проектные `robot$<project>+<name>` и системные `robot$<name>`,
  гранулярные права (`read, pull, push, delete, scan`), срок действия, перевыпуск секрета, отключение.
  Администрирование проекта (настройки, участники, роботы, удаление) роботам недоступно — только пользователям.
- **Сканирование уязвимостей**: OSV.dev для PyPI/Composer/Go/npm (включая зависимости, `npm audit`), Trivy для образов;
  scan-on-push, ручной запуск, запрет скачивания артефактов с уязвимостями выше порога (HTTP 412).
- **Docker Registry v2 / OCI Distribution**: chunked/monolithic upload, cross-repo mount, manifest list / OCI index,
  referrers API, garbage collection.
- **PyPI** (twine upload, PEP 503/691 simple index, JSON API), **Composer v2** (packages.json, p2-метаданные, dist zip),
  **Go module proxy** (list/info/mod/zip/@latest, upload), **npm registry** (npm / yarn v1 и berry / pnpm:
  publish, dist-tags, deprecate, unpublish, `npm login`, кэширующий прокси registry.npmjs.org, фильтр пакетов Vue).
- **Terraform (модули)** — Module Registry Protocol: service discovery (`/.well-known/terraform.json`), список версий,
  отдача источника (`X-Terraform-Get`), публикация и удаление версии; адрес модуля — `<хост>/<проект>/<name>/<system>`.
  Провайдеры пока не поддерживаются.
- **Импорт образов** из Docker Hub, GHCR, Quay, registry.k8s.io и др. по ссылке — в UI или через API, без docker
  на машине пользователя (выбор платформ, проверка sha256, квоты, защита от SSRF).
- **Слежение за новыми версиями** образов и пакетов с уведомлениями в каналы проекта, ИБ (глобальные каналы) и
  ответственному за проект; по желанию — автоимпорт новой версии.
- **Уведомления** в Telegram, Slack, Битрикс24 и webhook (HMAC-подпись): найденные уязвимости, заблокированные
  скачивания, новые версии.
- **Шаблон имени робота** (`robot$proj+name`, `robot-proj-name`, `robot_proj_name`, `robot.proj.name` или свой) —
  без экранирования `$` в CI; переименование существующих роботов с предпросмотром и аудитом.
- **Статистика на главной** за сутки / неделю / месяц (скачивания, загрузки, ошибки), хранение 30 дней.
- Вход: локальные пользователи, Keycloak и GitLab (OIDC), LDAP / AD; веб-интерфейс только после входа
  (`ui.anonymous_browse` возвращает анонимный просмотр), публичные артефакты качаются без входа.
- **Доверенные сети для скачивания приватных репозиториев без авторизации** (`access.trusted_pull_networks`):
  запросам с указанных подсетей (CIDR) разрешён анонимный `read`/`pull` даже из приватных проектов —
  удобно для внутренней сети и CI без раздачи секретов; `push`, удаление и управление по-прежнему требуют входа.
- **Автобан IP за флуд** (`limits.ban`): скользящие окна (например 5 и 10 минут) со своими порогами, бан на
  заданное время, белый список подсетей; срабатывает до аутентификации и отвечает `429 Too Many Requests`.
  По умолчанию выключен (осторожно с общими NAT — держите их в whitelist). За reverse proxy учитывается
  `server.trusted_proxies`, а `/healthz` не считается и не банится.
- Необязательный **Redis** для сеансов и кэша записей; **PostgreSQL** для работы без локального состояния.
- REST API `/api/v1`, поиск по всем проектам, аудит-лог, встроенный веб-интерфейс на русском и английском.
- Оформление «Печать»: якорь на красной сургучной печати, светлая (пергамент и чернила) и тёмная темы,
  уязвимости — сургучные печати с числом находок; красный только у опасности. Логотип — `docs/assets/`
  (`logo.svg`, `logo-mark.svg`, `logo.png`, `logo-avatar.png` для аватара проекта).

## Быстрый старт
```bash
make build && ANCHORAGE_ADMIN_PASSWORD='<надёжный-пароль>' ./bin/anchorage -config config.example.yaml
```
или в Docker (см. раздел «Docker» ниже):
```bash
cp .env.example .env   # задайте ANCHORAGE_ADMIN_PASSWORD и S3_SECRET_KEY
docker compose up -d --build
```
UI: http://localhost:8080 (логин `admin`, пароль из `ANCHORAGE_ADMIN_PASSWORD`).
Пароля по умолчанию нет. Если при первом запуске пароль не задан (бинарник без `ANCHORAGE_ADMIN_PASSWORD`
и с пустым `admin.password`), сервер сгенерирует случайный пароль и один раз выведет его в лог
(`level=WARN msg="bootstrap admin created with a GENERATED password..."`). Войдите и смените его.
`docker compose` без `ANCHORAGE_ADMIN_PASSWORD` (и `S3_SECRET_KEY` для стенда с S3) не запустится.

Пример работы (`$ADMIN_PASSWORD` — пароль администратора, `$ANCHORAGE_TOKEN` — секрет робота из поля `secret`
ответа на его создание; он показывается один раз):
```bash
# проект и robot-аккаунт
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
# node.js (npm / yarn / pnpm; пакеты Vue — обычные npm-пакеты)
npm config set //localhost:8080/repository/npm/team/:_auth "$(printf %s "robot\$team+ci:$ANCHORAGE_TOKEN" | base64)"
npm publish --registry http://localhost:8080/repository/npm/team/
```

## Развёртывание за reverse proxy
За nginx, Traefik, ingress или балансировщиком задайте две настройки:
- `external_url` (`ANCHORAGE_EXTERNAL_URL`) — публичный адрес, который видит браузер, например
  `https://registry.example.com`. По нему строятся ссылки в индексах PyPI/Composer и `Location` в Docker API.
  Защита от CSRF сравнивает с ним заголовок `Origin`. Если прокси переписывает `Host` (nginx делает это
  по умолчанию), а `external_url` не совпадает с публичным адресом, веб-интерфейс получит `403` на все изменения.
- `server.trusted_proxies` (`ANCHORAGE_TRUSTED_PROXIES`, CIDR через запятую) — адреса прокси. Только для
  запросов от них IP клиента берётся из `X-Forwarded-For` (крайний правый адрес, который не входит в список)
  или `X-Real-IP`. От остальных пиров эти заголовки игнорируются. Прокси должен **дописывать** адрес клиента
  в `X-Forwarded-For` (nginx: `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`).

Если `trusted_proxies` не задан, а сервер стоит за прокси, все клиенты для защиты от перебора выглядят как
один IP (адрес прокси). Тогда злоумышленник может вызвать задержку входа для конкретного пользователя (до 5 минут)
и исчерпать общий лимит неудач этого IP. Роботов это не блокирует, а уже вошедшие клиенты продолжают работать
из кэша аутентификации. Подробности — в [docs/API.md](docs/API.md), раздел «Аутентификация».

## Docker

| Файл | Назначение |
|---|---|
| `Dockerfile` | многостадийная сборка: `deps` → `test` → `build` (кросс-компиляция, CGO не нужен) → `alpine` + Trivy (закреплённая версия, проверка sha256), запуск от непривилегированного пользователя, healthcheck `/healthz` |
| `docker-compose.yml` | Anchorage + SeaweedFS (S3), бакет создаётся автоматически |
| `docker-compose.fs.yml` | один контейнер, блобы на томе `/data` |
| `docker-compose.postgres.yml` | дополнение к `docker-compose.yml`: метаданные в PostgreSQL, у Anchorage нет локального состояния (`make compose-pg-up`) |
| `docker-compose.redis.yml` | необязательное дополнение: Redis для сеансов и кэша записей (`make compose-redis-up`; см. «Redis: сессии и кэш» в docs/STORAGE.md) |
| `.env.example` | все переменные стенда; внешний S3 (AWS, Yandex Object Storage, MinIO) — через `ANCHORAGE_S3_*` |

```bash
make docker                          # образ anchorage:latest (версия из git describe)
make docker-test                     # go vet + go test внутри сборки
docker build --build-arg INSTALL_TRIVY=false -t anchorage:slim .
docker buildx build --platform linux/amd64,linux/arm64 -t registry.example.com/anchorage:1.0 --push .

make compose-up                      # стенд с S3 (нужен .env)
make compose-fs-up                   # без S3
docker compose up -d --build --no-deps anchorage   # только Anchorage + внешний S3 из .env
```

Данные: том `anchorage-data` (SQLite, а в варианте `fs` — и блобы), `seaweedfs-data` (объекты S3)
и `postgres-data` (вариант с PostgreSQL).

### База метаданных
По умолчанию — SQLite (`ANCHORAGE_DB_PATH`, файл и `secret.key` на локальном томе). Без локального тома
(Kubernetes, local-path, несколько узлов) — PostgreSQL: `ANCHORAGE_DB_DRIVER=postgres`,
`ANCHORAGE_DB_DSN=postgres://user:pass@host:5432/anchorage?sslmode=require` и обязательный
`ANCHORAGE_SECRET_KEY`. Перенос существующей базы: `anchorage migrate-db --from sqlite:/data/anchorage.db --to postgres:<dsn>`
(ключ из старого `secret.key` перенесите в `ANCHORAGE_SECRET_KEY`). SQLite на local-path — одна реплика,
привязанная к узлу; для Kubernetes рекомендуется PostgreSQL. Подробности, бэкапы —
[docs/STORAGE.md](docs/STORAGE.md#база-метаданных-sqlite-или-postgresql) ([en](docs/en/STORAGE.md#metadata-database-sqlite-or-postgresql)).
Образ `minio/minio` больше не публикуется на Docker Hub, поэтому локальный S3 в compose — SeaweedFS
(`chrislusf/seaweedfs:4.47`); подключиться к уже существующему MinIO можно через `ANCHORAGE_S3_*`.

## Деплой
Образ собирается из `Dockerfile` (`make docker` или `docker buildx build`); официальный образ —
[`azayanchkovskiy/anchorage`](https://hub.docker.com/r/azayanchkovskiy/anchorage) на Docker Hub.
- **Релизы — тегами `vX.Y.Z`**: собирайте и выкатывайте образ `anchorage:vX.Y.Z`.
- Веб-интерфейс по умолчанию только после входа (`ANCHORAGE_UI_ANONYMOUS_BROWSE=false`).
- Метаданные — SQLite на постоянном томе (одна реплика, `strategy: Recreate`). Для нескольких реплик
  или деплоя без тома переключитесь на PostgreSQL (`ANCHORAGE_DB_DRIVER`/`ANCHORAGE_DB_DSN`, см. «База метаданных»).
- Блобы — локальный том или S3 (`ANCHORAGE_S3_*`); поддерживаются также SMB и NFS.
- Секреты (`ANCHORAGE_ADMIN_PASSWORD`, `ANCHORAGE_SECRET_KEY`, `ANCHORAGE_S3_*`) задаются через переменные
  окружения или Secret.
- Проекты создают только администраторы: `ANCHORAGE_PROJECT_CREATION=admin_only`.

## Документация
| Файл | Содержание |
|---|---|
| [CHANGELOG.md](CHANGELOG.md) | история версий и что важно при обновлении |
| [docs/ABOUT.md](docs/ABOUT.md) | о проекте: какую проблему решает, сильные стороны, форматы, возможности, что планируется |
| [docs/GUIDE.md](docs/GUIDE.md) | руководство пользователя: проекты, роли, роботы, импорт образов, слежение за версиями, уведомления |
| [docs/CLIENTS.md](docs/CLIENTS.md) | настройка docker, pip/twine, composer, go, npm/yarn/pnpm |
| [docs/API.md](docs/API.md) | справочник REST API |
| [docs/SCANNING.md](docs/SCANNING.md) | сканеры, политики, Trivy |
| [docs/STORAGE.md](docs/STORAGE.md) | FS и S3, раскладка ключей, IAM-политика; база метаданных SQLite / PostgreSQL; Redis: сессии и кэш |
| [config.example.yaml](config.example.yaml) | пример конфигурации со всеми параметрами и переменными `ANCHORAGE_*` |

Те же документы (кроме CHANGELOG) доступны в веб-интерфейсе: «Документация» в боковой
панели, английские версии — в `docs/en/`.

## Разработка
```bash
make test       # go test ./...
make test-race  # go test -race ./...
make lint   # go vet
```
S3-тесты запускаются при наличии `ANCHORAGE_TEST_S3_ENDPOINT`, `_ACCESS_KEY`, `_SECRET_KEY`, `_BUCKET`;
тест реального OSV — при `ANCHORAGE_TEST_OSV=1`; SMB-тесты — при `ANCHORAGE_TEST_SMB_HOST`, `_PORT`, `_SHARE`,
`_USER`, `_PASSWORD`.
PostgreSQL: тесты `internal/store` при заданном `ANCHORAGE_TEST_PG_DSN` дополнительно прогоняются на PostgreSQL
(каждый тест — в своей схеме); весь набор на PostgreSQL — `make test-pg`
(`docker run -d --rm --name anchorage-pgtest -e POSTGRES_PASSWORD=test -p 55432:5432 postgres:17`).
Redis: `make test-redis` прогоняет весь набор с кэшем Redis (miniredis в процессе) на каждом тестовом хранилище.
