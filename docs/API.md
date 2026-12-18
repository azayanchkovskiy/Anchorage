# Anchorage REST API (`/api/v1`)

Справочник по управляющему REST API Anchorage: группы проектов, проекты, участники, robot-аккаунты, пользователи,
артефакты, поиск, аудит, статистика, импорт образов и слежение за версиями, уведомления, отчёты. Протоколы клиентов
(Docker Registry v2, PyPI, Composer, GOPROXY) описаны отдельно; протокол npm кратко — в разделе «Реестр npm».

## Общие сведения

- Формат — JSON, время — RFC 3339 в UTC. Запросы с телом **обязаны** передавать
  `Content-Type: application/json` (иначе `415`).
- Аутентификация:
  - HTTP Basic: `-u user:password` (пользователь) или `-u 'robot$proj+ci:SECRET'` (робот; имя — по шаблону
    имени робота, см. «Robot-аккаунты»);
  - Bearer: `Authorization: Bearer <name>:<secret>` (строка может быть закодирована в base64). Принимается как
    имя и секрет робота, так и логин и пароль пользователя.
  - Сеанс веб-интерфейса: cookie `anchorage_session` (HttpOnly, SameSite=Strict) или
    `Authorization: Bearer anc_s_…` — токен из `POST /api/v1/auth/login` или входа через SSO (см. «Вход и
    сеансы»). Принимается **только** на `/api/…` и `/ui/…`; клиенты реестра (`/v2`, `/repository`) используют
    Basic, cookie там игнорируется. Заголовок `Authorization` важнее cookie.
  - CLI-секрет пользователя (`POST /api/v1/me/cli-secret`) принимается как пароль в Basic — для пользователей
    SSO, у которых нет пароля. Пользователи LDAP могут передавать в Basic и доменный пароль.
  - Без заголовка `Authorization` (и без cookie сеанса) запрос выполняется анонимно. По умолчанию
    (`ui.anonymous_browse: false`, `ANCHORAGE_UI_ANONYMOUS_BROWSE`) аноним получает `401` на все `/api/v1/…` и
    `/ui/docs…`, кроме `/api/v1/auth/*` (вход, SSO, список провайдеров) и `GET /api/v1/systeminfo` (сокращённый
    ответ); `GET /api/v1/me` анониму тоже отвечает `401`. Ответ содержит `WWW-Authenticate: Basic`, если нет
    заголовка `X-Requested-With`. Только при `ui.anonymous_browse: true` аноним видит публичные проекты — все
    упоминания анонима ниже относятся к этому режиму. Протоколы клиентов (`/v2`, `/repository`) от настройки не
    зависят: публичные образы и пакеты скачиваются анонимно всегда.
  - `GET /healthz` — без аутентификации, ответ `ok`.
  - Неверные учётные данные → `401` с `WWW-Authenticate: Basic realm="Anchorage"`.
  - Защита от перебора (все протоколы: `/api/v1`, `/v2`, `/repository`). Время ответа для несуществующего
    пользователя не отличается от неверного пароля. Ответ при срабатывании — `429` с `Retry-After` (секунды
    до разблокировки); запрос, который включает блокировку, тоже получает `429`.
    - **Пользователь + IP клиента.** Первые 5 неудач подряд для пары «имя, IP» бесплатны. Каждая следующая
      задерживает следующую проверку пароля для этой пары: 1 с, 2 с, 4 с, … до 5 минут. Счётчик сбрасывается
      успешным входом или через 15 минут без неудач. Имя никогда не блокируется глобально: правильный пароль
      с другого IP принимается.
    - **Роботы** (существующий робот или любое имя с префиксом роботов — текущим или `robot$`) по имени не
      блокируются: их секреты — 192-битные случайные значения.
    - **IP клиента, все имена.** 50 неудач за 5 минут с одного IP (пользователи и роботы вместе) → `429`
      на 5 минут для проверок паролей с этого IP. Роботы с правильным секретом при этом проходят,
      с неправильным — `429`. Успешный вход этот счётчик не сбрасывает.
    - **Кэш.** Учётные данные, успешно проверенные с того же IP в последние 30 с, принимаются из кэша
      без учёта блокировки. Поэтому уже работающий клиент не отваливается во время атаки. Ключ кэша
      включает IP, так что заблокированный клиент на другом адресе не может проверять угаданный пароль.
    - **IP клиента** — адрес TCP-соединения. Только если он входит в `server.trusted_proxies`
      (`ANCHORAGE_TRUSTED_PROXIES`), берётся крайний правый адрес из `X-Forwarded-For`, не входящий в список,
      или `X-Real-IP` (если `X-Forwarded-For` нет). От недоверенных пиров эти заголовки игнорируются,
      их подмена ничего не даёт.
    - **Остаточный риск.** За прокси без `trusted_proxies` все клиенты имеют один IP — адрес прокси.
      Злоумышленник тогда может задерживать вход конкретного пользователя (до 5 минут между попытками)
      и исчерпывать общий лимит IP. Роботы и уже вошедшие клиенты (кэш) продолжают работать.
      Настройте `trusted_proxies`.
  - Кэш аутентификации — 30 с; изменения пользователей, ролей и роботов сбрасывают его сразу, а отключённый
    или просроченный робот отклоняется даже при попадании в кэш.
- Защита от CSRF (только `/api/v1`, методы кроме GET/HEAD/OPTIONS): запрос отклоняется с `403`, если заголовок
  `Origin` есть и не совпадает с хостом запроса или `external_url`, либо если `Sec-Fetch-Site: cross-site`;
  тело с типом, отличным от `application/json`, → `415`. Протоколы клиентов (`/v2`, `/repository`) не затрагиваются.
  Запрос, который аутентифицируется cookie сеанса (без `Authorization`, пути `/api/…` и `/ui/…`), кроме того
  обязан нести заголовок `X-Requested-With` (иначе `403`): его нельзя отправить с чужого сайта без CORS preflight,
  поэтому даже POST без тела из старого браузера с одной cookie отклоняется. Сама cookie — `SameSite=Strict`.
  - Запросы с `Authorization` (Basic, Bearer, токен сеанса) заголовок `X-Requested-With` не требуют: для curl и
    скриптов достаточно `-u` и `Content-Type: application/json` у запросов с телом.
  - Запросы без `Origin` и `Sec-Fetch-Site` (curl, скрипты) пропускаются. Остаточный риск: POST **без тела**
    из очень старого браузера, который не шлёт `Origin` на кросс-доменные запросы, но хранит Basic-креды
    для этого сервера. Современные браузеры `Origin` шлют всегда. Затронуты только действия без тела:
    `POST /api/v1/system/gc`, `refresh` робота (ротация секрета ломает CI), запуск сканирования.
  - За reverse proxy, переписывающим `Host`, задайте `external_url` равным публичному адресу
    (например `https://registry.example.com`), иначе веб-интерфейс получит `403` на все изменения.
- Ошибки: `{"error": "описание"}` и статус:

| Код | Когда |
|---|---|
| 400 | некорректный JSON, невалидные поля (имя, пароль, роль, действие, формат) |
| 401 | требуется аутентификация (анонимный запрос к закрытому ресурсу) |
| 403 | недостаточно прав; кросс-доменный запрос (CSRF) |
| 404 | объект не найден **или** приватный проект не виден вызывающему (кроме `GET /api/v1/audit?project=`, см. «Аудит»). Docker Registry API (`/v2`) здесь отличается: существующий, но недоступный проект → `403 DENIED` (аноним — `401`), несуществующий → `404 NAME_UNKNOWN` |
| 409 | конфликт: объект уже существует, удаление последнего администратора и т.п. |
| 415 | тело запроса не `application/json` |
| 429 | слишком много неудачных попыток входа (см. `Retry-After`) |
| 501 | функция не подключена (сборка мусора) |

Запросы с заголовком `X-Requested-With` (веб-интерфейс) получают 401/403 от эндпоинтов модуля api без заголовка
`WWW-Authenticate`, чтобы браузер не показывал системное окно входа (то же для `401` на неверные учётные данные).
Эндпоинты сканирования (модуль scan, см. ниже) этого исключения не делают: при отказе они всегда ставят challenge.

В примерах:

```sh
export A=https://registry.example.com
export ADMIN="admin:$ADMIN_PASSWORD"
export J='Content-Type: application/json'
```

`ПАРОЛЬ`, `$ADMIN_PASSWORD`, `$ANCHORAGE_ROBOT_SECRET` — заполнители: подставьте свои значения.

## Роли и действия

Действия в проекте (`auth.ProjectActions`): `read`, `pull`, `push`, `delete`, `scan`, `policy`, `members`,
`robots`, `settings`, `manage`. `manage` включает `policy`, `members`, `robots` и `settings`; удаление проекта
и журнал аудита проекта требуют самого `manage`.

| Роль | read | pull | push | delete | scan | policy | members | robots | settings | manage |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|
| `project_admin` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `maintainer` | ✓ | ✓ | ✓ | ✓ | ✓ | | | | | |
| `developer` | ✓ | ✓ | ✓ | | | | | | | |
| `guest` | ✓ | ✓ | | | | | | | | |
| `limited_guest` | | ✓ | | | | | | | | |

Собственная роль в проекте (`custom:<имя>`) даёт выбранный набор этих действий.

* `policy` — только поля политики безопасности (`auto_scan`, `prevent_vulnerable`, `severity_threshold`) в
  `PUT /api/v1/projects/{name}`;
* `members` — участники проекта: пользователи (`/members`) и группы (`/group-members`);
* `robots` — проектные роботы;
* `settings` — `PUT /api/v1/projects/{name}` с остальными полями, очистка (`/lifecycle`), каналы уведомлений
  проекта, слежения, ответственный (`PUT /owner`).

Системный администратор (`is_admin`) может всё. Публичный проект (`public`) даёт `read` и `pull` всем, включая анонимов.
Внутренний проект (`internal`, как «internal» в GitLab) даёт `read` и `pull` любому вошедшему **пользователю**
без членства; анонимам — ничего. На роботов `internal` не действует, кроме одного случая: проектный робот
**проекта сервиса** (`kind: service`) получает `read` и `pull` (только их) во **внутренних репозиториях пакетов**
(`kind: packages`, `internal: true`) — чтобы CI сервиса ставил общие зависимости своим роботом; для этого в
собственных правах робота должно быть `read` или `pull` (робот только с `push` этого права не получает). В приватные
репозитории пакетов и в другие проекты сервисов (даже внутренние) он не попадает; робот репозитория пакетов
этого права не получает. В остальном проектный робот работает только в своём проекте, системный — только в
проектах из своих прав (в том числе `"*"`). Права участника складываются с
`internal` (например, `developer` во внутреннем проекте может `push`).

### Системные роли

У каждого пользователя есть собственная `system_role`: `admin`, `devsecops`, `devops`, `infosec`, `developer`,
`viewer`, `no_role` или собственная роль `custom:<имя>` (таблица возможностей — `auth.SystemRoleCaps`,
`GET /api/v1/roles`, описание — в GUIDE.md «Роли»). У группы пользователей может быть своя системная роль.

* Системные возможности пользователя = объединение возможностей собственной роли и ролей **всех** его групп;
  администратор — если любая из них `admin`.
* Права в проекте = действия, которые возможности дают во **всех** проектах, ∪ действия всех ролей в этом
  проекте (собственное членство и членства групп).
* Потолок: если ни одна системная роль не даёт `member_write`, роли в проекте дают не больше `read pull`.

| Системная роль | Во всех проектах | Ограничение роли в проекте |
|---|---|---|
| `admin` | всё (`is_admin: true`) | — |
| `devops`, `devsecops` | `read pull push delete scan manage policy members robots settings` | — |
| `infosec` | `read pull scan policy` | — |
| `developer` | — | — |
| `viewer` | — | не больше `read pull` |
| `no_role` | — | — |

Возможности → действия во всех проектах: `read_all` → `read pull`, `push_all` → `push`, `delete_all` →
`delete`, `scan_all` → `scan`, `security_policy` → `policy`, `manage_projects` → `manage` (и всё, что он
включает). Роли с `read_all` видят все проекты в списках. Админские эндпоинты проверяют возможности:
пользователи, группы пользователей и роли — `users`; провайдеры аутентификации — `auth_providers`; сборка
мусора — `gc`; системные роботы — `system_robots`; группы проектов — `groups`; весь аудит — `audit`.
Создание проектов — `create_projects` (у `developer` — если `creation_restriction: everyone`).

`GET /api/v1/projects/{name}` возвращает `allowed_actions` — действия вызывающего в проекте.
`GET /api/v1/me` для пользователя добавляет `system_role` (собственная), `system_roles` (собственная и ролей
групп), `groups` (`[{id, name, system_role}]`), `capabilities`, `global_actions`, `action_ceiling` (только при
потолке) и `session` (запрос пришёл с токеном сеанса).

#### `GET /api/v1/roles`
Любой вошедший пользователь.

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

`action_ceiling` — только у ролей без `member_write`; `usage` — только для обладателей `users`.

#### Собственные роли (право `users`)

| Метод | Путь | Описание |
|---|---|---|
| POST | `/api/v1/roles` | `{scope, name, title, description, permissions}` → `201`; `scope`: `system` (`permissions` — возможности) или `project` (действия); ID — `custom:<name>`, `name`: 1–48 символов `a-z 0-9 _ -`; занято → `409` |
| PUT | `/api/v1/roles/{id}` | `{title?, description?, permissions?}`; `scope` не меняется; встроенная роль → `409` |
| DELETE | `/api/v1/roles/{id}?reassign=R` | `204`; роль используется (в том числе как `default_user_role`) и нет `reassign` → `409` с `usage`; `reassign` заменяет её везде (системная: `""` = `no_role`; проектная — нужна роль); встроенная → `409` |
| GET | `/api/v1/roles/{id}/holders` | `{role, users:[{id,username}], groups:[{id,name,system_role}], projects:[{project, username?, group?, group_id?}]}` |
| PUT | `/api/v1/roles/default` | `{"role": R}` — роль новых пользователей по умолчанию (то же, что `default_user_role` в `/api/v1/admin/settings`) |

Встроенные роли — неизменяемые шаблоны; клонирование — создание собственной роли с теми же `permissions`.
Неизвестная возможность или действие → `400`. Не-администратор с `users` не может дать роли (и пользователю,
группе) возможности, которых нет у него самого (`403`), а роль `admin` назначает только администратор.
Аудит: `create_role`, `update_role` (детали `было -> стало`), `delete_role`, `set_default_user_role`.

```sh
curl -s -H "$J" -u $ADMIN -X POST $A/api/v1/roles \
  -d '{"scope":"project","name":"release","title":"Релиз-менеджер","permissions":["read","pull","push","members"]}'
curl -s -H "$J" -u $ADMIN -X PUT $A/api/v1/roles/default -d '{"role":"developer"}'
curl -s -u $ADMIN -X DELETE "$A/api/v1/roles/custom:release?reassign=developer"
```

Роботам доступны только `read`, `pull`, `push`, `delete`, `scan`. `policy`, `members`, `robots`, `settings` и
`manage` роботу выдать нельзя (`400`), а у роботов, созданных раньше с `manage`, оно игнорируется (`403`).

---

## Система

### `GET /api/v1/systeminfo`
Доступно без аутентификации. Пока включён обязательный вход (`ui.anonymous_browse: false`, по умолчанию),
аноним получает только `{"anonymous_browse":false,"limited":true,"ui_language":"ru"}` — то, что нужно окну
входа, а остальные методы `/api/v1` (кроме `/api/v1/auth/*`; `/api/v1/me` отвечает анониму `401`) и `/ui/docs`
отвечают ему `401`. Ответ вошедшему пользователю или роботу (поле `anonymous_browse` — значение настройки):

```sh
curl -s -u alice:ПАРОЛЬ $A/api/v1/systeminfo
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

`robot_name_prefix`, `robot_name_separator` — шаблон имени новых роботов (см. «Настройки эксплуатации»).
`import_allowed_registries` — реестры, из которых можно импортировать образы и за которыми можно следить
(`imports.allowed_registries`, `"*"` — любой публичный хост); `import_max_bytes` — предел размера одного импорта
(`imports.max_bytes`, по умолчанию 10 ГиБ); `watch_interval_seconds` — интервал плановой проверки слежений
(`watch.interval`, по умолчанию 6 ч; `0` — плановые проверки выключены).
`composer_proxy_allowed_hosts` — хосты, на которые может указывать `composer_proxy_url` проекта
(настройка `composer_proxy.allowed_hosts`, `"*"` — любой публичный хост).
`npm_proxy_allowed_hosts` — то же для `npm_proxy_url` (настройка `npm_proxy.allowed_hosts`).
`go_proxy_allowed_hosts` — то же для `go_proxy_url` (настройка `go_proxy.allowed_hosts`).

### `GET /api/v1/me`
Текущая учётная запись и её роли в проектах (`projects`, с `kind` проекта). `internal_projects` — внутренние
проекты, доступные пользователю без членства (`read` + `pull`). Для робота — поле `robot` (права, срок действия),
`projects` и `internal_projects` пусты. `language` — собственный язык интерфейса пользователя (`""` — язык по
умолчанию из настроек; у робота всегда `""`). Аноним получает `401`.

```sh
curl -s -u alice:ПАРОЛЬ $A/api/v1/me
```
```json
{"kind":"user","name":"alice","is_admin":false,
 "user":{"id":2,"username":"alice","email":"a@example.com","is_admin":false,"created_at":"..."},
 "system_role":"developer","capabilities":["create_projects","member_write"],"global_actions":[],"session":false,"language":"",
 "projects":[{"project_id":1,"project":"team","role":"project_admin","kind":"service"}],
 "internal_projects":[{"project_id":5,"project":"shared","kind":"packages"}]}
```

### `PUT /api/v1/me/language`
Только пользователи (робот → `400`). `{"language":"en"}` — `"ru"`, `"en"` или `""` (сбросить к языку по
умолчанию); другое значение или отсутствие поля → `400`. Ответ `200` `{"language":"en"}`.

```sh
curl -s -H "$J" -u alice:ПАРОЛЬ -X PUT $A/api/v1/me/language -d '{"language":"en"}'
```

### `POST /api/v1/me/password`
Смена собственного пароля (только пользователи). Требуется текущий пароль. Политика паролей:
не менее 8 символов, минимум одна буква и одна цифра. Ответ `204`; неверный старый пароль → `403`.

```sh
curl -s -H "$J" -u alice:ПАРОЛЬ -X POST $A/api/v1/me/password \
  -d '{"old_password":"ПАРОЛЬ","new_password":"НОВЫЙ_ПАРОЛЬ"}'
```

### `POST /api/v1/system/gc` (Админ, DevOps, DevSecOps)
Сборка мусора Docker-блобов, на которые не ссылается ни один манифест.
Ответ: `{"deleted_blobs": 12, "freed_bytes": 73400320}`. Если GC не подключён — `501`.

```sh
curl -s -u "$ADMIN" -X POST $A/api/v1/system/gc
```

### `GET /api/v1/stats/overview` (любой вошедший, в том числе робот)
Статистика главной страницы: скачивания, загрузки, запросы, недогруженные образы и ошибки за окна
`day` (последние 24 часа), `week` (7×24 ч) и `month` (30×24 ч); окна скользящие и заканчиваются текущим часом.
Анонимный запрос — `401`.

Область видимости:
- кто видит все проекты (Админ, DevOps, InfoSec, DevSecOps — право `read_all`) получает `"scope":"global"`:
  суммы по всем проектам, включая уже удалённые;
- остальные — `"scope":"projects"`: суммы только по проектам, которые им доступны на чтение;
- счётчики HTTP-запросов (`requests`, `errors`, `rejected`, разбивка `by_family`) не относятся к проектам и
  видны только обладателям права `audit` (те же, кто читает весь журнал аудита); для остальных этих полей и
  рядов нет, а `"requests": false`.

Поля `windows.<окно>.totals`:
- `downloads` — скачивания: GET манифеста Docker с содержимым и скачивания файлов пакетов (ответ `200`);
  `blob_downloads` — GET Docker-блобов; `download_bytes` — байты манифестов, блобов (в том числе `206`) и файлов;
- `uploads` = `images_pushed` (манифесты, загруженные по тегу) + `packages_published` (публикации пакетов;
  копии из прокси не считаются); `blob_uploads` — завершённые загрузки блобов; `upload_bytes` — байты блобов,
  манифестов и файлов пакетов;
- `incomplete_uploads` = `uploads_failed` (сеанс загрузки Docker закончился без блоба: `DELETE`, неверный digest,
  превышена квота, ошибка сохранения) + `uploads_abandoned` (брошенный сеанс удалила сборка мусора);
- `requests` — все HTTP-запросы (кроме `/healthz`), `errors` — ответы `5xx`, `rejected` — ответы `4xx`, кроме
  `401` (обычный запрос входа у Docker-клиентов). `by_family` — те же три числа по семействам маршрутов
  `docker`, `pypi`, `composer`, `go`, `npm`, `api`, `ui`.

`windows.<окно>.previous` — те же суммы за предыдущее окно той же длины или `null`, если оно не покрыто
собранной статистикой: хранится меньше двух окон (`retention_hours`, см. `stats.retention`, по умолчанию 30 дней —
поэтому у `month` по умолчанию сравнения нет) или сбор начался позже (`collecting_since`).
`hourly` — 24 почасовых значения (последнее — текущий час), `daily` — 30 значений по 24 часа (старые первыми):
`start` — начало первого интервала, `step` — длина в секундах, `data` — ряды `downloads`, `uploads`,
`incomplete_uploads`, `requests`, `errors`. `incomplete_uploads_open` — открытые сейчас сеансы загрузки Docker,
`incomplete_uploads_stale` — из них не обновлявшиеся больше часа. `generated_at` — время расчёта ответа
(ответ не кэшируется: `Cache-Control: no-store`).

Счётчики копятся в памяти и записываются в базу раз в 30 секунд (и при остановке), поэтому свежие события
появляются с небольшой задержкой.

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

### `GET /api/v1/stats/integrations` (любой вошедший)
Интеграции главной страницы: каналы уведомлений (`telegram`, `slack`, `bitrix24`, `webhook`) с их доставкой
за последние 8 часов. Анонимный запрос — `401`. Глобальные каналы (служба ИБ) видят только администраторы (они же
управляют глобальными настройками); проектные — те, у кого есть доступ к проекту на чтение, как и к остальным
данным главной. Окно в 8 часов отсчитывается от текущего момента; ответ не кэшируется (`Cache-Control: no-store`).

`window_hours` — размер окна (8). `integrations` — массив каналов (глобальные первыми, затем по имени проекта
и имени канала). Поля элемента: `channel_id`; `scope` — `global` или `project`; `project` — имя проекта (только
у проектных); `type`, `name`, `enabled`; `failures` — число сбоев доставки за окно (`0`, если сбоев не было);
`last_error`, `last_error_at` — текст и время последнего сбоя (только если он был; текст уже без секретов).
Карточку с `failures > 0` интерфейс подсвечивает красным.

```sh
curl -s -u "$ADMIN" $A/api/v1/stats/integrations
# {"window_hours":8,"integrations":[
#   {"channel_id":3,"scope":"global","type":"webhook","name":"siem","enabled":true,"failures":2,
#    "last_error":"HTTP 500 Internal Server Error","last_error_at":"2026-11-10T08:12:00Z"},
#   {"channel_id":7,"scope":"project","project":"payments","type":"telegram","name":"alerts","enabled":true,"failures":0}]}
```

---

## Пользователи (право «Пользователи и роли», `users`)

Хэши паролей и CLI-секретов никогда не возвращаются. Поля пользователя: `id, username, email, is_admin,
system_role, source` (`local`, `oidc`, `ldap`), `provider_id`, `display_name`, `cli_secret_set`, `last_login_at`. Имя: 2–64 символа, латиница, цифры, `. _ @ -`.
Имена **не различают регистр**: `Alice` и `alice` — один пользователь (вход, Basic, поиск); создать `ALICE`
при существующем `alice` нельзя (`409`). Пары имён, различавшиеся только регистром до обновления, сохраняются
(точное написание имеет приоритет), новые совпадения запрещены.

| Метод | Путь | Описание |
|---|---|---|
| GET | `/api/v1/users` | список |
| POST | `/api/v1/users` | создать `{username, email, password, system_role?, groups?}` → `201`. `system_role` необязателен: без него — настройка `default_user_role` (по умолчанию `no_role`); `is_admin: true` = `admin`. `groups` — ID групп пользователей, в которые сразу добавить. Неизвестные поля (например, опечатка `role`) → `400`. Имя `anonymous` и имена с префиксом роботов (`robot$`, текущий `robot_name_prefix`) → `400`; имя существующего робота → `409` |
| GET | `/api/v1/users/{id}` | получить |
| GET | `/api/v1/users/{id}/access` | итоговые права с источниками (см. ниже) |
| PUT | `/api/v1/users/{id}` | изменить любые из `{email, system_role, is_admin, password}`; `is_admin: false` у админа = роль из `default_user_role`. Новый пароль **завершает все сеансы и отзывает CLI-секрет** пользователя. Пользователю SSO/LDAP пароль задать нельзя (`400`), кроме явного перевода в локальные: `{"password":"…","convert_to_local":true}` — связь с провайдером снимается, членство из сопоставлений становится ручным |
| DELETE | `/api/v1/users/{id}` | удалить → `204` |
| DELETE | `/api/v1/users/{id}/sessions` | завершить все сеансы веб-интерфейса пользователя → `204` |
| DELETE | `/api/v1/users/{id}/cli-secret` | отозвать CLI-секрет пользователя → `204` |

Ограничения (`409`): нельзя удалить себя; нельзя удалить или лишить прав последнего администратора (с учётом
администраторов через группы с ролью `admin`); нельзя удалить пользователя, если он — последний
`project_admin` какого-либо проекта. Не-администратор с `users` назначает только роли, все возможности которых
есть у него самого, и не назначает `admin` (`403`). Аудит: `create_user`, `set_system_role`, `add_group_member`.

```sh
curl -s -H "$J" -u "$ADMIN" -X POST $A/api/v1/users \
  -d '{"username":"bob","email":"bob@example.com","password":"НАЧАЛЬНЫЙ_ПАРОЛЬ","system_role":"developer","groups":[2]}'
curl -s -H "$J" -u "$ADMIN" -X PUT $A/api/v1/users/3 -d '{"system_role":"devops"}'
curl -s -H "$J" -u "$ADMIN" -X PUT $A/api/v1/users/3 -d '{"password":"НОВЫЙ_ПАРОЛЬ"}'
curl -s -u "$ADMIN" -X DELETE $A/api/v1/users/3
```

### Итоговые права: `GET /api/v1/users/{id}/access`, `GET /api/v1/me/access`

Первый — право `users`, второй — любой вошедший пользователь о себе. Ответ:
`{user, is_admin, system_roles:[{role, title, source: "own"|"group", group_id?, group?}],
groups:[{id, name, system_role}], capabilities:[{id, sources:[…как в system_roles]}], global_actions:[…],
action_ceiling?:[…], projects:[{project_id, project, kind, grants:[{role, title, source: "own"|"group",
group_id?, group?, idp?}], actions:[…]}]}` — `actions` — итоговые действия в проекте.

### Группы пользователей (право `users`)

Локальные группы пользователей: у группы есть необязательная системная роль (её получают все участники), группу
можно сделать участником проекта (см. «Участники проекта»). Поля: `id, name, description, system_role`
(`""` — нет), `member_count`, `created_at`, `updated_at`. Имя уникально без учёта регистра (`409`).

| Метод | Путь | Описание |
|---|---|---|
| GET | `/api/v1/user-groups` | список; вошедшие без `users` получают только `[{id, name}]` (чтобы выбрать группу для проекта) |
| POST | `/api/v1/user-groups` | `{name, description, system_role}` → `201` |
| GET | `/api/v1/user-groups/{id}` | `{group, members:[{group_id, user_id, username, source: "manual"|"idp"}], projects:[{project_id, project, group_id, group, role, member_count}]}` |
| PUT | `/api/v1/user-groups/{id}` | `{name?, description?, system_role?}` |
| DELETE | `/api/v1/user-groups/{id}` | `204` |
| POST | `/api/v1/user-groups/{id}/members` | `{username` или `user_id}` → `201` |
| DELETE | `/api/v1/user-groups/{id}/members/{user_id}` | `204` |

Ограничения (`409`): нельзя исключить из группы с ролью `admin`, сменить её роль или удалить её, если так
пропадает последний администратор; нельзя удалить группу — последнего `project_admin` проекта. Роль группы
подчиняется тем же правилам эскалации, что и роль пользователя (`403`). Аудит: `create_user_group`,
`update_user_group`, `set_group_system_role`, `delete_user_group`, `add_group_member`, `remove_group_member`.

```sh
curl -s -H "$J" -u $ADMIN -X POST $A/api/v1/user-groups -d '{"name":"ops","system_role":"devops"}'
curl -s -H "$J" -u $ADMIN -X POST $A/api/v1/user-groups/2/members -d '{"username":"bob"}'
curl -s -u $ADMIN $A/api/v1/users/3/access
```

---

## Вход и сеансы

### `POST /api/v1/auth/login`
`{"username","password"}` — локальный пользователь (пароль или CLI-секрет) или пользователь LDAP (сначала
проверяются локальные учётные записи, затем включённые LDAP-провайдеры; при первом входе пользователь LDAP
создаётся). Ответ `200`:
`{"token":"anc_s_…","expires_at":"…","user":{"name","system_role","is_admin"}}` и cookie
`anchorage_session=<token>; Path=/; HttpOnly; SameSite=Strict` (`Secure`, если запрос пришёл по HTTPS — напрямую
или от доверенного прокси с `X-Forwarded-Proto: https` — либо `external_url` начинается с `https://`). Веб-интерфейс
пользуется только cookie: она общая для всех вкладок и переживает перезапуск браузера; `token` в теле — для
API-клиентов. Cookie прежнего сеанса, присланная с запросом, завершает тот сеанс. Неверные данные → `401`,
блокировка перебора → `429` + `Retry-After` (тот же лимитер, что и для Basic), роботы → `400` (используют Basic).
Токен — 256 бит случайных данных, в базе хранится только SHA-256. Срок — `auth.session_ttl` (12 ч) после
последнего запроса, но не более 7 дней с входа. Скользящий срок (и `Max-Age` cookie вместе с ним) продлевается
не чаще раза в десятую часть `session_ttl` (но не чаще раза в минуту), поэтому сеанс без запросов истекает
через 90–100 % `session_ttl`. Cookie с неизвестным или истёкшим сеансом удаляется, запрос идёт анонимно.

```sh
TOKEN=$(curl -s -H "$J" -X POST $A/api/v1/auth/login -d '{"username":"alice","password":"ПАРОЛЬ"}' | jq -r .token)
curl -s -H "Authorization: Bearer $TOKEN" $A/api/v1/me
```

### `POST /api/v1/auth/logout`
Завершает текущий сеанс — из `Authorization: Bearer anc_s_…` и/или cookie — и удаляет cookie
`anchorage_session` (`204`).

### `GET /api/v1/auth/providers`
Без аутентификации: включённые провайдеры для страницы входа `[{"id","name","type","preset","login_url"}]`
(`login_url` — только у OIDC).

### `GET /api/v1/auth/oidc/{id}/start?next=#/…`
Перенаправляет браузер к провайдеру (authorization code + PKCE S256, `state`, `nonce`; привязка к браузеру —
cookie `anchorage_sso`, HttpOnly, SameSite=Lax, путь `/api/v1/auth/`, 10 минут). Сервер ничего не хранит:
`state` — зашифрованный (AES-256-GCM, ключ процесса) блок с провайдером, `nonce`, PKCE verifier, `next`, сроком
и хэшем cookie, поэтому анонимные запросы `/start` не расходуют память сервера. После перезапуска сервера
начатые входы нужно повторить. Требует `external_url` в конфигурации: redirect URI никогда не строится из
заголовка `Host` (без него — `/#/login?sso_error=config`).

### `GET /api/v1/auth/oidc/{id}/callback`
Redirect URI провайдера: `<external_url>/api/v1/auth/oidc/{id}/callback`. Проверяет `state` и cookie, меняет код
на токены, проверяет подпись ID-токена (RS256/384/512, ES256/384/512 по JWKS; `none` и HMAC отклоняются),
`iss`, `aud`/`azp`, `exp`, `nbf`, `iat` (допуск 60 с), `nonce`; при необходимости читает UserInfo (группы GitLab).
`iss` должен совпадать с issuer из discovery-документа (настроенный issuer и discovery сравниваются без одного
завершающего `/`). Создаёт/обновляет пользователя, применяет сопоставления групп и перенаправляет на
`/#/sso?code=…&next=…` — **одноразовый код** (60 с), а не токен сеанса. Ошибка → `/#/login?sso_error=<код>`:
`state`, `denied`, `token`, `provider`, `unavailable`, `conflict` (имя занято другой учётной записью),
`username`, `forbidden` (нет обязательной группы / `default_role: none` без сопоставления), `config`
(не задан `external_url`), `internal`.

### `POST /api/v1/auth/sso/exchange`
`{"code":"…"}` → тот же ответ и та же cookie `anchorage_session`, что у `POST /api/v1/auth/login`. Код
одноразовый (первая попытка его расходует), живёт 60 с и принимается только вместе с cookie `anchorage_sso`
браузера, начавшего вход; действует CSRF-защита `/api/v1` (тот же origin, JSON). Иначе `401`. Так ссылка
`#/sso?code=…`, подброшенная злоумышленником, не может «залогинить» жертву в его учётную запись.

### `POST /api/v1/me/cli-secret`, `DELETE /api/v1/me/cli-secret`
Только пользователи. `POST` выпускает новый CLI-секрет и возвращает его один раз:
`{"username":"kate","secret":"…"}`; прежний перестаёт действовать. `DELETE` отзывает (`204`). Используется как
пароль в Basic (`docker login -u kate`).

`POST` требует подтверждения, что запрос делает владелец, а не тот, кто перехватил сеанс:
локальные и LDAP-пользователи передают текущий пароль `{"password":"…"}` (CLI-секрет паролем не считается;
действует защита от перебора — `429`); пользователи OIDC (без пароля) — вход через провайдера не раньше
10 минут назад. Иначе `403` с `code`: `password_required`, `password_incorrect` или `reauth_required`.

Смена собственного пароля (`POST /api/v1/me/password`) завершает все **остальные** сеансы пользователя.

## Провайдеры аутентификации (админ)

| Метод | Путь | Описание |
|---|---|---|
| GET | `/api/v1/admin/auth/providers` | список |
| POST | `/api/v1/admin/auth/providers` | создать `{type, preset, name, enabled, config}` → `201` |
| GET / PUT / DELETE | `/api/v1/admin/auth/providers/{id}` | получить / изменить (поля можно передавать частично) / удалить (`204`) |
| POST | `/api/v1/admin/auth/providers/{id}/test` | проверить подключение; тело LDAP `{username?, password?}` → `{"ok":true,…}` или `{"ok":false,"error"}` |
| GET / PUT | `/api/v1/admin/auth/providers/{id}/mappings` | сопоставления групп; `PUT {"mappings":[…]}` заменяет все |

`type`: `oidc` (`preset`: `keycloak`, `gitlab`, `generic`) или `ldap` (`preset`: `ldap`, `generic`); тип после
создания не меняется. Имя уникально без учёта регистра (`409`). Секреты (`client_secret`, `bind_password`)
хранятся зашифрованными и не возвращаются: вместо них `client_secret_set` / `bind_password_set`; пустое
значение в `PUT` сохраняет прежний секрет. У OIDC в ответе есть `redirect_url`.

`config` OIDC: `issuer_url` (Keycloak: `https://kc/realms/<realm>`, GitLab: `https://gitlab.example.com`),
`client_id`, `client_secret`, `scopes` (по умолчанию `openid profile email`), `username_claim`
(`preferred_username`, у GitLab — `nickname`), `email_claim`, `name_claim`, `groups_claim` (`groups`; можно
`realm_access.roles`), `default_role`, `required_groups`, `allow_insecure`. `issuer_url` и все адреса из
discovery должны быть `https://`; `http://` — только с `allow_insecure: true` (стенды). Ошибки discovery и JWKS
кэшируются на 30 с, одновременные запросы к провайдеру объединяются.

`config` LDAP: `url` (`ldap://` / `ldaps://`), `start_tls`, `insecure_skip_verify`, `bind_dn`, `bind_password`,
`user_base_dn`, `user_filter` (по умолчанию `(&(objectClass=person)(uid={username}))`), `username_attr` (`uid`),
`email_attr` (`mail`), `display_name_attr` (`cn`), `group_source` (`memberof` | `search` | `none`),
`member_of_attr` (`memberOf`), `group_base_dn`, `group_filter` (`(member={dn})`, также `{username}`),
`group_name_attr` (`cn`), `default_role`, `required_groups`, `allow_insecure`. `ldap://` без `start_tls`
отклоняется (`400`, а у ранее сохранённых — при входе), кроме `allow_insecure: true`. `group_base_dn` для
`memberof`: короткие имена групп (CN) сопоставляются **только** для групп под этой базой; без неё — только
полные DN. DN сравниваются в нормализованном виде (регистр и пробелы не важны).

`default_role` — системная роль, если ни одно сопоставление не подошло (по умолчанию `viewer`); `"default"` —
настройка сервера `default_user_role`; `"none"` —
такие пользователи не входят (`sso_error=forbidden`). `required_groups` — список групп (сравнение как у
сопоставлений); если не пуст, войти может только участник хотя бы одной из них. Пользователь, покинувший
обязательные группы, при следующей попытке входа теряет все сеансы и CLI-секрет.

При смене `issuer_url` (OIDC), `url` или `bind_dn` (LDAP) сохранённый секрет не переносится: без нового
`client_secret` / `bind_password` → `400`. Сопоставление никогда не понижает роль последнего администратора
(аудит `idp_demotion_blocked`). При входе через LDAP провайдер, отказавший пользователю (имя занято, нет
обязательной группы), не останавливает проверку следующих LDAP-провайдеров.

Сопоставление (GitLab — полный путь группы `org/devops`, LDAP — полный DN или CN под `group_base_dn`):
`{"external_group":"devops","system_role":"devops"}`,
`{"external_group":"team-a","project":"alpha","project_role":"developer"}` (или `project_id`), можно и то и
другое в одной строке; до 500 строк. Строка может также добавлять в локальную группу пользователей:
`"user_group":"ops"` (или `user_group_id`). Роли в сопоставлениях могут быть собственными (`custom:<имя>`).
Ответ — список с `id`, `project_id`, `project`, `user_group_id`, `user_group`.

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

Аудит: `create_auth_provider`, `update_auth_provider`, `enable_auth_provider` / `disable_auth_provider`,
`delete_auth_provider`, `test_auth_provider`, `update_auth_mappings`, `login` (пароль), `ldap_login`,
`sso_login`, `sso_login_failed`, `logout`, `create_user` (JIT), `set_system_role`, `add_member` / `update_member` / `remove_member`
(с пометкой `idp`), `regenerate_cli_secret`, `revoke_cli_secret`, `cli_secret_reauth_failed`, `end_user_sessions`,
`idp_demotion_blocked`.

---

## Проекты

Объект проекта:

```json
{"id":1,"name":"team","description":"","kind":"service","public":false,"internal":false,
 "auto_scan":true,"prevent_vulnerable":true,
 "severity_threshold":"HIGH","quota_bytes":10737418240,"created_at":"...",
 "group_id":3,"group_name":"Backend","composer_proxy_url":"https://repo.packagist.org","npm_proxy_url":"","go_proxy_url":"",
 "usage_bytes":52428800,"artifact_count":17,
 "counts":{"images":12,"packages":5,"repositories":4,"by_format":{"docker":12,"pypi":0,"composer":5,"go":0,"npm":0}},
 "current_user_role":"project_admin"}
```

- `kind` — тип проекта: `service` (по умолчанию; проект сервиса — его Docker-образы и при необходимости
  собственные пакеты) или `packages` (общий репозиторий пакетов для многих сервисов, как hosted/proxy-репозиторий
  Nexus). В `packages`-проект **нельзя** пушить Docker-образы: `docker push` получает `403` с OCI-ошибкой `DENIED`
  `project is a package repository; push images to a service project`. Пакеты (pypi, composer, go, npm) разрешены в
  проектах обоих типов. Существующие проекты после обновления — `service`. Смена `service` → `packages` —
  одна условная запись «нет Docker-артефактов» (`409`, если они есть), сериализованная с записью манифестов и
  блобов проекта: `PUT manifest`, `PATCH` / `PUT` открытой upload-сессии и `mount`, не успевшие до смены,
  получают `403 DENIED` (сессия удаляется).
- `public` / `internal` — видимость: `public` — `read`+`pull` всем, включая анонимов; `internal` — всем вошедшим
  пользователям (не анонимам; из роботов — только `read`+`pull` проектным роботам проектов сервисов, если проект —
  репозиторий пакетов); оба `false` — только участникам. `public` включает в себя `internal`:
  при `public: true` поле `internal` сохраняется как `false`.
- `auto_scan` — сканировать при загрузке; `prevent_vulnerable` + `severity_threshold`
  (`LOW|MEDIUM|HIGH|CRITICAL`) — запрет скачивания уязвимых артефактов; `quota_bytes` (`0` — квота
  по умолчанию, `projects.default_quota_bytes`, 100 ГиБ; больше нуля — своя квота в байтах; `-1` — без ограничений;
  другие отрицательные — `400`); `effective_quota_bytes` — действующая квота (только чтение, `0` — без ограничений).
- `group_id` — группа проекта (число или `null`, см. «Группы проектов»); `group_name` — её имя
  (`""`, если группы нет). Ключи `group_id` и `group_name` присутствуют всегда.
- `composer_proxy_url` — адрес вышестоящего Composer-репозитория (обычно `https://repo.packagist.org`).
  Если задан, Composer-репозиторий проекта дополнительно работает как кеширующий прокси: пакет, которого
  нет в проекте, при первом запросе берётся из upstream, сохраняется в проекте и сканируется как обычный
  артефакт (квота, `auto_scan`, политика `prevent_vulnerable` действуют). `""` — прокси выключен.
  Имена, у которых в проекте есть хотя бы одна собственная (загруженная, не скачанная через прокси) версия,
  берутся только из проекта: upstream для них не запрашивается и не подмешивается (защита от dependency
  confusion). При `prevent_vulnerable` первое скачивание новой версии через прокси ждёт результата
  сканирования; если скан не успел завершиться, ответ — `503` с `Retry-After`, повторите запрос позже.
  При удалении проекта удаляется и кеш метаданных прокси.
- `npm_proxy_url` — адрес вышестоящего npm-реестра (обычно `https://registry.npmjs.org`): реестр npm проекта
  становится кэширующим прокси (см. «Реестр npm»). Правила проверки — как у `composer_proxy_url`, хост — из
  `npm_proxy.allowed_hosts`; путь в URL допускается. Изменение пишется в аудит как `set_npm_proxy`.
- `docker_proxy_registry` — `""` (по умолчанию) или реестр из `imports.allowed_registries` (`docker.io`,
  `ghcr.io`, …): проект становится pull-through cache — отсутствующий образ при `docker pull` вошедшего
  пользователя или робота импортируется из этого реестра (см. руководство, «Прокси Docker Hub»).
  `registry-1.docker.io` сохраняется как `docker.io`; для репозитория пакетов — `400`. Изменение пишется в
  аудит как `set_docker_proxy`.
- `go_proxy_url` — адрес вышестоящего прокси модулей Go (обычно `https://proxy.golang.org`; `""` — по умолчанию,
  прокси выключен): GOPROXY проекта становится кэширующим прокси. Модули, которых нет в проекте, берутся из upstream
  (`@v/list` и `@latest` кешируются в памяти на несколько минут, `.info` и `.mod` — постоянно), `.zip` при первом
  запросе проверяется как загрузка (формат архива, `go.mod` совпадает с `.mod` upstream) и сохраняется в проекте
  обычным артефактом (квота, сканирование, `prevent_vulnerable`, политика скачивания). Модули с загруженными
  в проект версиями и пути под ними у upstream не запрашиваются (dependency confusion). С `sum.golang.org` сервер
  не сверяется — это делает команда `go` (`GOSUMDB`). Правила проверки — как у `composer_proxy_url`, хост — из
  `go_proxy.allowed_hosts`; путь в URL допускается. Изменение пишется в аудит как `set_go_proxy`, скачивание
  модуля через прокси — как `proxy_fetch`.
- `usage_bytes`, `artifact_count`, `counts`, `current_user_role`, `group_name` — вычисляемые поля.
  `counts` — число артефактов (версий) по категориям: `images` (docker), `packages` (pypi + composer + go + npm) и
  `by_format` (всегда все форматы); `artifact_count = images + packages`; `repositories` — число
  Docker-репозиториев (имён образов верхнего уровня), его показывает вкладка «Образы».

Поля `kind` и `internal` в `POST` и `PUT` (не переданы — не менять; при `POST` по умолчанию `service` / `false`):

| Поле | Значение | Ошибки |
|---|---|---|
| `kind` | `service` или `packages` (регистр не важен). Смена `packages → service` разрешена всегда; `service → packages` — только если в проекте нет Docker-образов | `400` — другое значение; `409` `project holds docker images; delete them before changing kind to packages` |
| `internal` | `true` / `false`; при `public: true` игнорируется (сохраняется `false`) | — |

Смена типа и видимости пишется в аудит: `set_project_kind` (`detail`: `"service -> packages"`) и
`set_project_visibility` (`detail`: `"private -> internal"`, значения `public|internal|private`).

Поля `group_id` и `composer_proxy_url` в `POST` и `PUT` (менять может только тот, у кого есть `settings`,
то есть пользователь, не робот; при `POST` это создатель проекта):

| Поле | Значение | Ошибки (`400`) |
|---|---|---|
| `group_id` | ID группы; `null` — убрать проект из группы; поле не передано или равно текущему — не менять. Группы курируют роли с правом «Группы проектов» (Админ, DevOps, DevSecOps): они могут указать любую группу, остальные — только группу, которую видят в `GET /api/v1/groups` (в ней уже есть видимый им проект) | `group_id: group not found` — одинаково для несуществующей и недоступной группы; не число |
| `composer_proxy_url` | абсолютный `https://` URL (прокси работает только по https), хост — из `composer_proxy.allowed_hosts` (см. `systeminfo`); `""` — выключить прокси; поле не передано — не менять. Пробелы по краям и завершающий `/` отбрасываются | `http://` и другие схемы, нет хоста, есть `user:pass@`, `?query` или `#fragment`, длиннее 512 символов; хост не в списке разрешённых (в сообщении — список) |

Изменения пишутся в аудит отдельными записями: `set_project_group` (`detail`: `"старая -> новая"`,
`none` — без группы) и `set_composer_proxy` (`detail`: `"старый -> новый"`, `disabled` — выключен).

| Метод | Путь | Права |
|---|---|---|
| GET | `/api/v1/projects?kind=` | Админ, DevOps, DevSecOps, InfoSec (право `read_all`) — все; пользователь — публичные + внутренние + где он участник; робот — проекты из его прав; аноним — публичные. `kind=service\|packages` — фильтр по типу (другое значение → `400`) |
| POST | `/api/v1/projects` | **пользователь** (не робот): Админ, DevOps, DevSecOps — всегда; Developer — при `projects.creation_restriction: everyone` (по умолчанию), но не при `admin_only` (`ANCHORAGE_PROJECT_CREATION`); InfoSec и Viewer — никогда (`403`); создатель становится `project_admin` |
| GET | `/api/v1/projects/{name}` | любой доступ к проекту |
| PUT | `/api/v1/projects/{name}` | `settings` (только поля политики — `policy`); частичное обновление, имя менять нельзя |
| DELETE | `/api/v1/projects/{name}` | `manage`; удаляет артефакты, файлы пакетов из хранилища, участников, проектных роботов и права системных роботов на этот проект |

Имя проекта: `^[a-z0-9]+(?:[._-][a-z0-9]+)*$`, 2–63 символа. Дубликат → `409`.
Docker-блобы при удалении проекта не удаляются сразу (они общие, адресуются по содержимому) — их убирает GC.

```sh
curl -s -H "$J" -u alice:ПАРОЛЬ -X POST $A/api/v1/projects \
  -d '{"name":"team","description":"Команда","public":false,"auto_scan":true}'
curl -s -u alice:ПАРОЛЬ $A/api/v1/projects
curl -s -H "$J" -u alice:ПАРОЛЬ -X PUT $A/api/v1/projects/team \
  -d '{"prevent_vulnerable":true,"severity_threshold":"CRITICAL","quota_bytes":10737418240}'
curl -s -u alice:ПАРОЛЬ -X DELETE $A/api/v1/projects/team
# переложить проект в группу 3 и включить прокси Packagist
curl -s -H "$J" -u alice:ПАРОЛЬ -X PUT $A/api/v1/projects/team \
  -d '{"group_id":3,"composer_proxy_url":"https://repo.packagist.org"}'
# общий репозиторий пакетов, видимый всем сотрудникам, с прокси Packagist
curl -s -H "$J" -u "$ADMIN" -X POST $A/api/v1/projects \
  -d '{"name":"shared","kind":"packages","internal":true,"composer_proxy_url":"https://repo.packagist.org"}'
curl -s -u alice:ПАРОЛЬ "$A/api/v1/projects?kind=packages"
# убрать из группы, выключить прокси
curl -s -H "$J" -u alice:ПАРОЛЬ -X PUT $A/api/v1/projects/team -d '{"group_id":null,"composer_proxy_url":""}'
```

---

## Группы проектов

Группа — папка для проектов в интерфейсе (навигация). Права не наследуются: доступ по-прежнему
определяется самим проектом. Проект состоит не более чем в одной группе (`group_id` проекта).

Объект группы:

```json
{"id":3,"name":"Backend","description":"Сервисы бэкенда","project_count":4,"created_at":"..."}
```

| Метод | Путь | Права |
|---|---|---|
| GET | `/api/v1/groups` | любой вошедший (аноним — только при `ui.anonymous_browse: true`). Роли с правом «Группы проектов» или `read_all` видят все группы (и пустые), остальные — только группы, где есть хотя бы один видимый им проект; `project_count` считает только видимые вызывающему проекты |
| POST | `/api/v1/groups` | Админ, DevOps, DevSecOps (право «Группы проектов»); `{name, description}` → `201` |
| GET | `/api/v1/groups/{id}` | видимость как в списке, иначе `404` |
| PUT | `/api/v1/groups/{id}` | «Группы проектов»; любые из `{name, description}` (отсутствующие поля не меняются) |
| DELETE | `/api/v1/groups/{id}` | «Группы проектов» → `204`; проекты группы остаются, их `group_id` становится `null` |

Имя: 1–64 символа после обрезки пробелов по краям, уникально без учёта регистра (`Backend` и `backend` —
одно имя, `409`); пустое или длиннее 64 → `400`. Имя приводится к Unicode NFC; управляющие символы
(`\n`, `\t` и т. п.), невидимые (zero-width, BOM) и символы направления текста (`U+202E` и т. п.) → `400`. Сменить регистр в имени своей же группы можно.
Описание — до 1024 символов. Список отсортирован по имени. Аудит: `create_group`, `update_group`
(`detail`: `renamed from <старое имя>` при переименовании), `delete_group`; ресурс `group:<имя>`.

```sh
curl -s -H "$J" -u "$ADMIN" -X POST $A/api/v1/groups -d '{"name":"Backend","description":"Сервисы бэкенда"}'
curl -s -u alice:ПАРОЛЬ $A/api/v1/groups
curl -s -H "$J" -u "$ADMIN" -X PUT $A/api/v1/groups/3 -d '{"name":"Platform"}'
curl -s -u "$ADMIN" -X DELETE $A/api/v1/groups/3
```

---

## Участники проекта

Участники — пользователи и группы пользователей. Права — действие `members` (входит в `manage`).

| Метод | Путь | Права |
|---|---|---|
| GET | `/api/v1/projects/{name}/members` | `read` |
| POST | `/api/v1/projects/{name}/members` | `members`; `{username` или `user_id, role}` → `201`; уже участник → `409` |
| PUT | `/api/v1/projects/{name}/members/{user_id}` | `members`; `{role}` |
| DELETE | `/api/v1/projects/{name}/members/{user_id}` | `members` → `204` |
| GET | `/api/v1/projects/{name}/group-members` | `read`; `[{project_id, project, group_id, group, role, member_count}]` |
| POST | `/api/v1/projects/{name}/group-members` | `members`; `{group` или `group_id, role}` → `201`; уже участник → `409` |
| PUT | `/api/v1/projects/{name}/group-members/{group_id}` | `members`; `{role}` |
| DELETE | `/api/v1/projects/{name}/group-members/{group_id}` | `members` → `204` |

Роль: `project_admin`, `maintainer`, `developer`, `guest`, `limited_guest` или собственная роль в проекте
`custom:<имя>`. Выдать роль можно, только если все её действия есть в этом проекте у вызывающего (`403`).
Роль группы получают все её участники. Нельзя понизить или удалить последнего `project_admin` — пользователя
или непустую группу (`409`). Кэш аутентификации сбрасывается при каждом изменении. Аудит групп:
`add_group_member`, `update_group_member`, `remove_group_member`.

```sh
curl -s -H "$J" -u alice:ПАРОЛЬ -X POST $A/api/v1/projects/team/members -d '{"username":"bob","role":"developer"}'
curl -s -H "$J" -u alice:ПАРОЛЬ -X PUT $A/api/v1/projects/team/members/3 -d '{"role":"maintainer"}'
curl -s -u alice:ПАРОЛЬ -X DELETE $A/api/v1/projects/team/members/3
curl -s -H "$J" -u alice:ПАРОЛЬ -X POST $A/api/v1/projects/team/group-members -d '{"group":"team-a","role":"developer"}'
```

---

## Robot-аккаунты (сервисные учётные записи)

Как в Harbor v2: проектные роботы (`robot$<project>+<name>`) и системные (`robot$<name>`). Префикс и разделитель
задаёт администратор (`robot_name_prefix`, `robot_name_separator` в `/api/v1/admin/settings`), например
`robot-<project>-<name>` / `robot-<name>`. Шаблон применяется при создании; поле `name` в ответах — всегда полное
имя (логин), форма ответов не зависит от шаблона. Робот определяется по точному полному имени (имя не
разбирается), поэтому совпадение полного имени с другим роботом или пользователем → `409`.
Секрет возвращается **только** при создании и обновлении секрета:

```json
{"id":5,"name":"robot$team+ci","secret":"q3V...","expires_at":"2026-11-20T10:00:00Z"}
```

Во всех остальных ответах секрета (и его хэша) нет:

```json
{"id":5,"name":"robot$team+ci","description":"CI","level":"project","project_id":1,
 "permissions":[{"project":"team","project_id":1,"actions":["read","pull","push"]}],
 "disabled":false,"expires_at":"2026-11-20T10:00:00Z","expired":false,"created_at":"..."}
```

Тело создания/изменения:

| Поле | Описание |
|---|---|
| `name` | только при создании; `^[a-z0-9]+(?:[._-][a-z0-9]+)*$`, до 63 символов |
| `description` | описание |
| `duration_days` | срок действия в днях; `-1` — бессрочно; не указан или `0` — 30 дней; при PUT срок отсчитывается заново от текущего момента |
| `permissions` | `[{project, actions:[...]}]`, действия из `read, pull, push, delete, scan` (`manage`, `policy`, `members`, `robots`, `settings` → `400`) |
| `disabled` | отключить робота |

Проектный робот: все права принудительно привязываются к его проекту (`project` можно не указывать;
другой проект → `400`). Системный робот: `project` — `"*"` (все проекты) или имя существующего проекта.
Сервер сохраняет вместе с именем `project_id` проекта (поле появляется в ответах), и право действует только для
этого проекта: при удалении проекта права системных роботов на него удаляются, а новый проект с тем же именем
их не получает.
Управлять роботами могут только пользователи (не роботы): для проектных нужно `robots`, для системных — `system_robots`. Права проектного робота не могут
превышать действия создающего в этом проекте (`400`).
Отключённый или просроченный робот не проходит аутентификацию (`401`).

### Проектные роботы (`robots`)

| Метод | Путь |
|---|---|
| GET | `/api/v1/projects/{name}/robots` |
| POST | `/api/v1/projects/{name}/robots` → `201` + секрет |
| GET | `/api/v1/projects/{name}/robots/{id}` |
| PUT | `/api/v1/projects/{name}/robots/{id}` |
| DELETE | `/api/v1/projects/{name}/robots/{id}` → `204` |
| POST | `/api/v1/projects/{name}/robots/{id}/refresh` → новый секрет, старый перестаёт работать |

```sh
curl -s -H "$J" -u alice:ПАРОЛЬ -X POST $A/api/v1/projects/team/robots \
  -d '{"name":"ci","description":"GitLab CI","duration_days":90,
       "permissions":[{"project":"team","actions":["read","pull","push"]}]}'
# использование
docker login registry.example.com -u 'robot$team+ci' -p "$ANCHORAGE_ROBOT_SECRET"
curl -s -u 'robot$team+ci:'"$ANCHORAGE_ROBOT_SECRET" $A/api/v1/projects/team/artifacts
# отключить / новый секрет / удалить
curl -s -H "$J" -u alice:ПАРОЛЬ -X PUT $A/api/v1/projects/team/robots/5 -d '{"disabled":true}'
curl -s -u alice:ПАРОЛЬ -X POST $A/api/v1/projects/team/robots/5/refresh
curl -s -u alice:ПАРОЛЬ -X DELETE $A/api/v1/projects/team/robots/5
```

### Системные роботы (Админ, DevOps, DevSecOps)

| Метод | Путь |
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

### Переименование роботов по шаблону (админ)

`POST /api/v1/admin/robots/rename` с телом `{"dry_run": true}` (по умолчанию, если тела нет) возвращает, какие
роботы получат новые имена по **сохранённому** шаблону, ничего не меняя; `{"dry_run": false}` переименовывает.
Секреты, права и сроки сохраняются, старые имена сразу перестают работать. Каждое переименование — запись аудита
`rename_robot` (ресурс — новое имя, `detail` — `renamed from <старое имя>`). Если хотя бы одно новое имя занято
(`conflict`: `robot` — роботом, который остаётся со своим именем, `user` — пользователем, `duplicate` — два робота
получили бы одно имя), не переименовывается никто: `409` с тем же телом. При `dry_run: true` ответ всегда `200`,
конфликты видны в поле `conflict` строк и в счётчике `conflicts`. `robots` — только роботы, чьё имя меняется
(`project` — у проектных), `unchanged` — уже соответствующие шаблону. Роботам вызов недоступен (`403`).

```sh
curl -s -H "$J" -u "$ADMIN" -X POST $A/api/v1/admin/robots/rename -d '{"dry_run":false}'
```
```json
{"dry_run":false,"prefix":"robot-","separator":"-","unchanged":0,"conflicts":0,
 "robots":[{"id":5,"project":"team","old_name":"robot$team+ci","new_name":"robot-team-ci"},
           {"id":7,"old_name":"robot$mirror","new_name":"robot-mirror"}]}
```

---

## Артефакты

Артефакт — одна версия: Docker-манифест (`version` = digest), релиз PyPI, версия Composer-пакета, версия Go-модуля,
версия npm-пакета.

```json
{"id":42,"project_id":1,"project":"team","format":"docker","name":"web","version":"sha256:ab12...",
 "digest":"sha256:ab12...","size":31457280,"media_type":"application/vnd.oci.image.manifest.v1+json",
 "metadata":{...},"pushed_by":"robot$team+ci","tags":["latest","1.4.0"],
 "created_at":"...","updated_at":"..."}
```

### `GET /api/v1/projects/{name}/artifacts` (`read`)
Параметры: `format` (`docker|pypi|composer|go|npm`), `category` (`images` = docker, `packages` = pypi|composer|go|npm;
другое значение → `400`; вместе с `format` действуют оба условия, например `category=images&format=go` вернёт
пустой список), `q` (подстрока имени; `%`, `_` и `\` ищутся буквально), `page` (с 1), `page_size` (по умолчанию 50, максимум 500),
`all=1` — все Docker-манифесты. Для образов также `repository` (точное имя репозитория, например
`tools/composer`), `tag` (подстрока одного из тегов, без учёта регистра ASCII) и `tagged=1` (только образы с тегом).

Docker-образы по умолчанию — только **верхнего уровня**: манифест, который не входит в image index
(manifest list) того же репозитория (с тегом или без) и не является служебным — attestation-манифест
BuildKit (аннотация `vnd.docker.reference.type`, платформа `unknown/unknown`, слои in-toto) или OCI
referrer (`subject`: подпись, SBOM). Мультиархитектурный образ — одна строка (индекс), его платформы и
attestation видны в `GET /api/v1/artifacts/{id}`. `?all=1` возвращает все манифесты. `total` и
`counts.images` проекта считают образы верхнего уровня; так же фильтрует `GET /api/v1/search`.
У Docker-элементов есть `total_size` (индекс — его манифест плюс сохранённые платформы, без attestation;
иначе `size`) и у индекса `platform_count`.

```sh
curl -s -u alice:ПАРОЛЬ "$A/api/v1/projects/team/artifacts?format=pypi&q=requests&page=1&page_size=20"
```
```json
{"items":[...],"total":3,"page":1,"page_size":20}
```

### `GET /api/v1/artifacts/{id}` (`read`)
Артефакт со списком файлов (`files: [{id, artifact_id, filename, sha256, size, created_at}]`), для Docker — с тегами
и структурой образа:

* `image_kind` — `index` (мультиархитектурный), `image` (одна платформа) или `auxiliary` (служебный манифест);
* `platforms` — платформы индекса (без attestation): `artifact_id` (0 — манифест не загружен), `digest`,
  `media_type`, `os`, `architecture`, `variant`, `size`, `config`, `created`, `scan` (как в списке) и `layers`;
* `attestations` — служебные манифесты: attestation-записи индекса и OCI referrers образа и его платформ:
  `digest`, `type` (`provenance`, `sbom`, `signature` или `attestation` — смешанный/неизвестный), `types`,
  `for_digest` (описываемый образ), `artifact_id`, `size`;
* `layers` — слои образа одной платформы (`digest`, `size`, `media_type`, `foreign` для внешних), `config`,
  `os`, `architecture`, `variant`, `created` (время сборки из config; у записей до этой версии нет).

Отчёт `scan` индекса — это отчёт платформы, которую выбирает сканер (`linux/amd64`, иначе первая).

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

### Репозитории образов: `GET /api/v1/projects/{name}/repositories` (`read`)
Образы проекта, сгруппированные по имени (как репозитории в Harbor): одна строка на репозиторий, по его образам
верхнего уровня (attestation и платформы индексов не считаются; репозиторий только из служебных манифестов не
показывается). Один агрегирующий запрос на страницу. Параметры: `q` (подстрока имени, без учёта регистра ASCII),
`sort` — `updated` (по умолчанию, сначала недавно собранные), `name` (по алфавиту), `size` (сначала крупные;
другое значение → `400`), `page` (с 1), `per_page` (по умолчанию 50, максимум 500; принимается и `page_size`).

Поля: `artifact_count` — образов верхнего уровня (с тегом и без), `tag_count` — тегов, `size` — сумма
`total_size` образов (общие слои считаются в каждом образе, без дедупликации), `updated_at` и `pushed_by` —
последний загруженный образ, `latest` — последний загруженный образ **с тегом** (если тегов нет — последний
без тега): `artifact_id`, `digest`, `tags`, `scan` (как в списке артефактов); `max_score` — наибольший балл
CVSS среди последних отчётов всех образов репозитория (`null` — неизвестно / уязвимостей нет). Интерфейс
показывает сургучные печати CVE образа `latest` и «макс. X» по репозиторию.

`GET /api/v1/projects/{name}/repositories/{repo}` — один репозиторий (имя может содержать `/`), `404`, если его
нет. Образы репозитория — `GET /api/v1/projects/{name}/artifacts?category=images&repository={repo}`.

`DELETE /api/v1/projects/{name}/repositories/{repo}` (`delete`) удаляет все манифесты репозитория: сначала
образы верхнего уровня (по событию `delete` в аудите на каждый, как `DELETE /api/v1/artifacts/{id}`, с тегами
в подробностях), затем оставшиеся платформы и служебные манифесты. Теги удаляются вместе с манифестами, блобы
освобождает GC. Ответ `200` `{"repository","images","manifests"}`; `404`, если в репозитории нет манифестов.

```sh
curl -s -u alice:ПАРОЛЬ "$A/api/v1/projects/global/repositories?q=comp&sort=updated&per_page=20"
curl -s -u alice:ПАРОЛЬ -X DELETE $A/api/v1/projects/global/repositories/tools/composer
```
```json
{"items":[{"name":"composer","artifact_count":3,"tag_count":4,"size":412000000,
  "updated_at":"2026-10-20T09:12:00Z","pushed_by":"robot$global+ci","max_score":9.8,
  "latest":{"artifact_id":71,"digest":"sha256:idx…","tags":["2","2.10.3"],
    "scan":{"status":"success","summary":{"CRITICAL":0,"HIGH":2,"MEDIUM":5,"LOW":1,"UNKNOWN":0},"max_score":8.8}}}],
 "total":2,"page":1,"per_page":20}
```

### `DELETE /api/v1/artifacts/{id}` (`delete`)
Удаляет запись и файлы пакета из хранилища; для Docker удаляются только записи (манифест и теги),
блобы освобождает GC. Ответ `204`, событие `delete` в аудите.

```sh
curl -s -u alice:ПАРОЛЬ -X DELETE $A/api/v1/artifacts/42
```

### Сканирование (модуль scan)
Эти маршруты реализует модуль сканера:

- `POST /api/v1/artifacts/{id}/scan` (`scan`) — поставить в очередь, `202`; манифест, который не является
  образом контейнера (attestation, подпись, SBOM, OCI-артефакт), не сканируется — `409`;
- `GET /api/v1/artifacts/{id}/vulnerabilities` (`read`) — `{report, last_success, vulnerabilities:[...]}`,
  фильтры `severity=HIGH,CRITICAL`, `min_severity=MEDIUM`, `min_score=7.5`. Каждая находка содержит
  `score` (базовая оценка CVSS 0–10 или `null`, если неизвестна) и `score_source`: `cvss_v3` / `cvss_v2`
  (вычислено по вектору OSV), `nvd` / `ghsa` / `redhat` / … (оценка вендора из Trivy), `ghsa` (OSV
  `database_specific`) или `severity` — представительная оценка по уровню, когда своей нет (CRITICAL 9.0,
  HIGH 7.5, MEDIUM 5.0, LOW 2.5; у UNKNOWN оценки нет). Векторы CVSS v4 не вычисляются — для них
  используется оценка по уровню. В отчёте (`report`) — `max_score`. Сортировка: уровень, затем оценка.
  Находки, сохранённые до появления оценок, имеют `score: null` до повторного сканирования;
- `POST /api/v1/projects/{name}/scan` (`scan`) — сканировать все артефакты проекта (кроме служебных
  манифестов), `{"queued": N}`;
- `GET /api/v1/scanners` — список сканеров и их доступность.

---

### Поле `scan` в списках артефактов

Элементы `GET /api/v1/projects/{name}/artifacts`, `GET /api/v1/search` и ответ `GET /api/v1/artifacts/{id}`
содержат последний отчёт сканирования артефакта (любого статуса) или `null`, если артефакт не сканировался:

```json
"scan":{"status":"success","scanner":"trivy","finished_at":"2026-10-22T10:00:00Z",
        "summary":{"CRITICAL":0,"HIGH":2,"MEDIUM":5,"LOW":1,"UNKNOWN":0},"max_score":8.8}
```

`max_score` — наибольшая оценка CVSS среди находок отчёта (`null`, если находок нет, оценки неизвестны или
отчёт не успешный).

`status` — `pending|running|success|error`; `finished_at` — `null`, пока скан не завершён. В `summary` всегда
есть все пять ключей (0, если находок нет). Отчёты загружаются одним запросом на всю страницу.

---

## Пакеты по экосистемам

Пакеты (PyPI, Composer, Go, npm) из всех проектов, где у вызывающего есть `read` (аноним — только публичные),
сгруппированные по экосистеме и имени. Экосистемы: `php` (формат `composer`), `go` (`go`), `python` (`pypi`),
`node` (`npm`).

### `GET /api/v1/ecosystems`

```json
[{"id":"php","title":"PHP · Composer","format":"composer","packages":12,"versions":57,"vulnerable":2},
 {"id":"go","title":"Go","format":"go","packages":3,"versions":9,"vulnerable":0},
 {"id":"python","title":"Python · PyPI","format":"pypi","packages":8,"versions":20,"vulnerable":1},
 {"id":"node","title":"Node.js · npm","format":"npm","packages":30,"versions":41,"vulnerable":3,"frameworks":{"vue":12}}]
```

`packages` — число различных имён, `versions` — число версий (артефактов) в видимых проектах,
`vulnerable` — число пакетов, у которых в последнем успешном скане версии `latest` есть находки (те же, что
в списке помечены `"vulnerable": true`).
`frameworks` (только `node`) — число пакетов, последняя версия которых помечена фреймворком (`vue`).

### `GET /api/v1/ecosystems/{id}/packages?q=&page=&page_size=&sort=`

При `summary=1` поле `older` содержит пустой массив. Счётчик `versions_count`, список репозиториев и сведения о последних версиях сохраняются. Полная история доступна на странице пакета и в ответе без этого параметра.

`q` — подстрока имени; `page` с 1; `page_size` — по умолчанию 50, максимум 200;
`sort` — `name` (по умолчанию), `updated` (последнее изменение, новые сверху), `usage` (число различных
проектов-потребителей и образов в `used_by`, по убыванию; считается агрегатом в SQL только по видимым
вызывающему строкам). Неизвестная экосистема → `404`, неизвестный `sort` → `400`.
`framework=vue` (только для `node`) оставляет пакеты, последняя версия которых помечена Vue; тогда в ответе есть
`frameworks_total` — счётчики по всем фреймворкам, а у элементов — `frameworks`. Неизвестный фреймворк или
фильтр для другой экосистемы → `400`. `vulnerable=1` (или `true`) оставляет только уязвимые пакеты; в ответе всегда
есть `vulnerable_total` — число уязвимых среди всех подходящих под `q` и `framework` пакетов (не только страницы).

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

Интерфейс группирует `used_by.images` по репозиторию (`project`/`repository`): одна плашка на репозиторий с
версиями пакета и числом сборок; API возвращает отдельные образы.

* Версии упорядочены по правилам экосистемы (PEP 440 для Python, нормализованная версия Composer — ветки
  `dev-*` ниже любых номеров, semver для Go); при равных версиях в разных репозиториях — более новая загрузка.
* `latest` — наибольшая **стабильная** версия, если она есть, иначе наибольшая вообще. Нестабильные:
  PEP 440 pre/dev (`1.0rc1`, `1.0b2`, `1.0.dev1`); Composer `dev-*`, `*-dev`, `alpha` / `beta` / `RC`
  (`patch` — стабильная); Go с pre-release частью, в том числе псевдоверсии.
  `latest_any` — наибольшая версия, только если она новее `latest` (pre-release / dev); иначе поля нет.
  `older` — все версии, кроме `latest`, новые сверху (включая `latest_any`); у каждой есть `scan`.
* `version_normalized` (у каждой версии, у использований) — нормализованная форма по правилам экосистемы:
  PEP 440 canonical (`1.0`, `1.0.0`, `v1.0` → `1`), нормализованная версия Composer (`v6.4.1` → `6.4.1.0`),
  semver Go как есть; `""` — версия невалидна для экосистемы. Равные версии имеют равную форму.
* `used_by.projects` — проекты, чьи **проектные роботы** скачивали файлы пакета; `versions` — какие версии
  (новые сверху; объекты `{version, version_normalized, outdated}`), `outdated` у проекта — самая новая из
  скачанных им версий старше `latest`;
  `used_by.images` — образы, в инвентаре которых (Trivy, при успешном скане) есть пакет с этим именем;
  `version` — версия в образе, даже если её нет в Anchorage. Дочерние манифесты multi-arch индекса без тегов
  не дублируют индекс. `outdated` — версия в образе старше `latest` (сравнение на сервере по правилам
  экосистемы; невалидная версия — `false`); `inventory_truncated: true` — инвентарь образа неполон (больше
  20 000 пакетов или вывод Trivy больше 64 МиБ).
* `vulnerable` — в последнем успешном скане последней версии есть находки.

### `GET /api/v1/ecosystems/{id}/packages/{name}`

`name` может содержать `/` (`acme/log`, `github.com/acme/log`); для Python имя нормализуется (PEP 503),
для Composer — приводится к нижнему регистру. Ответ — тот же элемент плюс:

```json
"versions":[{"version":"1.10.0","artifact_id":42,"project":"shared","pushed_at":"...","size":10240,"scan":{...},
             "used_by":{"projects":[{"name":"billing","kind":"service","outdated":false}],"images":[...]}}, ...],
"recent_downloads":[{"principal":"robot$billing+ci","principal_kind":"robot","project":"billing","version":"1.2.0","last_seen":"...","downloads":14},
                    {"principal":"alice","principal_kind":"user","project":null,"version":"1.10.0","last_seen":"...","downloads":1},
                    {"principal":"—","principal_kind":"user","aggregated":true,"project":null,"version":"1.10.0","last_seen":"...","downloads":7}]
```

`versions` — все версии (новые сверху) с `used_by` именно этой версии (образы — по равенству версий с учётом
нормализации экосистемы). `recent_downloads` — до 50 последних записей о скачиваниях: `project` — проект
скачавшего проектного робота, `null` для пользователей, системных роботов и анонимов; `principal_kind` —
`user` / `robot` / `anonymous`. Имя принципала видно только администратору, самому принципалу и (для
проектных роботов) читателям проекта-потребителя; остальные принципалы сворачиваются в строку
`"principal":"—"`, `"aggregated":true` (сумма по версии и виду принципала). Анониму `recent_downloads`
всегда `[]`. Пакет без видимых версий → `404` (аноним — `401`).

Для `node` ответ содержит ещё `npm` — данные последней версии: `version`, `description`, `license`, `keywords`,
`homepage`, `dependencies`, `peer_dependencies`, `optional_dependencies`, `deprecated`, `frameworks`,
`lock_file` и `locked_dependencies` (сколько зависимостей взято из lock-файла для сканирования), `proxied` и
`dist_tags` — `{"<репозиторий>":{"latest":"1.2.0",...}}`.

**Видимость.** Используются только артефакты, проекты-потребители, образы и записи о скачиваниях из проектов,
где у вызывающего есть `read`: скачивание робота чужого приватного проекта не показывается ни в `used_by`, ни
в `recent_downloads`.

**Откуда данные.** Скачивания файлов пакетов (`/repository/pypi/.../packages/...`, Composer `dist` и
`proxy-dist`, Go `.zip` / `.mod`; только полный `GET` с ответом `200` — не `HEAD`, не `Range` (`206`), не
`304`) записываются асинхронно в `package_usage` (артефакт, проект-потребитель, вид и имя принципала,
первое/последнее скачивание, счётчик; имя пользователя `anonymous` и имена с префиксом роботов (`robot$…` и текущий префикс шаблона) для
пользователей зарезервированы); при переполнении очереди события
отбрасываются. Инвентарь образов (`image_packages`) заменяется при каждом успешном скане Trivy; пакеты с именем длиннее
214 байт, версией длиннее 128, управляющими / bidi / zero-width символами или именем, невалидным для
экосистемы (PEP 508, `vendor/package`, путь модуля Go), отбрасываются.

---

## Реестр npm

Протокол npm-реестра (`/repository/npm/{project}/`, не `/api/v1`) для npm, yarn (v1, berry) и pnpm.
`{pkg}` — `name`, `@scope%2fname` или `@scope/name`. Аутентификация — Basic (`_auth` в `.npmrc`) или
`Authorization: Bearer <base64 логин:пароль>` (`_authToken`), в том числе секрет робота.

| Метод и путь | Право | Назначение |
|---|---|---|
| `GET /{pkg}` | `pull` | packument; `Accept: application/vnd.npm.install-v1+json` — сокращённый формат, иначе полный (с `_rev`, `time`, `readme`) |
| `GET /{pkg}/{version\|tag}` | `pull` | манифест версии |
| `GET /{pkg}/-/{name}-{version}.tgz` | `pull` | тарбол (политика `prevent_vulnerable` → `412`, учёт скачиваний) |
| `PUT /{pkg}` | `push` | `npm publish`: ровно одна версия semver и один тарбол (base64, до 160 МиБ); `integrity`/`shasum` и `package.json` в тарболе должны совпадать с документом; повтор версии → `409`; квота → `413` |
| `PUT /{pkg}/-rev/{rev}` | `push` (+`delete` для удаления версий) | обновление packument: версии, которых нет в документе, удаляются; `deprecated`, dist-теги |
| `DELETE /{pkg}/-rev/{rev}` | `delete` | снять пакет целиком (и освободить имя) |
| `DELETE /{pkg}/-/{file}/-rev/{rev}` | `delete` | удалить версию по тарболу |
| `GET\|PUT\|DELETE /-/package/{pkg}/dist-tags[/{tag}]` | `pull` / `push` | dist-теги (`latest` удалить нельзя) |
| `PUT /-/user/org.couchdb.user:{name}` | — | `npm login --auth-type=legacy`: проверка пароля, ответ `{"token":"<base64 логин:пароль>"}` |
| `GET /-/whoami`, `GET /-/ping`, `GET /-/v1/search?text=` | `pull` | служебные |
| `POST /-/npm/v1/security/advisories/bulk` | `pull` | `npm audit` по данным OSV |

Метаданные пакета (`dependencies`, `bin`, `engines` и т. д.) берутся из `package.json` внутри тарбола, а не из
документа клиента. Прокси (`npm_proxy_url`): пакеты, которых нет в проекте, запрашиваются у upstream
(сокращённый packument, кэш 2 минуты в памяти и копия в хранилище на случай недоступности upstream), ссылки
на тарболы переписываются на Anchorage, тарбол при первом скачивании проверяется по `integrity` и сохраняется
(`502` при несовпадении). Имена с опубликованными в проекте версиями и все имена их scope upstream не
запрашиваются. В аудит пишутся `push`, `delete`, `proxy_fetch`, `npm_dist_tag`, `npm_deprecate`,
`npm_unpublish`, `npm_login`.

---

## Поиск

### `GET /api/v1/search?q=&format=&category=&limit=`
Поиск компонентов по подстроке имени во всех проектах, где у вызывающего есть `read`
(анонимы — только публичные; пользователи — также внутренние). `category` — как в списке артефактов
(`images|packages`). `limit` — по умолчанию 100, максимум 500.

```sh
curl -s -u alice:ПАРОЛЬ "$A/api/v1/search?q=log&format=go"
```
```json
{"items":[{"id":7,"project":"team","format":"go","name":"example.com/log","version":"v1.2.0", ...}],"total":1}
```

---

## Аудит

### `GET /api/v1/audit`
Без `project` — весь журнал (Админ, DevOps, DevSecOps, InfoSec). С `project` — события проекта (нужно `manage`
или одна из этих ролей, роботам недоступно).
В отличие от остальных эндпоинтов здесь невидимый или несуществующий проект даёт `403` (`401` для анонима),
а не `404`; админ на несуществующий проект получает `404`.

Параметры (все необязательные, комбинируются через «И»):

| Параметр | Значение |
|---|---|
| `project` | имя проекта |
| `category` | `actions` — действия, `logins` — входы и выходы (`login`, `login_failed`, `logout`, `sso_login`, `sso_login_failed`, `ldap_login`, `ldap_login_failed`); пусто или `all` — всё |
| `user` | подстрока имени пользователя / робота |
| `action` | точные имена действий через запятую (`push,delete`) |
| `q` | подстрока в `resource` или `detail` (символы `%` и `_` ищутся буквально) |
| `from`, `to` | границы времени включительно: RFC 3339 (`2026-10-01T00:00:00Z`) или дата `YYYY-MM-DD` (для `to` — до конца дня, UTC) |
| `page`, `page_size` | страница (с 1) и её размер (по умолчанию 50, максимум 500; `limit` — синоним `page_size`) |

Ответ (новые записи первыми):

```sh
curl -s -u "$ADMIN" "$A/api/v1/audit?category=logins&user=alice&from=2026-10-01&page=1&page_size=50"
curl -s -u alice:ПАРОЛЬ "$A/api/v1/audit?project=team&action=lifecycle_delete"
```
```json
{"items":[{"id":120,"at":"...","username":"alice","project_id":1,"action":"create_robot",
  "resource":"robot$team+ci","detail":"team:read,pull,push"}],
 "total":1,"page":1,"page_size":50}
```

Совместимость: `?legacy=1` возвращает прежний формат — массив последних `limit` записей (по умолчанию 100,
максимум 1000) без фильтров.

Записываемые действия: `create_project`, `update_project`, `delete_project`, `add_member`, `update_member`,
`remove_member`, `create_robot`, `update_robot`, `refresh_robot_secret`, `delete_robot`, `create_user`,
`update_user`, `delete_user`, `change_password`, `delete`, `gc`, `create_group`, `update_group`, `delete_group`
(без `project_id`, видны только в общем журнале), `set_project_group`, `set_composer_proxy`, а также `push` и `scan`
от модулей форматов и сканера; эксплуатация: `update_settings`, `retention` (пользователь `system`, сколько
удалено), `update_lifecycle`, `lifecycle_delete` (каждый удалённый манифест), `lifecycle_run`,
`lifecycle_manual_run`, `create_notification_channel`, `update_notification_channel`,
`delete_notification_channel`, `test_notification_channel`, `update_notifications`, `export_vulnerabilities`;
проекты: `set_project_kind`, `set_project_visibility`, `set_npm_proxy`, `set_go_proxy`, `project_owner`; роботы: `rename_robot`;
импорт и слежения: `image_import_start` (запрос), `image_import` (итог задачи), `watch_create`, `watch_update`,
`watch_delete`, `upstream_new_version` (пользователь `system`); пакеты: `proxy_fetch`, `composer_release_name`,
`npm_dist_tag`, `npm_deprecate`, `npm_unpublish`, `npm_login`; входы — см. `category=logins` и раздел «Вход и
сеансы».

---

## Настройки эксплуатации (админ)

### `GET /api/v1/admin/settings`, `PUT /api/v1/admin/settings`

```json
{"audit_retention_days":365,"scan_report_retention_days":180,"notification_log_retention_days":90,
 "lifecycle_default":{"enabled":false,"keep_days":90,"keep_min":10,"exclude_tags":["latest"],"include_tags":[]},
 "lifecycle_interval_hours":24,"ui_language":"ru","robot_name_prefix":"robot$","robot_name_separator":"+"}
```

`PUT` — частичное обновление: меняются только переданные ключи, `lifecycle_default` объединяется по полям
(`exclude_tags` заменяется целиком). Неизвестные ключи и значения вне диапазона → `400`, ничего не меняется.

| Поле | Диапазон | Смысл |
|---|---|---|
| `audit_retention_days` | 0–36500 | хранить записи аудита N дней (0 — всегда) |
| `scan_report_retention_days` | 0–36500 | хранить отчёты сканирования N дней; последний отчёт артефакта и последний успешный не удаляются никогда (на них опираются политика блокировки и интерфейс); `pending`/`running` не удаляются |
| `notification_log_retention_days` | 0–36500 | хранить журнал уведомлений N дней |
| `lifecycle_default` | см. ниже | правило очистки образов для проектов в режиме `inherit` |
| `lifecycle_interval_hours` | 1–720 | как часто запускать очистку образов по расписанию |
| `ui_language` | `ru`, `en` | язык интерфейса по умолчанию |
| `robot_name_prefix` | 2–32 символа `[a-z0-9._-]`, с буквы, в конце `-`, `_`, `.` или `$` | префикс имени новых роботов (по умолчанию `robot$`) |
| `robot_name_separator` | `+` или 1–3 символа из `-`, `_`, `.` | разделитель проекта и имени (по умолчанию `+`) |

Шаблон имени робота: системный робот — `<prefix><name>`, проектный — `<prefix><project><separator><name>`.
Новый шаблон действует только на новых роботов; существующие переименовывает отдельный вызов
`POST /api/v1/admin/robots/rename`. Префикс, с которого начинаются имена существующих пользователей, → `409`
(в сообщении — до 5 таких имён); после сохранения пользователей с таким префиксом (и с `robot$`) создать нельзя.

Очистка старых записей выполняется раз в час (и при старте); если что-то удалено, в аудит пишется `retention`.

---

## Лимиты и квоты (админ)

Лимиты запросов, лимиты сессий загрузки Docker и квота проекта по умолчанию меняются на лету, без перезапуска:
значения из веб-интерфейса переопределяют конфигурацию сервера (`limits.*`, `projects.default_quota_bytes`),
а лимиты проекта — глобальные значения для этого проекта. Во всех числах `0` — наследовать (конфигурацию или
глобальное значение), отрицательное — без ограничения (сохраняется как `-1`). Другие реплики подхватывают изменения
в течение 15 секунд. Изменения пишутся в аудит (`update_limits`).

### `GET /api/v1/admin/limits`, `PUT /api/v1/admin/limits` (админ)

Ответ: `settings` — сохранённые значения, `base` — значения конфигурации, `effective` — действующие (`0` — без
ограничения), `throttled` — число отказов `429` с момента запуска по причинам (`ip_rate`, `rate`, `ip_concurrency`,
`concurrency`, `ip_uploads`). `PUT` принимает поля `settings` (или весь ответ `GET`) и меняет только переданные:

| Поле | Что ограничивает |
|---|---|
| `enabled` | `true` / `false` — включить / аварийно выключить лимиты запросов; `null` — как в конфигурации |
| `ip_rps`, `ip_burst` | запросов в секунду и всплеск с одного IP (до входа) |
| `max_concurrent_per_ip`, `max_uploads_per_ip` | одновременных запросов и загрузок с одного IP |
| `max_concurrent` | одновременных запросов на реплику |
| `api_rps` / `api_burst`, `registry_rps` / `registry_burst`, `expensive_rps` / `expensive_burst` | бюджеты на пользователя или робота: REST API, реестр и пакеты, тяжёлые операции |
| `robot_factor`, `user_factor` | множители бюджетов (`0` — как в конфигурации; отрицательные — `400`) |
| `upload_sessions_per_principal`, `upload_sessions_per_project` | одновременных сессий загрузки Docker на пользователя/робота в проекте и на проект |
| `default_project_quota_bytes` | квота проектов без своей (`quota_bytes: 0`), байты |

```bash
curl -s -u admin:ПАРОЛЬ -X PUT $A/api/v1/admin/limits -H 'Content-Type: application/json' \
  -d '{"max_uploads_per_ip":512,"default_project_quota_bytes":214748364800}'
```

### `GET /api/v1/projects/{name}/limits` (`settings`), `PUT` (`manage_projects`)

Лимиты проекта: `registry_rps`, `registry_burst` — бюджет каждого пользователя или робота на реестр Docker и
репозитории пакетов этого проекта (отдельный от глобального, без множителей); `upload_sessions_per_principal`,
`upload_sessions_per_project` — сессии загрузки Docker. Ответ также содержит `effective` (действующие значения),
`global` (глобальные для сравнения) и `can_edit`. Менять лимиты проекта могут только администраторы и DevOps
(`manage_projects`): администратор проекта получает `403`, потому что лимиты ослабляют защиту сервера.

```bash
curl -s -u admin:ПАРОЛЬ -X PUT $A/api/v1/projects/likezaim67/limits -H 'Content-Type: application/json' \
  -d '{"registry_rps":1000,"upload_sessions_per_principal":1024}'
```

---

## Жизненный цикл образов (очистка, как retention в Harbor)

Правило применяется к каждому Docker-репозиторию проекта отдельно:

1. манифесты упорядочиваются по последнему push (время загрузки манифеста или последнего перемещения на
   него тега);
2. `keep_min` самых новых **всегда** остаются, даже если они старше `keep_days` («если новых нет — сколько
   копий оставить»);
3. остальные удаляются, если последний push старше `keep_days` дней (`keep_days: 0` — без ограничения по
   возрасту, т. е. ничего не удаляется);
4. манифест с тегом, подходящим под любой шаблон `exclude_tags` (`*` — любая последовательность символов,
   регистр учитывается: `latest`, `release-*`, `v*.*`), не удаляется никогда;
5. дочерние манифесты мультиархитектурного индекса сами не удаляются и не считаются в `keep_min`: они
   удаляются вместе с индексом, если у них нет своего тега и их не использует другой (оставшийся) индекс;
   для вложенных индексов — на всех уровнях (дочерние удаляются явно после родителей, в порядке вложенности);
6. подписи / аттестации / SBOM — манифесты с `subject` и манифесты с тегом старой схемы cosign
   `sha256-<hex>.sig|.att|.sbom` (субъект — `sha256:<hex>`) — не ранжируются и не считаются в `keep_min`.
   Такой манифест оставляемого образа не удаляется никогда (с любыми тегами); манифест удаляемого образа
   удаляется вместе с ним, если ни один его тег не подходит под `exclude_tags` (сам тег cosign не защищает).
   Если субъекта в репозитории нет, манифест ранжируется как обычный.

Если задан `include_tags` (те же шаблоны, что и у `exclude_tags`), правило охватывает **только** манифесты,
у которых есть тег под одним из шаблонов (например `*dev*`, `team-dev*`) — ротация выбранных образов; все
прочие, включая манифесты без тегов, не трогаются, а `keep_days`, `keep_min` и `exclude_tags` действуют внутри
этого подмножества. Пустой `include_tags` — правило охватывает весь проект.

Удаление идёт тем же путём, что `DELETE /v2/<name>/manifests/<digest>`: удаляются строка артефакта, его теги,
отчёты сканирования и ссылки на блобы; каждый манифест верхнего уровня пишется в аудит как `lifecycle_delete`,
итог — `lifecycle_run` («удалено манифестов: N (с дочерними: M)»). Место в
хранилище освобождается следующей сборкой мусора (`gc.interval` или `POST /api/v1/system/gc`). Пакеты
(PyPI, Composer, Go) правило **не затрагивает**.

### `GET /api/v1/projects/{name}/lifecycle` (`settings`)
```json
{"mode":"inherit","keep_days":90,"keep_min":10,"exclude_tags":["latest"],"include_tags":[],
 "effective":{"enabled":false,"keep_days":90,"keep_min":10,"exclude_tags":["latest"],"include_tags":[]},
 "global":{"enabled":false,"keep_days":90,"keep_min":10,"exclude_tags":["latest"],"include_tags":[]}}
```
`mode`: `inherit` — действует `lifecycle_default` из глобальных настроек; `custom` — свои значения проекта
(включено); `disabled` — в проекте ничего не удаляется. `effective` — итоговое правило, `global` — текущее
глобальное. Свои значения сохраняются и при `inherit` / `disabled`.

### `PUT /api/v1/projects/{name}/lifecycle` (`settings`)
Частичное обновление `{mode?, keep_days?, keep_min?, exclude_tags?, include_tags?}` (поля `effective` / `global` можно
прислать обратно — они игнорируются). Ответ — как у `GET`. Ошибки проверки → `400`.

### `POST /api/v1/projects/{name}/lifecycle/preview` (`settings`)
Что удалит правило сейчас. Тело необязательно; если передать `{mode?, keep_days?, keep_min?, exclude_tags?, include_tags?}`,
расчёт идёт по этим (ещё не сохранённым) значениям.
```json
{"enabled":true,"policy":{"enabled":true,"keep_days":30,"keep_min":1,"exclude_tags":["latest"],"include_tags":["*dev*"]},
 "delete":[{"repository":"app","digest":"sha256:…","tags":["1.0"],"pushed_at":"2026-03-01T10:00:00Z","size":31457280},
           {"repository":"app","digest":"sha256:…","tags":[],"pushed_at":"…","size":1024,"child":true}],
 "keep":12,"freed_bytes":28311552}
```
`child: true` — дочерний манифест, уходящий вместе с индексом; `referrer: true` — подпись/SBOM удаляемого
образа. `freed_bytes` — оценка: слои и тела манифестов, на которые не ссылаются оставшиеся манифесты проекта
(слои, общие с другими проектами, на диске останутся). Расчёт идёт и при выключенном правиле (`enabled: false`).

### `POST /api/v1/admin/lifecycle/run` (админ)
Тело `{"dry_run": true|false}` (без тела — `false`). Обрабатывает все проекты с образами и включённым
итоговым правилом; по расписанию то же делается каждые `lifecycle_interval_hours` от имени `system`.
```json
{"dry_run":true,"deleted":3,"freed_bytes":52428800,
 "projects":[{"project":"svc","policy":{…},"deleted":3,"kept":10,"freed_bytes":52428800,
              "items":[…только при dry_run…],"error":""}]}
```

---

## Уведомления

Каналы: `telegram`, `slack`, `bitrix24`, `webhook`. Глобальные каналы (админ) получают события всех проектов,
у которых включено `inherit_global`; каналы проекта (`settings`) — только события своего проекта.

События (`events`): `scan_vulnerable` — сканирование завершилось и нашлись уязвимости с оценкой
`score >= min_score` (одно сообщение на отчёт и канал, повторно по тому же отчёту не отправляется);
`policy_block` — скачивание заблокировано политикой уязвимостей (не чаще раза в час на артефакт);
`upstream_new_version` — слежение нашло новую версию образа или пакета (см. «Импорт образов и слежение за
версиями»).

Сообщение (на русском): проект, образ/пакет, число находок по уровням (с оценкой не ниже порога канала),
максимальная оценка, 5 самых опасных CVE с оценками и исправленными версиями, ссылка на артефакт в
интерфейсе (`external_url`). Telegram — `parse_mode=HTML`, Slack — mrkdwn, Битрикс24 — BB-код, все
пользовательские строки экранируются.

### Канал
```json
{"id":3,"project":null,"type":"telegram","name":"ИБ","enabled":true,"min_score":7.0,
 "events":["policy_block","scan_vulnerable"],
 "config":{"bot_token":{"set":true},"chat_id":"-1001234567890","message_thread_id":null},
 "created_at":"…","updated_at":"…"}
```

| `type` | `config` (секреты отмечены *) |
|---|---|
| `telegram` | `bot_token`* (`123456:ABC…` от @BotFather), `chat_id` (число или `@канал`), `message_thread_id` (тема форума, необязательно) |
| `webhook` | `url` (http/https), `secret`* (ключ HMAC), `headers` (необязательно, до 10 заголовков; значения — секреты*) |
| `slack` | `webhook_url`* (Incoming Webhook, только https) |
| `bitrix24` | `webhook_url`* (входящий вебхук `https://portal.bitrix24.ru/rest/1/<ключ>/`, только https, право `im`), `dialog_id` (`chat123` или id пользователя) |

Секреты хранятся зашифрованными (`secret_key`) и **никогда не возвращаются**: вместо значения — `{"set": true|false}`.
При `PUT` секрет сохраняется, если поле не передано, равно `null` или передан этот объект; строка заменяет его.
Значения `headers` возвращаются так же: `{"Authorization":{"set":true}}`. При `PUT` без `headers` все заголовки
сохраняются; переданный объект задаёт полный набор: строка — новое значение, `null` или `{"set":true}` —
прежнее значение этого заголовка (для неизвестного имени — `400`), отсутствующие имена удаляются, `{}`/`null`
удаляют все. Адреса `webhook_url` (Slack, Битрикс24) и `url` сохраняются в каноническом виде.
Если у webhook меняется получатель (схема, хост или порт `url`), при заданном `secret` его нужно передать
строкой заново (пустая строка отключает подпись), а `headers` — передать со значениями-строками (или `{}`);
иначе `400`.
`min_score` — 0–10 (по умолчанию 7.0), `events` по умолчанию `["scan_vulnerable"]`, `name` — 1–100 символов,
не больше 50 каналов на проект (и 50 глобальных). Тип канала изменить нельзя.

Webhook получает `POST` с JSON:
```json
{"event":"scan_vulnerable","project":"svc",
 "artifact":{"format":"docker","name":"app","version":"sha256:…","digest":"sha256:…","tags":["1.4.2"]},
 "summary":{"CRITICAL":1,"HIGH":2,"MEDIUM":0,"LOW":0,"UNKNOWN":0},"total":3,"max_score":9.8,"min_score":7,
 "vulnerabilities":[{"id":"CVE-2026-1","score":9.8,"severity":"CRITICAL","package":"openssl",
                     "installed":"3.0.0","fixed":"3.0.9","url":"https://…"}],
 "link":"https://registry.example/#/projects/svc/images?digest=…&repo=app","sent_at":"2026-10-22T10:00:00Z"}
```
`vulnerabilities` — до 20 находок по убыванию оценки. Для `policy_block` добавляются `reason` и `principal`,
для тестового сообщения — `"event":"test","test":true`. Заголовки: `X-Anchorage-Event`;
`X-Anchorage-Delivery: <uuid>` (одинаковый у повторов одной доставки — для отбрасывания дубликатов); при
заданном `secret` — `X-Anchorage-Signature: t=<unix-время>,v1=<hex(HMAC-SHA256(secret, "<t>." + тело))>`
(подписывается каждая попытка со своим временем). Получатель вычисляет HMAC по сырому телу, сравнивает с `v1`
за постоянное время и отклоняет запросы, у которых `t` отличается от его часов больше чем на 5 минут (пример —
в руководстве, раздел «Проверка подписи вебхука»). Прежний формат `sha256=<hex>` не отправляется.
Битрикс24: `POST <webhook_url>im.message.add.json` с `{"DIALOG_ID", "MESSAGE"}`.

Доставка асинхронная: очередь на 1000 событий (при переполнении событие отбрасывается с записью в лог
сервера), до 3 повторов с паузой 1/2/4 с при сетевых ошибках, `429` и `5xx` (ошибки `4xx` не повторяются),
таймаут попытки 10 с. Редиректы не выполняются. Защита от SSRF: соединения открываются только с публичными
адресами (проверка после DNS, включая повторные попытки), `slack` и `bitrix24` — только https; для webhook
во внутреннюю сеть включите `notifications.allow_private_webhooks` / `ANCHORAGE_NOTIFY_ALLOW_PRIVATE=true`.
Адрес Telegram Bot API задаётся `notifications.telegram_api_url` (доверенный, проверка адреса к нему не
применяется).

### Глобальные каналы (админ)
- `GET /api/v1/admin/notifications/channels` → `[канал]`
- `POST /api/v1/admin/notifications/channels` `{type, name, enabled?, min_score?, events?, config}` → `201` канал
- `PUT /api/v1/admin/notifications/channels/{id}` (частично, без `type`) → канал
- `DELETE /api/v1/admin/notifications/channels/{id}` → `204`
- `POST /api/v1/admin/notifications/channels/{id}/test` → `{"status":"sent"}` или `{"status":"failed","error":"HTTP 403 Forbidden"}` (одна попытка; пишется в журнал как `test`)
- `GET /api/v1/admin/notifications/log?limit=100` → журнал всех доставок

### Каналы проекта (`settings`)
Те же маршруты под `/api/v1/projects/{name}/notifications/channels[/{id}[/test]]` (канал другого проекта или
глобальный → `404`), а также:
- `GET /api/v1/projects/{name}/notifications` → `{"inherit_global": true}`; `PUT` с тем же телом — использовать
  ли глобальные каналы для событий проекта (по умолчанию да);
- `GET /api/v1/projects/{name}/notifications/log?limit=` — доставки каналов проекта. Доставки глобальных
  каналов (в том числе о событиях этого проекта) и их ошибки есть только в журнале администратора.

В `error` журнала сохраняется только статус ответа (`HTTP 403 Forbidden`) или причина сетевой ошибки без
адреса запроса; тело ответа получателя не сохраняется (для Telegram и Битрикс24 — только поле ошибки их API,
одной строкой до 200 символов).

Журнал:
```json
[{"at":"…","channel_id":3,"channel_name":"ИБ","type":"telegram","event":"scan_vulnerable",
  "artifact":"docker:svc/app@sha256:…","artifact_id":42,"status":"sent","error":""}]
```
`status`: `sent`, `failed` (в `error` — причина, секреты вырезаны), `skipped` (уже отправлено по этому отчёту).

---

## Импорт образов и слежение за версиями

### Импорт: `POST /api/v1/projects/{name}/imports` (`push`)

Сервер копирует образ из внешнего реестра в проект (как `skopeo copy`): манифест или индекс, конфиги и слои
скачиваются с проверкой sha256 и сохраняются тем же путём, что `docker push` (теги, дочерние манифесты,
платформы, аудит `push`, сканирование при загрузке). Задача выполняется в фоне — ответ `202` сразу.

```json
{"source":"docker.io/library/nginx:1.27",
 "target_repository":"nginx", "target_tag":"1.27",
 "platforms":["linux/amd64","linux/arm64"],
 "credentials":{"username":"bot","password":"…"},
 "watch":true, "auto_import":false}
```

* `source` — ссылка на образ: `nginx:1.27`, `nginx` (= `docker.io/library/nginx:latest`),
  `ghcr.io/org/app@sha256:…`, `quay.io/org/app:v1`, `registry.k8s.io/pause:3.10`. Docker Hub: `docker.io`,
  `index.docker.io`, `registry-1.docker.io` — одно и то же, однокомпонентные имена получают `library/`.
* `target_repository` — по умолчанию имя образа (`nginx` для официальных образов Docker Hub, иначе путь
  целиком: `bitnami/redis`, `org/app`); `target_tag` — по умолчанию тег источника (при импорте только по
  digest без `target_tag` манифест сохраняется без тега).
* `platforms` — `"all"` (по умолчанию) или список `os/arch[/variant]`; `linux/arm64` совпадает и с
  `linux/arm64/v8`. Для индекса с фильтром сохраняется новый индекс только с выбранными манифестами
  (и аттестациями `vnd.docker.reference.digest` выбранных), поэтому его digest отличается от исходного; без
  фильтра индекс сохраняется байт в байт.
* `credentials` — необязательно; используются только этой задачей (Basic или обмен на Bearer-токен по
  `WWW-Authenticate`), **не сохраняются** ни в базе, ни в журналах.
* `watch` — после успешного импорта создать (или обновить) слежение за новыми версиями этого репозитория;
  `auto_import` — новые версии этим слежением импортировать автоматически (действует только вместе с `watch: true`).

Ответ `202` (задача; так же выглядят `GET`):
```json
{"id":7,"project":"svc","project_id":1,"source":"docker.io/library/nginx:1.27",
 "target_repository":"nginx","target_tag":"1.27","platforms":["linux/amd64","linux/arm64"],
 "watch":true,"watch_id":3,"status":"done","error":"",
 "bytes_total":40213345,"bytes_done":40213345,"blobs_total":14,"blobs_done":14,"blobs_skipped":2,
 "manifest_digest":"sha256:…","source_digest":"sha256:…","created_by":"alice",
 "created_at":"…","started_at":"…","finished_at":"…","repository_link":"#/projects/svc/images/nginx"}
```
`status`: `queued` → `running` → `done` | `failed` (`error` — причина: квота, `imports.max_bytes`, несовпадение
digest, отказ реестра, недоступный адрес, прерывание перезапуском). `blobs_skipped` — блобы, которые уже были
в проекте (не скачивались). `manifest_digest` — сохранённый манифест/индекс, `source_digest` — исходный.

Ошибки запроса: `400` (неверная ссылка, тег, платформы; проект — репозиторий пакетов), `403` (нет `push`;
реестр не в `imports.allowed_registries`; адрес реестра внутренний), `401` анониму, `501` — импорт не подключён.
`watch_id`, `started_at`, `finished_at` появляются, когда заданы.

### `POST /api/v1/projects/{name}/imports/inspect` (`push`)

`{"source":"…","credentials":{…}}` → описание источника без импорта (окно «Проверить» в интерфейсе):
```json
{"source":"docker.io/library/redis:7.4","digest":"sha256:…","media_type":"application/vnd.oci.image.index.v1+json",
 "index":true,"platforms":[{"platform":"linux/amd64","digest":"sha256:…","size":41234567}],
 "attestations":6,"size":290000000,"max_bytes":10737418240,"target_repository":"redis","target_tag":"7.4"}
```
`size` — сумма манифестов, конфигов и слоёв всех платформ (без аттестаций). `target_repository`/`target_tag` —
значения по умолчанию для импорта (`""`, если имя недопустимо в проекте). Ошибки: `400` — неверная ссылка,
`403` — реестр не разрешён или адрес внутренний, `404` — образа нет во внешнем реестре, `424` — реестр отказал в
доступе (приватный образ — передайте `credentials`) или другая ошибка внешнего реестра (текст в `error`).

### `GET /api/v1/projects/{name}/imports?limit=` (`read`), `GET /api/v1/imports/{id}` (`read`)

Последние задачи проекта, новые первыми (`{"items":[…]}`, `limit` — по умолчанию 50, максимум 500), и одна задача
(задача невидимого проекта → `404`).

### Слежения: `GET /api/v1/projects/{name}/watches?kind=&name=` (`read`)

```json
{"can_manage":true,"items":[
 {"id":3,"project_id":1,"project":"svc","kind":"image","format":"docker","name":"nginx",
  "upstream":"docker.io/library/nginx","policy":"semver","current":"1.27","current_digest":"sha256:…",
  "latest":"1.28","latest_digest":"","latest_link":"https://hub.docker.com/_/nginx/tags?name=1.28",
  "last_notified":"1.28","last_checked":"…","last_error":"","enabled":true,"auto_import":false,
  "new_version":"1.28","created_by":"alice","created_at":"…","updated_at":"…"}]}
```
`new_version` — найденная более новая версия (`"<тег>@<digest>"` для `policy=digest`), пусто — актуально.
`can_manage` — может ли вызывающий создавать и менять слежения проекта. Фильтры `kind` (`image`, `package`) и
`name` — точные. `last_checked` отсутствует до первой проверки.

### `POST /api/v1/projects/{name}/watches` (`push` или «Политика безопасности»)

Образ:
```json
{"kind":"image","repository":"nginx","upstream":"docker.io/library/nginx:1.27","policy":"semver","auto_import":false}
```
`upstream` — исходный образ с текущим тегом (или `current` отдельно); реестр должен быть в
`imports.allowed_registries`. `policy`: `semver` (по умолчанию для тегов-версий) — более новый тег того же вида
(число компонентов и суффикс: `1.27` → `1.28`, `1.27-alpine` → `1.28-alpine`; пре-релизы — только если текущий
тег пре-релиз); `digest` (по умолчанию для `latest` и т. п.) — тег стал указывать на другой digest (первая
проверка запоминает текущий). `repository` — репозиторий в проекте (по умолчанию — как у импорта), в проекте
типа `packages` слежение за образом невозможно (`400`).

Пакет:
```json
{"kind":"package","format":"pypi","name":"requests","upstream":"","current":"2.31.0"}
```
`format`: `pypi`, `composer`, `npm`, `go`. `upstream`: пусто — прокси проекта (`composer_proxy_url`,
`npm_proxy_url`, `go_proxy_url`) или публичный реестр формата (`https://pypi.org`, `https://repo.packagist.org`,
`https://registry.npmjs.org`, `https://proxy.golang.org`); адрес https из `watch.package_hosts` (и списков
`composer_proxy.allowed_hosts` / `npm_proxy.allowed_hosts` / `go_proxy.allowed_hosts`); `"anchorage"` — версии, опубликованные в
публичных/внутренних проектах Anchorage. Текущая версия — максимум из `current`, версий пакета в проекте и (для
`anchorage`) версий, скачанных роботами проекта; если её нет, первая проверка берёт новейшую стабильную.
Версии — PyPI JSON API (без yanked), Packagist p2 (без dev-веток), npm packument (без deprecated), GOPROXY
`@v/list`. Для пакетов `policy` всегда `semver`, `auto_import` не действует; `upstream` `"local"` и `"hosted"` —
синонимы `"anchorage"`.

`201` — слежение, `400` — неверные поля, `403` — реестр не в `imports.allowed_registries`, `409` — проект уже
следит за этим именем и источником, `501` — слежения не подключены.

### `PUT /api/v1/projects/{name}/watches/{id}`, `DELETE …/watches/{id}` (`push` или «Политика безопасности»)

`PUT` принимает `current`, `policy`, `auto_import`, `enabled` (любой набор); ответ — слежение. Смена `current` или
`policy` сбрасывает запомненный digest. `DELETE` → `204`. Слежение другого проекта → `404`.

### `POST /api/v1/watches/{id}/check` (`push` или «Политика безопасности»)

Проверить сейчас: `{"watch":{…},"new":"1.28","notified":true,"import_id":12}`; поля `import_id` и `error` есть,
только когда заданы (ошибка проверки не меняет статус ответа — `200` с `error`). `notified` — это
обращение отправило уведомление (по одной версии уведомление уходит один раз — и при плановой проверке, и при
ручной), `import_id` — запущенный автоимпорт.

### `GET /api/v1/watches?kind=&format=&name=`

Слежения за образом/пакетом во всех проектах, где у вызывающего есть `read` (значки на страницах пакетов):
`{"items":[…]}`. Все три параметра обязательны (`kind`: `image`|`package`, `format`, `name`), иначе `400`.

### Ответственный: `GET /api/v1/projects/{name}/owner` (`read`), `PUT` (`settings`)

`PUT {"username":"olga"}` (пустая строка снимает) → `{"owner":{"user_id":5,"username":"olga","display_name":"Ольга Иванова"}}`;
без ответственного — `{"owner":null}`; несуществующий пользователь → `400`. `GET` отвечает так же. Аудит —
`project_owner`. Упоминается в уведомлениях `upstream_new_version`.

### Уведомление `upstream_new_version`

Каналы, подписанные на событие (свои каналы проекта и унаследованные глобальные), получают сообщение один раз
на новую версию каждого слежения; порог `min_score` к событию не применяется. Webhook (подпись и заголовки —
как у остальных событий):
```json
{"event":"upstream_new_version","project":"svc",
 "artifact":{"format":"docker","name":"nginx","version":"1.28","digest":""},
 "summary":{"CRITICAL":0,"HIGH":0,"MEDIUM":0,"LOW":0,"UNKNOWN":0},"total":0,"max_score":null,"min_score":0,
 "vulnerabilities":[],"link":"https://registry.example/#/projects/svc/images?repo=nginx",
 "upstream":{"watch_id":3,"kind":"image","format":"docker","name":"nginx","upstream":"docker.io/library/nginx",
             "policy":"semver","current":"1.27","new":"1.28",
             "upstream_link":"https://hub.docker.com/_/nginx/tags?name=1.28",
             "owner":"olga","owner_name":"Ольга Иванова","owner_email":"olga@example.com","auto_import":false},
 "sent_at":"…"}
```
Для `policy=digest` в `upstream` есть `current_digest` и `new_digest` (`current` = `new` = тег).
Поля `upstream_link`, `owner`, `owner_name`, `owner_email` и `auto_import` опускаются, если пусты (нет
ответственного — нет `owner*`); `upstream` пуст для пакетов из Anchorage. `link` — страница репозитория образа или
пакета в интерфейсе (пусто без `external_url`).

## Отчёты об уязвимостях

### `GET /api/v1/reports/vulnerabilities?type=images|packages&project=&min_score=&severity=&format=csv|json`
Выгрузка находок последнего **успешного** сканирования каждого артефакта в проектах, доступных вызывающему
на чтение (админ — все; аноним — `401`). `type` — `images` (по умолчанию) или `packages`; `project` —
только этот проект (`404`, если не виден); `min_score` — 0–10 (находки без оценки при `min_score > 0` не
попадают); `severity` — уровни через запятую. `format` — `csv` (по умолчанию) или `json` (массив строк).
Не больше 100 000 строк (при обрезке — заголовок `X-Anchorage-Truncated: true`). Ответ —
`Content-Disposition: attachment; filename="vulnerabilities-<type>-<YYYY-MM-DD>.<format>"`; выгрузка
пишется в аудит (`export_vulnerabilities`).

Строка JSON:
```json
{"project":"svc","kind":"image","ecosystem":"docker","name":"app","version":"sha256:…","tags":["1.4.2"],
 "digest":"sha256:…","vuln_id":"CVE-2026-1","severity":"CRITICAL","score":9.8,"score_source":"nvd",
 "package":"openssl","installed_version":"3.0.0","fixed_version":"3.0.9","title":"…","url":"https://…",
 "scanned_at":"2026-10-22T10:00:00Z"}
```
`kind` — `image` / `package`, `ecosystem` — `docker`, `php`, `go`, `python`.

CSV рассчитан на Excel с русскими региональными настройками: UTF-8 с BOM, разделитель `;`, строки CRLF,
оценка с десятичной запятой (`9,8`), дата `YYYY-MM-DD HH:MM:SS` (UTC), заголовки на русском. Значения с `;`,
кавычками и переводами строк заключаются в кавычки; ячейки, начинающиеся с `=`, `+`, `-`, `@`, табуляции или
CR, получают префикс `'` (защита от CSV-инъекций формул).

### `GET /api/v1/reports/vulnerabilities/summary?type=&project=&min_score=&severity=`
Сводка для предпросмотра — те же фильтры, по одной строке на артефакт с подходящими находками (до 5000, по
убыванию максимальной оценки):
```json
{"items":[{"artifact_id":42,"project":"svc","kind":"image","ecosystem":"docker","name":"app",
           "version":"sha256:…","digest":"sha256:…","tags":["1.4.2"],
           "counts":{"CRITICAL":1,"HIGH":2,"MEDIUM":0,"LOW":0,"UNKNOWN":0},"total":3,"max_score":9.8,
           "scanned_at":"…"}],
 "artifacts":1,"vulnerabilities":3}
```

---

## Веб-интерфейс

Встроенный SPA доступен по `GET /` и `GET /ui/` (статика — `/ui/static/`). Вход по логину/паролю или имени/секрету
робота. Сеанс пользователя хранится в HttpOnly-cookie `anchorage_session`: скрипт токена не видит, вход общий для
всех вкладок и сохраняется после перезапуска браузера (в пределах срока сеанса). При загрузке интерфейс запрашивает
`GET /api/v1/me`; вход и выход в одной вкладке другие узнают через событие `storage` по ключу `anchorage.authEpoch`
в `localStorage` (счётчик без секретов) и перечитывают `/me`. Роботы сеансов не получают: их имя и секрет
хранятся в `sessionStorage` своей вкладки и передаются как HTTP Basic. В `localStorage` никогда не пишутся
пароли, секреты и токены.

Встроенная документация: `GET /ui/docs?lang=ru|en` → `[{"slug","title","file"}]`, `GET /ui/docs/{slug}?lang=` —
текст страницы (`text/markdown`, `404` для неизвестной). При `ui.anonymous_browse: false` анониму оба отвечают `401`.
