# Настройка клиентов Anchorage

Ниже `registry.example.com` — адрес Anchorage (значение `external_url`), `myproj` — имя проекта.
Все примеры используют **robot-аккаунты** — сервисные учётные записи для CI и машин разработчиков.
`$ANCHORAGE_TOKEN` — секрет робота (в CI — маскированная переменная), `ПАРОЛЬ` / `$ADMIN_PASSWORD` — пароль
пользователя; реальные значения в файлы и репозиторий не кладите.

## 0. Robot-аккаунт

Проектный robot создаётся администратором проекта (роль Project Admin) через REST API или UI:

```bash
curl -u "admin:$ADMIN_PASSWORD" -X POST https://registry.example.com/api/v1/projects/myproj/robots \
  -H 'Content-Type: application/json' \
  -d '{"name":"ci","description":"CI pipeline","duration_days":90,
       "permissions":[{"project":"myproj","actions":["pull","push"]}]}'
# => {"id":1,"name":"robot$myproj+ci","secret":"...","expires_at":"..."}
```

Секрет показывается **один раз**. Имя robot-а по умолчанию имеет вид `robot$<проект>+<имя>` (системного —
`robot$<имя>`); администратор может сменить шаблон, см. ниже. Символы `$` и `+` имени по умолчанию:

* в shell — всегда в одинарных кавычках: `'robot$myproj+ci'` (иначе `$myproj` подставится как переменная);
* внутри URL (`https://user:pass@host/...`) — кодируйте: `$` → `%24`, `+` → `%2B`, то есть `robot%24myproj%2Bci`.
  Так же кодируйте спецсимволы секрета (`/`, `:`, `@`, `%`).

Для чтения пакетов хватает действия `pull`, для публикации нужен `push`, для удаления — `delete`.

**Общие репозитории пакетов.** Проектный робот **проекта сервиса** (`kind: service`) может читать и
скачивать (`read`, `pull`) пакеты из любого **внутреннего** репозитория пакетов (`kind: packages`,
`internal: true`), например `shared`, без дополнительных прав: в CI сервиса для `pip` / `composer` / `go`
используйте того же робота, что и для `docker push` (адреса — `/repository/<формат>/shared/...`).
Публиковать в такой репозиторий робот не может, приватные репозитории пакетов и чужие проекты ему недоступны.
Скачивания такого робота записываются за его проектом (раздел UI «Пакеты» → «Используют»).
Анонимный доступ (без учётных данных) разрешён только на `pull` из **публичных** проектов; на приватные
проекты Anchorage отвечает `401` с заголовком `WWW-Authenticate: Basic realm="Anchorage"`.

Существование приватного проекта не раскрывается. Аноним получает `401` с Basic-challenge как на приватный,
так и на несуществующий проект. Аутентифицированный пользователь или robot без доступа к проекту получает `404`,
как на несуществующий. `403` получает только тот, кто видит проект (`read` или `pull`), но не имеет нужного
действия, например guest при загрузке.

Коды ответов, общие для всех форматов: `409` — такой файл/версия уже есть (версии неизменяемы, сначала удалите),
`412` — скачивание заблокировано политикой уязвимостей проекта, `413` — превышена квота проекта,
`400` — недопустимое имя, версия или имя файла (в том числе содержащие `..`).

### Имя робота в переменных CI

Шаблон имени задаёт администратор: «Администрирование → Настройки → Шаблон имени робота»
(`robot_name_prefix` / `robot_name_separator` в [REST API](api)). Готовые варианты:

| Шаблон | Имя робота `ci` проекта `myproj` | Экранирование |
|---|---|---|
| `robot$proj+name` (как Harbor, по умолчанию) | `robot$myproj+ci` | `'…'` в shell, `$$` в GitLab CI, `%24…%2B` в URL |
| `robot-proj-name` | `robot-myproj-ci` | не нужно |
| `robot_proj_name` | `robot_myproj_ci` | не нужно |
| `robot.proj.name` | `robot.myproj.ci` | не нужно |

Новый шаблон действует на **новых** роботов, существующие сохраняют имена (их можно переименовать отдельной
кнопкой — тогда обновите переменные CI). Точное имя всегда видно в UI (значок копирования ⧉) и в поле `name`
ответа API. Примеры ниже используют имя по умолчанию `robot$myproj+ci` — подставьте своё.

`docker login` для каждого шаблона (секрет — из переменной, в историю shell не попадает):

```bash
# robot$proj+name (по умолчанию): имя — в одинарных кавычках
echo "$ANCHORAGE_TOKEN" | docker login registry.example.com -u 'robot$myproj+ci' --password-stdin
# robot-proj-name
echo "$ANCHORAGE_TOKEN" | docker login registry.example.com -u robot-myproj-ci --password-stdin
# robot_proj_name
echo "$ANCHORAGE_TOKEN" | docker login registry.example.com -u robot_myproj_ci --password-stdin
# robot.proj.name
echo "$ANCHORAGE_TOKEN" | docker login registry.example.com -u robot.myproj.ci --password-stdin
# системный робот builder: robot$builder, robot-builder, robot_builder, robot.builder
```

Храните имя и секрет в переменных CI и передавайте их в команды в **двойных** кавычках: значение переменной
shell не раскрывает повторно, поэтому `"$ANCHORAGE_USER"` безопасно и для `robot$myproj+ci`. Пример для GitLab CI
(переменные `ANCHORAGE_USER` и `ANCHORAGE_TOKEN` — в Settings → CI/CD → Variables, токен — Masked):

```yaml
build:
  image: docker:27
  services: [docker:27-dind]
  script:
    - echo "$ANCHORAGE_TOKEN" | docker login registry.example.com -u "$ANCHORAGE_USER" --password-stdin
    - docker build -t "registry.example.com/myproj/myapp:$CI_COMMIT_SHORT_SHA" .
    - docker push "registry.example.com/myproj/myapp:$CI_COMMIT_SHORT_SHA"
```

GitLab сам раскрывает `$` в значениях переменных: `robot$myproj+ci` превратится в `robot+ci`. Для имени с `$`
снимите у переменной флажок **Expand variable reference** (значение берётся как есть) или, если имя задано
в `variables:` файла `.gitlab-ci.yml`, удвойте знак: `ANCHORAGE_USER: "robot$$myproj+ci"`. С шаблонами
`robot-proj-name`, `robot_proj_name`, `robot.proj.name` ничего этого не нужно.

Пошагово для GitLab CI без экранирования (шаблон `robot-proj-name`):

1. Администратор Anchorage выбирает «Администрирование → Настройки → Шаблон имени робота» → `robot-proj-name`
   (новые роботы получают имена вида `robot-myproj-ci`; старых можно переименовать кнопкой
   «Переименовать существующих роботов…»).
2. Администратор проекта создаёт робота `ci` (вкладка «Роботы», права `pull`, `push`) и копирует имя и секрет.
3. В GitLab: Settings → CI/CD → Variables → `ANCHORAGE_USER` = `robot-myproj-ci` (флажки не нужны),
   `ANCHORAGE_TOKEN` = секрет (Masked, Protected).
4. Пайплайн — тот же, что выше; имя можно задать и прямо в `.gitlab-ci.yml`:

```yaml
variables:
  ANCHORAGE_USER: robot-myproj-ci        # без $ — ничего не экранируется
build:
  image: docker:27
  services: [docker:27-dind]
  script:
    - echo "$ANCHORAGE_TOKEN" | docker login registry.example.com -u "$ANCHORAGE_USER" --password-stdin
    - docker build -t "registry.example.com/myproj/myapp:$CI_COMMIT_SHORT_SHA" .
    - docker push "registry.example.com/myproj/myapp:$CI_COMMIT_SHORT_SHA"
```

С шаблоном по умолчанию та же строка выглядит как `ANCHORAGE_USER: "robot$$myproj+ci"`. В URL (pip, go)
имена без `$` и `+` тоже не нужно кодировать: `https://robot-myproj-ci:${ANCHORAGE_TOKEN}@registry.example.com/...`.

---

## 1. Python: pip / twine

| Назначение | URL |
|---|---|
| Индекс для pip (PEP 503/691) | `https://registry.example.com/repository/pypi/myproj/simple/` |
| Загрузка (twine) | `https://registry.example.com/repository/pypi/myproj/` (или `.../legacy/`) |
| JSON API | `https://registry.example.com/repository/pypi/myproj/pypi/<name>/json` |

### Публикация через twine — `~/.pypirc`

```ini
[distutils]
index-servers =
    anchorage

[anchorage]
repository = https://registry.example.com/repository/pypi/myproj/
username = robot$myproj+ci
password = <секрет>
```

```bash
python -m build
twine upload -r anchorage dist/*
```

В CI вместо файла удобнее переменные окружения:

```bash
export TWINE_REPOSITORY_URL=https://registry.example.com/repository/pypi/myproj/
export TWINE_USERNAME='robot$myproj+ci'
export TWINE_PASSWORD="$ANCHORAGE_TOKEN"
twine upload dist/*
```

Повторная загрузка уже существующего файла вернёт `409 Conflict` (как на PyPI). Имена нормализуются
по PEP 503 (`My_Package` → `my-package`). Если передан `sha256_digest`, он сверяется с содержимым.

### Установка через pip — `pip.conf`

Файл: `~/.config/pip/pip.conf` (Linux/macOS), `%APPDATA%\pip\pip.ini` (Windows) или `/etc/pip.conf`.

```ini
[global]
index-url = https://robot%24myproj%2Bci:<секрет>@registry.example.com/repository/pypi/myproj/simple/
```

Или разово / в CI:

```bash
pip install --index-url "https://robot%24myproj%2Bci:${ANCHORAGE_TOKEN}@registry.example.com/repository/pypi/myproj/simple/" mypkg
# либо
export PIP_INDEX_URL="https://robot%24myproj%2Bci:${ANCHORAGE_TOKEN}@registry.example.com/repository/pypi/myproj/simple/"
```

Учётные данные можно не писать в URL, а положить в `~/.netrc` (pip его читает):

```
machine registry.example.com
login robot$myproj+ci
password <секрет>
```

Замечания:

* `extra-index-url` (смешивание с pypi.org) открывает риск *dependency confusion*; надёжнее держать
  все внутренние пакеты в одном индексе и фиксировать хэши (`pip install --require-hashes`).
* Если Anchorage работает по plain HTTP, добавьте `trusted-host = registry.example.com` в `[global]`.
* Удаление версии: `curl -u 'robot$myproj+ci:<секрет>' -X DELETE https://registry.example.com/repository/pypi/myproj/packages/<name>/<version>`
  (нужно действие `delete`).

---

## 2. PHP: Composer

| Назначение | URL |
|---|---|
| Репозиторий (composer v2) | `https://registry.example.com/repository/composer/myproj` |
| Загрузка zip | `PUT .../repository/composer/myproj/upload?version=1.2.0` или `PUT .../packages/<vendor>/<package>/<version>` |
| Удаление версии | `DELETE .../repository/composer/myproj/packages/<vendor>/<package>/<version>` |
| Снятие резерва имени (режим прокси) | `DELETE .../repository/composer/myproj/reservations/<vendor>/<package>` — см. «Прокси Packagist» |

### Подключение репозитория — `composer.json` проекта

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

Composer сам запросит `packages.json`, а затем метаданные `p2/<vendor>/<package>.json`
(dev-версии — `p2/<vendor>/<package>~dev.json`). Если пакеты должны браться *только* из Anchorage,
добавьте `{"packagist.org": false}` в `repositories`.

### Учётные данные — `auth.json`

Рядом с `composer.json` (не коммитьте!) или глобально `~/.composer/auth.json` (`$COMPOSER_HOME/auth.json`):

```json
{
    "http-basic": {
        "registry.example.com": {
            "username": "robot$myproj+ci",
            "password": "<секрет>"
        }
    }
}
```

То же одной командой: `composer config --global http-basic.registry.example.com 'robot$myproj+ci' "$ANCHORAGE_TOKEN"`.
В CI можно передать JSON целиком через переменную `COMPOSER_AUTH`.

При работе по plain HTTP добавьте в `config` проекта `"secure-http": false`.

### Публикация пакета

Архив должен содержать `composer.json` в корне или в единственной папке верхнего уровня (как zipball с GitHub).
Поле `name` обязательно; версия берётся из URL, затем из `?version=`, затем из поля `version` в `composer.json`.

```bash
composer archive --format=zip --file=widgets          # или: git archive --format=zip -o widgets.zip HEAD
curl -fsS -u 'robot$myproj+ci:'"$ANCHORAGE_TOKEN" -X PUT --data-binary @widgets.zip \
  "https://registry.example.com/repository/composer/myproj/upload?version=1.2.0"
```

В метаданных `dist.shasum` — SHA-1 архива, `dist.url` — абсолютная ссылка на основе `external_url`
(проверьте, что `external_url` совпадает с адресом, по которому клиенты ходят в Anchorage).

### Режим прокси Packagist (кэширующий прокси, как в Nexus)

Если у проекта задан URL «Прокси Packagist (Composer)», Composer-репозиторий проекта становится одновременно
hosted-репозиторием и кэширующим прокси upstream-репозитория (обычно `https://repo.packagist.org`).
Включается в UI (настройки проекта) или через API (нужна роль Project Admin):

```bash
curl -fsS -u admin:<пароль> -X PUT -H 'Content-Type: application/json' \
  -d '{"composer_proxy_url":"https://repo.packagist.org"}' \
  https://registry.example.com/api/v1/projects/myproj
```

Пустая строка (`"composer_proxy_url":""`) выключает прокси — репозиторий снова работает только как hosted.

`composer.json` проекта — весь трафик идёт через Anchorage, прямой доступ к packagist.org отключён:

```json
{
    "repositories": [
        { "type": "composer", "url": "https://registry.example.com/repository/composer/myproj" },
        { "packagist.org": false }
    ]
}
```

Как это работает:

* `packages.json` в режиме прокси **не содержит** `available-packages` (иначе Composer спрашивал бы только
  перечисленные там пакеты), поэтому Composer запрашивает `p2/<vendor>/<package>.json` для любого пакета.
* **Собственные (hosted) пакеты важнее upstream — всегда и целиком.** Если у имени `vendor/package` в проекте
  есть хотя бы одна загруженная вами (не скачанная через прокси) версия, Anchorage отдаёт **только** ваши
  версии этого пакета и к upstream за ним не обращается: upstream-версии не подмешиваются, даже с другими
  номерами, а `proxy-dist/<vendor>/<package>/...` для версий, которых нет среди ваших, отвечает `404`.
  Ранее закэшированные из upstream версии такого имени тоже скрываются — и в `p2`, и в `proxy-dist`, и в
  `dist/<vendor>/<package>/<version>.zip` (такая ссылка могла остаться в старом `composer.lock`): для них `404`.
  Это защита от dependency confusion: злоумышленник не сможет опубликовать в Packagist `acme/billing 1.99.0`
  и подменить ваш внутренний `acme/billing ^1.0`. То же описано в руководстве пользователя (GUIDE).
* **Имя остаётся зарезервированным и после удаления всех ваших версий.** Иначе чистка старых версий молча
  вернула бы имя upstream. Пока резерв не снят, `p2` для такого имени отвечает `404`, upstream не
  запрашивается, закэшированные из него версии не отдаются. Снять резерв (нужно право удаления в проекте,
  у имени не должно остаться загруженных версий — иначе `409`; аудит `composer_release_name`):

  ```sh
  curl -u "admin:$ADMIN_PASSWORD" -X DELETE https://registry.example.com/repository/composer/myproj/reservations/acme/billing
  ```

  Ответ `204`, `404` — если имя не было зарезервировано. Резерв удаляется и вместе с проектом.
* `p2/...json` (и `~dev.json`) для остальных имён: Anchorage берёт `<upstream>/p2/<vendor>/<package>.json`,
  разворачивает минифицированный формат Composer 2 (`"minified":"composer/2.0"`, `__unset`), объединяет
  с версиями, уже закэшированными из upstream (они побеждают при совпадении версии), и отдаёт
  неминифицированный JSON. У upstream-версий `dist.url` переписан на
  `.../repository/composer/myproj/proxy-dist/<vendor>/<package>/<version>.zip`
  (`shasum`/`reference` сохраняются), `source` оставлен — `--prefer-source` идёт напрямую в git.
* **Версии upstream принимаются только из безопасного алфавита**: `version` и `version_normalized` —
  `[A-Za-z0-9._+-]` (первый символ — буква или цифра, до 128 символов, без `..` и точки в конце), `/` — только
  в именах веток `dev-…` (`dev-feature/x`, без пустых сегментов). Остальные версии (например, ветка
  `dev-x'$(id)'`, которую автор пакета может создать в Packagist) не попадают в `p2`, `proxy-dist` для них
  отвечает `404` без обращения к upstream; в лог пишется одно предупреждение на пакет. Так в URL, ключи
  хранилища и команды «Как скачать» не попадают символы оболочки. Загружаемые (hosted) версии уже проходят
  более строгую проверку.
* Ответ `p2` кэшируется готовым и отдаётся с `ETag` и `Last-Modified`; на `If-None-Match` /
  `If-Modified-Since` приходит `304`, при `Accept-Encoding: gzip` (Composer шлёт его всегда) — сжатый ответ.
  Кэш сбрасывается при загрузке, удалении или кэшировании версии и при изменении данных upstream.
  `Last-Modified` никогда не уменьшается: это максимум из времени последнего изменения версий имени в
  проекте (загрузка, удаление, кэширование), смены upstream или имени проекта и `Last-Modified` upstream.
  Поэтому после удаления версии `If-Modified-Since` получает `200` с новым списком. Пока последнее
  изменение произошло в текущую секунду, `Last-Modified` не отдаётся (точность заголовка — 1 с), и клиент
  перезапрашивает ответ целиком.
* Метаданные upstream кэшируются в памяти (LRU, не более 64 МиБ на процесс вместе с готовыми ответами)
  и в blob-хранилище (`proxy/composer/<project>/p2/...`) на 10 минут, затем перепроверяются запросом
  с `If-Modified-Since` (304 — кэш продлевается). Одновременные запросы одного пакета порождают один запрос
  к upstream. Если upstream недоступен, отдаётся устаревшая копия (в логе — warning); если копии нет —
  только закэшированные версии либо `502`. Upstream `404` запоминается только в памяти на 5 минут
  и в blob-хранилище не пишется. Кэш метаданных проекта удаляется вместе с проектом.
* `proxy-dist/...zip`: при первом запросе архив скачивается с upstream (только https, до 5 редиректов,
  таймауты на соединение, TLS и заголовки ответа; тело может качаться сколько угодно долго, пока
  данные идут — обрыв, если 60 с не пришло ни байта; лимит размера как у загрузки), проверяется SHA-1
  (если upstream указал `shasum`; при несовпадении — `502`, ничего не сохраняется) и сохраняется как
  обычный composer-артефакт проекта: действует квота (`413`), выполняется аудит и scan-on-push,
  в метаданных `"proxied":true`, `upstream`, автор — `proxy:<хост upstream>` (кто инициировал загрузку —
  запись аудита `proxy_fetch`). Последующие запросы отдаются из хранилища без обращения к upstream,
  политика уязвимостей действует как для hosted-пакетов (`412`). Параллельные первые запросы одной
  версии скачивают её один раз. Закэшированные версии видны в UI/API как обычные артефакты, их можно
  сканировать и удалять.
* **«Запрещать скачивание артефактов с уязвимостями» действует и на первое скачивание.** Если у проекта включено
  `prevent_vulnerable`, скачанная через прокси версия, у которой ещё нет успешного скана, сканируется
  синхронно (до 90 с) и только потом отдаётся — или блокируется `412`. Если скан не успел или завершился
  ошибкой (например, OSV недоступен), ответ — `503` с `Retry-After: 30`: архив остаётся в хранилище, скан
  продолжается, повторите `composer install` позже. Причина (текст ошибки сканера) пишется только в лог
  сервера, клиенту не отдаётся. При остановке сервера ожидание скана прерывается сразу (`503`), а не
  держит остановку. Если сканер выключен в конфигурации
  (`scanner.enabled: false`), версии отдаются без проверки, а в лог пишется предупреждение.
* Dev-версии (`dev-*`, `*-dev`) следуют за веткой: если в upstream у версии сменились `dist.reference` или
  `shasum` (новый коммит), `p2` показывает новый коммит, а `proxy-dist` скачивает архив заново и заменяет
  закэшированную копию (аудит `proxy_refresh`). Стабильные версии неизменяемы.

Безопасность и ограничения:

* Загрузку с upstream может инициировать **любой, у кого есть pull** на проект; для публичного проекта —
  и анонимный пользователь (как proxy-репозиторий Nexus). Это значит, что посторонние могут заполнять
  хранилище (в пределах квоты проекта) произвольными пакетами upstream. Для прокси рекомендуется
  приватный проект с квотой.
* Соединения к upstream и dist-URL (включая редиректы) разрешены только на публичные адреса:
  loopback, частные сети (10/8, 172.16/12, 192.168/16, fc00::/7), link-local (169.254/16, fe80::/10),
  CGNAT, устаревшие site-local (fec0::/10) и IPv4-compatible (::/96) адреса, а для IPv6 — всё вне
  2000::/3 блокируются в момент установки соединения (защита от SSRF и DNS rebinding).
  Переменные `HTTP(S)_PROXY` для этих запросов не используются.
* Upstream должен отдавать метаданные по пути `/p2/%package%.json` (как Packagist); `metadata-url`
  из upstream `packages.json` не читается. Приватные upstream с авторизацией не поддерживаются.
* Пакеты без zip-`dist` (только `source`) через `proxy-dist` не скачиваются — Composer возьмёт их из git.

---

## 3. Go: GOPROXY

| Назначение | URL |
|---|---|
| GOPROXY | `https://registry.example.com/repository/go/myproj` |
| Загрузка | `PUT .../repository/go/myproj/<module>/@v/<version>.zip` |
| Удаление | `DELETE .../repository/go/myproj/<module>/@v/<version>` |

Пути модулей в URL кодируются по правилам GOPROXY: заглавная буква → `!` + строчная
(`github.com/Azure/x` → `github.com/!azure/x`). Утилита `go` делает это сама.

### Настройка

```bash
go env -w GOPROXY='https://robot%24myproj%2Bci:<секрет>@registry.example.com/repository/go/myproj,https://proxy.golang.org,direct'
# приватные модули не проверять в публичной sumdb (sum.golang.org о них ничего не знает):
go env -w GONOSUMDB='git.example.com/*,example.com/internal/*'
```

Предпочтительнее не хранить секрет в `GOPROXY`, а положить его в `~/.netrc` (используется `go` по умолчанию,
см. `GOAUTH=netrc` в Go 1.24+):

```
machine registry.example.com
login robot$myproj+ci
password <секрет>
```

и тогда `GOPROXY=https://registry.example.com/repository/go/myproj,https://proxy.golang.org,direct`.

Важные нюансы:

* **`GOPRIVATE`** задаёт значения по умолчанию сразу для `GONOSUMDB` *и* `GONOPROXY`. Модули из `GONOPROXY`
  загружаются напрямую из VCS, минуя Anchorage. Если приватные модули должны идти через Anchorage, используйте
  `GONOSUMDB` (как выше) либо при `GOPRIVATE=...` явно задайте `GONOPROXY=none`.
* **Только HTTPS для учётных данных.** `go` отказывается передавать логин/пароль на `http://`-прокси
  («refusing to pass credentials to insecure URL»). По plain HTTP работает только анонимный доступ к публичному проекту.
  Флаг `GOFLAGS=-insecure` удалён из Go (1.17+); `GOINSECURE` влияет лишь на прямую загрузку из VCS, а не на GOPROXY.
* Разделитель `,` в `GOPROXY` переходит к следующему прокси только при `404/410`; `|` — при любой ошибке.
  Anchorage отвечает `404` для неизвестных модулей. Тот же `404` получает аутентифицированный клиент без доступа
  к проекту, и тогда `go` молча перейдёт к следующему прокси. Аноним на приватный или несуществующий проект
  получает `401`, а клиент с `pull`, но без `push`, при загрузке получает `403`. На `401` и `403` `go` останавливается.

### Режим прокси

По умолчанию проект отдаёт только загруженные в него модули. Включите в настройках проекта **прокси модулей Go**
(раздел «Go», поле `go_proxy_url`, обычно `https://proxy.golang.org`; допустимые хосты — `go_proxy.allowed_hosts`
сервера). Тогда модули, которых нет в проекте, Anchorage берёт у этого прокси: `@v/list` и `@latest` — с кешем на
несколько минут, `.info` и `.mod` — один раз (они неизменяемы), а `.zip` при первом запросе скачивается, проверяется
(формат модульного архива, лимиты размера, совпадение `go.mod` в архиве с `.mod` upstream), сохраняется в проекте как
обычный артефакт (квота, сканирование, `prevent_vulnerable`) и дальше отдаётся из Anchorage — в том числе когда
upstream недоступен. В `GOPROXY` достаточно указать только Anchorage:

```bash
go env -w GOPROXY='https://registry.example.com/repository/go/myproj'
# приватные модули проекта не проверять в публичной sumdb, публичные — проверять как обычно:
go env -w GONOSUMDB='git.example.com/*,example.com/internal/*'
go env -w GONOPROXY=none   # если задан GOPRIVATE: приватные модули тоже идут через Anchorage
```

* **Защита от dependency confusion.** Путь модуля, у которого в проекте есть хотя бы одна загруженная (не скачанная
  через прокси) версия, а также пути под ним (`example.com/internal/lib/sub` при загруженном
  `example.com/internal/lib`) у upstream не запрашиваются: отдаются только загруженные версии.
* **Контрольные суммы.** Anchorage не сверяет скачанные модули с `sum.golang.org`: это делает сама команда `go`
  через `GOSUMDB` (по умолчанию `sum.golang.org`) и `go.sum`. Поэтому не отключайте `GOSUMDB` для публичных модулей —
  исключения задавайте только для приватных через `GONOSUMDB` / `GOPRIVATE`.
* Ответы: `404` — модуль или версия не найдены (в том числе у upstream), `502` / `504` — upstream недоступен или
  отдал некорректный архив. Запросы вида `@v/master.info` (ветки и коммиты вместо версий) не разрешаются: указывайте
  версию или псевдоверсию.

### Публикация модуля

Модульный zip должен содержать файлы с префиксом `<module>@<version>/`. Anchorage проверяет:

* префикс;
* semver (`vX.Y.Z[-pre][+incompatible]`);
* соответствие major-версии пути (`/v2` и т. д.);
* директиву `module` в `go.mod`, если `go.mod` есть в архиве.

Если `go.mod` в архиве нет (старый модуль без go.mod), загрузка принимается. Для `.mod` сервер синтезирует
`module <module>`, как это делает сам `go`. Скрипт ниже всегда требует `go.mod` в каталоге модуля.
Готовый скрипт собирает архив из каталога модуля (без `.git`, `vendor/` и вложенных модулей) и загружает его:

```bash
ANCHORAGE_USER='robot$myproj+ci' ANCHORAGE_TOKEN="$ANCHORAGE_TOKEN" \
  scripts/go-publish.sh https://registry.example.com/repository/go/myproj v1.4.0 ./path/to/module
```

Версии неизменяемы: повторная загрузка той же версии вернёт `409` (go.sum у потребителей иначе сломается).

---

## 4. Docker / OCI

```bash
# вход (секрет читается из stdin, чтобы не попадать в историю shell)
echo "$ANCHORAGE_TOKEN" | docker login registry.example.com -u 'robot$myproj+ci' --password-stdin

# имя образа: <хост>/<проект>/<репозиторий>:<тег>
docker tag myapp:latest registry.example.com/myproj/myapp:1.0.0
docker push registry.example.com/myproj/myapp:1.0.0

docker pull registry.example.com/myproj/myapp:1.0.0
```

* Без TLS добавьте хост в `/etc/docker/daemon.json` → `{"insecure-registries": ["registry.example.com:8080"]}`
  и перезапустите dockerd (только для тестовых стендов).
* В Kubernetes используйте секрет `kubectl create secret docker-registry anchorage --docker-server=registry.example.com
  --docker-username='robot$myproj+ci' --docker-password="$ANCHORAGE_TOKEN"` и `imagePullSecrets`.
* Robot-у для `docker pull` нужно действие `pull`, для `docker push` — `pull` и `push`.
* Образ из Docker Hub, GHCR, Quay и других реестров можно положить в проект и без локального docker —
  импортом на сервере («Образы» → «Импортировать образ» или `POST /api/v1/projects/myproj/imports`), см.
  руководство, раздел «Импорт образа из Docker Hub и других реестров».
* Включите в проекте прокси Docker Hub («Настройки» → «Docker: прокси внешнего реестра»), и
  `docker pull registry.example.com/myproj/nginx:1.27` сам подтянет образ из Docker Hub, если его нет в
  проекте, — удобно вместо прямых pull из Docker Hub в CI (лимиты и сбои Docker Hub больше не мешают).

## 5. Node.js: npm / yarn / pnpm

Реестр: `https://registry.example.com/repository/npm/myproj/` (с завершающим `/`). Подходит для npm, yarn v1,
yarn berry и pnpm; пакеты Vue — обычные npm-пакеты. Для CI создайте робота с `pull` (установка) или
`pull` + `push` (публикация).

### `.npmrc`

```ini
# весь реестр через Anchorage (с прокси npmjs в проекте — и публичные пакеты)
registry=https://registry.example.com/repository/npm/myproj/
//registry.example.com/repository/npm/myproj/:_auth=${ANCHORAGE_NPM_AUTH}

# или только свой scope через Anchorage, остальное — с registry.npmjs.org
@company:registry=https://registry.example.com/repository/npm/myproj/
```

```bash
# _auth — base64 от "логин:пароль" (Basic); _authToken с тем же значением тоже принимается (Bearer)
export ANCHORAGE_NPM_AUTH=$(printf %s 'robot$myproj+ci:<секрет>' | base64)
npm install
npm publish                      # одна версия за раз, повтор — 409
npm dist-tag add @company/ui@1.2.0 stable
npm deprecate @company/ui@1.0.0 "используйте 1.2"
npm unpublish @company/ui@1.1.0  # нужно право delete
npm audit                        # рекомендации OSV через Anchorage
```

`npm login --registry=… --auth-type=legacy` спрашивает логин и пароль, проверяет их и сохраняет в
`~/.npmrc` токен (base64 `логин:пароль`). Веб-вход (`--auth-type=web`) не поддерживается — npm сам переходит
к логину и паролю.

### yarn и pnpm

pnpm и yarn v1 читают `.npmrc`. Для yarn berry (2+) — `.yarnrc.yml`:

```yaml
npmRegistryServer: "https://registry.example.com/repository/npm/myproj/"
npmAlwaysAuth: true
npmAuthIdent: "${ANCHORAGE_NPM_IDENT}"   # "логин:пароль" или "robot$myproj+ci:<секрет>"
# только для scope:
# npmScopes:
#   company:
#     npmRegistryServer: "https://registry.example.com/repository/npm/myproj/"
#     npmAuthIdent: "${ANCHORAGE_NPM_IDENT}"
```

### Прокси npmjs

Включите в настройках проекта **прокси npm** (`npm_proxy_url`, обычно `https://registry.npmjs.org`; допустимые
хосты — `npm_proxy.allowed_hosts` сервера). Пакеты, которых нет в проекте, Anchorage берёт оттуда: packument
кэшируется на 2 минуты (при недоступности upstream отдаётся последняя копия), ссылки на тарболы указывают на
Anchorage, тарбол при первом скачивании проверяется по `integrity` и сохраняется как обычный артефакт (квота,
сканирование, запрет уязвимых; с `prevent_vulnerable` первое скачивание ждёт сканирования). Имена,
опубликованные в проекте, и все пакеты их scope извне не запрашиваются — снимите пакет целиком
(`npm unpublish <имя> --force`), чтобы имя снова проксировалось.

Сканирование зависимостей: проверяются версии из `npm-shrinkwrap.json` / `package-lock.json` внутри тарбола и
зависимости с точной версией. `npm publish` не кладёт `package-lock.json` в пакет — для полной проверки
публикуйте `npm-shrinkwrap.json`.

## 6. Terraform (модули)

Anchorage реализует **Terraform Module Registry Protocol**. Адрес модуля — `<хост>/<проект>/<name>/<system>`,
где `<проект>` это проект Anchorage (namespace), `<name>` — имя модуля, `<system>` — целевая система
(`aws`, `gcp`, `yandex` и т. п.). Провайдеры (Provider Registry) пока не поддерживаются.

### Использование модуля

```hcl
module "vpc" {
  source  = "registry.example.com/myproj/vpc/aws"
  version = "~> 1.0"
}
```

`terraform init` сам находит реестр через `https://registry.example.com/.well-known/terraform.json`.

Приватный проект требует входа — задайте токен в `~/.terraformrc` (или в `TF_TOKEN_registry_example_com`):

```hcl
credentials "registry.example.com" {
  # "логин:пароль" пользователя или "robot$myproj+ci:<секрет>" робота с правом pull
  token = "robot$myproj+ci:<секрет>"
}
```

С доверенной сети (`access.trusted_pull_networks`) приватные модули тянутся вообще без токена.

### Публикация версии

Загрузка — это не часть протокола Terraform (он только на чтение); Anchorage принимает `.tar.gz` с
содержимым модуля так же, как другие форматы. Версии неизменяемы.

```bash
# архив с файлами модуля (*.tf в корне архива)
tar czf vpc-aws-1.0.0.tar.gz -C path/to/module .

curl -u 'robot$myproj+ci:<секрет>' --data-binary @vpc-aws-1.0.0.tar.gz \
  -X PUT https://registry.example.com/repository/terraform/v1/modules/myproj/vpc/aws/1.0.0
# => 201 {"name":"vpc","system":"aws","version":"1.0.0"}
```

Версия — семантическая (`MAJOR.MINOR.PATCH`, без ведущей `v`). Удаление — `DELETE` того же адреса (право
`delete`).
