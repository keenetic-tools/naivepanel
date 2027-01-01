# AGENTS.md — NaivePanel

Локальная веб-панель управления NaiveProxy на Entware-роутере (Keenetic и
OpenWrt-подобные прошивки). Flask + Waitress, один процесс, JSON-файлы,
vanilla HTML/CSS/JS без build step. Продовый Python — `/opt/bin/python3`
(Entware); CI проверяет 3.10–3.14, macOS — только для разработки.

## Карта репозитория

| Путь | Назначение |
|---|---|
| `naivepanel.py` | entrypoint, compatibility-шим, фоновые потоки |
| `panel/app.py`, `panel/config.py` | Flask-приложение, `/api/*`, env + `panel.conf`, `APP_VERSION` |
| `panel/security.py` | CSP/nonce, Host allowlist, CSRF, Basic auth, audit |
| `panel/presets.py`, `panel/listeners.py` | пресеты, общий listen, атомарная запись |
| `panel/service.py`, `panel/connections.py` | init/pid/runtime probe и `/proc/net/tcp` |
| `panel/monitor.py`, `panel/updates.py` | статус, E2E, watchdog, failover, обновления |
| `panel/extensions.py` | загрузчик расширений: контракт api 2, изоляция от ядра, каталог релиза, обновления, предпросмотр `/api/update/check` и состояние установки из UI (`docs/EXTENSIONS.md`) |
| `panel/ext_<id>.py`, `panel/static/ext_<id>.*`, `ext/<id>/` | расширения — то, что меняет роутер или другое ПО; `clients` — устройства и политика XKeen через Keenetic RCI, `ssh` — перезапуск SSH-сервера роутера; версии `1.1.0` |
| `ext/catalog.json` | каталог расширений релиза (`id`, `title`, `version`, `summary`, `requires`): по нему раздел «Расширения» предлагает установку/обновление; входит в core-набор `SHA256SUMS` |
| `templates/index.html`, `panel/static/` | UI без сборки |
| `tests/` | unit/contract suite, meta-тесты CI и подписи; `tests/fake_rci.py` — заглушка Keenetic RCI (и стенд для ручной проверки UI) |
| `install.sh`, `S99naivepanel`, `S99naiveproxy`, `docker-e2e.sh` | установка, init, E2E |
| `docs/plans/`, `docs/ROADMAP.md`, `docs/UI-GUIDELINES.md`, `docs/EXTENSIONS.md` | планы, backlog, UI-контракты, контракт расширений |
| `tools/release_sign.py` | подпись `SHA256SUMS` и `ext/<id>/SHA256SUMS` (Ed25519/minisign) |

## Команды

```bash
# окружение
python3 -m venv .venv && source .venv/bin/activate
./.venv/bin/pip install -r requirements-dev.txt

# локальный запуск (etc/ и var/ — gitignored фикстуры)
NAIVEPROXY_DIR=./etc/naiveproxy \
NAIVEPROXY_INIT=./etc/init.d/S99naiveproxy \
NAIVEPROXY_LOG=./var/log/naiveproxy.log \
NAIVEPANEL_BIND=127.0.0.1:8089 \
./.venv/bin/python naivepanel.py

# тесты и проверки
./.venv/bin/python -m pytest -q
./.venv/bin/ruff check .
./.venv/bin/bandit -q -ll -r naivepanel.py panel
sh -n install.sh S99naiveproxy S99naivepanel docker-e2e.sh
shellcheck install.sh S99naiveproxy S99naivepanel docker-e2e.sh  # CI-гейт
for f in panel/static/*.js; do node --check "$f"; done

# E2E (нужны Docker и сеть; поднимает Entware-контейнер)
./docker-e2e.sh
```

`install.sh` на macOS не запускать: он рассчитан на роутер с `opkg` и
перезаписывает init-скрипты. Настройки — только в
`/opt/etc/naive/panel/panel.conf`.

## Тесты

- Pytest-конфига нет; тесты лежат в `tests/test_*.py`.
- Пути подменяются env **до импорта**, затем `importlib.reload`; фикстуры —
  `env`, `app`, `client`, `conf_env`.
- Все мутации API требуют `X-Requested-With: naivepanel`. Monkeypatch — на
  модуль-владелец (`app.cfg.*`, `app.mon.*`, `app.upd.*`, `app.svc.*`,
  `app.ext.*`), не на функции роутов. Расширение `clients` в тестах — модуль
  `panel.ext_clients` (`tests/test_ext_clients.py`), `ssh` — `panel.ext_ssh`
  (`tests/test_ext_ssh.py`), загрузчик и установка из UI — `tests/test_extensions.py`.
- Роутер Keenetic в тестах — заглушка `tests/fake_rci.py` (поток в процессе
  теста, свободный порт; формы ответов сняты с Keenetic Ultra KN-1811).
  `python3 tests/fake_rci.py` без pytest поднимает стенд на порту 18079 для
  ручной проверки UI (панель: `NAIVEPANEL_KEENETIC_RCI=http://127.0.0.1:18079`,
  `NAIVEPANEL_XKEEN_BIN=<существующий файл>`).
- UI-тесты проверяют строковые контракты `templates/index.html` и
  `panel/static/app.js|styles.css`; тесты расширения читают его собственные
  `ext_<id>.js|css`, а не файлы ядра. JS-тесты в Node пропускаются без Node.
- Меняешь поведение или UI — обновляй тесты, `README.md` и
  `docs/UI-GUIDELINES.md` в том же изменении.

## Git и релиз

- После работы все коммиты ветки сливаются в `main` одним squash-коммитом,
  затем готовится релиз. Отдельный PR не требуется; прямые коммиты в `main` —
  только в этом флоу и docs-only по явной просьбе.
- Релизный коммит `chore(release): Release vX.Y.Z` готовится поверх
  squash-коммита в `main`; он синхронизирует версию, `SHA256SUMS`/подпись,
  README/install/docker-e2e и заметки `tmp/release-notes-vX.Y.Z.md`. Тег
  ставится после успешного E2E (включая сценарий расширений: `--ext clients`,
  установку и удаление `ssh` через `/api/extensions/<id>/install|remove`,
  `--remove-ext`, выживание при апгрейде, обновление при self-update; режим
  `--ext-only` и пакетные операции — по журналу запросов фейкового raw-сервера;
  настройки: перезапуск из UI не превращает `panel.conf` в окружение — по
  `/proc/<pid>/environ` и источникам `/api/system-settings`).
- Версия — единственный источник `APP_VERSION` в `panel/config.py`. Релиз
  синхронизирует `APP_VERSION`, `install.sh` (`REF` и URL), `README.md`,
  `docker-e2e.sh` (`REF`/`NEXT_REF`), `-dev`-пин в тестах, `SHA256SUMS` и
  `SHA256SUMS.minisig`. Версии расширений (`EXT['version']`) от версии панели
  не зависят: меняются только вместе с файлами расширения.
- Перед тегом вручную запустить E2E через `workflow_dispatch` на release
  candidate и дождаться успеха. Тег неизменяемый.
- Приватный ключ подписи — в macOS Keychain (`naivepanel-release` /
  `signing-key`); не читать и не коммитить `naivepanel-release.sec`.
- CHANGELOG-файла нет: заметки — в GitHub Releases и `tmp/release-notes-*.md`.

## Ограничения и гочи

- Приоритет настроек: `env > panel.conf > default`. Init-скрипты
  перезаписываются установщиком.
- Панель применяет `panel.conf` через `os.environ` (файловые ключи —
  `cfg._CONF_FILE_KEYS`; ключ в env тем же значением, что в файле, — тоже
  файловый). Любой спавн, который может перезапустить панель (`S99naivepanel
  restart`, `install.sh`: рестарт из UI, откат, self-update, ремонт,
  расширения), строит окружение через `cfg.child_env()`, а не `{**os.environ}`:
  init-скрипт наследует окружение, и преемник иначе считает ключи файла
  env-перекрытиями — «задано окружением» в «Системных настройках», сохранённое
  значение не применяется. Короткоживущие дети (пробник рантайма) — как прежде.
- LAN-bind без пароля запрещён; LAN-bind без Waitress требует
  `NAIVEPANEL_DEV_SERVER=1`. Host allowlist включён всегда — reverse proxy
  требует `NAIVEPANEL_HOSTS`.
- CSRF: все POST/PUT/DELETE требуют `X-Requested-With: naivepanel`. CSP
  запрещает inline-обработчики и внешние origin’ы; единственный
  inline-script — theme bootstrap.
- Секреты (`panel.conf`, `config.json`, `admin.pass`, `session.key`,
  `naivepanel-release.sec`) — 0600, не логировать и не коммитить.
- E2E-проба: `NAIVEPANEL_E2E_TIMEOUT` (5–60 с, дефолт 10; системные
  настройки и `panel.conf`) — таймаут каждой блокирующей операции
  (connect/CONNECT/TLS/GET), не общий дедлайн; `_proxy_e2e_check` читает
  `cfg.E2E_TIMEOUT` в момент вызова.
- Автообновление панели и naive — daemon-поток `updates._autoupdate_loop`
  (запускается из `__main__` как `upd._start_autoupdate()`, стартовая сверка
  `upd._update_state()` — там же): ключи `NAIVEPANEL_AUTOUPDATE` (по умолчанию
  включено) и `NAIVEPANEL_AUTOUPDATE_INTERVAL` (часы, 1–168, дефолт 24),
  «один провал на тег», цикл пропускается при идущем обновлении/операции
  расширения; ручной откат выключает автообновление (`NAIVEPANEL_AUTOUPDATE=0`)
  с предупреждением в ответе; итоги автообновлений — через `mon._notify`
  (`auto_update_*`), ручные обновления не уведомляют.
- `requirements-runtime.txt` — не install-path на роутере: Flask/Waitress/
  bcrypt ставятся через `opkg`; файл нужен для CI и `pip-audit --strict`.
- BusyBox/ash: избегай GNU-only флагов; `tar -J` может отсутствовать. Python
  3.10-совместимость обязательна; локальный 3.15 может скрыть несовместимость.
- Linux-специфика: `/proc` нужен для connections/pid; на macOS часть
  функциональности недоступна.
- Работа с SSH-сервером роутера — только расширение `ssh` (`panel/ext_ssh.py`);
  в ядре нет ни роута, ни кнопки, ни ключа `NAIVEPANEL_SSH_INIT` в `CONF_KEYS`.
- Имя пользователя и адрес upstream пресетов в UI по умолчанию скрыты точками
  («глаз» в шапке «Пресетов» и у адреса на «Обзоре»; состояние `presetDataShown`
  в `app.js` живёт до перезагрузки страницы). Новое место показа этих значений —
  текст, `title`, подзаголовок диалога — обязано идти через `presetMeta` /
  `presetDataHtml` / `maskHost`: значение мимо них обходит маску одним наведением
  курсора. Редактор, поиск и журнал не маскируются намеренно (это защита от
  взгляда и скриншота, не граница безопасности).
- Keenetic RCI (`panel/ext_clients.py`): вызовы только оттуда и не из `/api/status`
  — опрос статуса идёт каждые 3 с. ndm отвечает HTTP 200 и на отказ: ошибку
  читать в `status` тела, каждую запись подтверждать чтением, после изменения
  делать явной save. Токен RCI — секрет (как `panel.conf`): не логировать и не
  отдавать в API.
- Любой новый модуль ядра `panel/*.py` добавляется в `PANEL_PKG` в
  `install.sh` и в `SHA256SUMS`; изменение shipped-файлов требует пересоздать и
  подписать `SHA256SUMS`.
- Граница ядра: ядро — NaiveProxy и сама панель; всё, что меняет роутер или
  другое ПО, — расширение в `panel/ext_<id>.py` (контракт `docs/EXTENSIONS.md`,
  ставится `install.sh --ext <id>` или из раздела «Расширения»). Новая функция такого рода начинается с
  расширения, а не с ядра. Открытого API сторонних плагинов нет: расширение —
  код от root, ставятся только подписанные тем же ключом пакеты. UI расширения —
  только собственный `<dialog>` в слоте `dialogs` и `NP.open(fn)`; слоты
  `overview`/`system` удалены в api 2, старые `api: 1` файлы не загружаются и
  обновляются self-update тем же тегом.
- Файлы расширений лежат плоско (`panel/ext_<id>*`), ядро их не импортирует. У
  каждого расширения свой подписанный набор `ext/<id>/SHA256SUMS` + `.minisig`;
  в core-набор они не входят. `ext/catalog.json` — наоборот, в core-наборе:
  новое расширение обязано получить запись в каталог (id, `title` =
  `EXT['title']`, `version` = `EXT['version']`, `summary`, `requires`), иначе
  из UI его не поставить. Изменение файлов расширения — поднять его
  `EXT['version']` (кэш статики `?v=`), пересоздать и подписать его набор;
  `tools/release_sign.py verify-repo` проверяет ядро и все наборы расширений.
  Установка из UI (`/api/extensions/apply` с телом
  `{"install": […], "remove": […]}` — смешанный набор одним запуском;
  прежние `/api/extensions/<id>/install|remove` и пакетные
  `/api/extensions/install|remove` с `{"ids": […]}` остаются для прямых
  вызовов) запускает `install.sh` своего тега в режиме `--ext-only` — ядро не
  скачивается и не переписывается, панель обязана стоять из того же тега
  (установщик сверяет до любых действий). Значения — через `NP_*` env
  (`NP_EXT_ID` — устанавливаемые, `NP_REMOVE_EXT_ID` — выключаемые, через
  запятую), никаких позиционных аргументов после `sh -c`. Набор проверяется
  целиком до запуска: отказ называет виновный id; запись операции `op=apply`
  несёт `install`/`remove` и `ids`, закрывается по файлам (все `install` на
  месте, всех `remove` нет).
- UI расширений — отдельный раздел навигации «Расширения» (шестой пункт) и
  собственные `<dialog>` расширений; ядро не рисует их формы и не встраивает их
  в «Обзор»/«Систему». Один список, включённые сверху: строка с переключателем
  (`input[role=switch][data-ext-toggle]`, его слушает `change` на `#extBlock`),
  описанием и метой; обновление включённого — пометка `→ версия` (отдельных
  кнопок в строках нет), внизу общая «Применить» (`#btnExtApply`) со сводкой
  изменений. Обновление установленного разрешено при `state != ok` или отличии
  версии от каталога; `/api/update/check` добавляет
  `extensions: {new, updated} | null` (предпросмотр по HTTPS, без установки) и
  зажигает `navFlagExtensions`. Выключение снимает файлы расширения; до
  «Применить» переключения копятся в памяти страницы и переставляют строки.
- Версия UI-контракта расширений — `API_VERSION = 2` (`api` в манифесте);
  каталог релиза версионируется отдельно (`CATALOG_API_VERSION = 1`).
  Релиз расширений — только вместе с панелью: отдельной ленты/тегов нет,
  self-update обновляет установленные тем же тегом.

## Definition of Done

- Запустить релевантные проверки из блока «Команды»; при изменении
  зависимостей — `pip-audit -r requirements-runtime.txt --strict`.
- Для UI — ручная проверка в браузере на 375/390/768/1024/1440. Если проверка
  не выполнена, сказать об этом явно; тесты без браузера не заменяют её.
- Обновить README, `docs/UI-GUIDELINES.md` и `AGENTS.md` при изменении
  поведения, конфигурации или контрактов.
- В отчёте перечислить, что проверено, а что нет.
