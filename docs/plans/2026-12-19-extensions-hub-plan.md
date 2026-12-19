# Extensions Hub Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Вынести расширения из «Обзора» и «Системы» в отдельный раздел «Расширения» с хабом установки/обновления и собственными диалогами расширений, а также показывать в проверке обновлений панели новые расширения и их версии.

**Architecture:** Ядро получает шестой раздел `#extensions`; `GET /api/extensions` добавляет `updates` и `version` в каталог, `POST /api/extensions/<id>/install` разрешает обновление/переустановку отставшего расширения. UI-контракт расширений переходит на `api: 2`: слоты `overview`/`system` удаляются, остаётся `dialogs`, добавляется `NP.open(fn)`, хаб вызывает opener кнопкой «Открыть». Проверка обновлений панели скачивает каталог последнего тега по HTTPS и показывает изменения расширений в «Что нового» и бейджем на «Расширениях».

**Tech Stack:** Python 3.10+ (Flask, stdlib), vanilla JS/CSS без сборки, CSP без inline-обработчиков, pytest + Node contract/behavior tests, Docker Entware E2E.

**Spec:** `docs/plans/2026-12-19-extensions-hub-design.md`

## Global Constraints

- Python 3.10+; новых зависимостей не добавлять (только stdlib + существующие Flask/Waitress/bcrypt).
- UI: vanilla HTML/CSS/JS без build step, только токены темы; нативные `<dialog>` на каркасе `.edlg-*`; без inline-обработчиков и внешних origin'ов (CSP nonce/self); весь текст из данных — через `escapeHtml`/`textContent`.
- `main` защищён: работать в отдельной feature-ветке, в `main` не коммитить; релиз и теги не трогать без отдельной просьбы.
- Расширения ставятся/обновляются только подписанным установщиком текущего тега (`install.sh --from-update --ext <id>`); установка из предпросмотра нового тега запрещена.
- Все мутации `/api/extensions/...` требуют CSRF `X-Requested-With: naivepanel`; auth/Host/offline-гейты сохраняются.
- Секреты (`NAIVEPANEL_*`, токены, содержимое `panel.conf`) не логировать и не отдавать в API/аудит.
- Синхронизация `SHA256SUMS`/`ext/*/SHA256SUMS` и подписи — штатной процедурой README; приватный ключ не читать в вывод и не коммитить.
- Меняешь поведение/UI — обновляй тесты, `README.md`, `docs/UI-GUIDELINES.md`, `docs/EXTENSIONS.md`, `AGENTS.md` в том же изменении.

## Review Focus

1. Старые файлы расширений с `api: 1` после обычного обновления ядра: должны получать `state=incompatible`, скрипт не подключаться, хаб показывать «Обновить»/«Удалить» без падения страницы.
2. Сбой `setup` после `NP.open(fn)`: opener снимается вместе с actions/hooks, «Открыть» исчезает; отказ async-opener даёт один toast за сессию.
3. Недоступный/битый `ext/catalog.json` последнего тега в `/api/update/check`: проверка обновления панели всё равно успешна, `extensions: null`, нет 500/утечки 429-семафора.
4. Обновление установленного расширения через `/api/extensions/<id>/install`: разрешено только при version mismatch или `state != ok`; актуальное — 409; каталог/auth/CSRF/локи операций не обходятся.
5. Offline/идущая операция/открытый диалог: кнопки хаба выключены, контролы диалога реагируют на offline, после закрытия фокус возвращается на «Открыть», XSS-строки из каталога/ошибок экранированы.

---

### Task 1: Контракт api 2, версия в каталоге и `parse_catalog`

**Files:**
- Modify: `panel/extensions.py`
- Modify: `panel/ext_clients.py`, `panel/ext_ssh.py`
- Modify: `ext/catalog.json`
- Modify: `tests/test_extensions.py`, `tests/test_ext_clients.py`, `tests/test_ext_ssh.py`

**Interfaces:**
- Produces: `API_VERSION = 2`; `parse_catalog(raw: str) -> tuple[list[dict[str, Any]], str | None]`; элемент каталога `{id, title, version, summary, requires}`; `EXT["api"] == 2`, `EXT["version"] == "1.1.0"` у `clients` и `ssh`.
- Produces: `catalog()` читает файл и делегирует `parse_catalog`; ошибки прежние + `catalog entry {id!r} has bad version: {version!r}` для нестроковой/пустой/длиннее 32 версии; `catalog_entry` возвращает запись с `version`.

- [ ] **Step 1: Write failing tests**

В `tests/test_extensions.py`:
- обновить/добавить проверки `API_VERSION == 2`, `EXT["api"]`/`EXT["version"]` у загруженных `clients`/`ssh` (`1.1.0`);
- `_CATALOG` и `_PROBE` и все тестовые манифесты перевести на `"api": 2`, добавить `"version"` в записи каталога;
- новые параметры `test_unreadable_catalog...`: отсутствие `version`, `version: 1`, `version: ""`, `version: "x"*33` → `catalog has a bad version`/`bad version for entry`;
- `test_shipped_catalog_matches_the_shipped_extensions` проверяет `entry["version"] == EXT["version"]` для каждого расширения;
- явный тест: манифест с `"api": 1` даёт `state == "incompatible"` и не регистрирует роуты.

- [ ] **Step 2: Run tests to verify red**

Run: `./.venv/bin/python -m pytest -q tests/test_extensions.py -k "api or catalog or shipped"`
Expected: FAIL — `API_VERSION` == 1 и в каталоге нет `version`.

- [ ] **Step 3: Implement**

В `panel/extensions.py` поднять `API_VERSION = 2`, выделить `parse_catalog(raw)` (JSON-разбор, `api` строго int 1, уникальный `id` по `_ID_RE`, непустой `title` до 80, `version` — строка после `.strip()` 1..32, `summary` до 200, `requires` до 120) и использовать его в `catalog()`. В `ext_clients.py`/`ext_ssh.py` поставить `"api": 2`, `"version": "1.1.0"`. В `ext/catalog.json` добавить `"version": "1.1.0"` каждой записи. Обновить тестовые тела расширений на `api: 2`.

- [ ] **Step 4: Run tests to verify green**

Run: `./.venv/bin/python -m pytest -q tests/test_extensions.py tests/test_ext_clients.py tests/test_ext_ssh.py`
Expected: PASS (существующие проверки `api: 99/True/1.0/"1"/None` остаются incompatible).

- [ ] **Step 5: Commit**

```bash
git add panel/extensions.py panel/ext_clients.py panel/ext_ssh.py ext/catalog.json tests/
git commit -m "feat(extensions): contract api 2 and versioned catalog"
```

---

### Task 2: `updates` в `/api/extensions` и обновление/переустановка через install-роут

**Files:**
- Modify: `panel/extensions.py`
- Modify: `panel/app.py`
- Test: `tests/test_extensions.py`

**Interfaces:**
- Produces: `overview()` → `{"installed": [...], "available": [{id,title,version,summary,requires}], "updates": [{id,title,version,installed_version,state}], "catalog_error": ..., "operation": ...}`. `updates` содержит записи каталога для уже установленных файлов, у которых `state != "ok"` или `EXT["version"] != catalog.version`; при ошибке каталога `updates == []`.
- Produces: `POST /api/extensions/<id>/install` пропускает установку, если расширение не установлено; если установлено и (`state != "ok"` или `version != catalog.version`) — запускает `_spawn_ext_installer("install", id)`; если `state == "ok"` и версия совпадает — `409 extension is already installed`. `404` для id вне каталога сохраняется.
- Consumes: `parse_catalog`/`catalog_entry` из Task 1, `loaded()`/`installed_ids()`.

- [ ] **Step 1: Write failing tests**

В `tests/test_extensions.py`:
- `test_overview_reports_updatable_extensions`: установленные `clients` с версией `1.0.0` при каталоге `1.1.0` и `ssh` со `state=error` → `updates` содержит оба с `version`/`installed_version`/`state`; при совпадении версии и `state=ok` — пусто;
- обновить ожидания существующих `overview`-тестов (`available` теперь содержит `version`, появился ключ `updates`);
- `test_install_route_allows_update_and_repair`: для `demo` в `updates` POST install возвращает `202` и запускает установщик с `NP_EXT_FLAG=--ext`, `NP_EXT_ID=demo`; для актуального установленного — `409 extension is already installed`; отсутствующее в каталоге — `404`;
- тест, что при `state=incompatible` (api 1) POST install переустанавливает расширение.

- [ ] **Step 2: Run tests to verify red**

Run: `./.venv/bin/python -m pytest -q tests/test_extensions.py -k "overview or install_route or already_installed"`
Expected: FAIL — ключа `updates` нет, установленное расширение получает 409.

- [ ] **Step 3: Implement**

В `panel/extensions.py` в `overview()` построить `updates` по каталогу и `loaded()`; в `panel/app.py:api_extensions_install` заменить безусловный `if ext_id in ext.installed_ids(): abort(409...)` на проверку `current.state == STATE_OK and current.version == entry["version"]`. Тесты установки/аудита обновить под разрешённый update (существующий `test_ext_operations_are_gated` для `ssh` уже стоит `state=ok` и актуальную версию — 409 сохраняется).

- [ ] **Step 4: Run tests to verify green**

Run: `./.venv/bin/python -m pytest -q tests/test_extensions.py`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add panel/extensions.py panel/app.py tests/test_extensions.py
git commit -m "feat(extensions): report and install extension updates"
```

---

### Task 3: `NP.open`, слот только `dialogs`, пункт и секция «Расширения» в шаблоне

**Files:**
- Modify: `templates/index.html`
- Modify: `panel/static/app.js`
- Modify: `panel/static/styles.css`
- Modify: `tests/test_extensions.py`, `tests/test_naivepanel.py`, `tests/test_ext_clients.py`, `tests/test_ext_ssh.py`

**Interfaces:**
- Produces: `EXT_OPENERS = new Map()`; `NP.open(fn)` регистрирует guarded-opener (повторная регистрация — ошибка; после отката `setup` или при закрытом handle — ошибка/снят); `extOpen(id)` вызывает opener; `ACTIONS.extOpen = (arg) => extOpen(arg)`.
- Produces: `NP.mount(slot, html)` принимает только `slot === 'dialogs'`; иные слоты бросают `NaivePanel.ext: unknown slot`.
- Produces: `#secNav` — шестой пункт `<a href="#extensions" data-view="extensions">Расширения<span class="nav-flag" id="navFlagExtensions" hidden>…</span></a>`; новая секция `<section class="card view-panel" id="sec-extensions" data-view-panel="extensions">` с `h2[data-view-title]` и блоком `#extBlock` (скрыт по умолчанию) с заголовками/контейнерами `extInstalledHead`/`extInfo`, `extAvailHead`/`extAvail`, `extCatalogError`, `extOp`, `extOpLog`. Слоты `overview` и `system` из шаблона удалены; `system`-секция ядра заканчивается после «Бэкапы и откат».

- [ ] **Step 1: Write failing tests**

- `tests/test_extensions.py`: string/node-тесты реестра — `NP.open` регистрирует opener и вызывается `extOpen`; повторная регистрация/регистрация после отказа `setup`/в закрытом handle отклоняется; `mount('overview')`/`mount('system')` бросают unknown slot; `mount('dialogs')` работает;
- шаблон: есть `data-view="extensions"`, `id="sec-extensions"`, `id="navFlagExtensions"`, `id="extBlock"` внутри `sec-extensions`; нет `data-ext-slot="overview"`, `data-ext-slot="system"`; в `sec-system` нет `extBlock`/`sshInfo`;
- навигация: `len(re.findall(r'<a [^>]*data-view="', html)) == 6`; обновить `tests/test_naivepanel.py::test_ui_phone_nav_shows_all_sections` (шесть пунктов) и тесты секций «Системы»;
- `renderNavFlags` юнит-тест обновить под `navFlagExtensions` (пока без логики — заглушка hidden).

- [ ] **Step 2: Run tests to verify red**

Run: `./.venv/bin/python -m pytest -q tests/test_extensions.py tests/test_naivepanel.py -k "registry or nav or slot or section"`
Expected: FAIL — нет `open`, есть старые слоты/пять пунктов.

- [ ] **Step 3: Implement**

В `app.js` добавить `EXT_OPENERS`, метод `open(fn)` в объект `NP` (через `alive()`, `guarded`, откат в `rollback`), `extOpen(id)`; `mount` ограничить `dialogs`. В шаблоне добавить пункт/секцию и перенести `#extBlock` из `sec-system`, удалить слоты `overview`/`system` (содержимое `ext_clients.js`/`ext_ssh.js` временно ещё может их монтировать — тесты этих расширений обновляются в Task 5). В `styles.css` при необходимости поджать мобильную ленту для шести пунктов, не скрывая их.

- [ ] **Step 4: Run tests to verify green (профильные)**

Run: `./.venv/bin/python -m pytest -q tests/test_extensions.py tests/test_naivepanel.py -k "registry or nav or slot or section"`; `node --check panel/static/app.js`
Expected: PASS (тесты clients/ssh, ожидающие старые слоты, обновятся в Task 5).

- [ ] **Step 5: Commit**

```bash
git add templates/index.html panel/static/app.js panel/static/styles.css tests/
git commit -m "feat(ui): add extensions section and NP.open registry"
```

---

### Task 4: Хаб расширений — список, «Открыть», «Обновить», ошибки/операции

**Files:**
- Modify: `panel/static/app.js`
- Modify: `panel/static/styles.css`
- Test: `tests/test_extensions.py`

**Interfaces:**
- Consumes: `EXT_OPENERS`/`extOpen` (Task 3), `overview` с `updates` и `available[].version` (Task 2).
- Produces: `renderExtensions(d)` рисует:
  - `#extInstalledHead` + `#extInfo` — установленные: название, `extStateText` (версия, состояние), при наличии обновления пометка `→ version`, кнопки `extOpen` («Открыть», только `state === 'ok'` и `EXT_OPENERS.has(id)`), `extInstall` («Обновить», только при записи в `d.updates`), `extRemove` («Удалить»);
  - `#extAvailHead` + `#extAvail` — доступные: название, `summary`, `requires`, `id version`, `extInstall` («Установить»);
  - `#extBlock.hidden` — скрыт, только если нет ни установленных, ни доступных, ни `catalog_error`, ни показываемой операции.
- Produces: `extInstall(id)` понимает и установку, и обновление: для `updates` подтверждение «Обновить расширение «X» до версии Y?» + перезапуск панели, для available — прежнее «Установить…»; оба шлют POST `/api/extensions/<id>/install`; flash для update «Обновляю расширение «X»…».
- Produces: `renderExtensions(extData)` вызывается при offline/online (`setOffline`); `refreshAll` по-прежнему синхронизирует операцию только при успешной загрузке.

- [ ] **Step 1: Write failing tests**

В `tests/test_extensions.py` (`test_ui_manager_behaviour` и strings):
- данные `d` с `updates: [{id:'clients', title:'Устройства и XKeen', version:'1.1.0', installed_version:'1.0.0', state:'ok'}]` и `available` с `version`;
- проверить разметку строк: установленное с обновлением показывает «Обновить», без обновления — нет; «Открыть» только при opener+ok; `#extInstalledHead`/`#extAvailHead` скрываются при пустых списках; `#extBlock` скрывается полностью;
- проверить `extInstall` для update: confirm-текст, POST URL, flash «Обновляю…», фокус на кнопку `extInstall`;
- проверить offline перерисовку хаба: выключены все кнопки, после online — снова активны;
- XSS-строки из `available[].summary/title`/`updates[].title` не попадают сырыми в `innerHTML`.

- [ ] **Step 2: Run tests to verify red**

Run: `./.venv/bin/python -m pytest -q tests/test_extensions.py -k "ui_manager"`
Expected: FAIL — старые id/разметка, нет `updates`/«Открыть»/«Обновить».

- [ ] **Step 3: Implement**

Переписать `renderExtensions`, `extInstall`, `extButton` вызовы и строки/стили в `app.js`/`styles.css`; `extOpen` использовать `EXT_OPENERS`. Обновить `ACTIONS` при необходимости (`extOpen` уже из Task 3). Сохранить `extStart`, `extWatch`, `extSyncOperation`, `extShowResult`.

- [ ] **Step 4: Run tests to verify green**

Run: `./.venv/bin/python -m pytest -q tests/test_extensions.py -k "ui_manager or extensions or install"`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add panel/static/app.js panel/static/styles.css tests/test_extensions.py
git commit -m "feat(ui): extension hub with open and update actions"
```

---

### Task 5: `clients` и `ssh` — только собственные диалоги

**Files:**
- Modify: `panel/static/ext_clients.js`, `panel/static/ext_clients.css`
- Modify: `panel/static/ext_ssh.js`, `panel/static/ext_ssh.css`
- Modify: `tests/test_ext_clients.py`, `tests/test_ext_ssh.py`

**Interfaces:**
- `clients`: `CARD` и `mount('overview')` удаляются; `mount('dialogs', DIALOG)`, `api.open(openClients)`, действия `clientsClose`, `clientsReload`; `clientsOpen` больше не нужен. `openClients()` открывает диалог даже при `available:false`/ошибке (текст состояния в `#clientsState`: «XKeen не установлен…» / ошибка RCI / `no_policy`), список скрыт/пуст; загрузка — только при открытии, «Обновить» и после `PUT`, без хука `refresh` на загрузке страницы. `offline`-хук обновляет открытый диалог.
- `ssh`: `CARD` заменяется на `DIALOG` (`#sshDlg`, `#sshTitle`, `#sshInfo`, `#sshReload`, `#btnSshRestart`, `#btnSshClose`), `api.open(openSsh)`, действия `sshClose`/`sshReload`/`sshRestart`; открытие показывает диалог и грузит `GET /api/ext/ssh`; без `refresh`-хука страницы; `offline` обновляет кнопки; `skipCloseOnTab` внутри диалога.
- CSS расширений: убрать правила карточек «Обзора»/«Системы», добавить стили диалога ssh (только токены, `.edlg-*`).

- [ ] **Step 1: Write failing tests**

- `tests/test_ext_clients.py`: заменить контрактные проверки `CARD`/`clientsOpen`/overview на диалог + `api.open(openClients)` + отсутствие `mount('overview')`/`api.on('refresh'`); node-тест: `openClients()` открывает диалог и при `available:false`, рендерит состояние, не падает; при открытом диалоге offline выключает контролы; XSS/поведение строк сохранить; в `test_ui_card_and_dialog...` проверить, что в шаблоне нет `clientsSection`.
- `tests/test_ext_ssh.py`: заменить карточку на диалог; проверить `api.open(openSsh)`, `sshReload`/`sshClose`, открытие/закрытие, обновление статуса, 503/504/ошибки, offline, фокус; убедиться, что в ядре/шаблоне нет «Роутер / SSH»/`sshInfo`/`btnSshRestart`.
- CSS-тесты: `#sshInfo` в `ext_ssh.css`, не в `styles.css`; в `ext_clients.css` нет `.status-clients` (перенесённой карточки).

- [ ] **Step 2: Run tests to verify red**

Run: `./.venv/bin/python -m pytest -q tests/test_ext_clients.py tests/test_ext_ssh.py`
Expected: FAIL на старых mount/слотах/разметке.

- [ ] **Step 3: Implement**

Переписать `ext_clients.js` (убрать `CARD`/`renderClients`-карточку, добавить `api.open`, состояние `available:false` в `clientsStateText`, `openClients` всегда открывает модалку, убрать `refresh` hook) и `ext_ssh.js` (карточка → диалог, `api.open`, reload/close actions, убрать `refresh` hook); поправить CSS и `tests/test_naivepanel.py` проверки секций/CSS, если они ещё ожидают старые id.

- [ ] **Step 4: Run tests to verify green**

Run: `./.venv/bin/python -m pytest -q tests/test_ext_clients.py tests/test_ext_ssh.py tests/test_naivepanel.py -k "ssh or clients or section or system"`; `node --check panel/static/ext_clients.js && node --check panel/static/ext_ssh.js`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add panel/static/ext_clients.js panel/static/ext_clients.css panel/static/ext_ssh.js panel/static/ext_ssh.css tests/
git commit -m "feat(ui): move clients and ssh interfaces into dialogs"
```

---

### Task 6: Предпросмотр новых расширений в `/api/update/check` и UI обновлений

**Files:**
- Modify: `panel/extensions.py`
- Modify: `panel/app.py`
- Modify: `templates/index.html`
- Modify: `panel/static/app.js`
- Modify: `panel/static/styles.css`
- Test: `tests/test_extensions.py`, `tests/test_naivepanel.py`

**Interfaces:**
- Produces in `panel/extensions.py`:
  `release_changes(tag: str) -> dict[str, Any] | None` — `mon._http_get(f"{cfg.UPDATE_RAW_BASE}/{cfg.UPDATE_REPO}/{tag}/ext/catalog.json")`, `parse_catalog`, `None` при сетевой ошибке/нечитаемом каталоге; результат `{"new": [{"id","title","version"}], "updated": [{"id","title","from","to"}]}` — `new` для id не из `installed_ids()`, `updated` для установленных с `state != ok` или `version != catalog.version` (`from` — версия установленного или `""`).
- Produces: `GET /api/update/check` добавляет ключ `"extensions"`: `ext.release_changes(rel["tag"])` если `available`, иначе `None`; ошибка получения каталога не меняет остальной ответ (`available`/`notes`).
- Produces: `#notesDlg` + `#notesExt`/`#notesExtList` (скрыт без изменений); `showNotes()` показывает «Новое расширение: «title» (id)» и «Обновление: «title» from → to» через `escapeHtml`; `renderNavFlags()` зажигает `navFlagExtensions` (`short='расширения'`, `full='в новом релизе есть расширения'`), если `upd.available && upd.extensions` имеет непустые `new`/`updated`.

- [ ] **Step 1: Write failing tests**

- `tests/test_naivepanel.py`: обновить `test_check_reports_available_update` (застабить `mon._http_get` для каталога); новые тесты: доступное обновление с каталогом, где есть новое расширение и обновление установленного → `extensions == {"new": [...], "updated": [...]}`; `available:false` или `latest == current` → `extensions is None` и HTTP-запрос каталога не делается; сетевая ошибка/битый JSON каталога → `extensions is None`, `available:true`, код 200; проверить, что `mon._EXPENSIVE_SEM` освобождён;
- `tests/test_extensions.py`: `release_changes` напрямую (stub `mon._http_get`): новый id, updated по версии/state, отсутствие дублей;
- UI: `notesDlg` содержит `notesExt`/`notesExtList`; node/строковый тест `showNotes` с `upd.extensions` показывает экранированные строки и скрывает блок без изменений; `renderNavFlags` тест: `navFlagExtensions` появляется только при `upd.available && (extensions.new || extensions.updated)`, не при `upd.error`/`available:false`.

- [ ] **Step 2: Run tests to verify red**

Run: `./.venv/bin/python -m pytest -q tests/test_naivepanel.py tests/test_extensions.py -k "check or release_changes or notes or nav_flag"`
Expected: FAIL — нет `release_changes`/`extensions`/`notesExt`.

- [ ] **Step 3: Implement**

Добавить `release_changes` в `extensions.py`; в `api_update_check` (внутри уже существующего лока/семафора) положить `out["extensions"] = ext.release_changes(rel["tag"]) if out["available"] else None`; в шаблоне — `notesExt`; в `app.js` — `renderNotesExtensions`, `navFlagExtensions` в `renderNavFlags`, обновить комментарий `let upd`. Не добавлять сетевой вызов при `available=false`.

- [ ] **Step 4: Run tests to verify green**

Run: `./.venv/bin/python -m pytest -q tests/test_naivepanel.py tests/test_extensions.py -k "check or release_changes or notes or nav_flag"`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add panel/extensions.py panel/app.py templates/index.html panel/static/app.js panel/static/styles.css tests/
git commit -m "feat(update): preview new extensions in update check"
```

---

### Task 7: Документация, E2E, суммы/подписи и финальные проверки

**Files:**
- Modify: `docs/EXTENSIONS.md`
- Modify: `docs/UI-GUIDELINES.md`
- Modify: `README.md`
- Modify: `AGENTS.md`
- Modify: `docker-e2e.sh`
- Modify: `tests/test_ci_config.py` / `tests/test_extensions.py` контрактные проверки
- Modify: `SHA256SUMS`, `SHA256SUMS.minisig`, `ext/clients/SHA256SUMS(.minisig)`, `ext/ssh/SHA256SUMS(.minisig)`, `ext/catalog.json` (уже изменён в Task 1)

**Interfaces:**
- Документы фиксируют: `API_VERSION = 2`; `EXT["version"] = "1.1.0"`; `catalog.json` запись `{id, title, version, summary, requires}`; `/api/extensions` — `{installed, available, updates, catalog_error, operation}`; `/api/update/check` — `extensions: {new, updated} | null`; UI-слот только `dialogs`, `NP.open(fn)`, раздел «Расширения», хабы/диалоги, обновления/переустановка; release-coupled модель.
- `docker-e2e.sh` проверяет на странице `data-view="extensions"`/`id="sec-extensions"` и отсутствие слотов `overview`/`system` (или контракт через тесты), сохраняет все прежние сценарии; `test_docker_e2e_...` обновить при необходимости.
- `SHA256SUMS`/подписи пересозданы штатной процедурой README (ядро включает `ext/catalog.json`; расширения — свои `ext/<id>/SHA256SUMS`), `verify-repo` проходит.

- [ ] **Step 1: Update docs and contract tests**

Обновить таблицы/разделы документации под новую модель и API; заменить упоминания «Обзор»/«Система → Расширения» на раздел «Расширения»; описать `version` каталога, preview в `/api/update/check`, `updates`, поведение старых `api:1` файлов, отсутствие независимых релизов расширений. Обновить/добавить мета-тесты (`test_ci_config`/`test_extensions`) на новые контрактные строки и E2E сценарий.

- [ ] **Step 2: Regenerate and sign sums**

```bash
{ shasum -a 256 S99naivepanel S99naiveproxy naivepanel.py templates/index.html
  for f in panel/*.py; do case "${f##*/}" in ext_*) ;; *) shasum -a 256 "$f" ;; esac; done
  shasum -a 256 panel/static/app.js panel/static/styles.css ext/catalog.json; } > SHA256SUMS
shasum -a 256 panel/ext_clients.py panel/static/ext_clients.js panel/static/ext_clients.css > ext/clients/SHA256SUMS
shasum -a 256 panel/ext_ssh.py panel/static/ext_ssh.js panel/static/ext_ssh.css > ext/ssh/SHA256SUMS
# подпись всех трёх наборов ключом naivepanel-release/signing-key по процедуре README (без вывода секрета)
python3 tools/release_sign.py verify-repo
shasum -a 256 -c SHA256SUMS && shasum -a 256 -c ext/clients/SHA256SUMS && shasum -a 256 -c ext/ssh/SHA256SUMS
```

Ожидается: все три `OK`, `verify-repo` — `OK SHA256SUMS`, `OK ext/clients/SHA256SUMS`, `OK ext/ssh/SHA256SUMS`.

- [ ] **Step 3: Run full checks**

```bash
./.venv/bin/python -m pytest -q
./.venv/bin/ruff check .
./.venv/bin/bandit -q -ll -r naivepanel.py panel
shellcheck install.sh S99naiveproxy S99naivepanel docker-e2e.sh
sh -n install.sh S99naiveproxy S99naivepanel docker-e2e.sh
for f in panel/static/*.js; do node --check "$f"; done
git diff --check
./docker-e2e.sh
```

Ожидается: pytest зелёный, все линтеры/синтаксис/подписи зелёные, `==> E2E DONE`.

- [ ] **Step 4: Manual browser check**

На 375/390/768/1024/1440: шесть пунктов навигации (без обрезки/скрытия «Расширений»), хаб «Установленные»/«Доступные», «Открыть» у `clients`/`ssh`, открытие/закрытие диалогов, возврат фокуса на «Открыть», offline-состояние, «Что нового» с блоком расширений и бейджем. Если проверка не выполнялась — явно указать в отчёте.

- [ ] **Step 5: Commit**

```bash
git add docs/ README.md AGENTS.md docker-e2e.sh tests/ SHA256SUMS SHA256SUMS.minisig ext/
git commit -m "docs(extensions): document extensions hub and update preview"
```
