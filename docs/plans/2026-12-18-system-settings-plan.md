# Системные настройки панели в UI — план реализации

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Дать возможность менять безопасные ручки `panel.conf` (в первую очередь `NAIVEPANEL_E2E_URL`) из «Настроек» без SSH, с серверной валидацией, предупреждением о перекрытии `env` и перезапуском панели из UI.

**Architecture:** В `panel/config.py` живёт реестр `SYSTEM_SETTINGS` и валидация; `panel/app.py` отдаёт `GET/PUT /api/system-settings` (снимок схемы + словарь изменённых ключей). `app.js` рендерит форму по схеме в свёрнутом `<details>` раздела «Системные настройки» и сохраняет только изменённые поля через существующий `_conf_upsert`. При выключенном мониторе фейловера UI «Пресетов»/«Обзора» согласован: нейтральный текст, скрытый спарклайн, сохранение намерения `enabled`/`auto_return` в `failover.json`.

**Tech Stack:** Python 3.10+ / Flask / stdlib (`urllib.parse`, без новых зависимостей), vanilla HTML/CSS/JS без сборки, pytest + Node-контракты (`_ui_node`).

**Spec:** `docs/plans/2026-12-18-system-settings-design.md`

## Global Constraints

- Python 3.10-совместимость обязательна; на роутере 3.14.7. Только stdlib, без новых зависимостей и без 3.11+ возможностей (`StrEnum`, `Self`, `tomllib`, `TaskGroup`, `datetime.UTC` и т.п.).
- Все мутации `PUT /api/system-settings` требуют CSRF-заголовок `X-Requested-With: naivepanel`; ошибки — через существующий `abort(code, description=...)` (JSON `{error, description}`); успешные ответы `no-store`.
- `panel.conf` пишется только `cfg._conf_upsert`; формат `KEY="VALUE"`; значения не логируются — audit пишет только имена изменённых ключей.
- В UI только vanilla JS/CSS, никаких inline-обработчиков; новая форма использует `data-sys-key`, не inline-скрипты.
- Безопасные ключи: только 12 из дизайна (`E2E_URL`, `E2E_KEEP`, `WATCHDOG`, `WATCHDOG_INTERVAL`, `FAILOVER`, `FAILOVER_INTERVAL`, `FAILOVER_FAST`, `FAILOVER_THRESHOLD`, `FAILOVER_RETURN_ALIVE`, `FAILOVER_RETURN_COOLDOWN`, `LOG_MAX`, `LOG_KEEP`). `BIND/HOSTS/PASS`, пути, `THREADS`, `SELFHEAL`, Telegram/webhook не добавлять.
- Сохранённые значения применяются только после перезапуска панели; UI показывает сообщение и кнопку «Перезапустить панель» через существующий `panelRestart`/`/api/panel/restart`.
- После изменения shipped-файлов: пересоздать `SHA256SUMS`, переподписать `SHA256SUMS.minisig` ключом из Keychain по процедуре README (`naivepanel-release` / `signing-key`), проверить `python tools/release_sign.py verify-repo`. Ключ не печатать и не коммитить.
- В конце: `pytest -q`, `ruff check .`, `bandit -q -ll -r naivepanel.py panel`, `sh -n install.sh S99naiveproxy S99naivepanel docker-e2e.sh`, `node --check panel/static/app.js`, `git diff --check`; ручная браузерная проверка UI на 375/390/768/1024/1440, если не выполнена — явно сказать в отчёте.

## Review Focus

- Битые/вышедшие за границы значения в уже существующем `panel.conf` (например `NAIVEPANEL_FAILOVER_THRESHOLD="abc"` или `"99"`) и неизвестные ключи: `GET /api/system-settings` не падает, не копит `_CONF_SKIPPED` при повторных запросах, показывает безопасный дефолт/значение runtime, а сохранение из UI может исправить файл; тест в Task 1 (`test_system_settings_get_invalid_values_fallback`, проверка длины `_CONF_SKIPPED`).
- Значения с кавычками, переводом строки, пробелами или невалидным URL/портом: отклоняются до `_conf_upsert`, файл не меняется; тест в Task 2 (параметризованный список невалидных значений + `test_system_settings_put_is_atomic_on_error`).
- Ключ задан в `panel.conf` и одновременно в `env`: `GET` показывает source `env`, `editable:false` и значение окружения; `PUT` отклоняет такой ключ с `400`, файл не перезаписывается; тесты в Task 1/2 (`test_system_settings_get_reads_file_env_and_pending`, `test_system_settings_put_rejects_env_override`).
- Парные ограничения при частичном `PUT`: `FAILOVER_FAST > FAILOVER_INTERVAL`, `LOG_KEEP >= LOG_MAX` при `LOG_MAX > 0`, а при `LOG_MAX=0` любой `LOG_KEEP` разрешён; тест в Task 2 (`test_system_settings_cross_field_rules`).
- Выключенный монитор (`NAIVEPANEL_FAILOVER=0`): правка цепочки через `PUT /api/failover` не теряет сохранённые `enabled`/`auto_return` (кроме пустой цепочки — там флаги сбрасываются), а в «Обзоре» спарклайн скрывается; тесты в Task 3 и Task 5.

## Файлы

- `panel/config.py` — `SYSTEM_SETTINGS`, парсинг/валидация, `_system_settings_payload`, `_system_settings_save`; `_parse_conf(..., collect_skipped=False)`.
- `panel/app.py` — `GET/PUT /api/system-settings`, правка `PUT /api/failover` при выключенном мониторе, `monitor` в `/api/e2e/history`.
- `templates/index.html` — раздел «Системные настройки» после «Уведомлений» под свёрнутым `<details>`.
- `panel/static/app.js` — рендер формы по схеме, сохранение/перезапуск, `foInfoLine`, `drawSpark`.
- `panel/static/styles.css` — минимальные стили спойлера/групп полей.
- `tests/test_naivepanel.py` — серверные, контрактные и Node-тесты.
- `README.md`, `docs/UI-GUIDELINES.md`, `docs/plans/2026-12-18-system-settings-design.md` — документация и статус «утверждён».
- `SHA256SUMS`, `SHA256SUMS.minisig` — суммы и подпись.

---

### Task 1: Реестр безопасных настроек и `GET /api/system-settings`

**Files:**
- Modify: `panel/config.py` (импорты `Any`, `urlsplit`; `_parse_conf`; реестр и `_system_settings_payload` рядом с `_conf_upsert`; `__all__`)
- Modify: `panel/app.py` (роут `GET /api/system-settings` рядом с `/api/notify`)
- Test: `tests/test_naivepanel.py`

**Interfaces:**
- Consumes: существующие `_parse_conf`, `_CONF_FILE_KEYS`, `PANEL_CONF`, константы `E2E_URL`, `E2E_KEEP`, `WATCHDOG_ENABLED`, `WATCHDOG_INTERVAL`, `FAILOVER_ENABLED`, `FAILOVER_INTERVAL`, `FAILOVER_FAST`, `FAILOVER_THRESHOLD`, `FAILOVER_RETURN_ALIVE`, `FAILOVER_RETURN_COOLDOWN`, `LOG_TRIM_MAX`, `LOG_TRIM_KEEP`.
- Produces:
  - `_parse_conf(path: Path, *, collect_skipped: bool = True) -> dict[str, str]` — прежнее поведение, но при `collect_skipped=False` не добавляет ключи в `_CONF_SKIPPED`.
  - `SYSTEM_SETTINGS: tuple[dict[str, Any], ...]` — 12 записей в порядке: `NAIVEPANEL_E2E_URL` (group `E2E-проверка`, kind `url`, default `"https://api.ipify.org/"`), `NAIVEPANEL_E2E_KEEP` (`E2E-проверка`, `int`, default `2880`, min `60`), `NAIVEPANEL_WATCHDOG` (`Watchdog`, `bool`, default `True`), `NAIVEPANEL_WATCHDOG_INTERVAL` (`Watchdog`, `int`, default `15`, min `5`), `NAIVEPANEL_FAILOVER` (`Фейловер`, `bool`, default `True`), `NAIVEPANEL_FAILOVER_INTERVAL` (`Фейловер`, `int`, default `30`, min `10`), `NAIVEPANEL_FAILOVER_FAST` (`Фейловер`, `int`, default `5`, min `2`), `NAIVEPANEL_FAILOVER_THRESHOLD` (`Фейловер`, `int`, default `3`, min `1`, max `10`), `NAIVEPANEL_FAILOVER_RETURN_ALIVE` (`Фейловер`, `int`, default `3`, min `1`), `NAIVEPANEL_FAILOVER_RETURN_COOLDOWN` (`Фейловер`, `int`, default `900`, min `60`), `NAIVEPANEL_LOG_MAX` (`Логи`, `int`, default `5242880`, min `0`), `NAIVEPANEL_LOG_KEEP` (`Логи`, `int`, default `524288`, min `0`). У каждой записи также непустые `label` и `hint` (русские подписи/подсказки — выбор билдера).
  - `_system_settings_payload() -> dict[str, Any]` → `{"items": [...], "restart_pending": bool}`. Каждый item: `key, group, label, kind, value, default, source, editable, hint` + `min`/`max` для int при наличии. `source`: `"env"` если ключ в `os.environ` и не в `_CONF_FILE_KEYS`; иначе `"panel.conf"` если ключ есть в свежем `_parse_conf(PANEL_CONF, collect_skipped=False)`; иначе `"default"`. `editable = source != "env"`. Значения типизированы (`bool`/`int`/`str`); bool в файле — false для `0/no/off/false` (case-insensitive), иначе true; int — целое в границах; URL — валидный `http://`/`https://` с хостом, без пробелов/кавычек/control, длиной ≤2048. Невалидное значение из файла/env → `default`. `restart_pending = any(item["value"] != runtime_value(key))`, где `runtime_value` — загруженная константа панели, нормализованная тем же валидатором (невалидная константа, например битый `E2E_URL`, нормализуется в дефолт, чтобы не давать ложный `restart_pending`).
  - `GET /api/system-settings` → 200 JSON `_system_settings_payload()`, `Cache-Control: no-store`.
- Внутренние хелперы (определить в `panel/config.py` уже в Task 1; Task 2 переиспользует): `_system_setting_from_raw(spec: dict[str, Any], raw: str) -> Any` (парсинг строки конфига + проверка типа/границ/URL, `ValueError` при ошибке) и `_validate_system_setting(spec: dict[str, Any], value: Any) -> Any` (строгая проверка типизированного JSON-значения: только `bool` для `bool`, только `int` и не `bool` для `int`, только `str` для `url`; те же границы/URL; `ValueError` при ошибке).

- [ ] **Step 1: Написать падающие тесты**

Добавить в `tests/test_naivepanel.py` новую секцию «Системные настройки» (после тестов `conf_upsert`) с хелпером и тестами:

```python
SYS_SETTING_KEYS = (
    "NAIVEPANEL_E2E_URL", "NAIVEPANEL_E2E_KEEP",
    "NAIVEPANEL_WATCHDOG", "NAIVEPANEL_WATCHDOG_INTERVAL",
    "NAIVEPANEL_FAILOVER", "NAIVEPANEL_FAILOVER_INTERVAL",
    "NAIVEPANEL_FAILOVER_FAST", "NAIVEPANEL_FAILOVER_THRESHOLD",
    "NAIVEPANEL_FAILOVER_RETURN_ALIVE", "NAIVEPANEL_FAILOVER_RETURN_COOLDOWN",
    "NAIVEPANEL_LOG_MAX", "NAIVEPANEL_LOG_KEEP",
)


def _sys_reload(conf_env, monkeypatch, text="", *, env=None):
    monkeypatch.setenv("NAIVEPANEL_CONF", str(conf_env))
    for k in SYS_SETTING_KEYS:
        monkeypatch.delenv(k, raising=False)
    for k, v in (env or {}).items():
        monkeypatch.setenv(k, v)
    conf_env.write_text(text)
    return _reload()


def test_system_settings_get_defaults_and_schema(conf_env, monkeypatch):
    m = _sys_reload(conf_env, monkeypatch)
    r = m.app.test_client().get("/api/system-settings")
    assert r.status_code == 200 and r.headers["Cache-Control"] == "no-store"
    d = r.get_json()
    assert d["restart_pending"] is False
    assert [i["key"] for i in d["items"]] == list(SYS_SETTING_KEYS)
    items = {i["key"]: i for i in d["items"]}
    assert items["NAIVEPANEL_E2E_URL"]["kind"] == "url"
    assert items["NAIVEPANEL_E2E_URL"]["value"] == "https://api.ipify.org/"
    assert items["NAIVEPANEL_E2E_URL"]["default"] == "https://api.ipify.org/"
    assert items["NAIVEPANEL_WATCHDOG"]["value"] is True
    assert items["NAIVEPANEL_WATCHDOG"]["source"] == "default"
    assert items["NAIVEPANEL_FAILOVER_THRESHOLD"]["min"] == 1
    assert items["NAIVEPANEL_FAILOVER_THRESHOLD"]["max"] == 10
    for it in d["items"]:
        assert it["editable"] is True and it["label"] and it["hint"] and it["group"]
        assert it["source"] in ("default", "panel.conf", "env")
    assert m.cfg.SYSTEM_SETTINGS[0]["key"] == "NAIVEPANEL_E2E_URL"


def test_system_settings_get_reads_file_env_and_pending(conf_env, monkeypatch):
    m = _sys_reload(
        conf_env, monkeypatch,
        '# comment\n'
        'NAIVEPANEL_E2E_URL="https://ident.me/"\n'
        'NAIVEPANEL_WATCHDOG="0"\n'
        'NAIVEPANEL_FAILOVER_THRESHOLD="5"\n'
        'NAIVEPANEL_FAILOVER="1"\n'
        'FOO=bar\n')
    skipped = len(m.cfg._CONF_SKIPPED)
    c = m.app.test_client()
    d = c.get("/api/system-settings").get_json()
    items = {i["key"]: i for i in d["items"]}
    assert items["NAIVEPANEL_E2E_URL"]["value"] == "https://ident.me/"
    assert items["NAIVEPANEL_E2E_URL"]["source"] == "panel.conf"
    assert items["NAIVEPANEL_WATCHDOG"]["value"] is False
    assert items["NAIVEPANEL_FAILOVER_THRESHOLD"]["value"] == 5
    assert items["NAIVEPANEL_FAILOVER"]["value"] is True
    assert d["restart_pending"] is False
    assert len(m.cfg._CONF_SKIPPED) == skipped
    c.get("/api/system-settings")  # повторный GET не копит unknown-ключи
    assert len(m.cfg._CONF_SKIPPED) == skipped

    conf_env.write_text(conf_env.read_text() + 'NAIVEPANEL_LOG_MAX="1048576"\n')
    d2 = c.get("/api/system-settings").get_json()
    it = {i["key"]: i for i in d2["items"]}["NAIVEPANEL_LOG_MAX"]
    assert it["value"] == 1048576 and it["source"] == "panel.conf"
    assert d2["restart_pending"] is True

    m2 = _sys_reload(conf_env, monkeypatch, 'NAIVEPANEL_FAILOVER="1"\n',
                     env={"NAIVEPANEL_FAILOVER": "0"})
    d3 = m2.app.test_client().get("/api/system-settings").get_json()
    it = {i["key"]: i for i in d3["items"]}["NAIVEPANEL_FAILOVER"]
    assert it["value"] is False and it["source"] == "env"
    assert it["editable"] is False


def test_system_settings_get_invalid_values_fallback(conf_env, monkeypatch):
    m = _sys_reload(conf_env, monkeypatch,
                    'NAIVEPANEL_FAILOVER_THRESHOLD="abc"\n'
                    'NAIVEPANEL_E2E_URL="not a url"\n')
    d = m.app.test_client().get("/api/system-settings").get_json()
    items = {i["key"]: i for i in d["items"]}
    assert items["NAIVEPANEL_FAILOVER_THRESHOLD"]["value"] == 3
    assert items["NAIVEPANEL_E2E_URL"]["value"] == "https://api.ipify.org/"
    assert d["restart_pending"] is False
```

- [ ] **Step 2: Запустить тесты и убедиться, что они падают**

Run: `./.venv/bin/python -m pytest -q tests/test_naivepanel.py -k "system_settings_get"`

Expected: FAIL — маршрута `/api/system-settings` нет (`404`).

- [ ] **Step 3: Реализовать реестр и GET**

В `panel/config.py` добавить `from typing import Any` и `from urllib.parse import urlsplit`; расширить сигнатуру `_parse_conf` параметром `collect_skipped: bool = True` и оборачивать `_CONF_SKIPPED.append(key)` условием. В конце модуля (перед `__all__`) добавить `SYSTEM_SETTINGS`, парсинг/валидацию, `_system_settings_payload` и внутренние хелперы. В `panel/app.py` рядом с `/api/notify` добавить `GET /api/system-settings` с `jsonify` и `Cache-Control: no-store`.

- [ ] **Step 4: Запустить тесты и убедиться, что они проходят**

Run: `./.venv/bin/python -m pytest -q tests/test_naivepanel.py -k "system_settings_get"`

Expected: PASS.

- [ ] **Step 5: Коммит**

```bash
git add panel/config.py panel/app.py tests/test_naivepanel.py
git commit -m "feat(settings): expose safe panel settings schema and GET API"
```

---

### Task 2: `PUT /api/system-settings` — валидация, атомарная запись, audit

**Files:**
- Modify: `panel/config.py` (`_system_settings_save`)
- Modify: `panel/app.py` (`PUT /api/system-settings`)
- Test: `tests/test_naivepanel.py`

**Interfaces:**
- Consumes: `SYSTEM_SETTINGS`, `_system_settings_payload`, `_validate_system_setting`, `_system_setting_from_raw`, `_conf_upsert`, `sec._audit`.
- Produces:
  - `_system_settings_save(values: dict[str, Any]) -> dict[str, Any]` в `panel/config.py`: принимает только ключи из `SYSTEM_SETTINGS`, отклоняет неизвестные и env-перекрытые (`ValueError`), валидирует все значения до записи, проверяет парные правила по эффективным значениям с учётом одновременно переданных полей: `FAILOVER_FAST <= FAILOVER_INTERVAL`; при `LOG_MAX > 0` — `LOG_KEEP < LOG_MAX` (при `LOG_MAX == 0` `LOG_KEEP` не ограничен). Сериализует `bool` → `"1"/"0"`, `int` → строка, `url` → строка; вызывает `_conf_upsert(updates)`; возвращает `_system_settings_payload()`.
  - `PUT /api/system-settings`: тело `{"values": {...}}` (непустой объект, иначе `400`); `ValueError` → `400` с текстом ошибки; после успеха `sec._audit("settings.update", keys=",".join(sorted(values)))` (без значений); ответ — JSON `_system_settings_payload()` с `Cache-Control: no-store`. Без CSRF — `403` существующим middleware.

- [ ] **Step 1: Написать падающие тесты**

Добавить в `tests/test_naivepanel.py` в секцию «Системные настройки»:

```python
def test_system_settings_put_saves_and_reports_pending(conf_env, monkeypatch):
    m = _sys_reload(conf_env, monkeypatch,
                    '# keep me\n'
                    'NAIVEPANEL_BIND="127.0.0.1:8089"\n')
    calls = []
    monkeypatch.setattr(m.sec, "_audit",
                        lambda ev, **kw: calls.append((ev, kw)))
    c = m.app.test_client()
    r = c.put("/api/system-settings", headers=CSRF, json={"values": {
        "NAIVEPANEL_E2E_URL": "https://checkip.amazonaws.com/",
        "NAIVEPANEL_WATCHDOG": False,
        "NAIVEPANEL_WATCHDOG_INTERVAL": 30,
    }})
    assert r.status_code == 200 and r.headers["Cache-Control"] == "no-store"
    d = r.get_json()
    items = {i["key"]: i for i in d["items"]}
    assert items["NAIVEPANEL_E2E_URL"]["value"] == "https://checkip.amazonaws.com/"
    assert items["NAIVEPANEL_E2E_URL"]["source"] == "panel.conf"
    assert items["NAIVEPANEL_WATCHDOG"]["value"] is False
    assert items["NAIVEPANEL_WATCHDOG_INTERVAL"]["value"] == 30
    assert d["restart_pending"] is True
    text = conf_env.read_text()
    assert "# keep me" in text
    assert 'NAIVEPANEL_BIND="127.0.0.1:8089"' in text
    assert 'NAIVEPANEL_E2E_URL="https://checkip.amazonaws.com/"' in text
    assert 'NAIVEPANEL_WATCHDOG="0"' in text
    assert 'NAIVEPANEL_WATCHDOG_INTERVAL="30"' in text
    assert calls and calls[0][0] == "settings.update"
    assert "NAIVEPANEL_E2E_URL" in calls[0][1]["keys"]
    assert "checkip" not in str(calls[0][1])


@pytest.mark.parametrize("values", [
    {"NAIVEPANEL_UNKNOWN": 1},
    {"NAIVEPANEL_WATCHDOG": 1},
    {"NAIVEPANEL_WATCHDOG_INTERVAL": True},
    {"NAIVEPANEL_WATCHDOG_INTERVAL": "30"},
    {"NAIVEPANEL_WATCHDOG_INTERVAL": 4},
    {"NAIVEPANEL_FAILOVER_INTERVAL": 9},
    {"NAIVEPANEL_FAILOVER_FAST": 1},
    {"NAIVEPANEL_FAILOVER_FAST": 31},
    {"NAIVEPANEL_FAILOVER_THRESHOLD": 0},
    {"NAIVEPANEL_FAILOVER_THRESHOLD": 11},
    {"NAIVEPANEL_FAILOVER_RETURN_ALIVE": 0},
    {"NAIVEPANEL_FAILOVER_RETURN_COOLDOWN": 59},
    {"NAIVEPANEL_E2E_KEEP": 59},
    {"NAIVEPANEL_LOG_MAX": -1},
    {"NAIVEPANEL_LOG_KEEP": -1},
    {"NAIVEPANEL_LOG_KEEP": 5242880},
    {"NAIVEPANEL_E2E_URL": "ftp://e.example/"},
    {"NAIVEPANEL_E2E_URL": "https://"},
    {"NAIVEPANEL_E2E_URL": 'https://e.example/"x"'},
    {"NAIVEPANEL_E2E_URL": "https://e.example/ x"},
    {"NAIVEPANEL_E2E_URL": "https://e.example/" + "a" * 2049},
])
def test_system_settings_put_rejects_invalid(conf_env, monkeypatch, values):
    m = _sys_reload(conf_env, monkeypatch, "# keep\n")
    before = conf_env.read_text()
    r = m.app.test_client().put("/api/system-settings", headers=CSRF,
                                json={"values": values})
    assert r.status_code == 400, r.get_json()
    assert conf_env.read_text() == before


def test_system_settings_put_is_atomic_on_error(conf_env, monkeypatch):
    m = _sys_reload(conf_env, monkeypatch,
                    '# keep\nNAIVEPANEL_BIND="127.0.0.1:8089"\n')
    before = conf_env.read_text()
    r = m.app.test_client().put("/api/system-settings", headers=CSRF, json={
        "values": {"NAIVEPANEL_WATCHDOG": False,
                   "NAIVEPANEL_WATCHDOG_INTERVAL": 1}})
    assert r.status_code == 400
    assert conf_env.read_text() == before


def test_system_settings_put_rejects_env_override(conf_env, monkeypatch):
    m = _sys_reload(conf_env, monkeypatch, 'NAIVEPANEL_FAILOVER="1"\n',
                    env={"NAIVEPANEL_FAILOVER": "0"})
    before = conf_env.read_text()
    r = m.app.test_client().put("/api/system-settings", headers=CSRF,
                                json={"values": {"NAIVEPANEL_FAILOVER": True}})
    assert r.status_code == 400
    assert "NAIVEPANEL_FAILOVER" in r.get_json()["error"]
    assert conf_env.read_text() == before


def test_system_settings_put_cross_field_rules(conf_env, monkeypatch):
    m = _sys_reload(conf_env, monkeypatch)
    c = m.app.test_client()
    r = c.put("/api/system-settings", headers=CSRF, json={"values": {
        "NAIVEPANEL_FAILOVER_INTERVAL": 10, "NAIVEPANEL_FAILOVER_FAST": 10}})
    assert r.status_code == 200
    # частичное изменение FAST проверяется против эффективного INTERVAL=10
    assert c.put("/api/system-settings", headers=CSRF, json={"values": {
        "NAIVEPANEL_FAILOVER_FAST": 11}}).status_code == 400
    # при LOG_MAX=0 LOG_KEEP не ограничен; при LOG_MAX>0 — меньше него
    assert c.put("/api/system-settings", headers=CSRF, json={"values": {
        "NAIVEPANEL_LOG_MAX": 0, "NAIVEPANEL_LOG_KEEP": 999999}}).status_code == 200
    assert c.put("/api/system-settings", headers=CSRF, json={"values": {
        "NAIVEPANEL_LOG_MAX": 1000, "NAIVEPANEL_LOG_KEEP": 1000}}).status_code == 400


def test_system_settings_put_requires_csrf_and_valid_body(client, app):
    assert client.put("/api/system-settings", json={"values": {
        "NAIVEPANEL_WATCHDOG": False}}).status_code == 403
    for kwargs in (
        {"json": {}},
        {"json": {"values": {}}},
        {"json": {"values": []}},
        {"json": {"values": "x"}},
        {},
    ):
        r = client.put("/api/system-settings", headers=CSRF, **kwargs)
        assert r.status_code == 400, (kwargs, r.status_code)
```

- [ ] **Step 2: Запустить тесты и убедиться, что они падают**

Run: `./.venv/bin/python -m pytest -q tests/test_naivepanel.py -k "system_settings_put"`

Expected: FAIL — `PUT /api/system-settings` возвращает `405`.

- [ ] **Step 3: Реализовать PUT и сохранение**

Добавить `_system_settings_save` в `panel/config.py` и `PUT /api/system-settings` в `panel/app.py`. Все значения валидируются до `_conf_upsert`; env-перекрытые ключи проверяются по source снимка; ошибки возвращаются `400` с ключом в тексте (подробный текст — на русском или английском, но без значений). Audit — `settings.update` с `keys` без значений.

- [ ] **Step 4: Запустить тесты и убедиться, что они проходят**

Run: `./.venv/bin/python -m pytest -q tests/test_naivepanel.py -k "system_settings"`

Expected: PASS.

- [ ] **Step 5: Коммит**

```bash
git add panel/config.py panel/app.py tests/test_naivepanel.py
git commit -m "feat(settings): validate and save system settings via panel.conf"
```

---

### Task 3: Серверное согласование выключенного монитора фейловера

**Files:**
- Modify: `panel/app.py` (`api_failover_put`, `api_e2e_history`)
- Test: `tests/test_naivepanel.py`

**Interfaces:**
- Consumes: `cfg.FAILOVER_ENABLED`, `mon._load_failover_conf`, `pres._save_json`, `cfg.FAILOVER_CONF`.
- Produces:
  - `PUT /api/failover` при `cfg.FAILOVER_ENABLED == False`: существующие валидации тела сохраняются; запись в `failover.json` меняет только `chain`, сохраняя `enabled` и `auto_return` из текущего `failover.json` (через `mon._load_failover_conf`). Если новый `chain` пуст — записать `enabled:false` и `auto_return:false` (иначе на диске останется противоречивое состояние). Ответ — снимок `mon._failover.snapshot()` как раньше (`monitor:false`, `enabled:false`, `auto_return:false`).
  - `GET /api/e2e/history` → в JSON добавлен `"monitor": bool(cfg.FAILOVER_ENABLED)` (остальные поля без изменений).

- [ ] **Step 1: Написать падающие тесты**

Добавить в `tests/test_naivepanel.py` рядом с `test_failover_monitor_flag_from_env` и `test_ui_has_e2e_history_sparkline`:

```python
def test_failover_put_preserves_intent_when_monitor_disabled(conf_env, monkeypatch):
    m = _sys_reload(conf_env, monkeypatch, 'NAIVEPANEL_FAILOVER="0"\n')
    m.CONF_D.mkdir(parents=True, exist_ok=True)
    for n in ("home", "backup"):
        (m.CONF_D / f"{n}.json").write_text(json.dumps(
            {"name": n, "listen": "127.0.0.1:1080", "proxy": "https://u:p@h"}))
    m.FAILOVER_CONF.write_text(json.dumps(
        {"enabled": True, "chain": ["home"], "auto_return": True}))
    c = m.app.test_client()
    r = c.put("/api/failover", headers=CSRF, json={
        "enabled": False, "chain": ["backup"], "auto_return": False})
    assert r.status_code == 200
    d = r.get_json()
    assert d["monitor"] is False and d["enabled"] is False
    assert d["auto_return"] is False
    stored = json.loads(m.FAILOVER_CONF.read_text())
    assert stored == {"enabled": True, "chain": ["backup"], "auto_return": True}

    # удаление последнего члена цепочки сбрасывает намерение автофейловера
    r = c.put("/api/failover", headers=CSRF, json={
        "enabled": False, "chain": [], "auto_return": False})
    assert r.status_code == 200
    stored = json.loads(m.FAILOVER_CONF.read_text())
    assert stored == {"enabled": False, "chain": [], "auto_return": False}


def test_e2e_history_reports_monitor_flag(conf_env, monkeypatch):
    m = _sys_reload(conf_env, monkeypatch)
    r = m.app.test_client().get("/api/e2e/history")
    assert r.status_code == 200 and r.get_json()["monitor"] is True
    m2 = _sys_reload(conf_env, monkeypatch, 'NAIVEPANEL_FAILOVER="0"\n')
    d = m2.app.test_client().get("/api/e2e/history").get_json()
    assert d["monitor"] is False
```

- [ ] **Step 2: Запустить тесты и убедиться, что они падают**

Run: `./.venv/bin/python -m pytest -q tests/test_naivepanel.py -k "failover_put_preserves_intent or e2e_history_reports_monitor"`

Expected: FAIL — `PUT` сохраняет `enabled:false`, в `/api/e2e/history` нет ключа `monitor`.

- [ ] **Step 3: Реализовать поведение**

В `api_failover_put` под локом `_FAILOVER_LOCK` читать текущий `failover.json` (`_load_failover_conf`); при выключенном мониторе не применять присланные `enabled`/`auto_return`, а сохранять прочитанные (если `chain_raw` пуст — писать оба `False`). В `api_e2e_history` добавить `"monitor": bool(cfg.FAILOVER_ENABLED)`.

- [ ] **Step 4: Запустить тесты и убедиться, что они проходят**

Run: `./.venv/bin/python -m pytest -q tests/test_naivepanel.py -k "failover_put_preserves_intent or e2e_history_reports_monitor"`

Expected: PASS.

- [ ] **Step 5: Коммит**

```bash
git add panel/app.py tests/test_naivepanel.py
git commit -m "feat(failover): preserve stored intent while monitor is disabled"
```

---

### Task 4: UI «Системные настройки» — спойлер, схема, сохранение и перезапуск

**Files:**
- Modify: `templates/index.html` (`#sec-settings`)
- Modify: `panel/static/app.js`
- Modify: `panel/static/styles.css`
- Test: `tests/test_naivepanel.py`

**Interfaces:**
- Consumes: `GET /api/system-settings`, `PUT /api/system-settings`, `escapeHtml`, `jget`/`jput`, существующий `panelRestart` (кнопка `data-action="panelRestart"`), `$`.
- Produces:
  - HTML в `#sec-settings` после `#tgForm`: `<h2 class="sect">Системные настройки</h2>`, `<details id="sysSettingsDetails" class="sys-settings">` (без `open`) с `<summary>Показать системные настройки</summary>`, внутри `<form id="sysSettingsForm">`, `<div id="sysSettingsFields">`, `<p id="sysSettingsMsg" class="hint" role="status">`, кнопки `<button type="submit" id="btnSysSettingsSave" disabled>Сохранить</button>` и `<button type="button" class="ghost" id="btnSysSettingsRestart" data-action="panelRestart" hidden>Перезапустить панель</button>`.
  - JS-функции (точные имена):
    - `renderSysSettingsFields(items) -> string` — HTML полей по `item.kind`: `bool` — `<label class="chk"><input type="checkbox" data-sys-key="..." ...></label>`; `int`/`url` — `<label for="sysSet_<KEY>">...<input id="sysSet_<KEY>" data-sys-key="..." type="number|text" value="..." ...></label>`. Для int ставить `min`/`max` из item; для `editable === false` — `disabled` и подпись «задано окружением — panel.conf перекрыт»; для остальных — `<p class="hint">` с `item.hint`. Группы (`item.group`) — заголовки `<div class="sys-settings-group">`, порядок items сохраняется; все подписи/подсказки/значения через `escapeHtml`.
    - `sysSettingsChanges() -> object` — читает `sysSettingsData.items` и DOM `[$('sysSettingsFields').querySelectorAll('[data-sys-key]')]`; пропускает `editable === false`; возвращает только изменённые ключи типизированными значениями (`bool` → `!!checked`, `int` → `Number(value)` с ошибкой `label + ': нужно целое число'` при пустом/нецелом, `url` → trimmed `String(value)`); неизменённые не включает.
    - `syncSysSettingsSave() -> void` — `#btnSysSettingsSave.disabled = true` если нет данных или нет изменений; при ошибке парсинга int кнопка enabled (чтобы клик показал ошибку).
    - `renderSysSettings(d) -> void` — сохраняет `sysSettingsData = d`, рисует поля, ставит `#btnSysSettingsRestart.hidden = !d.restart_pending`, при `d.restart_pending` пишет в `#sysSettingsMsg` «Есть сохранённые изменения — перезапустите панель, чтобы применить.» (иначе очищает), вызывает `syncSysSettingsSave()`.
    - `loadSysSettings() -> Promise<void>` — `GET /api/system-settings` → `renderSysSettings`, ошибки в `#sysSettingsMsg` через `humanError`.
    - `saveSysSettings(e) -> Promise<void>` — `preventDefault`, собирает `sysSettingsChanges()`, при ошибке показывает её в `#sysSettingsMsg`; пустые изменения не шлёт; `jput('/api/system-settings', {values})`; после успеха `renderSysSettings(d)`, затем сообщение `d.restart_pending ? 'Сохранено. Изменения применятся после перезапуска панели.' : 'Сохранено.'`; при ошибке показывает `err.message`, затем `syncSysSettingsSave()`.
  - В `app.js`: `let sysSettingsData = null;`; внизу обработчики `submit` формы `saveSysSettings`, `input`/`change` → `syncSysSettingsSave`; вызов `setTimeout(loadSysSettings, 1000);` рядом с `loadNotify`.
  - CSS: `.sys-settings`, `.sys-settings summary`, `.sys-settings-group` в токенах (курсор/цвет/разделитель; группы не крупнее подписи).

- [ ] **Step 1: Написать падающие тесты**

Добавить в `tests/test_naivepanel.py` в новую UI-секцию «Системные настройки»:

```python
def test_ui_system_settings_section_contract(app):
    html = UI_HTML.read_text(encoding="utf-8")
    js = UI_JS.read_text(encoding="utf-8")
    css = UI_CSS.read_text(encoding="utf-8")
    order = [html.index(s) for s in (
        'id="tgForm"', '<h2 class="sect">Системные настройки',
        'id="sysSettingsDetails"', 'id="sysSettingsFields"',
        'id="btnSysSettingsSave"')]
    assert order == sorted(order)
    tag = re.search(r'<details[^>]*id="sysSettingsDetails"[^>]*>', html).group(0)
    assert " open" not in tag
    assert "<summary>Показать системные настройки</summary>" in html
    assert 'id="sysSettingsForm"' in html
    assert 'id="btnSysSettingsRestart"' in html and 'data-action="panelRestart"' in html
    assert 'id="sysSettingsMsg"' in html
    for marker in ("/api/system-settings", "renderSysSettingsFields",
                   "renderSysSettings", "sysSettingsChanges", "syncSysSettingsSave",
                   "loadSysSettings", "saveSysSettings",
                   "jput('/api/system-settings'",
                   "Сохранено. Изменения применятся после перезапуска панели.",
                   "Есть сохранённые изменения — перезапустите панель, чтобы применить.",
                   "setTimeout(loadSysSettings, 1000);",
                   "$('sysSettingsForm').addEventListener('submit', saveSysSettings);"):
        assert marker in js, marker
    for marker in (".sys-settings", ".sys-settings-group"):
        assert marker in css, marker


def test_ui_system_settings_render_and_changes(app, tmp_path):
    html = UI_JS.read_text(encoding="utf-8")
    script = (
        "function escapeHtml(s){return String(s).replace(/[&<>\"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','\"':'&quot;',\"'\":'&#39;'}[c]));}\n"
        + _ui_fn(html, "renderSysSettingsFields")
        + """
const items = [
  {key:'NAIVEPANEL_E2E_URL', group:'E2E-проверка', label:'URL echo-хоста',
   kind:'url', value:'https://ident.me/', default:'https://api.ipify.org/',
   source:'panel.conf', editable:true, hint:'подсказка'},
  {key:'NAIVEPANEL_FAILOVER', group:'Фейловер', label:'E2E-монитор',
   kind:'bool', value:false, default:true, source:'env', editable:false, hint:'h'},
  {key:'NAIVEPANEL_FAILOVER_THRESHOLD', group:'Фейловер', label:'Порог',
   kind:'int', value:5, default:3, source:'panel.conf', editable:true,
   min:1, max:10, hint:'h'}
];
const out = renderSysSettingsFields(items);
const fail = out.match(/<input[^>]*data-sys-key="NAIVEPANEL_FAILOVER"[^>]*>/)[0];
const url = out.match(/<input[^>]*data-sys-key="NAIVEPANEL_E2E_URL"[^>]*>/)[0];
const thr = out.match(/<input[^>]*data-sys-key="NAIVEPANEL_FAILOVER_THRESHOLD"[^>]*>/)[0];
console.log(JSON.stringify({
  groups: out.includes('E2E-проверка') && out.includes('Фейловер'),
  url: url.includes('value="https://ident.me/"'),
  envDisabled: fail.includes('disabled') && out.includes('задано окружением — panel.conf перекрыт'),
  threshold: thr.includes('min="1"') && thr.includes('max="10"') && thr.includes('value="5"'),
  hint: out.includes('подсказка')
}));
""")
    assert _ui_node(tmp_path, script) == {
        "groups": True, "url": True, "envDisabled": True,
        "threshold": True, "hint": True}

    script2 = """
let sysSettingsData = {items:[
  {key:'A', label:'URL', kind:'url', value:'https://a/', editable:true},
  {key:'B', label:'Bool', kind:'bool', value:false, editable:true},
  {key:'C', label:'Int', kind:'int', value:10, editable:true},
  {key:'D', label:'Env', kind:'url', value:'https://d/', editable:false}
]};
const els = {
  A:{dataset:{sysKey:'A'}, value:'https://b/'},
  B:{dataset:{sysKey:'B'}, checked:true},
  C:{dataset:{sysKey:'C'}, value:'10'},
  D:{dataset:{sysKey:'D'}, value:'https://changed/'}
};
const $ = (id) => id === 'sysSettingsFields'
  ? {querySelectorAll: () => Object.values(els)} : {};
""" + _ui_fn(html, "sysSettingsChanges") + """
const out = sysSettingsChanges();
els.C.value = '10.5';
let bad = '';
try { sysSettingsChanges(); } catch (e) { bad = e.message; }
console.log(JSON.stringify({out, bad}));
""")
    result2 = _ui_node(tmp_path, script2)
    assert result2["out"] == {"A": "https://b/", "B": True}
    assert "целое число" in result2["bad"]
```

- [ ] **Step 2: Запустить тесты и убедиться, что они падают**

Run: `./.venv/bin/python -m pytest -q tests/test_naivepanel.py -k "ui_system_settings"`

Expected: FAIL — разметки/функций нет; `AttributeError` на `_ui_fn` или `AssertionError`.

- [ ] **Step 3: Реализовать разметку, JS и стили**

Добавить section в `templates/index.html` после `</form>` Telegram и до `</section>` `#sec-settings`. Реализовать функции в `panel/static/app.js` (рядом с Telegram-настройками), глобал `sysSettingsData`, обработчики и `setTimeout(loadSysSettings, 1000);`. В `styles.css` добавить компактные правила `.sys-settings`, `.sys-settings summary`, `.sys-settings-group` на токенах. Не добавлять inline-обработчиков и новых зависимостей.

- [ ] **Step 4: Запустить тесты и убедиться, что они проходят**

Run: `./.venv/bin/python -m pytest -q tests/test_naivepanel.py -k "ui_system_settings or ui_scripts_parse or ui_has_no_inline_event_handlers"`

Expected: PASS.

- [ ] **Step 5: Коммит**

```bash
git add templates/index.html panel/static/app.js panel/static/styles.css tests/test_naivepanel.py
git commit -m "feat(ui): render safe system settings in Settings tab"
```

---

### Task 5: Согласование UI «Пресетов» и «Обзора» при выключенном мониторе

**Files:**
- Modify: `panel/static/app.js` (`foInfoLine`, `drawSpark`)
- Test: `tests/test_naivepanel.py`

**Interfaces:**
- Consumes: `d.monitor` из `/api/failover` и нового `/api/e2e/history`; `#e2eSpark`, `#foInfo`.
- Produces:
  - `foInfoLine(d)` при `d.monitor === false` возвращает текст с фразой «монитор выключен в системных настройках» (вместо «в panel.conf»).
  - `drawSpark(d)` при `d.monitor === false` сразу ставит `#e2eSpark.hidden = true` и возвращает управление, не рисуя старые полоски; ручная E2E-кнопка не затрагивается.

- [ ] **Step 1: Написать падающие тесты**

Добавить в `tests/test_naivepanel.py` в UI-секцию «Системные настройки»:

```python
def test_ui_failover_monitor_off_uses_system_settings_wording(app, tmp_path):
    fn = _ui_fn(UI_JS.read_text(encoding="utf-8"), "foInfoLine")
    text = _ui_node(tmp_path, "let activeName = 'home';\n" + fn + """
console.log(JSON.stringify(foInfoLine({
  monitor:false, chain:['home'], enabled:true
}).text));
""")
    assert "монитор выключен в системных настройках" in text


def test_ui_spark_hidden_when_monitor_disabled(app, tmp_path):
    fn = _ui_fn(UI_JS.read_text(encoding="utf-8"), "drawSpark")
    script = """
const box = {hidden:false, innerHTML:'', title:''};
const $ = () => box;
""" + fn + """
drawSpark({monitor:false, entries:[{ok:true, ms:1}]});
const off = {hidden: box.hidden, html: box.innerHTML};
box.hidden = false; box.innerHTML = '';
drawSpark({monitor:true, entries:[{ok:true, ms:1}]});
console.log(JSON.stringify({off, onHidden: box.hidden, onSvg: box.innerHTML.includes('<svg')}));
"""
    r = _ui_node(tmp_path, script)
    assert r["off"] == {"hidden": True, "html": ""}
    assert r["onHidden"] is False and r["onSvg"] is True
```

- [ ] **Step 2: Запустить тесты и убедиться, что они падают**

Run: `./.venv/bin/python -m pytest -q tests/test_naivepanel.py -k "monitor_off_uses_system_settings or spark_hidden_when_monitor"`

Expected: FAIL — старая фраза про `panel.conf` и отрисовка спарклайна при `monitor:false`.

- [ ] **Step 3: Реализовать изменения**

В `foInfoLine` заменить строку `'монитор выключен в panel.conf'` на `'монитор выключен в системных настройках'`. В начале `drawSpark` после получения `box` (до проверки `es.length`) добавить `if (d.monitor === false) { box.hidden = true; return; }`.

- [ ] **Step 4: Запустить тесты и убедиться, что они проходят**

Run: `./.venv/bin/python -m pytest -q tests/test_naivepanel.py -k "monitor_off_uses_system_settings or spark_hidden_when_monitor or failover_status_does_not_duplicate_whole_chain or e2e_history"`

Expected: PASS.

- [ ] **Step 5: Коммит**

```bash
git add panel/static/app.js tests/test_naivepanel.py
git commit -m "feat(ui): align failover status and E2E sparkline with monitor switch"
```

---

### Task 6: Документация, `SHA256SUMS`/подпись и полная проверка

**Files:**
- Modify: `README.md`, `docs/UI-GUIDELINES.md`, `docs/plans/2026-12-18-system-settings-design.md` (статус «утверждён»)
- Include: `docs/plans/2026-12-18-system-settings-plan.md`
- Modify: `SHA256SUMS`, `SHA256SUMS.minisig`
- Test: `tests/test_naivepanel.py`, `tests/test_ci_config.py`

**Interfaces:**
- Consumes: реализованный API/UI/поведение из Task 1–5.
- Produces: обновлённые README/UI-GUIDELINES/design-статус и актуальные подписанные суммы shipped-файлов.

- [ ] **Step 1: Обновить документацию**

В `README.md`:
- в разделе возможностей UI/«Настройки» упомянуть раздел «Системные настройки» под свёрнутым спойлером;
- в таблице API добавить `GET/PUT /api/system-settings` (поля снимка, `restart_pending`, `no-store`, только изменённые ключи в `PUT`, отклонение env-перекрытых ключей `400`, атомарная запись `panel.conf`);
- в строке `/api/e2e/history` добавить `monitor`; в строке `/api/failover` — что при `monitor:false` `PUT` сохраняет `enabled`/`auto_return` и меняет только `chain`;
- в `### Настройки панели (panel.conf)` описать, что 12 безопасных ключей можно менять в «Настройки → Системные настройки», значения пишутся в `panel.conf`, применяются после перезапуска кнопкой панели, env-перекрытие показывается и блокирует поле; остальные ключи — только файл/SSH.

В `docs/UI-GUIDELINES.md`:
- обновить строку таблицы «Настройки» (пароль, Telegram, системные настройки);
- добавить `### Системные настройки` после `### Уведомления`: заголовок `h2.sect`, свёрнутый `<details id="sysSettingsDetails">` с summary «Показать системные настройки», `#sysSettingsFields` по схеме, группы, `data-sys-key`, disabled + «задано окружением — panel.conf перекрыт» для `env`, `#btnSysSettingsSave` только при изменениях, сообщения «Сохранено. Изменения применятся после перезапуска панели.» / «Есть сохранённые изменения — перезапустите панель, чтобы применить.», `#btnSysSettingsRestart` с `data-action="panelRestart"` и `hidden` при `restart_pending:false`; отметить, что `#e2eSpark` скрыт при `monitor:false`, а строка фейловера пишет «монитор выключен в системных настройках».

В `docs/plans/2026-12-18-system-settings-design.md` заменить `Статус: на согласовании` на `Статус: утверждён`.

- [ ] **Step 2: Пересоздать `SHA256SUMS` и переподписать его**

```bash
set -e
{ shasum -a 256 S99naivepanel S99naiveproxy naivepanel.py templates/index.html
  shasum -a 256 panel/*.py panel/static/app.js panel/static/styles.css; } > SHA256SUMS
sec=$(mktemp "${TMPDIR:-/tmp}/npsec.XXXXXX")
chmod 600 "$sec"
trap 'rm -f "$sec"' EXIT
security find-generic-password -w -s "naivepanel-release" -a "signing-key" | xxd -r -p > "$sec"
printf '\n' >> "$sec"
./.venv/bin/python tools/release_sign.py sign --secret "$sec" --data SHA256SUMS
rm -f "$sec"
trap - EXIT
./.venv/bin/python tools/release_sign.py verify-repo
```

Expected: `verify-repo` печатает `OK`.

- [ ] **Step 3: Запустить полный набор проверок**

```bash
./.venv/bin/python -m pytest -q
./.venv/bin/ruff check .
./.venv/bin/bandit -q -ll -r naivepanel.py panel
sh -n install.sh S99naiveproxy S99naivepanel docker-e2e.sh
node --check panel/static/app.js
git diff --check
./.venv/bin/python tools/release_sign.py verify-repo
shasum -a 256 -c SHA256SUMS
```

Expected: все тесты прошли (допустим только прежний `skip` без Node), `ruff`/`bandit` без новых ошибок, команды `sh -n`/`node --check`/`git diff --check` — exit 0, `verify-repo` — `OK`, `shasum -c` — все `OK`.

- [ ] **Step 4: Закоммитить документацию и суммы**

```bash
git add README.md docs/UI-GUIDELINES.md docs/plans/2026-12-18-system-settings-design.md docs/plans/2026-12-18-system-settings-plan.md SHA256SUMS SHA256SUMS.minisig
git commit -m "docs: document system settings UI and refresh checksums"
```

- [ ] **Step 5: Отчёт о выполнении**

Перечислить, что проверено командами выше, и явно указать, если ручная браузерная проверка на 375/390/768/1024/1440 не выполнялась; не называть UI-поведение проверенным в браузере без фактического прогона.
