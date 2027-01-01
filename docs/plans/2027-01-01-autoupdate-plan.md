# Автообновление панели и бинарника naive — план реализации

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Фоновый цикл панели сам проверяет и устанавливает новые версии панели и naive, шлёт итог в настроенный Telegram/webhook; автообновление включается по умолчанию, выключается тумблером в «Системных настройках», интервал проверки там же настраивается; ручной откат выключает автообновление с предупреждением.

**Architecture:** Логика запуска обновлений выносится из роутов `panel/app.py` в общие хелперы `panel/updates.py`; цикл `_autoupdate_cycle`/`_autoupdate_loop` живёт daemon-потоком рядом с watchdog/failover и вызывает те же хелперы. Итоги авто-обновлений уходят через `mon._notify` (панель — по state после рестарта/в waiter, naive — из воркера). Настройки — новые ключи `SYSTEM_SETTINGS` в `panel/config.py` и группа «Автообновление» в schema-driven UI. Откат пишет `NAIVEPANEL_AUTOUPDATE=0` в `panel.conf`, гасит runtime-флаг и возвращает `warning` в UI.

**Tech Stack:** Python 3.10+ / Flask / stdlib, vanilla JS без сборки, pytest, существующие контрактные тесты UI.

**Spec:** `docs/plans/2027-01-01-autoupdate-design.md`

## Global Constraints

- Python 3.10-совместимость обязательна (роутер 3.14.7); только stdlib, без новых зависимостей.
- Работать в отдельной ветке от `main`; по коммиту на задачу.
- Настройки: `env > panel.conf > default`; `panel.conf` пишется только `cfg._conf_upsert`, формат `KEY="VALUE"`; значения не логируются.
- Новые ключи: `NAIVEPANEL_AUTOUPDATE` (bool, default `True`), `NAIVEPANEL_AUTOUPDATE_INTERVAL` (int, часы, default `24`, 1–168). Применяются после перезапуска панели (как остальные системные настройки), кроме выключения при откате — оно действует сразу через runtime-флаг.
- Автообновление по умолчанию включено, в том числе для существующих установок без ключа в `panel.conf`.
- Уведомления — только итог автообновления (успех/сбой) через `mon._notify(event, text, dedupe_s=3600)`, только если канал настроен; ручные обновления не уведомляют. Тексты: `auto_update_panel_done`, `auto_update_panel_failed`, `auto_update_naive_done`, `auto_update_naive_failed`.
- Правило «один провал на тег»: если `update.state`/`naive-update.state` имеет `phase == "failed"` с тем же `target`, авто-цикл этот тег не пробует (ручные роуты не ограничены), пока не выйдет новый тег.
- Ошибки резолва релиза и скачивания `install.sh` — временные: только лог, без failed-state и уведомления, повтор на следующем интервале.
- Цикл пропускается целиком, если идёт обновление панели/naive (`phase == "running"` и не `stale`) или операция расширения (`ext.op_state()`), либо `cfg.AUTOUPDATE_ENABLED` выключен.
- `panel/updates.py` не импортирует `panel/extensions.py` на верхнем уровне (цикл: extensions импортирует updates) — только локальный импорт внутри функций.
- Ручной откат (`POST /api/rollback` panel и binary) выключает автообновление: `NAIVEPANEL_AUTOUPDATE="0"` в `panel.conf`, `cfg.AUTOUPDATE_ENABLED = False`, в ответе `autoupdate_disabled: true` и `warning`; при env-перекрытии — отдельный текст предупреждения.
- После изменения shipped-файлов: пересоздать `SHA256SUMS` и переподписать `SHA256SUMS.minisig` ключом из Keychain (`naivepanel-release` / `signing-key`) по процедуре README; ключ не печатать и не коммитить.
- В конце: `./.venv/bin/python -m pytest -q`, `./.venv/bin/ruff check .`, `./.venv/bin/bandit -q -ll -r naivepanel.py panel`, `sh -n install.sh S99naiveproxy S99naivepanel docker-e2e.sh`, `node --check panel/static/app.js`, `git diff --check`, `./.venv/bin/python tools/release_sign.py verify-repo`; ручная браузерная проверка на 375/390/768/1024/1440, если не выполнена — сказать явно.

## Review Focus

- **Провал того же тега после ручной попытки:** авто-цикл не должен повторять тег, установка которого уже упала (в т.ч. ручная), но новый тег обязан снова пробоваться; тест в Task 3 (`test_autoupdate_cycle_skips_failed_tag_until_new_release`).
- **Временные сетевые сбои до попытки установки:** ошибка скачивания `install.sh` или резолва релиза не пишет failed-state, не шлёт уведомление и не блокирует тег, а naive при ошибке панели всё равно проверяется; тест в Task 3 (`test_autoupdate_cycle_transient_errors_do_not_block_or_notify`).
- **Уведомление без открытого UI:** успех автообновления панели должен озвучиваться при старте нового процесса, а не только по `/api/update/log`; тест в Task 4 (`test_auto_panel_done_notifies_once_after_restart`) плюс вызов `upd._update_state()` из `__main__`.
- **Ручной откат vs включённое по умолчанию автообновление:** успешный откат пишет `NAIVEPANEL_AUTOUPDATE="0"` и гасит runtime-флаг; неуспешный откат (404/403/409/500) ничего не выключает; при env-перекрытии предупреждение говорит об этом; тесты в Task 5.
- **Отсутствие канала уведомлений / ручные запуски:** `mon._notify` без настроенного Telegram/webhook — no-op, очередь не пополняется; ручные `apply`/`naive/update` не шлют событий; тесты в Task 4.

## Файлы

- `panel/config.py` — ключи `CONF_KEYS`, константы `AUTOUPDATE_ENABLED`/`AUTOUPDATE_INTERVAL`, записи `SYSTEM_SETTINGS`, маппинг runtime-значений, `__all__`.
- `panel/updates.py` — `UpdateLaunchError`, общие хелперы запуска (`_download_installer`, `_ext_operation_running`, `_spawn_panel_installer`, `_start_naive_update`), поля `auto`/`from`/`notified`/`target` в state, цикл автообновления, уведомления, выключение при откате.
- `panel/app.py` — роуты `update/apply`, `update/repair`, `naive/update`, `rollback` делегируют в хелперы; rollback возвращает `autoupdate_disabled`/`warning`.
- `naivepanel.py` — стартовая сверка `upd._update_state()` и запуск `upd._start_autoupdate()` в `__main__`.
- `panel/static/app.js` — показ предупреждения после отката (`flashAfterReload`, `d.warning`).
- `tests/test_naivepanel.py` — unit/контрактные тесты; изоляция `NAIVEPANEL_CONF` в базовой фикстуре `env`.
- `README.md`, `docs/UI-GUIDELINES.md`, `AGENTS.md` — документация; `docs/plans/2027-01-01-autoupdate-design.md` — статус «утверждён».
- `SHA256SUMS`, `SHA256SUMS.minisig` — суммы и подпись.

---

### Task 1: Настройки автообновления

**Files:**
- Modify: `panel/config.py` (`CONF_KEYS`, блок констант перед `# --- Self-update`, `SYSTEM_SETTINGS`, `_system_setting_runtime_value`, `__all__`)
- Test: `tests/test_naivepanel.py` (секция «Системные настройки»)

**Interfaces:**
- Consumes: существующие `_int_or_default`, `SYSTEM_SETTINGS`, `_system_settings_payload`, `_system_settings_save`, `_validate_system_setting`, `_system_setting_runtime_value`.
- Produces:
  - `cfg.AUTOUPDATE_ENABLED: bool` (env `NAIVEPANEL_AUTOUPDATE`, дефолт `"1"`, false для `0/no/off/false`);
  - `cfg.AUTOUPDATE_INTERVAL: int` — часы, дефолт `24` при отсутствии/нечисле, clamp `1..168`; флаг `_AUTOUPDATE_INTERVAL_INVALID`; сырьё в `_AUTOUPDATE_RAW`/`_AUTOUPDATE_INTERVAL_RAW`;
  - в `CONF_KEYS` добавлены `"NAIVEPANEL_AUTOUPDATE"`, `"NAIVEPANEL_AUTOUPDATE_INTERVAL"`;
  - в конце `SYSTEM_SETTINGS` (после «Логи») две записи группы `"Автообновление"`: bool `NAIVEPANEL_AUTOUPDATE` (default `True`) и int `NAIVEPANEL_AUTOUPDATE_INTERVAL` (default `24`, `min: 1`, `max: 168`), с непустыми `label`/`hint`;
  - `_system_setting_runtime_value` знает оба ключа.

- [ ] **Step 1: Написать падающие тесты**

В `tests/test_naivepanel.py`:
- в кортеж `SYS_SETTING_KEYS` (в конце) добавить `"NAIVEPANEL_AUTOUPDATE", "NAIVEPANEL_AUTOUPDATE_INTERVAL"`;
- в `test_system_settings_get_defaults_and_schema` добавить проверки:
  ```python
  assert items["NAIVEPANEL_AUTOUPDATE"]["value"] is True
  assert items["NAIVEPANEL_AUTOUPDATE"]["default"] is True
  assert items["NAIVEPANEL_AUTOUPDATE"]["group"] == "Автообновление"
  assert items["NAIVEPANEL_AUTOUPDATE_INTERVAL"]["value"] == 24
  assert items["NAIVEPANEL_AUTOUPDATE_INTERVAL"]["min"] == 1
  assert items["NAIVEPANEL_AUTOUPDATE_INTERVAL"]["max"] == 168
  ```
- новые тесты:
  ```python
  def test_autoupdate_conf_parsed_and_clamped(conf_env, monkeypatch):
      m = _sys_reload(conf_env, monkeypatch)
      assert m.cfg.AUTOUPDATE_ENABLED is True
      assert m.cfg.AUTOUPDATE_INTERVAL == 24
      m = _sys_reload(conf_env, monkeypatch,
                      'NAIVEPANEL_AUTOUPDATE="0"\n'
                      'NAIVEPANEL_AUTOUPDATE_INTERVAL="6"\n')
      assert m.cfg.AUTOUPDATE_ENABLED is False
      assert m.cfg.AUTOUPDATE_INTERVAL == 6
      m = _sys_reload(conf_env, monkeypatch, 'NAIVEPANEL_AUTOUPDATE_INTERVAL="0"\n')
      assert m.cfg.AUTOUPDATE_INTERVAL == 1
      m = _sys_reload(conf_env, monkeypatch, 'NAIVEPANEL_AUTOUPDATE_INTERVAL="999"\n')
      assert m.cfg.AUTOUPDATE_INTERVAL == 168
      m = _sys_reload(conf_env, monkeypatch, 'NAIVEPANEL_AUTOUPDATE_INTERVAL="abc"\n')
      assert m.cfg.AUTOUPDATE_INTERVAL == 24 and m.cfg._AUTOUPDATE_INTERVAL_INVALID is True


  def test_system_settings_put_autoupdate(conf_env, monkeypatch):
      m = _sys_reload(conf_env, monkeypatch)
      c = m.app.test_client()
      r = c.put("/api/system-settings", headers=CSRF, json={"values": {
          "NAIVEPANEL_AUTOUPDATE": False,
          "NAIVEPANEL_AUTOUPDATE_INTERVAL": 12,
      }})
      assert r.status_code == 200
      d = r.get_json()
      items = {i["key"]: i for i in d["items"]}
      assert items["NAIVEPANEL_AUTOUPDATE"]["value"] is False
      assert items["NAIVEPANEL_AUTOUPDATE_INTERVAL"]["value"] == 12
      assert d["restart_pending"] is True
      text = conf_env.read_text()
      assert 'NAIVEPANEL_AUTOUPDATE="0"' in text
      assert 'NAIVEPANEL_AUTOUPDATE_INTERVAL="12"' in text
  ```
- в `@pytest.mark.parametrize("values", ...)` у `test_system_settings_put_rejects_invalid` добавить:
  ```python
  {"NAIVEPANEL_AUTOUPDATE": 1},
  {"NAIVEPANEL_AUTOUPDATE": "0"},
  {"NAIVEPANEL_AUTOUPDATE_INTERVAL": 0},
  {"NAIVEPANEL_AUTOUPDATE_INTERVAL": 169},
  {"NAIVEPANEL_AUTOUPDATE_INTERVAL": True},
  {"NAIVEPANEL_AUTOUPDATE_INTERVAL": "12"},
  ```

- [ ] **Step 2: Запустить тесты и убедиться, что они падают**

Run: `./.venv/bin/python -m pytest tests/test_naivepanel.py -q -k "autoupdate or system_settings"`
Expected: FAIL (нет ключей/констант).

- [ ] **Step 3: Реализовать настройки в `panel/config.py`**

Добавить блок констант перед `# --- Self-update: репозиторий и пути`:

```python
_AUTOUPDATE_RAW = os.environ.get("NAIVEPANEL_AUTOUPDATE", "1") or "1"
AUTOUPDATE_ENABLED = _AUTOUPDATE_RAW.strip().lower() not in {"0", "no", "off", "false"}
_AUTOUPDATE_INTERVAL_RAW = os.environ.get("NAIVEPANEL_AUTOUPDATE_INTERVAL", "24") or "24"
AUTOUPDATE_INTERVAL, _AUTOUPDATE_INTERVAL_INVALID = _int_or_default(_AUTOUPDATE_INTERVAL_RAW, 24)
AUTOUPDATE_INTERVAL = min(168, max(1, AUTOUPDATE_INTERVAL))
```

Добавить ключи в `CONF_KEYS`, записи в конец `SYSTEM_SETTINGS` (группа `"Автообновление"`, подсказки — по дизайну), пару в `_system_setting_runtime_value`, имена в `__all__`. `_system_settings_save`/`_validate_system_setting` менять не нужно — типы `bool`/`int` уже поддержаны.

- [ ] **Step 4: Запустить тесты**

Run: `./.venv/bin/python -m pytest tests/test_naivepanel.py -q -k "autoupdate or system_settings"`
Expected: PASS.

- [ ] **Step 5: Коммит**

```bash
git add panel/config.py tests/test_naivepanel.py
git commit -m "feat(settings): add autoupdate toggle and interval"
```

---

### Task 2: Общие хелперы запуска обновлений и поля state

**Files:**
- Modify: `panel/updates.py` (новые `UpdateLaunchError`, `_download_installer`, `_ext_operation_running`, `_spawn_panel_installer`, `_start_naive_update`; правка `_naive_update_worker`; `__all__`)
- Modify: `panel/app.py` (роуты `api_update_apply`, `api_update_repair`, `api_naive_update`; тонкие обёртки `_download_installer`/`_abort_if_ext_operation_running`)
- Test: `tests/test_naivepanel.py`

**Interfaces:**
- Consumes: существующие `cfg`, `mon`, `svc`, `pres`, `_UPDATE_LAUNCH_LOCK`, `_NAIVE_UPDATE_LAUNCH_LOCK`, `_update_state`, `_naive_state`, `_start_update_waiter`, `ext.installed_ids()`/`ext.op_state()` (локальный импорт).
- Produces:
  - `class UpdateLaunchError(Exception)` с атрибутами `.code: int`, `.description: str`;
  - `_download_installer(tag: str) -> str` (код `502` при ошибке);
  - `_ext_operation_running() -> dict[str, Any] | None` — `ext.op_state()`, если `phase == "running"` и не `stale`, иначе `None`;
  - `_spawn_panel_installer(tag: str, repair: bool = False, auto: bool = False) -> dict[str, Any]` — прежняя логика `app._spawn_panel_installer`; при `auto=True` в running-state добавляет `"auto": True`, `"from": cfg.APP_VERSION`; при ошибке spawn пишет failed-state (с `"auto": True`, если `auto`) и кидает `UpdateLaunchError(500, ...)`; ошибки prepare → `500`, занятость → `409`, скачивание → `502`; при `repair=True` поведение/поля прежние;
  - `_start_naive_update(tag: str, auto: bool = False) -> dict[str, Any]` — прежняя логика запуска из `api_naive_update` (лок, проверка state, заголовок лога, running-state с `"auto": True` при `auto`, поток `target=_naive_update_worker` без аргументов); возвращает `{"started": True, "target": tag, "log": str(cfg.NAIVE_UPDATE_LOG)}`; ошибки `409`/`500` — `UpdateLaunchError`;
  - `_naive_update_worker() -> None` — в начале читает `st0 = _naive_state_read()`, `auto = bool(st0.get("auto"))`, `prev_tag = _naive_read(cfg.NAIVE_TAG) or ""`, `target0 = str(st0.get("target") or "")`; в done-state при `auto` добавляет `"auto": True`; в failed-state всегда пишет `"target"` (известный `tag` или `target0`), при `auto` — `"auto": True`; сигнатура остаётся без аргументов (существующие monkeypatch-лямбды в тестах не ломаются).

- [ ] **Step 1: Написать падающие тесты**

```python
def test_naive_update_failed_state_records_target(app, monkeypatch):
    app._naive_state_write({"phase": "running", "target": "v9.9.9",
                            "started": time.time()})
    monkeypatch.setattr(app.upd, "_naive_release",
                        lambda: (_ for _ in ()).throw(RuntimeError("boom")))
    app._naive_update_worker()
    st = app._naive_state_read()
    assert st["phase"] == "failed" and st["target"] == "v9.9.9"
    assert "boom" in st["error"]


def test_start_naive_update_auto_marks_state(app, monkeypatch):
    monkeypatch.setattr(app.upd, "_naive_update_worker", lambda: None)
    body = app.upd._start_naive_update("v154.0.8037.49-2", auto=True)
    assert body["started"] is True and body["target"] == "v154.0.8037.49-2"
    st = app._naive_state_read()
    assert st["phase"] == "running" and st["auto"] is True
    # ручной запуск не выставляет auto
    app._naive_state_write({"phase": "done"})
    app.upd._start_naive_update("v154.0.8037.49-3")
    assert "auto" not in app._naive_state_read()


def test_spawn_panel_installer_auto_state_fields(app, monkeypatch):
    monkeypatch.setattr(app.mon, "_http_get", lambda url, timeout=6.0: "#!/bin/sh\nexit 0\n")
    class Proc:
        pid = 424242
        def wait(self):
            return 0
    monkeypatch.setattr(app.subprocess, "Popen", lambda *a, **k: Proc())
    body = app.upd._spawn_panel_installer("v9.9.9", auto=True)
    st = app._update_state_read()
    assert st["phase"] == "running" and st["auto"] is True
    assert st["from"] == app.APP_VERSION
    assert body["target"] == "v9.9.9"
    app._update_state_write({"phase": "done"})
    app.upd._spawn_panel_installer("v9.9.9")
    assert "auto" not in app._update_state_read()
```

- [ ] **Step 2: Запустить тесты и убедиться, что они падают**

Run: `./.venv/bin/python -m pytest tests/test_naivepanel.py -q -k "naive_update_failed_state or start_naive_update_auto or spawn_panel_installer_auto"`
Expected: FAIL (`_start_naive_update`/`UpdateLaunchError` отсутствуют, failed-state без `target`).

- [ ] **Step 3: Перенести логику запуска в `panel/updates.py` и переключить роуты**

- В `panel/updates.py` добавить `UpdateLaunchError`, функции из колонки Produces (взяв за основу текущие `_download_installer`, `_abort_if_ext_operation_running`, `_spawn_panel_installer` из `app.py` и тело `api_naive_update`; `abort(...)` заменить на `raise UpdateLaunchError(...)`, тексты сообщений сохранить; `ext` импортировать локально внутри функций; аудит/лог ручных запусков оставить в роутах `app.py`).
- В `panel/app.py`: удалить локальные `_spawn_panel_installer` и `_abort_if_ext_operation_running`, оставить тонкие обёртки, транслирующие `upd.UpdateLaunchError` в `abort(code, description=...)` (их используют `_spawn_ext_installer` и rollback); `api_update_apply`/`api_update_repair` вызывают `upd._spawn_panel_installer(tag, repair=..., auto=False)` (repair — `repair=True`), `api_naive_update` резолвит релиз и вызывает `upd._start_naive_update(tag)`. Audit-события и `app.logger.warning` ручных роутов не менять.
- `_naive_update_worker` править по интерфейсу выше (`target` в failed-state; `auto` в done/failed-state).

- [ ] **Step 4: Запустить новые тесты и регрессию обновлений/отката**

Run: `./.venv/bin/python -m pytest tests/test_naivepanel.py -q -k "update or rollback or naive"`
Expected: PASS (включая прежние `test_apply_concurrent_single_installer`, `test_naive_update_concurrent_single_worker`, `test_repair_*`).

- [ ] **Step 5: Коммит**

```bash
git add panel/updates.py panel/app.py tests/test_naivepanel.py
git commit -m "refactor(updates): share launch helpers and record auto/target state"
```

---

### Task 3: Фоновый цикл автообновления

**Files:**
- Modify: `panel/updates.py` (`_AUTOUPDATE_FIRST_DELAY_S`, `_tag_failed`, `_autoupdate_busy`, `_autoupdate_cycle`, `_autoupdate_loop`, `_start_autoupdate`; импорт `security as sec`; `__all__`)
- Modify: `naivepanel.py` (`__main__`: вызов `upd._start_autoupdate()`)
- Test: `tests/test_naivepanel.py`

**Interfaces:**
- Consumes: `cfg.AUTOUPDATE_ENABLED`, `cfg.AUTOUPDATE_INTERVAL`, `UpdateLaunchError`, `_spawn_panel_installer`, `_start_naive_update`, `_ext_operation_running`, `_latest_release`, `_naive_release`, `_naive_bin_version`, `_naive_read`, `_naive_ver_key`, `_naive_detect_target`, `_naive_pick_asset`, `_update_state_read`, `_update_state`, `_naive_state_read`, `_naive_state`, `sec._audit`.
- Produces:
  - `_AUTOUPDATE_FIRST_DELAY_S = 60.0`;
  - `_tag_failed(state: dict[str, Any], tag: str) -> bool` — `state.get("phase") == "failed" and state.get("target") == tag`;
  - `_autoupdate_busy() -> bool` — True при running и не stale у `_update_state()`/`_naive_state()` либо при `_ext_operation_running() is not None`;
  - `_autoupdate_cycle() -> None` — порядок: выключено/занято → панель (`_latest_release`; ошибка → warning в лог и идём к naive; если `_ver_key(tag) > _ver_key(cfg.APP_VERSION)` и не `_tag_failed`: повторная проверка enabled/busy, `_spawn_panel_installer(tag, auto=True)`; успех → `sec._audit("update.auto_apply", actor="auto-update", target=tag)`, `log.warning("self-update to %s triggered by auto-update", tag)`, `return`; `UpdateLaunchError` → warning в лог и идём к naive) → naive (повторная проверка enabled/busy; `_naive_release`; ошибка → warning и `return`; текущая версия как в `/api/naive/check` — `NAIVE_TAG` иначе `_naive_bin_version()`, `available` при `cur is None` или latest новее; `_tag_failed` → `return`; target = `NAIVE_BUILD.removesuffix("-static") or _naive_detect_target()`; нет `_naive_pick_asset` → warning и `return`; `_start_naive_update(tag, auto=True)`; успех → `sec._audit("naive.auto_update", actor="auto-update", target=tag)`, `log.warning("naive binary update to %s triggered by auto-update", tag)`; `UpdateLaunchError` → warning в лог);
  - `_autoupdate_loop() -> None` — `time.sleep(_AUTOUPDATE_FIRST_DELAY_S)`, затем бесконечно: `try: _autoupdate_cycle() except Exception: log.warning("autoupdate cycle failed", exc_info=True)`, затем `time.sleep(max(1, cfg.AUTOUPDATE_INTERVAL) * 3600.0)`;
  - `_start_autoupdate() -> bool` — если `not cfg.AUTOUPDATE_ENABLED`: `log.info("autoupdate disabled by NAIVEPANEL_AUTOUPDATE=0")`, вернуть `False`; иначе `log.info("autoupdate enabled: interval=%dh", cfg.AUTOUPDATE_INTERVAL)`, стартовать daemon-поток `name="autoupdate"` с целью `_autoupdate_loop`, вернуть `True`.

- [ ] **Step 1: Написать падающие тесты**

```python
def _auto_rec(monkeypatch, m):
    calls = {"panel": [], "naive": [], "audit": []}
    m.NAIVEPROXY_DIR.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(m.upd, "_naive_bin_version", lambda: None)
    monkeypatch.setattr(m.upd, "_spawn_panel_installer",
                        lambda tag, **kw: calls["panel"].append((tag, kw)))
    monkeypatch.setattr(m.upd, "_start_naive_update",
                        lambda tag, **kw: calls["naive"].append((tag, kw)))
    monkeypatch.setattr(m.sec, "_audit",
                        lambda ev, **kw: calls["audit"].append((ev, kw)))
    return calls


def test_autoupdate_cycle_panel_newer_starts_panel_only(app, monkeypatch):
    calls = _auto_rec(monkeypatch, app)
    monkeypatch.setattr(app.upd, "_latest_release",
                        lambda: {"tag": "v9.9.9", "notes": "", "url": ""})
    naive_called = []
    monkeypatch.setattr(app.upd, "_naive_release",
                        lambda: naive_called.append(1))
    app.upd._autoupdate_cycle()
    assert calls["panel"] == [("v9.9.9", {"auto": True})]
    assert calls["naive"] == [] and naive_called == []
    assert calls["audit"][0][0] == "update.auto_apply"
    assert calls["audit"][0][1]["actor"] == "auto-update"


def test_autoupdate_cycle_naive_newer_starts_naive(app, monkeypatch):
    calls = _auto_rec(monkeypatch, app)
    monkeypatch.setattr(app.upd, "_latest_release",
                        lambda: {"tag": f"v{app.APP_VERSION}", "notes": "", "url": ""})
    app.NAIVE_TAG.write_text("v113.0.5672.3-1\n")
    app.NAIVE_BUILD.write_text("x86_64\n")
    monkeypatch.setattr(app.upd, "_naive_release", lambda: {
        "tag": "v154.0.8037.49-2", "notes": "", "url": "",
        "assets": [("naiveproxy-v154.0.8037.49-2-openwrt-x86_64.tar.xz", "u")]})
    app.upd._autoupdate_cycle()
    assert calls["naive"] == [("v154.0.8037.49-2", {"auto": True})]
    assert calls["panel"] == []
    assert calls["audit"][0][0] == "naive.auto_update"


def test_autoupdate_cycle_nothing_to_do(app, monkeypatch):
    calls = _auto_rec(monkeypatch, app)
    monkeypatch.setattr(app.upd, "_latest_release",
                        lambda: {"tag": f"v{app.APP_VERSION}", "notes": "", "url": ""})
    app.NAIVE_TAG.write_text("v154.0.8037.49-2\n")
    monkeypatch.setattr(app.upd, "_naive_release", lambda: {
        "tag": "v154.0.8037.49-2", "notes": "", "url": "", "assets": []})
    app.upd._autoupdate_cycle()
    assert calls["panel"] == [] and calls["naive"] == []


def test_autoupdate_cycle_skips_when_disabled_or_busy(app, monkeypatch):
    mocks_called = []
    monkeypatch.setattr(app.upd, "_latest_release", lambda: mocks_called.append(1))
    monkeypatch.setattr(app.cfg, "AUTOUPDATE_ENABLED", False)
    app.upd._autoupdate_cycle()
    assert mocks_called == []
    monkeypatch.setattr(app.cfg, "AUTOUPDATE_ENABLED", True)
    app._update_state_write({"phase": "running", "target": "v9.9.9",
                             "started": time.time(), "pid": os.getpid()})
    app.upd._autoupdate_cycle()
    assert mocks_called == []
    app._update_state_write({"phase": "done"})
    app._naive_state_write({"phase": "running", "target": "v1", "started": time.time()})
    app.upd._autoupdate_cycle()
    assert mocks_called == []
    app._naive_state_write({"phase": "done"})
    monkeypatch.setattr(app.upd, "_ext_operation_running", lambda: {"phase": "running"})
    app.upd._autoupdate_cycle()
    assert mocks_called == []


def test_autoupdate_cycle_resolve_errors_do_not_block_naive(app, monkeypatch):
    calls = _auto_rec(monkeypatch, app)
    monkeypatch.setattr(app.upd, "_latest_release",
                        lambda: (_ for _ in ()).throw(RuntimeError("gh")))
    app.NAIVE_TAG.write_text("v113.0.5672.3-1\n")
    app.NAIVE_BUILD.write_text("x86_64\n")
    monkeypatch.setattr(app.upd, "_naive_release", lambda: {
        "tag": "v154.0.8037.49-2", "notes": "", "url": "",
        "assets": [("naiveproxy-v154.0.8037.49-2-openwrt-x86_64.tar.xz", "u")]})
    app.upd._autoupdate_cycle()
    assert calls["naive"] == [("v154.0.8037.49-2", {"auto": True})]


def test_autoupdate_cycle_transient_errors_do_not_block_or_notify(app, monkeypatch):
    events = []
    app.NAIVEPROXY_DIR.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(app.upd, "_naive_bin_version", lambda: None)
    monkeypatch.setattr(app.mon, "_notify",
                        lambda ev, text, dedupe_s=60.0: events.append((ev, text)))
    monkeypatch.setattr(app.upd, "_latest_release",
                        lambda: {"tag": "v9.9.9", "notes": "", "url": ""})
    def fail_launch(tag, **kw):
        raise app.upd.UpdateLaunchError(502, "cannot download install.sh@v9.9.9")
    monkeypatch.setattr(app.upd, "_spawn_panel_installer", fail_launch)
    app.NAIVE_TAG.write_text("v154.0.8037.49-2\n")
    monkeypatch.setattr(app.upd, "_naive_release", lambda: {
        "tag": "v154.0.8037.49-2", "notes": "", "url": "", "assets": []})
    app.upd._autoupdate_cycle()
    assert app._update_state_read() == {}
    assert events == []


def test_autoupdate_cycle_skips_failed_tag_until_new_release(app, monkeypatch):
    calls = _auto_rec(monkeypatch, app)
    app._update_state_write({"phase": "failed", "target": "v9.9.9"})
    monkeypatch.setattr(app.upd, "_latest_release",
                        lambda: {"tag": "v9.9.9", "notes": "", "url": ""})
    monkeypatch.setattr(app.upd, "_naive_release", lambda: {
        "tag": "v154.0.8037.49-2", "notes": "", "url": "", "assets": []})
    app.NAIVE_TAG.write_text("v154.0.8037.49-2\n")
    app.upd._autoupdate_cycle()
    assert calls["panel"] == []
    monkeypatch.setattr(app.upd, "_latest_release",
                        lambda: {"tag": "v9.9.10", "notes": "", "url": ""})
    app.upd._autoupdate_cycle()
    assert calls["panel"] == [("v9.9.10", {"auto": True})]


def test_autoupdate_cycle_naive_no_asset_skips(app, monkeypatch):
    calls = _auto_rec(monkeypatch, app)
    monkeypatch.setattr(app.upd, "_latest_release",
                        lambda: {"tag": f"v{app.APP_VERSION}", "notes": "", "url": ""})
    app.NAIVE_TAG.write_text("v113.0.5672.3-1\n")
    app.NAIVE_BUILD.write_text("x86_64\n")
    monkeypatch.setattr(app.upd, "_naive_release", lambda: {
        "tag": "v154.0.8037.49-2", "notes": "", "url": "",
        "assets": [("naiveproxy-v154.0.8037.49-2-openwrt-aarch64_generic.tar.xz", "u")]})
    app.upd._autoupdate_cycle()
    assert calls["naive"] == []
    assert app._naive_state_read() == {}


def test_start_autoupdate_respects_setting(app, monkeypatch):
    started = []
    class FakeThread:
        def __init__(self, target=None, name=None, daemon=None):
            started.append((target, name, daemon))
        def start(self):
            pass
    monkeypatch.setattr(app.upd.threading, "Thread", FakeThread)
    monkeypatch.setattr(app.cfg, "AUTOUPDATE_ENABLED", False)
    assert app.upd._start_autoupdate() is False and started == []
    monkeypatch.setattr(app.cfg, "AUTOUPDATE_ENABLED", True)
    assert app.upd._start_autoupdate() is True
    assert started[0][1] == "autoupdate" and started[0][0] is app.upd._autoupdate_loop


def test_autoupdate_loop_delays_and_interval(app, monkeypatch):
    events = []
    monkeypatch.setattr(app.upd, "_autoupdate_cycle", lambda: events.append("cycle"))
    def fake_sleep(s):
        events.append(("sleep", s))
        if len([e for e in events if isinstance(e, tuple)]) == 2:
            raise StopIteration
    monkeypatch.setattr(app.upd.time, "sleep", fake_sleep)
    with pytest.raises(StopIteration):
        app.upd._autoupdate_loop()
    assert events == [("sleep", 60.0), "cycle",
                      ("sleep", app.cfg.AUTOUPDATE_INTERVAL * 3600.0)]
```

- [ ] **Step 2: Запустить тесты и убедиться, что они падают**

Run: `./.venv/bin/python -m pytest tests/test_naivepanel.py -q -k "autoupdate_cycle or autoupdate_loop or start_autoupdate"`
Expected: FAIL (`_autoupdate_cycle`/`_start_autoupdate` отсутствуют).

- [ ] **Step 3: Реализовать цикл в `panel/updates.py` и подключить в `naivepanel.py`**

- Добавить `from panel import security as sec` в шапку `updates.py` (проверить отсутствие цикла: `security` импортирует только `config`).
- Реализовать функции по интерфейсу выше; guard «выключено/занято» проверять в начале цикла и повторно перед каждым запуском (после сетевого резолва). Ошибки `_latest_release`/`_naive_release` — `(RuntimeError, ValueError)`.
- В `naivepanel.py` в блок `if __name__ == "__main__":` (рядом с запуском watchdog/failover, после потока `naive-notify`) добавить `upd._start_autoupdate()`.
- Добавить новые имена в `__all__` `updates.py`.

- [ ] **Step 4: Запустить тесты**

Run: `./.venv/bin/python -m pytest tests/test_naivepanel.py -q -k "autoupdate_cycle or autoupdate_loop or start_autoupdate"`
Expected: PASS.

- [ ] **Step 5: Коммит**

```bash
git add panel/updates.py naivepanel.py tests/test_naivepanel.py
git commit -m "feat(updates): run background autoupdate loop"
```

---

### Task 4: Уведомления об итогах автообновления

**Files:**
- Modify: `panel/updates.py` (`_emit_auto_update_result`, вызовы в `_update_state`, `_start_update_waiter`, `_spawn_panel_installer`; уведомления в `_naive_update_worker`; `__all__`)
- Modify: `naivepanel.py` (`__main__`: стартовая сверка `upd._update_state()`)
- Test: `tests/test_naivepanel.py`

**Interfaces:**
- Consumes: `mon._notify(event, text, dedupe_s=...)`, поля state `auto`, `from`, `notified`, `target`, `error`, `exit_code`.
- Produces:
  - `_emit_auto_update_result(st: dict[str, Any]) -> None`: если `not st.get("auto")` или `st.get("notified")` или `phase not in ("done", "failed")` — ничего; иначе `mon._notify` с `dedupe_s=3600` и `st["notified"] = True`:
    - `done`: событие `auto_update_panel_done`, текст `"✅ Панель обновлена автоматически: v{from} → {target}"` (если `from` нет — без префикса с `→`);
    - `failed`: `auto_update_panel_failed`, текст `"⚠️ Автообновление панели до {target} не удалось: {error}"`.
    Вызывается под `_UPDATE_LAUNCH_LOCK` перед записью state во всех переходах auto-state в done/failed: ветки `_update_state()` (target==APP_VERSION, boot mismatch, мёртвый pid), ветка ошибки в `_start_update_waiter`, ветка ошибки spawn в `_spawn_panel_installer` (там state уже несёт `"auto": True`).
  - `_naive_update_worker`: при `auto` в done-ветке до записи state — `mon._notify("auto_update_naive_done", text, dedupe_s=3600)`, в state `"notified": True`, `"auto": True`; текст `"✅ naive обновлён автоматически: {prev_tag or '—'} → {tag}"` (+ если `was_active and not restarted`: `"; сервис не перезапущен (rc={restart_rc})"`). В except-ветке при `auto` — `mon._notify("auto_update_naive_failed", text, dedupe_s=3600)`, в state `"notified": True`, `"auto": True`; текст `"⚠️ Автообновление naive до {target} не удалось: {error}"`; если target пуст — без «до …».
  - `naivepanel.py __main__`: сразу после `_ensure_dirs()` вызвать `upd._update_state()` в `try/except Exception` с `app.logger.warning("update state reconcile failed", exc_info=True)` — чтобы уведомление об успехе/провале панели уходило при старте без UI-запроса.

- [ ] **Step 1: Написать падающие тесты**

```python
def _notify_rec(m, monkeypatch):
    events = []
    monkeypatch.setattr(m.mon, "_notify",
                        lambda ev, text, dedupe_s=60.0: events.append((ev, text)))
    return events


def test_auto_panel_done_notifies_once_after_restart(app, monkeypatch):
    events = _notify_rec(app, monkeypatch)
    app._update_state_write({
        "phase": "running", "target": f"v{app.APP_VERSION}",
        "started": time.time(), "pid": os.getpid(),
        "auto": True, "from": "0.47.0"})
    st = app._update_state()
    assert st["phase"] == "done" and st["notified"] is True
    assert events == [("auto_update_panel_done",
                       f"✅ Панель обновлена автоматически: v0.47.0 → v{app.APP_VERSION}")]
    app._update_state()
    assert len(events) == 1
    # ручная попытка — без уведомления
    app._update_state_write({
        "phase": "running", "target": f"v{app.APP_VERSION}",
        "started": time.time(), "pid": os.getpid()})
    app._update_state()
    assert len(events) == 1


def test_auto_panel_failure_notifies_once_dead_pid(app, monkeypatch):
    events = _notify_rec(app, monkeypatch)
    app._update_state_write({"phase": "running", "target": "v9.9.9",
                             "started": time.time(), "pid": _dead_pid(),
                             "auto": True})
    st = app._update_state()
    assert st["phase"] == "failed" and st["notified"] is True
    assert events == [("auto_update_panel_failed",
                       "⚠️ Автообновление панели до v9.9.9 не удалось: "
                       "installer process is not running")]
    app._update_state()
    assert len(events) == 1


def test_auto_panel_failure_notifies_waiter_exit_code(app, monkeypatch):
    events = _notify_rec(app, monkeypatch)
    started = time.time()
    proc = subprocess.Popen(["/bin/sh", "-c", "exit 3"])
    app._update_state_write({"phase": "running", "target": "v9.9.9",
                             "started": started, "pid": proc.pid, "auto": True})
    waiter = app._start_update_waiter(proc, "v9.9.9", started)
    waiter.join(timeout=5)
    assert not waiter.is_alive()
    st = app._update_state_read()
    assert st["phase"] == "failed" and st["notified"] is True and st["auto"] is True
    assert events == [("auto_update_panel_failed",
                       "⚠️ Автообновление панели до v9.9.9 не удалось: "
                       "installer exited with code 3")]


def test_auto_panel_spawn_failure_notifies(app, monkeypatch):
    events = _notify_rec(app, monkeypatch)
    monkeypatch.setattr(app.mon, "_http_get", lambda url, timeout=6.0: "#!/bin/sh\nexit 0\n")
    def boom(*a, **k):
        raise OSError("no fork")
    monkeypatch.setattr(app.subprocess, "Popen", boom)
    with pytest.raises(app.upd.UpdateLaunchError) as ei:
        app.upd._spawn_panel_installer("v9.9.9", auto=True)
    assert ei.value.code == 500
    st = app._update_state_read()
    assert st["phase"] == "failed" and st["auto"] is True and st["notified"] is True
    assert [e[0] for e in events] == ["auto_update_panel_failed"]


def test_auto_naive_failed_notifies(app, monkeypatch):
    events = _notify_rec(app, monkeypatch)
    app._naive_state_write({"phase": "running", "target": "v154.0.8037.49-2",
                            "started": time.time(), "auto": True})
    monkeypatch.setattr(app.upd, "_naive_release",
                        lambda: (_ for _ in ()).throw(RuntimeError("boom")))
    app._naive_update_worker()
    st = app._naive_state_read()
    assert st["phase"] == "failed" and st["auto"] is True and st["notified"] is True
    assert events == [("auto_update_naive_failed",
                       "⚠️ Автообновление naive до v154.0.8037.49-2 не удалось: boom")]


def test_auto_naive_done_notifies(env, monkeypatch):
    m = _naive_env_reload(env, monkeypatch)
    events = _notify_rec(m, monkeypatch)
    old = env / "naive"
    old.write_text('#!/bin/sh\necho "naive 113.0.5672.3"\n')
    old.chmod(0o755)
    m.NAIVE_TAG.write_text("v113.0.5672.3-1\n")
    m.NAIVE_BUILD.write_text("x86_64\n")
    tarball = env / "naive.tar.xz"
    _build_naive_tarball(tarball, '#!/bin/sh\necho "naive 200.0.0.1"\n',
                         tag="v200.0.0.1-1")
    _naive_rel(monkeypatch, m, tag="v200.0.0.1-1",
               assets=(("naiveproxy-v200.0.0.1-1-openwrt-x86_64.tar.xz", "u"),))
    monkeypatch.setattr(m.upd, "_http_download",
                        lambda url, dst: shutil.copy(tarball, dst))
    m._naive_state_write({"phase": "running", "target": "v200.0.0.1-1",
                          "started": time.time(), "auto": True})
    m._naive_update_worker()
    st = m._naive_state_read()
    assert st["phase"] == "done" and st["auto"] is True and st["notified"] is True
    assert events and events[0][0] == "auto_update_naive_done"
    assert "v113.0.5672.3-1" in events[0][1] and "v200.0.0.1-1" in events[0][1]
```

```python
def test_auto_notify_no_channel_does_not_enqueue(app):
    app._update_state_write({
        "phase": "running", "target": f"v{app.APP_VERSION}",
        "started": time.time(), "auto": True, "from": "0.1.0"})
    app._update_state()
    assert app.mon._notify_queue.empty()
```

- [ ] **Step 2: Запустить тесты и убедиться, что они падают**

Run: `./.venv/bin/python -m pytest tests/test_naivepanel.py -q -k "auto_panel or auto_naive or auto_notify"`
Expected: FAIL (нет `_emit_auto_update_result`/уведомлений).

- [ ] **Step 3: Реализовать уведомления**

- В `updates.py` добавить `_emit_auto_update_result` и вызвать её перед записью state во всех переходах auto-state в done/failed (см. интерфейс). Важно: в `_update_state()` ветки, которые сейчас пишут словарь литералом (`{**st, ...}`), перестроить так, чтобы мутация `st["notified"]` попадала в записываемый state и под локом.
- В `_naive_update_worker` добавить чтение `auto`/`prev_tag`/`target0` в начале, уведомления и `notified` в state (см. Task 2 + интерфейс выше).
- В `naivepanel.py __main__` после `_ensure_dirs()` добавить стартовую сверку `upd._update_state()` под `try/except`.

- [ ] **Step 4: Запустить тесты**

Run: `./.venv/bin/python -m pytest tests/test_naivepanel.py -q -k "auto_panel or auto_naive or auto_notify or update_waiter or update_state"`
Expected: PASS.

- [ ] **Step 5: Коммит**

```bash
git add panel/updates.py naivepanel.py tests/test_naivepanel.py
git commit -m "feat(updates): notify Telegram about autoupdate results"
```

---

### Task 5: Ручной откат выключает автообновление

**Files:**
- Modify: `panel/updates.py` (`_ROLLBACK_AUTOUPDATE_WARNING`, `_disable_autoupdate_after_rollback`, `_rollback_binary`)
- Modify: `panel/app.py` (`api_rollback_post` ветка панели)
- Modify: `panel/static/app.js` (`flashAfterReload`, `boot`, `rollbackPanel`, `rollbackBinary`)
- Test: `tests/test_naivepanel.py` (базовая фикстура `env`: изоляция `NAIVEPANEL_CONF`; новые тесты отката/UI)

**Interfaces:**
- Consumes: `cfg._conf_upsert`, `cfg.AUTOUPDATE_ENABLED`, `cfg._CONF_FILE_KEYS`, `os.environ`.
- Produces:
  - `_ROLLBACK_AUTOUPDATE_WARNING = "Автообновление выключено после отката — включите его снова в «Настройках → Системные настройки», когда будете готовы."`
  - `_disable_autoupdate_after_rollback() -> str`: `cfg._conf_upsert({"NAIVEPANEL_AUTOUPDATE": "0"})`; `cfg.AUTOUPDATE_ENABLED = False`; если `"NAIVEPANEL_AUTOUPDATE" in os.environ and "NAIVEPANEL_AUTOUPDATE" not in cfg._CONF_FILE_KEYS` — вернуть текст про окружение (`"Автообновление выключено после отката, но параметр NAIVEPANEL_AUTOUPDATE задан окружением — после перезапуска панели оно снова включится; уберите его из окружения."`); иначе `_ROLLBACK_AUTOUPDATE_WARNING`.
  - `_rollback_binary()`: после успешной замены/рестарта вызывает `_disable_autoupdate_after_rollback()`, пишет в state `"autoupdate_disabled": True`, в ответ добавляет `"autoupdate_disabled": True, "warning": warn`. При ошибках до замены (404/500) ничего не выключает.
  - `POST /api/rollback {"panel": ...}`: после успешного запуска restarter'а (state running записан) вызывает `upd._disable_autoupdate_after_rollback()`, в ответ добавляет `"autoupdate_disabled": True, "warning": warn`; при ошибках (400/403/404/409/500/503) ничего не выключает.
  - UI (`app.js`): `flashAfterReload(msg, ok)` — `sessionStorage.setItem('npFlashAfterReload', JSON.stringify({msg, ok}))` (в try/catch); `boot()` в начале читает `sessionStorage.getItem('npFlashAfterReload')`, удаляет через `sessionStorage.removeItem('npFlashAfterReload')` и вызывает `flash(msg, ok)`; `rollbackPanel` при `d.warning` вызывает `flashAfterReload(d.warning, false)` перед ожиданием рестарта; `rollbackBinary` при `d.warning` показывает `flash(d.warning, false, 12000)` после успешного тоста (тост об успехе остаётся).

- [ ] **Step 1: Написать падающие тесты**

В базовую фикстуру `env` добавить изоляцию `panel.conf`:
```python
monkeypatch.setenv("NAIVEPANEL_CONF", str(tmp_path / "panel.conf"))
```

Новые тесты:
```python
def test_rollback_panel_disables_autoupdate_and_warns(client, app, env, monkeypatch):
    m = _rb_env_reload(env, monkeypatch)
    monkeypatch.delenv("NAIVEPANEL_AUTOUPDATE", raising=False)
    c = m.app.test_client()
    _rb_make_panel(m, code="# current panel code")
    _rb_make_backup(m, "v0.9.0", code="# old panel code", tmpl="old-tpl")
    stub, marker = _stub_init(env, "rb-restarts.txt")
    monkeypatch.setattr(m.cfg, "PANEL_INIT", stub)
    r = c.post("/api/rollback", json={"panel": "v0.9.0"}, headers=CSRF)
    assert r.status_code == 202, r.get_json()
    body = r.get_json()
    assert body["autoupdate_disabled"] is True
    assert "Автообновление выключено после отката" in body["warning"]
    assert m.cfg.AUTOUPDATE_ENABLED is False
    assert 'NAIVEPANEL_AUTOUPDATE="0"' in m.PANEL_CONF.read_text()
    for _ in range(50):
        if marker.exists():
            break
        time.sleep(0.1)
    assert marker.read_text().strip() == "restart"


def test_rollback_binary_disables_autoupdate_and_warns(client, env, monkeypatch):
    m = _rb_naive_setup(env, monkeypatch, prev_tag="v113.0.5672.3-1")
    monkeypatch.delenv("NAIVEPANEL_AUTOUPDATE", raising=False)
    stub, _ = _stub_init(env, "rb-naive-restarts.txt")
    monkeypatch.setattr(m.cfg, "INIT_SCRIPT", stub)
    r = m.app.test_client().post("/api/rollback", json={"binary": True},
                                 headers=CSRF)
    assert r.status_code == 200, r.get_json()
    body = r.get_json()
    assert body["autoupdate_disabled"] is True
    assert "Автообновление выключено после отката" in body["warning"]
    assert m.cfg.AUTOUPDATE_ENABLED is False
    assert 'NAIVEPANEL_AUTOUPDATE="0"' in m.PANEL_CONF.read_text()
    assert m._naive_state_read()["autoupdate_disabled"] is True


def test_rollback_disable_warns_when_env_overrides(client, env, monkeypatch):
    monkeypatch.setenv("NAIVEPANEL_AUTOUPDATE", "1")
    m = _rb_naive_setup(env, monkeypatch, prev_tag="v113.0.5672.3-1")
    stub, _ = _stub_init(env, "rb-naive-restarts.txt")
    monkeypatch.setattr(m.cfg, "INIT_SCRIPT", stub)
    r = m.app.test_client().post("/api/rollback", json={"binary": True},
                                 headers=CSRF)
    assert r.status_code == 200, r.get_json()
    body = r.get_json()
    assert body["autoupdate_disabled"] is True
    assert "окружением" in body["warning"]
    assert m.cfg.AUTOUPDATE_ENABLED is False


def test_failed_rollback_does_not_disable_autoupdate(client, app, env, monkeypatch):
    m = _rb_env_reload(env, monkeypatch)
    _rb_make_panel(m, code="# current panel code")
    r = m.app.test_client().post("/api/rollback", json={"panel": "v9.9.9"},
                                 headers=CSRF)
    assert r.status_code == 404
    assert m.cfg.AUTOUPDATE_ENABLED is True
    assert not m.PANEL_CONF.exists()


def test_ui_rollback_warns_about_autoupdate_disabled():
    js = UI_JS.read_text(encoding="utf-8")
    assert "flashAfterReload" in js and "npFlashAfterReload" in js
    assert js.count("d.warning") >= 2
    assert "sessionStorage.getItem('npFlashAfterReload')" in js
    assert "sessionStorage.removeItem('npFlashAfterReload')" in js
```

- [ ] **Step 2: Запустить тесты и убедиться, что они падают**

Run: `./.venv/bin/python -m pytest tests/test_naivepanel.py -q -k "rollback and (autoupdate or disable or ui_rollback)"`
Expected: FAIL.

- [ ] **Step 3: Реализовать выключение автообновления и предупреждение в UI**

- В `updates.py` добавить `_ROLLBACK_AUTOUPDATE_WARNING`, `_disable_autoupdate_after_rollback` и вызовы в `_rollback_binary` (до записи итогового state; поля ответа добавить к существующим).
- В `app.py` в `api_rollback_post` в ветке панели после записи running-state вызвать `warn = upd._disable_autoupdate_after_rollback()` и добавить `"autoupdate_disabled": True, "warning": warn` в ответ `jsonify`; при ранних `abort` (ошибки валидации/гейтов/восстановления/spawn) вызова нет.
- В `app.js` добавить `flashAfterReload` рядом с `flash`, потребить ключ в начале `boot()`, использовать `d.warning` в `rollbackPanel` (через `flashAfterReload(d.warning, false)`) и `rollbackBinary` (`flash(d.warning, false, 12000)`).
- Убедиться, что существующие тесты отката, использующие `env`-фикстуру, по-прежнему проходят (теперь `panel.conf` изолирован в tmp).

- [ ] **Step 4: Запустить тесты**

Run: `./.venv/bin/python -m pytest tests/test_naivepanel.py -q -k "rollback or autoupdate"`
Expected: PASS.

- [ ] **Step 5: Коммит**

```bash
git add panel/updates.py panel/app.py panel/static/app.js tests/test_naivepanel.py
git commit -m "feat(rollback): disable autoupdate after manual rollback with warning"
```

---

### Task 6: Документация, суммы и полная проверка

**Files:**
- Modify: `README.md`, `docs/UI-GUIDELINES.md`, `AGENTS.md`
- Modify: `docs/plans/2027-01-01-autoupdate-design.md` (статус: `утверждён`)
- Modify: `SHA256SUMS`, `SHA256SUMS.minisig`
- Add (этот файл уже создан): `docs/plans/2027-01-01-autoupdate-plan.md`

- [ ] **Step 1: Обновить документацию**

- `README.md`:
  - в список возможностей (рядом с «Обновление панели из UI» / «Обновление бинарника naive») добавить пункт про автообновление: по умолчанию включено, интервал 24 ч (`NAIVEPANEL_AUTOUPDATE`, `NAIVEPANEL_AUTOUPDATE_INTERVAL`), отключается в «Настройках → Системные настройки», итоги — в Telegram/webhook, откат выключает автообновление;
  - новый подраздел «Автообновление» в разделе обновлений: что обновляет (панель подписанным `install.sh`, naive с `--version`), первый запуск через ~60 с после старта панели, интервал 1–168 ч, правило «один провал на тег», временные сетевые ошибки повторяются без уведомления, цикл пропускается при идущем обновлении/операции расширения, ручные кнопки работают как раньше; что `auto`/`from`/`notified` видны в `/api/update/log` и `/api/naive/status`;
  - в «Настройки панели (panel.conf)» и в описание «Системных настроек» добавить два новых ключа (дефолты, границы, после перезапуска); в списке возможностей поправить число безопасных ручек «Системных настроек» 12 → 14;
  - в разделе уведомлений перечислить события автообновления;
  - в таблице API обновить `/api/update/log` (поля `auto`, `from`, `notified`) и `POST /api/rollback` (ответ `autoupdate_disabled`, `warning`, выключение автообновления);
  - в разделе «Откат версий» описать предупреждение и выключение автообновления.
- `docs/UI-GUIDELINES.md`: в «Системные настройки» добавить группу «Автообновление» (переключатель и интервал, schema-driven без новой вёрстки, сообщение о перезапуске); в разделе отката — показ `warning` через `flashAfterReload` (после рестарта панели) и `flash` (откат бинарника).
- `AGENTS.md`: в «Ограничения и гочи» добавить строку: автообновление — daemon-поток `updates._autoupdate_loop`, ключи `NAIVEPANEL_AUTOUPDATE`/`NAIVEPANEL_AUTOUPDATE_INTERVAL` (по умолчанию включено), откат выключает его (`NAIVEPANEL_AUTOUPDATE=0`) с предупреждением, уведомления об итогах через `mon._notify`.
- В `docs/plans/2027-01-01-autoupdate-design.md` заменить `Статус: на утверждении` на `Статус: утверждён`.

- [ ] **Step 2: Пересоздать `SHA256SUMS` и переподписать**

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

Expected: все тесты прошли (допустим только прежний skip без Node), `ruff`/`bandit` без новых ошибок, `sh -n`/`node --check`/`git diff --check` — exit 0, `verify-repo` — `OK`, `shasum -c` — все `OK`.

- [ ] **Step 4: Закоммитить документацию и суммы**

```bash
git add README.md docs/UI-GUIDELINES.md AGENTS.md docs/plans/2027-01-01-autoupdate-design.md docs/plans/2027-01-01-autoupdate-plan.md SHA256SUMS SHA256SUMS.minisig
git commit -m "docs: document autoupdate and refresh checksums"
```

- [ ] **Step 5: Отчёт о выполнении**

Перечислить, что проверено командами выше, и явно указать, что ручная браузерная проверка на 375/390/768/1024/1440 (группа «Автообновление» в «Системных настройках», предупреждение после отката) не выполнялась или выполнена; не называть UI-поведение проверенным в браузере без фактического прогона.
