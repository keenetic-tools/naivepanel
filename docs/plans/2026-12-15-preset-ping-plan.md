# Двухступенчатая проверка пинга пресетов — план реализации

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Дать возможность одной кнопкой TCP-пинговать upstream всех пресетов, точечно прогонять полный E2E одного пресета без активации и упорядочивать цепочку фейловера по последнему пингу.

**Architecture:** Новый namespace `/api/presets/...`: `POST /api/presets/ping` параллельно (пул 4 потока) TCP-коннектится к `host:port` каждого пресета под одним токеном `_EXPENSIVE_SEM`; `POST /api/presets/<name>/e2e` переиспользует `_probe_preset` под глобальным `_PRESET_PROBE_LOCK` и не активирует пресет. UI хранит результаты проверок в памяти вкладки, рисует бейджи в строках и сортирует цепочку только по подтверждению через существующий `PUT /api/failover`.

**Tech Stack:** Python 3.10 + Flask + stdlib (`socket`, `concurrent.futures`, `threading`), vanilla JS/CSS/HTML без сборки, pytest + Node-контракты (`_ui_node`).

**Spec:** `docs/plans/2026-12-15-preset-ping-design.md`

## Global Constraints

- Новых зависимостей нет; только stdlib; совместимость с Python 3.10.
- Все новые POST требуют CSRF-заголовок `X-Requested-With: naivepanel`; ошибки — через `abort()` в существующем формате `{error, description}`.
- Креды/пароли upstream не попадают в ответы, логи и `title`; `_probe_preset` не логирует argv.
- Результаты проверок не хранятся на сервере и не переживают перезагрузку вкладки.
- Никаких inline-обработчиков в HTML: только `data-action` + `ACTIONS` в `app.js`.
- Дорогие операции — только через `_EXPENSIVE_SEM` (неблокирующий захват → `429` `too many concurrent checks, try later`); одновременно выполняется не более одной `_probe_preset`.
- После изменения shipped-файлов: пересоздать `SHA256SUMS`, переподписать `SHA256SUMS.minisig` ключом из Keychain по процедуре README, проверить `python3 tools/release_sign.py verify-repo`. Ключ не печатать и не коммитить.
- В конце: `pytest -q`, `ruff check .`, `bandit -q -ll -r naivepanel.py panel`, `sh -n install.sh S99naiveproxy S99naivepanel docker-e2e.sh`, `node --check panel/static/app.js`; ручная проверка UI на 375/390/768/1024/1440 (если не выполнена — явно сказать).

## Review Focus

- Пресет с нестроковым/пустым `proxy` или портом вне `1..65535` (например `99999`): ping-all обязан вернуть ошибку в строке этого пресета, а не 500 и не зависнуть; тест в Task 1 (`_tcp_ping` ловит `OverflowError`).
- Битый JSON-файл пресета в `conf.d`: ping-all пропускает его как `_list_presets`, не роняет остальные результаты; тест в Task 1.
- Одновременные E2E-пробы (вторая вкладка или проба фейловера): API отдаёт `429`, фейловер ждёт освобождения `_PRESET_PROBE_LOCK`, второй процесс `naive` не запускается; тесты в Task 2.
- Сохранение/переименование/удаление пресета после пинга: старый бейдж не остаётся у изменившегося хоста/удалённой строки; тест в Task 3 + вызовы `clearPresetChecks` в `save`/`del`.
- Сортировка по пингу при непустом поиске, во время `foBusy`, при одном пресете или без успешных пингов не должна менять цепочку; тест в Task 4 (включая `query='a'`).

## Файлы

- `panel/monitor.py` — `_tcp_ping`, `_ping_presets`, `_PRESET_PROBE_LOCK`, разделение `_probe_preset` на `_probe_preset_locked`/обёртки.
- `panel/app.py` — роуты `api_presets_ping`, `api_preset_e2e`, экспорт в `__all__`.
- `templates/index.html` — кнопки `#btnPingAll`, `#btnFoSortPing`, обёртка `.presets-head-actions`.
- `panel/static/app.js` — состояние проверок, бейджи, E2E-пункт меню, сортировка, инвалидация.
- `panel/static/styles.css` — `.presets-head-actions`, `.badge.check.ok/.fail/.busy`.
- `tests/test_naivepanel.py` — серверные и UI/Node-тесты.
- `README.md`, `docs/UI-GUIDELINES.md` — документация.
- `SHA256SUMS`, `SHA256SUMS.minisig` — контрольные суммы и подпись.

---

### Task 1: Сервер — TCP-пинг всех пресетов

**Files:**
- Modify: `panel/monitor.py` (импорты, константы около `_EXPENSIVE_SEM`, новые функции рядом с `_tcp_probe`, `__all__`)
- Modify: `panel/app.py` (роут перед `/api/probe`, `__all__`)
- Test: `tests/test_naivepanel.py` (секция «upstream probe»)

**Interfaces:**
- Produces:
  - `_PING_WORKERS = 4`, `_PING_TIMEOUT = 3.0`
  - `_tcp_ping(host: str, port: int, timeout: float = 3.0) -> dict[str, Any]` → `{"ok": bool, "ms": int | None, "error": str | None}`
  - `_ping_presets(timeout: float = _PING_TIMEOUT) -> dict[str, Any]` → `{"checked_at": int, "results": [{"name", "host", "port", "ok", "ms", "error"}]}` (results отсортированы по `name`; битые файлы пропущены; невалидный proxy → `host/port=None`, `ok=False`, `error="upstream не распознан"`)
  - `POST /api/presets/ping` → 200 JSON `_ping_presets()` с `Cache-Control: no-store`, 429 при занятом `_EXPENSIVE_SEM`, 403 без CSRF.

- [ ] **Step 1: Написать падающие тесты**

Добавить в `tests/test_naivepanel.py` рядом с `test_probe_measures_real_tcp`:

```python
def test_tcp_ping_success_failure_and_invalid_port(app):
    import socket as s
    srv = s.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    try:
        ok = app.mon._tcp_ping("127.0.0.1", srv.getsockname()[1], timeout=1.0)
    finally:
        srv.close()
    assert ok["ok"] is True and isinstance(ok["ms"], int) and ok["error"] is None
    bad = app.mon._tcp_ping("127.0.0.1", 1, timeout=0.2)
    assert bad["ok"] is False and bad["ms"] is None and bad["error"]
    huge = app.mon._tcp_ping("127.0.0.1", 99999, timeout=0.1)
    assert huge["ok"] is False and huge["error"]


def test_ping_presets_endpoint_reports_all_and_hides_creds(client, app, monkeypatch):
    _create(client, name="home", upstream="https://h1.example",
            username="u1", password="SECRET1")
    _create(client, name="backup", upstream="https://h2.example:8443")
    app._save_json(app.CONF_D / "weird.json",
                   {"listen": "socks://127.0.0.1:1080", "proxy": 123})
    (app.CONF_D / "broken.json").write_text("{oops", encoding="utf-8")
    calls = []

    def fake_tcp_ping(host, port, timeout=3.0):
        calls.append((host, port, timeout))
        if host == "h1.example":
            return {"ok": True, "ms": 12, "error": None}
        return {"ok": False, "ms": None, "error": "timed out"}

    monkeypatch.setattr(app.mon, "_tcp_ping", fake_tcp_ping)
    r = client.post("/api/presets/ping", headers=CSRF)
    assert r.status_code == 200
    assert r.headers["Cache-Control"] == "no-store"
    d = r.get_json()
    assert isinstance(d["checked_at"], int)
    assert [x["name"] for x in d["results"]] == ["backup", "home", "weird"]
    by = {x["name"]: x for x in d["results"]}
    assert by["home"] == {"name": "home", "host": "h1.example", "port": 443,
                          "ok": True, "ms": 12, "error": None}
    assert by["backup"]["host"] == "h2.example" and by["backup"]["port"] == 8443
    assert by["backup"]["ok"] is False and by["backup"]["ms"] is None
    assert by["weird"]["ok"] is False and by["weird"]["host"] is None
    assert sorted(calls) == [("h1.example", 443, 3.0), ("h2.example", 8443, 3.0)]
    raw = r.get_data(as_text=True)
    assert "SECRET1" not in raw and "p@ss" not in raw


def test_presets_ping_requires_csrf_and_returns_429_when_busy(client, app):
    assert client.post("/api/presets/ping").status_code == 403
    for _ in range(app.mon._EXPENSIVE_LIMIT):
        assert app.mon._EXPENSIVE_SEM.acquire(blocking=False)
    try:
        assert client.post("/api/presets/ping", headers=CSRF).status_code == 429
    finally:
        for _ in range(app.mon._EXPENSIVE_LIMIT):
            app.mon._EXPENSIVE_SEM.release()
```

- [ ] **Step 2: Убедиться, что тесты падают**

Run: `./.venv/bin/python -m pytest -q tests/test_naivepanel.py -k "tcp_ping or ping_presets or presets_ping"`
Expected: FAIL — `AttributeError: ... _tcp_ping` или `404` на `/api/presets/ping`.

- [ ] **Step 3: Реализовать `_tcp_ping`, `_ping_presets` и роут**

В `panel/monitor.py`:
- Добавить `from concurrent.futures import ThreadPoolExecutor`.
- Рядом с `_EXPENSIVE_LIMIT` добавить `_PING_WORKERS = 4`, `_PING_TIMEOUT = 3.0`.
- Добавить функции:

```python
def _tcp_ping(host: str, port: int, timeout: float = _PING_TIMEOUT) -> dict[str, Any]:
    """TCP-коннект до upstream; ошибка — нормальный результат проверки."""
    t0 = time.monotonic()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            pass
    except (OSError, OverflowError, ValueError) as exc:
        return {"ok": False, "ms": None, "error": str(exc) or type(exc).__name__}
    return {"ok": True, "ms": round((time.monotonic() - t0) * 1000), "error": None}


def _ping_presets(timeout: float = _PING_TIMEOUT) -> dict[str, Any]:
    """TCP-пинг upstream всех пресетов conf.d (пул 4 потока)."""
    final: list[dict[str, Any]] = []
    pending: list[tuple[str, str, int]] = []
    cfg._ensure_dirs()
    for path in sorted(cfg.CONF_D.glob("*.json")):
        name = path.stem
        cfgd = _preset_cfg(name)
        if cfgd is None:
            log.warning("ping: skipping %s: unreadable preset", path.name)
            continue
        proxy = cfgd.get("proxy")
        ep = pres._upstream_endpoint(proxy) if isinstance(proxy, str) else None
        if ep is None:
            final.append({"name": name, "host": None, "port": None,
                          "ok": False, "ms": None,
                          "error": "upstream не распознан"})
            continue
        pending.append((name, ep[0], ep[1]))
    if pending:
        with ThreadPoolExecutor(max_workers=_PING_WORKERS) as pool:
            futures = {pool.submit(_tcp_ping, host, port, timeout): (name, host, port)
                       for name, host, port in pending}
            for fut, (name, host, port) in futures.items():
                final.append({"name": name, "host": host, "port": port, **fut.result()})
    final.sort(key=lambda item: item["name"])
    return {"checked_at": int(time.time()), "results": final}
```

- Добавить в `panel/monitor.py::__all__`: `_PING_TIMEOUT`, `_PING_WORKERS`, `_ping_presets`, `_tcp_ping`.
- В `panel/app.py` добавить роут (перед `api_probe`) и `"api_presets_ping"` в `__all__`:

```python
@app.route("/api/presets/ping", methods=["POST"])
def api_presets_ping():
    if not mon._EXPENSIVE_SEM.acquire(blocking=False):
        abort(429, description="too many concurrent checks, try later")
    try:
        resp = jsonify(mon._ping_presets())
    finally:
        mon._EXPENSIVE_SEM.release()
    resp.headers["Cache-Control"] = "no-store"
    return resp
```

- [ ] **Step 4: Проверить, что тесты проходят**

Run: `./.venv/bin/python -m pytest -q tests/test_naivepanel.py -k "tcp_ping or ping_presets or presets_ping"`
Expected: PASS.

- [ ] **Step 5: Коммит**

```bash
git add panel/monitor.py panel/app.py tests/test_naivepanel.py
git commit -m "feat(presets): TCP ping all preset upstreams"
```

---

### Task 2: Сервер — одна E2E-проба и endpoint пресета

**Files:**
- Modify: `panel/monitor.py` (`_PRESET_PROBE_LOCK`, `_probe_preset_locked`, `_probe_preset`, `_probe_preset_nowait`, `__all__`)
- Modify: `panel/app.py` (роут после `api_presets_ping`, `__all__`)
- Test: `tests/test_naivepanel.py` (рядом с тестами `_probe_preset`)

**Interfaces:**
- Consumes: `_preset_cfg`, `_EXPENSIVE_SEM`, текущее тело `_probe_preset`.
- Produces:
  - `_PRESET_PROBE_LOCK = threading.Lock()`
  - `_probe_preset_locked(cfgd, timeout=15.0) -> dict` — прежнее тело без лока.
  - `_probe_preset(cfgd, timeout=15.0) -> dict` — ждёт лок и вызывает `_probe_preset_locked`.
  - `_probe_preset_nowait(cfgd, timeout=15.0) -> dict | None` — `None`, если лок занят.
  - `POST /api/presets/<name>/e2e` → 400 `invalid name`, 404 `preset ... not found`, 429 при занятом `_EXPENSIVE_SEM` или `_PRESET_PROBE_LOCK`, 200 результат `_probe_preset_nowait(cfgd, timeout=10.0)` с `Cache-Control: no-store`.

- [ ] **Step 1: Написать падающие тесты**

```python
def test_probe_preset_serializes_and_nowait_refuses(app, monkeypatch):
    calls = []

    def fake_locked(cfgd, timeout):
        calls.append(timeout)
        return {"ok": True}

    monkeypatch.setattr(app.mon, "_probe_preset_locked", fake_locked)
    assert app.mon._probe_preset_nowait({}, timeout=1.0) == {"ok": True}
    with app.mon._PRESET_PROBE_LOCK:
        assert app.mon._probe_preset_nowait({}, timeout=2.0) is None
    assert app.mon._probe_preset({}, timeout=3.0) == {"ok": True}
    assert calls == [1.0, 3.0]


def test_probe_preset_waits_for_lock(app, monkeypatch):
    entered, release = threading.Event(), threading.Event()

    def fake_locked(cfgd, timeout):
        entered.set()
        release.wait(timeout=2)
        return {"ok": True}

    monkeypatch.setattr(app.mon, "_probe_preset_locked", fake_locked)
    out = []
    with app.mon._PRESET_PROBE_LOCK:
        t = threading.Thread(target=lambda: out.append(app.mon._probe_preset({})))
        t.start()
        time.sleep(0.05)
        assert t.is_alive() and not out
    assert entered.wait(2)
    release.set()
    t.join(timeout=2)
    assert out == [{"ok": True}]


def test_preset_e2e_endpoint_probes_without_activation(client, app, monkeypatch):
    _create(client, name="home")
    seen = {}

    def fake_locked(cfgd, timeout):
        seen["proxy"], seen["timeout"] = cfgd.get("proxy"), timeout
        return {"ok": True, "ms": 37, "exit_ip": "198.51.100.7", "probe": True}

    def boom(*a, **kw):
        raise AssertionError("must not activate/restart")

    monkeypatch.setattr(app.mon, "_probe_preset_locked", fake_locked)
    monkeypatch.setattr(app.mon, "_activate_preset", boom)
    monkeypatch.setattr(app.svc, "_service", boom)
    r = client.post("/api/presets/home/e2e", headers=CSRF)
    assert r.status_code == 200 and r.headers["Cache-Control"] == "no-store"
    d = r.get_json()
    assert d["ok"] is True and d["ms"] == 37 and d["probe"] is True
    assert seen["timeout"] == 10.0 and "@" in seen["proxy"]


def test_preset_e2e_endpoint_errors_and_locks(client, app, monkeypatch):
    _create(client, name="home")
    assert client.post("/api/presets/BAD!/e2e", headers=CSRF).status_code == 400
    assert client.post("/api/presets/ghost/e2e", headers=CSRF).status_code == 404
    assert client.post("/api/presets/home/e2e").status_code == 403
    with app.mon._PRESET_PROBE_LOCK:
        assert client.post("/api/presets/home/e2e", headers=CSRF).status_code == 429
    monkeypatch.setattr(app.mon, "_EXPENSIVE_SEM", threading.BoundedSemaphore(1))
    assert app.mon._EXPENSIVE_SEM.acquire(blocking=False)
    try:
        r = client.post("/api/presets/home/e2e", headers=CSRF)
        assert r.status_code == 429
    finally:
        app.mon._EXPENSIVE_SEM.release()
```

- [ ] **Step 2: Убедиться, что тесты падают**

Run: `./.venv/bin/python -m pytest -q tests/test_naivepanel.py -k "probe_preset_serializes or probe_preset_waits or preset_e2e_endpoint"`
Expected: FAIL — нет `_PRESET_PROBE_LOCK`/`_probe_preset_locked`/`_probe_preset_nowait` или 404.

- [ ] **Step 3: Реализовать блокировку и роут**

В `panel/monitor.py`:
- Рядом с `_EXPENSIVE_SEM` добавить `_PRESET_PROBE_LOCK = threading.Lock()`.
- Переименовать текущую функцию `_probe_preset` в `_probe_preset_locked` (тело не менять), добавить обёртки:

```python
def _probe_preset(cfgd: dict[str, Any], timeout: float = 15.0) -> dict[str, Any]:
    with _PRESET_PROBE_LOCK:
        return _probe_preset_locked(cfgd, timeout)


def _probe_preset_nowait(cfgd: dict[str, Any], timeout: float = 15.0) -> dict[str, Any] | None:
    if not _PRESET_PROBE_LOCK.acquire(blocking=False):
        return None
    try:
        return _probe_preset_locked(cfgd, timeout)
    finally:
        _PRESET_PROBE_LOCK.release()
```

- Добавить `_PRESET_PROBE_LOCK`, `_probe_preset_locked`, `_probe_preset_nowait` в `panel/monitor.py::__all__`.

В `panel/app.py`:

```python
@app.route("/api/presets/<name>/e2e", methods=["POST"])
def api_preset_e2e(name: str):
    if not cfg.NAME_RE.match(name):
        abort(400, description="invalid name")
    cfgd = mon._preset_cfg(name)
    if cfgd is None:
        abort(404, description=f"preset {name!r} not found")
    if not mon._EXPENSIVE_SEM.acquire(blocking=False):
        abort(429, description="too many concurrent checks, try later")
    try:
        result = mon._probe_preset_nowait(cfgd, timeout=10.0)
    finally:
        mon._EXPENSIVE_SEM.release()
    if result is None:
        abort(429, description="too many concurrent checks, try later")
    resp = jsonify(result)
    resp.headers["Cache-Control"] = "no-store"
    return resp
```

- Добавить `"api_preset_e2e"` в `panel/app.py::__all__`.

- [ ] **Step 4: Проверить новые и существующие тесты проб**

Run: `./.venv/bin/python -m pytest -q tests/test_naivepanel.py -k "probe_preset or preset_e2e_endpoint or failover"`
Expected: PASS.

- [ ] **Step 5: Коммит**

```bash
git add panel/monitor.py panel/app.py tests/test_naivepanel.py
git commit -m "feat(presets): serialize E2E probes and add preset e2e endpoint"
```

---

### Task 3: UI — кнопка пинга всех, бейджи и инвалидация

**Files:**
- Modify: `templates/index.html` (шапка пресетов)
- Modify: `panel/static/app.js` (состояние, хелперы, `renderPresetRow`, `save`, `del`, `ACTIONS`)
- Modify: `panel/static/styles.css`
- Test: `tests/test_naivepanel.py` (UI-секция; обновить harness `test_ui_chain_hidden_with_single_preset`)

**Interfaces:**
- Produces в `app.js`:
  - `let presetPings = {}; let presetE2e = {}; let pingBusy = false; let e2eProbeBusy = null;`
  - `clearPresetChecks(name: string) -> void` (удаляет `presetPings[name]` и `presetE2e[name]`)
  - `fmtCheckTime(ts: number) -> string` (`HH:MM` в локальном времени)
  - `checkBadge(full: string, short: string, title: string, cls: string) -> string` — разметка `span.badge.check.<cls>` с `.badge-full`/`.badge-short`/`.sr-only`
  - `presetCheckBadges(name: string) -> string` — пока только TCP-бейдж из `presetPings[name]`
  - `pingAllPresets() -> Promise<void>`
  - HTML: `#btnPingAll` (`data-action="pingAll"`), обёртка `.presets-head-actions` вокруг него и `#btnNewPreset`.

- [ ] **Step 1: Написать падающие тесты**

```python
def test_ui_ping_all_controls_and_contracts(app):
    html = _ui_all()
    for marker in ('id="btnPingAll"', 'data-action="pingAll"', "Проверить пинг",
                   "pingAllPresets", "/api/presets/ping", "presetCheckBadges",
                   "clearPresetChecks", "badge.check"):
        assert marker in html, marker
    assert 'class="presets-head-actions"' in html
    css = UI_CSS.read_text(encoding="utf-8")
    assert ".presets-head-actions {" in css
    assert "ul.presets .badge.check.fail" in css


def test_ui_ping_all_stores_results_and_shows_badges(app, tmp_path):
    html = _ui_html()
    script = """
let presetPings = {}, presetE2e = {}, pingBusy = false, e2eProbeBusy = null;
let lastPresets = [{name:'home', proxy:'https://u:p@h:443'}], renders = 0, flashes = [];
const els = {};
const $ = (id) => els[id] || (els[id] = {textContent: id === 'btnPingAll' ? 'Проверить пинг' : '', disabled: false});
function escapeHtml(s) { return String(s); }
function flash(m, ok) { flashes.push([m, !!ok]); }
function renderPresets() { renders++; }
async function jpost(url) {
  if (url !== '/api/presets/ping') throw new Error('unexpected ' + url);
  return {checked_at: 1765800000, results: [
    {name:'home', host:'h', port:443, ok:true, ms:24, error:null},
    {name:'down', host:'d', port:443, ok:false, ms:null, error:'timed out'}]};
}
""" + _ui_fn(html, "fmtCheckTime") + _ui_fn(html, "checkBadge") \
        + _ui_fn(html, "presetCheckBadges") + _ui_fn(html, "pingAllPresets") + """
(async () => {
  await pingAllPresets();
  console.log(JSON.stringify({
    home: presetPings.home, down: presetPings.down,
    homeBadge: presetCheckBadges('home'),
    downBadge: presetCheckBadges('down'),
    renders, flashes, busy: pingBusy,
    btn: [$('btnPingAll').textContent, $('btnPingAll').disabled]
  }));
})();
"""
    out = _ui_node(tmp_path, script)
    assert out["home"]["ok"] is True and out["home"]["ms"] == 24
    assert out["down"]["error"] == "timed out"
    assert "24 мс" in out["homeBadge"] and "badge check ok" in out["homeBadge"]
    assert "недоступен" in out["downBadge"] and "timed out" in out["downBadge"]
    assert out["busy"] is False and out["btn"] == ["Проверить пинг", False]
    assert out["renders"] >= 1


def test_ui_checks_invalidated_on_save_and_delete(app, tmp_path):
    html = _ui_all()
    save = _ui_fn(html, "save")
    delete = _ui_fn(html, "del")
    assert "clearPresetChecks(oldName)" in save
    assert "clearPresetChecks(d.name)" in save
    assert "clearPresetChecks(n)" in delete
    script = """
let presetPings = {home:{ok:true, ms:1}, other:{ok:true, ms:2}};
let presetE2e = {home:{ok:true, ms:3}};
""" + _ui_fn(html, "clearPresetChecks") + """
clearPresetChecks('home');
console.log(JSON.stringify({pings: presetPings, e2e: presetE2e}));
"""
    assert _ui_node(tmp_path, script) == {
        "pings": {"other": {"ok": True, "ms": 2}}, "e2e": {}}
```

- [ ] **Step 2: Убедиться, что тесты падают**

Run: `./.venv/bin/python -m pytest -q tests/test_naivepanel.py -k "ui_ping_all or ui_checks_invalidated"`
Expected: FAIL.

- [ ] **Step 3: Реализовать разметку, стили и JS**

`templates/index.html`:

```html
<div class="view-header presets-header">
  <h2 data-view-title tabindex="-1">Пресеты и фейловер</h2>
  <div class="presets-head-actions">
    <button type="button" class="ghost" data-action="pingAll" id="btnPingAll"
            title="TCP-доступность upstream всех пресетов с роутера (без TLS и кредов, таймаут 3с)">Проверить пинг</button>
    <button data-action="newPreset" id="btnNewPreset">+ Новый</button>
  </div>
</div>
```

`panel/static/styles.css`: рядом с `.presets-header` добавить

```css
.presets-head-actions { display:flex; align-items:center; gap:8px; flex-wrap:wrap; }
```

и рядом с `ul.presets .badge`:

```css
ul.presets .badge.check.ok { background:var(--badge-bg); color:var(--acc); }
ul.presets .badge.check.fail { background:var(--err-tint); color:var(--err); }
```

`panel/static/app.js`:
- Рядом с `lastPresets` объявить `let presetPings = {}, presetE2e = {}, pingBusy = false, e2eProbeBusy = null;`.
- Добавить функции (рядом с `renderPresetRow` или над ним):

```js
function clearPresetChecks(name) {
  delete presetPings[name];
  delete presetE2e[name];
}

function fmtCheckTime(ts) {
  const d = new Date(ts * 1000);
  return String(d.getHours()).padStart(2, '0') + ':' + String(d.getMinutes()).padStart(2, '0');
}

function checkBadge(full, short, title, cls) {
  return '<span class="badge check ' + cls + '" title="' + escapeHtml(title) + '">'
    + '<span class="badge-full" aria-hidden="true">' + escapeHtml(full) + '</span>'
    + '<span class="badge-short" aria-hidden="true">' + escapeHtml(short) + '</span>'
    + '<span class="sr-only">' + escapeHtml(full) + '</span></span>';
}

function presetCheckBadges(name) {
  const p = presetPings[name];
  if (!p) return '';
  const target = p.host ? p.host + ':' + p.port : 'upstream';
  const when = fmtCheckTime(p.at);
  if (p.ok) {
    return checkBadge(p.ms + ' мс', p.ms + ' мс',
      'TCP ' + target + ' · ' + p.ms + ' мс · проверено ' + when, 'ok');
  }
  return checkBadge('недоступен', 'нет',
    'TCP ' + target + ' · недоступен: ' + (p.error || '?') + ' · проверено ' + when, 'fail');
}

async function pingAllPresets() {
  if (pingBusy) return;
  const b = $('btnPingAll');
  const label = b.textContent;
  pingBusy = true;
  b.disabled = true;
  b.textContent = 'Проверяю…';
  try {
    const d = await jpost('/api/presets/ping', {});
    const at = d.checked_at || Math.floor(Date.now() / 1000);
    const next = {};
    for (const r of (d.results || [])) {
      next[r.name] = {host: r.host, port: r.port, ok: !!r.ok,
                      ms: r.ms, error: r.error || null, at};
    }
    presetPings = next;
    const total = (d.results || []).length;
    const alive = (d.results || []).filter(r => r.ok).length;
    flash('Пинг проверен: доступно ' + alive + ' из ' + total, alive > 0);
  } catch (e) {
    flash(e.message, false);
  } finally {
    pingBusy = false;
    b.disabled = false;
    b.textContent = label;
    renderPresets(lastPresets);
  }
}
```

- В `renderPresetRow` в строке с `pbadges` добавить бейджи: `'<span class="pbadges">' + role + presetCheckBadges(p.name) + '</span>'` (важно: `p.name`, а не уже экранированная `name`).
- В `save` в ветке `if (current)` запомнить `const oldName = current;` до `jput`, после ответа вызвать `clearPresetChecks(oldName); clearPresetChecks(d.name);` до `current = d.name;`.
- В `del` после успешного `await jdel(...)` вызвать `clearPresetChecks(n);` до `refreshAll()`.
- В `ACTIONS` добавить `pingAll: () => pingAllPresets(),`.
- Обновить harness существующего теста `test_ui_chain_hidden_with_single_preset`: в script добавить `let presetPings = {}, presetE2e = {}, e2eProbeBusy = null;` и подключить `_ui_fn(html, "fmtCheckTime") + _ui_fn(html, "checkBadge") + _ui_fn(html, "presetCheckBadges")` перед `renderPresetRow`.

- [ ] **Step 4: Проверить тесты**

Run: `./.venv/bin/python -m pytest -q tests/test_naivepanel.py -k "ui_ping_all or ui_checks_invalidated or chain_hidden or preset_row or mobile_badges"`
Expected: PASS.

- [ ] **Step 5: Коммит**

```bash
git add templates/index.html panel/static/app.js panel/static/styles.css tests/test_naivepanel.py
git commit -m "feat(ui): ping all presets and show TCP latency badges"
```

---

### Task 4: UI — E2E-проверка пресета и сортировка цепочки по пингу

**Files:**
- Modify: `templates/index.html` (кнопка в `.actions.secondary-actions` фейловера)
- Modify: `panel/static/app.js` (`presetCheckBadges`, `openPresetMenu`, `presetE2E`, `sortChainByPing`, `foSortPing`, `renderFoSortPing`, `renderPresets`, `renderFailover`, `ACTIONS`)
- Modify: `panel/static/styles.css` (`.badge.check.busy`)
- Test: `tests/test_naivepanel.py` (новые тесты + обновить harness `test_ui_chain_order_lives_in_row_menu_on_phones`)

**Interfaces:**
- Consumes: `presetPings`, `presetE2e`, `pingBusy`, `e2eProbeBusy`, `checkBadge`, `clearPresetChecks`, `canReorderChain`, `foSaveState`, `askConfirm`, `announce`, `flash`.
- Produces:
  - HTML `#btnFoSortPing` (`data-action="foSortPing"`, изначально `disabled`, текст «По пингу»).
  - `sortChainByPing(chain: string[], pings: object) -> string[]` — живые (`r.ok && typeof r.ms === 'number'`) по возрастанию `ms` (стабильно при равенстве), остальные в прежнем порядке.
  - `presetE2E(name: string) -> Promise<void>`
  - `foSortPing() -> Promise<void>`
  - `renderFoSortPing() -> void`
  - пункт меню `data-action="presetE2E"` «Проверить прокси (E2E)» (disabled при `e2eProbeBusy`).

- [ ] **Step 1: Написать падающие тесты**

```python
def test_ui_preset_e2e_and_sort_controls(app):
    html = _ui_all()
    for marker in ('id="btnFoSortPing"', 'data-action="foSortPing"', "По пингу",
                   'data-action="presetE2E"', "Проверить прокси (E2E)",
                   "/e2e", "sortChainByPing", "renderFoSortPing"):
        assert marker in html, marker


def test_sort_chain_by_ping_is_stable_and_keeps_members(app, tmp_path):
    html = _ui_html()
    script = _ui_fn(html, "sortChainByPing") + """
const pings = {
  a: {ok: true, ms: 30}, b: {ok: true, ms: 10}, c: {ok: false},
  d: {ok: true, ms: 10}
};
console.log(JSON.stringify({
  sorted: sortChainByPing(['a','b','c','d','e'], pings),
  empty: sortChainByPing([], pings)
}));
"""
    assert _ui_node(tmp_path, script) == {
        "sorted": ["b", "d", "a", "c", "e"], "empty": []}


def test_ui_fo_sort_ping_confirm_save_and_search_guard(app, tmp_path):
    html = _ui_html()
    script = """
let foChainArr = ['a','b','c'], foEnabled = true, foAutoReturn = true,
    foBusy = false, query = '', presetPings = {
      a: {ok: true, ms: 50}, b: {ok: true, ms: 10}, c: {ok: false}
    };
const $ = () => ({value: query});
let confirmAnswer = true, confirms = [], saves = [], notes = [];
async function askConfirm(msg, opts) { confirms.push(msg); return confirmAnswer; }
async function foSaveState(...args) { saves.push(args); return true; }
function announce(m) { notes.push(m); }
""" + _ui_fn(html, "canReorderChain") + _ui_fn(html, "sortChainByPing") \
        + _ui_fn(html, "foSortPing") + """
(async () => {
  await foSortPing();
  confirmAnswer = false;
  await foSortPing();
  query = 'a';
  await foSortPing();
  console.log(JSON.stringify({confirms, saves, notes}));
})();
"""
    d = _ui_node(tmp_path, script)
    assert d["saves"] == [[True, ["b", "a", "c"], True]]
    assert len(d["confirms"]) == 2  # третий вызов отсечён canReorderChain
    assert "Активный пресет не переключится" in d["confirms"][0]
    assert d["notes"] == ["Цепочка упорядочена по пингу"]


def test_ui_preset_e2e_action_and_flash_rules(app, tmp_path):
    html = _ui_html()
    script = """
let presetPings = {}, presetE2e = {}, e2eProbeBusy = null, renders = 0, flashes = [];
let lastPresets = [{name:'home'}, {name:'down'}, {name:'broken'}];
const $ = () => ({});
function renderPresets() { renders++; }
function flash(m, ok) { flashes.push([m, !!ok]); }
const responses = {
  home: {ok: true, ms: 321, exit_ip: '198.51.100.1'},
  down: {ok: false, error: 'CONNECT rejected'},
  broken: null
};
async function jpost(url) {
  const name = decodeURIComponent(url.split('/')[3]);
  if (responses[name] === null) throw new Error('Слишком много запросов. Попробуйте позже.');
  return responses[name];
}
function escapeHtml(s) { return String(s); }
""" + _ui_fn(html, "fmtCheckTime") + _ui_fn(html, "checkBadge") \
        + _ui_fn(html, "presetCheckBadges") + _ui_fn(html, "presetE2E") + """
(async () => {
  await presetE2E('home');
  const home = presetE2e.home, busyAfterHome = e2eProbeBusy;
  await presetE2E('down');
  const down = presetE2e.down;
  const flashesAfterDown = flashes.slice();
  await presetE2E('broken');
  console.log(JSON.stringify({
    home, down, busyAfterHome, flashesAfterDown,
    flashes, busy: e2eProbeBusy, renders,
    homeBadge: presetCheckBadges('home'),
    downBadge: presetCheckBadges('down')
  }));
})();
"""
    out = _ui_node(tmp_path, script)
    assert out["home"]["ok"] is True and out["home"]["ms"] == 321
    assert out["busyAfterHome"] is None
    assert out["down"]["ok"] is False and out["flashesAfterDown"] == []
    assert len(out["flashes"]) == 1
    assert out["busy"] is None
    assert "E2E 321 мс" in out["homeBadge"]
    assert "E2E сбой" in out["downBadge"] and "CONNECT rejected" in out["downBadge"]
```

- [ ] **Step 2: Убедиться, что тесты падают**

Run: `./.venv/bin/python -m pytest -q tests/test_naivepanel.py -k "preset_e2e_and_sort or sort_chain_by_ping or fo_sort_ping or preset_e2e_action"`
Expected: FAIL.

- [ ] **Step 3: Реализовать кнопку, меню, сортировку и рендер**

`templates/index.html` — в блок `.actions.secondary-actions` секции `#foSection` добавить перед `#btnFoAll`:

```html
<button class="ghost" data-action="foSortPing" id="btnFoSortPing" disabled
        title="Упорядочить цепочку по последнему TCP-пингу: живые — по возрастанию задержки, недоступные и непроверенные — в конце">По пингу</button>
```

`panel/static/styles.css` — рядом с `.badge.check.fail`:

```css
ul.presets .badge.check.busy { background:var(--mut-tint); color:var(--badge-mut); }
```

`panel/static/app.js`:
- В `presetCheckBadges(name)` добавить E2E-бейджи после TCP-бейджа (TCP-бейдж может отсутствовать):
  - если `e2eProbeBusy === name`: `checkBadge('E2E…', 'E2E…', 'Идёт E2E-проверка через временный naive', 'busy')`;
  - иначе если `presetE2e[name]`:
    - `r.ok`: `checkBadge('E2E ' + r.ms + ' мс', 'E2E', 'E2E ok · ' + r.ms + ' мс' + (r.exit_ip ? ' · exit ' + r.exit_ip : '') + (r.note ? ' · ' + r.note : '') + ' · проверено ' + fmtCheckTime(r.at), 'ok')`;
    - иначе: `checkBadge('E2E сбой', 'E2E ✗', 'E2E сбой: ' + (r.error || '?') + ' · проверено ' + fmtCheckTime(r.at), 'fail')`.
  Возвращать конкатенацию бейджей.
- В `openPresetMenu(name)` после пункта активации (или перед `duplicate`) добавить:
  `acts.push('<button type="button" class="ghost" data-action="presetE2E" data-arg="' + n + '"' + (e2eProbeBusy ? ' disabled' : '') + '>Проверить прокси (E2E)</button>');`
- Добавить функции:

```js
async function presetE2E(name) {
  if (e2eProbeBusy) {
    flash('E2E-проверка уже идёт: ' + e2eProbeBusy, false);
    return;
  }
  e2eProbeBusy = name;
  delete presetE2e[name];
  renderPresets(lastPresets);
  try {
    const d = await jpost('/api/presets/' + encodeURIComponent(name) + '/e2e', {});
    presetE2e[name] = {ok: !!d.ok, ms: d.ms, exit_ip: d.exit_ip || null,
                       error: d.error || null, note: d.note || null,
                       at: Math.floor(Date.now() / 1000)};
  } catch (e) {
    flash(e.message, false);
  } finally {
    if (e2eProbeBusy === name) e2eProbeBusy = null;
    renderPresets(lastPresets);
  }
}

function sortChainByPing(chain, pings) {
  const alive = [];
  const rest = [];
  chain.forEach((name, i) => {
    const r = pings[name];
    if (r && r.ok && typeof r.ms === 'number') alive.push({name, ms: r.ms, i});
    else rest.push(name);
  });
  alive.sort((a, b) => a.ms - b.ms || a.i - b.i);
  return alive.map(item => item.name).concat(rest);
}

async function foSortPing() {
  if (!canReorderChain()) return;
  if (!foChainArr.some(name => presetPings[name] && presetPings[name].ok)) return;
  const sorted = sortChainByPing(foChainArr, presetPings);
  const ok = await askConfirm(
    'Переставить цепочку по пингу? Живые — по возрастанию задержки, '
    + 'недоступные и непроверенные — в конце. Активный пресет не переключится.',
    {ok: 'Переставить'});
  if (!ok) return;
  const saved = await foSaveState(foEnabled, sorted, foEnabled ? foAutoReturn : false);
  if (saved) announce('Цепочка упорядочена по пингу');
}

function renderFoSortPing() {
  const b = $('btnFoSortPing');
  if (!b) return;
  const alive = foChainArr.some(name => presetPings[name] && presetPings[name].ok);
  b.disabled = !canReorderChain() || !alive;
  b.title = !canReorderChain()
    ? 'Недоступно при непустом поиске, одном пресете или во время сохранения'
    : (alive
      ? 'Упорядочить цепочку по последнему TCP-пингу: живые — по возрастанию задержки, недоступные и непроверенные — в конце'
      : 'Сначала проверьте пинг: нет успешных результатов для цепочки');
}
```

- Вызвать `renderFoSortPing();` в конце `renderFailover` и в `renderPresets` (например, перед `const q = ...`).
- В `ACTIONS` добавить `presetE2E: (arg) => presetE2E(arg),` и `foSortPing: () => foSortPing(),`.
- Обновить harness теста `test_ui_chain_order_lives_in_row_menu_on_phones`: в script добавить `let e2eProbeBusy = null;` рядом с `foChainArr`.

- [ ] **Step 4: Проверить тесты и синтаксис JS**

Run: `./.venv/bin/python -m pytest -q tests/test_naivepanel.py -k "preset_e2e_and_sort or sort_chain_by_ping or fo_sort_ping or preset_e2e_action or chain_order or preset_menu"` и `node --check panel/static/app.js`
Expected: PASS, синтаксис без ошибок.

- [ ] **Step 5: Коммит**

```bash
git add templates/index.html panel/static/app.js panel/static/styles.css tests/test_naivepanel.py
git commit -m "feat(ui): preset E2E probe and ping-based chain sort"
```

---

### Task 5: Документация, контрольные суммы, финальная проверка

**Files:**
- Modify: `README.md` (раздел «Возможности UI», таблица API, раздел «Автофейловер пресетов»)
- Modify: `docs/UI-GUIDELINES.md` (раздел «Строка пресета и цепочка»)
- Modify: `SHA256SUMS`, `SHA256SUMS.minisig`

- [ ] **Step 1: Обновить README**

- В «Возможности UI» (блок про пресеты/фейловер) добавить: кнопка «Проверить пинг» в шапке «Пресетов» пингует TCP всех upstream с роутера (3с, без TLS/кредов) и показывает `мс`/`недоступен` в строке; `⋯ → «Проверить прокси (E2E)»` гоняет полный E2E одного пресета без активации; «По пингу» в фейловере сортирует цепочку после подтверждения (живые по возрастанию задержки, недоступные/непроверенные в конце, активный пресет не переключается, при поиске недоступна); результаты не хранятся на сервере.
- В таблицу API после строки `/api/e2e/history` добавить:
  - `POST /api/presets/ping` — TCP-пинг upstream всех пресетов (параллельно, 3с): `{checked_at, results:[{name,host,port,ok,ms,error}]}`, `no-store`, 429 при перегрузке.
  - `POST /api/presets/<name>/e2e` — полный E2E одного пресета через временный naive без активации/рестарта: результат `{ok, ms, exit_ip}` / `{ok:false,error}`, 400/404/429, `no-store`; одновременно одна проба (общий лок с фейловером).
- В «Автофейловер пресетов» в абзац про порядок добавить предложение про кнопку «По пингу» и подтверждение.

- [ ] **Step 2: Обновить docs/UI-GUIDELINES.md**

В «Строка пресета и цепочка» описать: `#btnPingAll` в `.presets-head-actions` (шапка пресетов), бейджи `.badge.check.ok/.fail/.busy` (на ≤800px короткие подписи через `.badge-short`, полные в `.sr-only`), пункт меню `presetE2E`, `#btnFoSortPing` в действиях фейловера (disabled при `canReorderChain()===false` или без успешных пингов, подтверждение через `askConfirm`, активный пресет не переключается), результаты в памяти вкладки и сброс при save/rename/delete.

- [ ] **Step 3: Финальные проверки кода**

Run:
```bash
./.venv/bin/python -m pytest -q
./.venv/bin/ruff check .
./.venv/bin/bandit -q -ll -r naivepanel.py panel
sh -n install.sh S99naiveproxy S99naivepanel docker-e2e.sh
node --check panel/static/app.js
```
Expected: всё зелёное.

- [ ] **Step 4: Пересоздать и подписать SHA256SUMS**

Run по процедуре README (ключ берётся из Keychain и не печатается):
```bash
{ shasum -a 256 S99naivepanel S99naiveproxy naivepanel.py templates/index.html
  shasum -a 256 panel/*.py panel/static/app.js panel/static/styles.css; } > SHA256SUMS
sec=$(mktemp /tmp/npsec.XXXXXX) && chmod 600 "$sec"
security find-generic-password -w -s "naivepanel-release" -a "signing-key" \
  | xxd -r -p > "$sec" && printf '\n' >> "$sec"
python3 tools/release_sign.py sign --secret "$sec" --data SHA256SUMS
rm -f "$sec"
python3 tools/release_sign.py verify-repo
```
Expected: `verify-repo` успешен; затем повторить `./.venv/bin/python -m pytest -q tests/test_release_sign.py tests/test_naivepanel.py -k "sha256sums or cli_verify"` → PASS. Если ключ/Keychain недоступен — остановиться и сообщить, не оставлять неподписанный `SHA256SUMS`.

- [ ] **Step 5: Ручная проверка UI в браузере**

Запустить локальную панель на фикстурах (`NAIVEPROXY_DIR=./etc/naiveproxy NAIVEPROXY_INIT=./etc/init.d/S99naiveproxy NAIVEPROXY_LOG=./var/log/naiveproxy.log NAIVEPANEL_BIND=127.0.0.1:8089 ./.venv/bin/python naivepanel.py`) и на ширинах 375/390/768/1024/1440 проверить: кнопка «Проверить пинг» и бейджи в строках, пункт «Проверить прокси (E2E)» в `⋯`, кнопка «По пингу» и подтверждение/отключение при поиске, отсутствие переполнений/наложений. Если браузерная проверка недоступна — явно зафиксировать это в отчёте.

- [ ] **Step 6: Коммит**

```bash
git add README.md docs/UI-GUIDELINES.md SHA256SUMS SHA256SUMS.minisig
git commit -m "docs: document two-stage preset ping and refresh checksums"
```
