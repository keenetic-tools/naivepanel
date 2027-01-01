"""Загрузчик расширений (panel/extensions.py): контракт api 1 и изоляция от ядра.

Ядро панели управляет только NaiveProxy и самой панелью; всё, что меняет роутер
или другое ПО, — расширения panel/ext_<id>.py (docs/EXTENSIONS.md). Здесь
проверяется сам механизм: обнаружение, манифест, изоляция сломанного, API для
расширения (ctx), пространство имён роутов, передача установленных расширений в
self-update, установка и удаление из UI (каталог релиза, состояние операции
между процессами панели, менеджер в app.js) и реестр NaivePanel.ext() на
стороне UI. Сами расширения — в своих файлах (test_ext_clients.py,
test_ext_ssh.py).
"""
from __future__ import annotations

import importlib
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

APP_DIR = Path(__file__).resolve().parents[1]
CSRF = {"X-Requested-With": "naivepanel"}
UI_HTML = APP_DIR / "templates" / "index.html"
UI_JS = APP_DIR / "panel" / "static" / "app.js"
SHIPPED_CATALOG = APP_DIR / "ext" / "catalog.json"
CLIENTS = {"id": "clients", "title": "Устройства и XKeen", "version": "1.2.0",
           "state": "ok", "error": None, "summary": "", "requires": ""}
SSH = {"id": "ssh", "title": "SSH роутера", "version": "1.1.0", "state": "ok", "error": None,
       "summary": "", "requires": ""}
TAG = f"v{__import__('panel.config', fromlist=['APP_VERSION']).APP_VERSION}"


@pytest.fixture()
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("NAIVEPROXY_DIR", str(tmp_path / "proxy"))
    monkeypatch.setenv("NAIVEPANEL_PASS", str(tmp_path / "admin.pass"))
    monkeypatch.setenv("NAIVEPANEL_INIT", str(tmp_path / "absent-init.sh"))
    monkeypatch.setenv("NAIVEPROXY_INIT", str(tmp_path / "absent-init.sh"))
    monkeypatch.setenv("NAIVEPROXY_LOG", str(tmp_path / "naiveproxy.log"))
    monkeypatch.setenv("NAIVEPANEL_LOG", str(tmp_path / "naivepanel.log"))
    monkeypatch.setenv("NAIVEPROXY_PID", str(tmp_path / "naiveproxy.pid"))
    monkeypatch.setenv("NAIVEPANEL_DIR", str(tmp_path / "panel"))
    monkeypatch.setenv("NAIVEPANEL_UPDATE_LOG", str(tmp_path / "update.log"))
    monkeypatch.setenv("NAIVEPROXY_UPDATE_LOG", str(tmp_path / "naivepanel-naive.log"))
    monkeypatch.setenv("NAIVEPANEL_RUNTIME_OVERRIDE", "ok")
    monkeypatch.syspath_prepend(str(APP_DIR))
    return tmp_path


@pytest.fixture()
def app(env):
    import naivepanel
    importlib.reload(naivepanel)
    return naivepanel


@pytest.fixture()
def client(app):
    return app.app.test_client()


def _ext(tmp_path, ext_id, body, static=()):
    """Точка входа расширения во временном «пакете» (+ необязательная статика)."""
    pkg = tmp_path / f"pkg_{ext_id}"
    pkg.mkdir()
    entry = pkg / f"ext_{ext_id}.py"
    entry.write_text(body, encoding="utf-8")
    for name in static:
        (pkg / "static").mkdir(exist_ok=True)
        text = "/* stub */" if name.endswith(".css") else "// stub"
        (pkg / "static" / name).write_text(text, encoding="utf-8")
    return entry


def _load(app, *entries):
    return app.ext.load_all(app.app, entries=list(entries))


_PROBE = '''
EXT = {"id": "probe", "title": "Probe", "version": "0.1.0", "api": 2,
       "conf": ("NAIVEPANEL_PROBE_TOKEN", "NAIVEPANEL_PROBE_URL")}
def register(ctx):
    from flask import jsonify, request
    from pathlib import Path

    @ctx.route("/api/ext/probe")
    def probe():
        act = request.args.get("do")
        if act == "audit":
            ctx.audit("probe.hello", answer=42)
        elif act == "save":
            ctx.save_json(ctx.panel_dir / "probe-state.json", {"n": 1})
        elif act == "undeclared":
            return jsonify(error=ctx.conf("NAIVEPANEL_NOT_DECLARED"))
        return jsonify({"token": ctx.conf("NAIVEPANEL_PROBE_TOKEN", "default-token"),
                        "url": ctx.conf("NAIVEPANEL_PROBE_URL", "default-url"),
                        "id": ctx.id, "dir": str(ctx.panel_dir)})
'''


# --- Обнаружение ---------------------------------------------------------------

def test_discovery_tells_entries_from_helpers_and_strangers(tmp_path):
    ext = importlib.import_module("panel.extensions")
    for name in ("ext_alpha.py", "ext_alpha_util.py", "ext_two_words.py",
                 "ext_Bad.py", "app.py", "ext_.py", "extensions.py"):
        (tmp_path / name).write_text("", encoding="utf-8")
    # ext_two_words.py — вспомогательный модуль расширения «two», не точка входа
    assert [p.name for p in ext.entry_files(tmp_path)] == ["ext_alpha.py"]
    assert ext.installed_ids(tmp_path) == ["alpha"]
    assert ext.installed_ids(tmp_path / "absent") == []
    assert ext.API_VERSION == 2


def test_real_extensions_are_loaded_and_listed(app, client):
    r = client.get("/api/extensions")
    assert r.status_code == 200 and r.headers["Cache-Control"] == "no-store"
    # файла каталога в окружении теста нет: доступных нет, причина видна в UI
    assert r.get_json() == {"installed": [CLIENTS, SSH], "available": [], "updates": [],
                            "catalog_error": "catalog file is missing", "operation": None}
    assert client.get("/api/ext/clients").status_code == 200
    assert client.get("/api/ext/ssh").status_code == 200
    rules = {rule.rule for rule in app.app.url_map.iter_rules()}
    assert {"/api/ext/clients", "/api/ext/clients/<mac>", "/api/ext/ssh",
            "/api/extensions", "/api/extensions/<ext_id>/install",
            "/api/extensions/<ext_id>/remove", "/api/extensions/apply",
            "/api/extensions/install", "/api/extensions/remove"} <= rules
    # роуты расширения — только в его пространстве имен
    assert "/api/clients" not in rules and "/api/ssh/restart" not in rules
    ui = {e["id"]: e for e in app.ext.ui_list()}
    assert (ui["clients"]["js"], ui["clients"]["css"]) == ("ext_clients.js", "ext_clients.css")
    assert (ui["ssh"]["js"], ui["ssh"]["css"]) == ("ext_ssh.js", "ext_ssh.css")
    assert app.ext.claimed_conf() == {"NAIVEPANEL_KEENETIC_TOKEN", "NAIVEPANEL_SSH_INIT"}
    assert app.ext.installed_ids() == ["clients", "ssh"]
    # версии/контракт встроенных расширений подняты (кэш статики + api 2)
    loaded = {e.id: e for e in app.ext.loaded()}
    assert (loaded["clients"].version, loaded["ssh"].version) == ("1.2.0", "1.1.0")
    import panel.ext_clients as ext_clients
    import panel.ext_ssh as ext_ssh
    assert (ext_clients.EXT["api"], ext_ssh.EXT["api"]) == (2, 2)
    # расширение не реэкспортируется шимом: ядро о нём знает только как о файле
    assert not hasattr(app, "kn") and not hasattr(app, "ssh")   # шим расширения не реэкспортирует
    shim = (APP_DIR / "naivepanel.py").read_text(encoding="utf-8")
    assert "keenetic" not in shim and "dropbear" not in shim


def test_reload_keeps_one_module_and_one_set_of_routes(app):
    kn = importlib.import_module("panel.ext_clients")
    importlib.reload(app)
    assert importlib.import_module("panel.ext_clients") is kn
    rules = sorted(rule.rule for rule in app.app.url_map.iter_rules()
                   if rule.rule.startswith("/api/ext/"))
    assert rules == ["/api/ext/clients", "/api/ext/clients/<mac>",
                     "/api/ext/ssh", "/api/ext/ssh/restart"]
    assert "ext_clients.api_clients_get" in app.app.view_functions
    assert "ext_ssh.api_ssh_get" in app.app.view_functions
    assert app.ext.installed_ids() == ["clients", "ssh"]


def test_loading_extensions_does_not_import_the_entrypoint(env):
    """Прод стартует как `python naivepanel.py`: модуля naivepanel в sys.modules
    нет. Flask ищет корень по import_name и для составного имени импортирует
    родительский пакет — «пустышка» с именем вроде naivepanel.… импортировала
    бы точку входа второй раз, и панель падала на старте (Docker E2E, 2026-12-19).
    Здесь тот же путь: скрипт выполняется без регистрации модуля в sys.modules."""
    script = """
import importlib, json, runpy, sys
runpy.run_path("naivepanel.py", run_name="not-main")
ext = importlib.import_module("panel.extensions")
print(json.dumps([{"id": e.id, "state": e.state, "error": e.error} for e in ext.loaded()],
                 ensure_ascii=False))
print(json.dumps("naivepanel" in sys.modules))
"""
    result = subprocess.run([sys.executable, "-c", script], cwd=APP_DIR,
                            env=dict(os.environ), capture_output=True, text=True)
    assert result.returncode == 0, result.stderr[-2000:]
    loaded, entry_imported = map(json.loads, result.stdout.strip().splitlines()[-2:])
    assert loaded == [{"id": "clients", "state": "ok", "error": None},
                     {"id": "ssh", "state": "ok", "error": None}]
    assert entry_imported is False


# --- Страница ----------------------------------------------------------------

def test_page_wires_only_loaded_extensions(app, client):
    html = client.get("/").get_data(as_text=True)
    assert '<script src="/static/ext_clients.js?v=1.2.0"></script>' in html
    assert '<link rel="stylesheet" href="/static/ext_clients.css?v=1.2.0">' in html
    assert '<script src="/static/ext_ssh.js?v=1.1.0"></script>' in html
    assert '<link rel="stylesheet" href="/static/ext_ssh.css?v=1.1.0">' in html
    for name in ("ext_clients.js", "ext_ssh.js"):
        assert html.index("app.js?v=") < html.index(name + "?v=")   # скрипт расширения — после app.js
    # блок «Расширения» — в отдельном разделе, каркас скрыт; список рисует app.js
    section = html.split('id="sec-extensions"', 1)[1].split("</section>", 1)[0]
    assert 'data-view-panel="extensions"' in html
    assert '<h2 data-view-title tabindex="-1">Расширения</h2>' in section
    block = section.split('<div id="extBlock" hidden>', 1)[1]
    for needle in ('<p class="hint ext-lead" id="extLead">',
                   '<div class="ext-list" id="extList"></div>',
                   '<div class="ext-apply" id="extApplyBar" hidden>',
                   '<div class="ext-apply-info" id="extApplyInfo"></div>',
                   '<button type="button" id="btnExtApply" data-action="extApply" disabled>Применить</button>',
                   '<p class="hint" id="extCatalogError" role="status" hidden></p>',
                   '<p class="hint" id="extOp" role="status" hidden></p>',
                   '<pre class="ext-log" id="extOpLog" hidden></pre>'):
        assert needle in block, needle
    for old in ("extInstalledHead", "extAvailHead", "extBatchInstalled",
                "extBatchAvail", 'id="extInfo"', 'id="extAvail"'):
        assert old not in block, old
    assert "Устройства и XKeen" not in html and "SSH роутера" not in html
    # шестой пункт навигации и отсутствие старых слотов в ядре
    assert len(re.findall(r'<a [^>]*data-view="', html)) == 6
    assert 'href="#extensions" data-view="extensions"' in html
    assert 'id="navFlagExtensions" hidden' in html
    assert 'data-ext-slot="overview"' not in html and 'data-ext-slot="system"' not in html
    system = html.split('id="sec-system"', 1)[1].split("</section>", 1)[0]
    assert 'id="extBlock"' not in system and "Роутер / SSH" not in system


def test_page_without_extensions(app, client, monkeypatch):
    monkeypatch.setattr(app.ext, "ui_list", lambda: [])
    html = client.get("/").get_data(as_text=True)
    assert '<div id="extBlock" hidden>' in html
    assert '<script src="/static/ext_' not in html and 'href="/static/ext_' not in html
    assert '<div data-ext-slot="dialogs"></div>' in html
    assert 'data-ext-slot="overview"' not in html and 'data-ext-slot="system"' not in html
    for needle in ("clients", "XKeen", "keenetic"):
        assert needle not in html, needle


# --- Манифест и изоляция ------------------------------------------------------

def test_broken_import_is_reported_and_does_not_touch_the_core(app, client, tmp_path):
    entry = _ext(tmp_path, "broken", 'raise RuntimeError("boom at import")\n',
                 static=("ext_broken.js", "ext_broken.css"))
    (ext,) = _load(app, entry)
    assert (ext.id, ext.state) == ("broken", "error")
    assert "RuntimeError: boom at import" in ext.error
    assert client.get("/api/status").status_code == 200          # ядро работает
    assert client.get("/api/extensions").get_json() == {
        "installed": [{"id": "broken", "title": "", "version": "", "state": "error",
                       "error": "RuntimeError: boom at import",
                       "summary": "", "requires": ""}],
        "available": [], "updates": [], "catalog_error": "catalog file is missing",
        "operation": None}
    html = client.get("/").get_data(as_text=True)
    assert "/static/ext_broken." not in html                      # ни скрипт, ни стили
    assert "boom at import" not in html                           # список рисует JS, не шаблон


def test_syntax_error_is_reported_not_fatal(app, client, tmp_path):
    (ext,) = _load(app, _ext(tmp_path, "syntax", "def broken(:\n"))
    assert ext.state == "error" and "SyntaxError" in ext.error
    assert client.get("/api/status").status_code == 200


@pytest.mark.parametrize("ext_id, body, needle", [
    ("nomanifest", "X = 1\n", "EXT manifest is missing"),
    ("wrongid", 'EXT = {"id": "other", "title": "t", "version": "1", "api": 2}\n',
     "EXT['id'] must be 'wrongid'"),
    ("noreg", 'EXT = {"id": "noreg", "title": "t", "version": "1", "api": 2}\n',
     "register(ctx) is missing"),
    ("badconf", 'EXT = {"id": "badconf", "title": "t", "version": "1", "api": 2, "conf": ("SOME_KEY",)}\n',
     "EXT['conf'] must be a tuple of NAIVEPANEL_* keys"),
    ("notitle", 'EXT = {"id": "notitle", "version": "1", "api": 2}\n',
     "EXT['title'] and EXT['version'] must be strings"),
    ("inttitle", 'EXT = {"id": "inttitle", "title": 123, "version": "1", "api": 2}\n',
     "must be strings"),
    ("blanktitle", 'EXT = {"id": "blanktitle", "title": "   ", "version": "1", "api": 2}\n',
     "EXT needs non-empty title and version"),
    ("longtitle", 'EXT = {"id": "longtitle", "title": "x" * 81, "version": "1", "api": 2}\n',
     "limited to 80 and version to 32"),
    ("longversion", 'EXT = {"id": "longversion", "title": "t", "version": "1" * 33, "api": 2}\n',
     "limited to 80 and version to 32"),
])
def test_manifest_violations_are_errors(app, client, tmp_path, ext_id, body, needle):
    (ext,) = _load(app, _ext(tmp_path, ext_id, body))
    assert ext.state == "error" and needle in ext.error, ext.error
    # слишком длинные имя/версия — ошибка, а не молчаливое обрезание
    if "limited" in needle:
        assert (ext.title, ext.version) == ("", "")
    assert client.get("/api/status").status_code == 200


@pytest.mark.parametrize("api", ["1", "True", "2.0", "'2'", "None"])
def test_api_must_be_the_integer_2(app, client, tmp_path, api):
    # True == 1 в Python и 1 — старый контракт: без проверки типа/числа
    # api: true или api: 1 прошли бы как совместимые
    (ext,) = _load(app, _ext(tmp_path, "api", f'''
EXT = {{"id": "api", "title": "Api", "version": "1.0.0", "api": {api}}}
def register(ctx):
    pass
'''))
    assert ext.state == "incompatible" and ext.title == "Api", ext.error
    assert client.get("/api/extensions").get_json()["installed"][0]["state"] == "incompatible"


def test_old_api_1_extension_is_incompatible_and_has_no_routes(app, client, tmp_path):
    """Файлы расширений v0.42.0 с api: 1 после обновления ядра не грузятся:
    state=incompatible, роуты не подключены, скрипт не отдаётся странице."""
    entry = _ext(tmp_path, "old", '''
EXT = {"id": "old", "title": "Old", "version": "1.0.0", "api": 1}
def register(ctx):
    @ctx.route("/api/ext/old")
    def old():
        return "old"
''', static=("ext_old.js",))
    (ext,) = _load(app, entry)
    assert ext.state == "incompatible" and ext.js is None
    assert client.get("/api/ext/old").status_code == 404
    assert "ext_old.js" not in client.get("/").get_data(as_text=True)


def test_incompatible_extension_still_claims_its_conf_keys(app, tmp_path, monkeypatch):
    conf = tmp_path / "panel.conf"
    conf.write_text('NAIVEPANEL_FUTURE_TOKEN="x"\n', encoding="utf-8")
    monkeypatch.setenv("NAIVEPANEL_CONF", str(conf))
    saved = dict(os.environ)
    try:
        importlib.reload(app)
        (ext,) = _load(app, _ext(tmp_path, "future", '''
EXT = {"id": "future", "title": "Future", "version": "2.0.0", "api": 99,
       "conf": ("NAIVEPANEL_FUTURE_TOKEN",)}
'''))
        assert ext.state == "incompatible"
        # ключ стоит в panel.conf, потому что расширение установлено: ядро не
        # считает его опечаткой, даже пока расширение не подходит по версии
        assert app.ext.claimed_conf() == {"NAIVEPANEL_FUTURE_TOKEN"}
        assert app.cfg._CONF_SKIPPED and not set(app.cfg._CONF_SKIPPED) - app.ext.claimed_conf()
    finally:
        os.environ.clear()
        os.environ.update(saved)


def test_other_api_version_is_incompatible_and_not_loaded(app, client, tmp_path):
    entry = _ext(tmp_path, "future", '''
EXT = {"id": "future", "title": "Future", "version": "2.0.0", "api": 99}
def register(ctx):
    @ctx.route("/api/ext/future")
    def never():
        return "never"
''', static=("ext_future.js",))
    (ext,) = _load(app, entry)
    assert ext.state == "incompatible" and "api 99" in ext.error
    assert ext.js is None and ext.css is None
    assert client.get("/api/ext/future").status_code == 404
    html = client.get("/").get_data(as_text=True)
    assert "ext_future.js" not in html
    # в реестре видно, что именно не подошло: имя, версия и причина
    assert client.get("/api/extensions").get_json()["installed"] == [
        {"id": "future", "title": "Future", "version": "2.0.0", "state": "incompatible",
         "error": "ExtError: ext_future.py: api 99, this panel supports api 2",
         "summary": "", "requires": ""}]


def test_failed_register_leaves_no_half_of_the_api(app, client, tmp_path):
    entry = _ext(tmp_path, "half", '''
EXT = {"id": "half", "title": "Half", "version": "1.0.0", "api": 2}
def register(ctx):
    @ctx.route("/api/ext/half/ok")
    def ok():
        return "ok"
    raise ValueError("died midway")
''')
    (ext,) = _load(app, entry)
    assert ext.state == "error" and "ValueError: died midway" in ext.error
    assert ext.title == "Half"                    # манифест прочитан — в «Системе» видно, что именно сломалось
    assert client.get("/api/ext/half/ok").status_code == 404
    assert client.get("/api/status").status_code == 200


def test_duplicate_endpoints_leave_no_routes_at_all(app, client, tmp_path):
    """Flask кладёт правило в url_map раньше, чем сверяет endpoint: сбой
    происходит уже в register_blueprint, а не в register(). Первый роут не
    должен оставаться в приложении под чужой функцией."""
    entry = _ext(tmp_path, "dup", '''
EXT = {"id": "dup", "title": "Dup", "version": "1.0.0", "api": 2}
def register(ctx):
    @ctx.route("/api/ext/dup/first")
    def handler():
        return "first"
    @ctx.route("/api/ext/dup/second")
    def handler():
        return "second"
''')
    (ext,) = _load(app, entry)
    assert ext.state == "error"
    assert "AssertionError" in ext.error and "ext_dup.handler" in ext.error, ext.error
    assert client.get("/api/ext/dup/first").status_code == 404
    assert client.get("/api/ext/dup/second").status_code == 404
    assert not [r for r in app.app.url_map.iter_rules() if r.rule.startswith("/api/ext/dup")]
    assert not [name for name in app.app.view_functions if name.startswith("ext_dup.")]
    # ядро и загрузившиеся расширения не пострадали
    assert client.get("/api/status").status_code == 200
    assert client.get("/api/ext/clients").status_code == 200


def test_bad_late_rule_does_not_leave_the_early_ones(app, client, tmp_path):
    entry = _ext(tmp_path, "late", '''
EXT = {"id": "late", "title": "Late", "version": "1.0.0", "api": 2}
def register(ctx):
    @ctx.route("/api/ext/late/ok")
    def ok():
        return "ok"
    @ctx.route("/api/ext/late/<nosuch:thing>")
    def bad():
        return "bad"
''')
    (ext,) = _load(app, entry)
    assert ext.state == "error", ext.state
    assert client.get("/api/ext/late/ok").status_code == 404
    assert not [r for r in app.app.url_map.iter_rules() if r.rule.startswith("/api/ext/late")]


def test_sys_exit_in_an_extension_is_its_own_error(app, client, tmp_path):
    """sys.exit() при импорте и в register() — ошибка расширения, а не выход панели."""
    at_import = _ext(tmp_path, "exitimp", "import sys\nsys.exit(3)\n")
    in_register = _ext(tmp_path, "exitreg", '''
EXT = {"id": "exitreg", "title": "Exit", "version": "1.0.0", "api": 2}
def register(ctx):
    import sys
    sys.exit("bye")
''')
    first, second = _load(app, at_import, in_register)
    assert (first.state, first.error) == ("error", "SystemExit: 3")
    assert (second.state, second.error, second.title) == ("error", "SystemExit: bye", "Exit")
    assert "panel.ext_exitimp" not in sys.modules        # недогруженный модуль не остаётся
    assert client.get("/api/status").status_code == 200
    assert client.get("/api/ext/clients").status_code == 200


@pytest.mark.parametrize("rule", ["/api/status", "/api/ext", "/api/ext/clients",
                                  "/api/ext/clients2/x", "/api/ext/greedyX", "/"])
def test_routes_outside_the_namespace_are_refused(app, client, tmp_path, rule):
    entry = _ext(tmp_path, "greedy", f'''
EXT = {{"id": "greedy", "title": "Greedy", "version": "1.0.0", "api": 2}}
def register(ctx):
    @ctx.route({rule!r})
    def steal():
        return "nope"
''')
    (ext,) = _load(app, entry)
    assert ext.state == "error" and "is outside /api/ext/greedy/" in ext.error, ext.error
    assert client.get(rule if rule == "/api/status" else "/api/status").status_code == 200
    status = client.get("/api/status").get_json()
    assert isinstance(status, dict) and "active" in status    # роут ядра на месте


def test_static_files_are_optional(app, tmp_path):
    bare = _ext(tmp_path, "bare", _PROBE.replace('"probe"', '"bare"').replace(
        "/api/ext/probe", "/api/ext/bare"))
    rich = _ext(tmp_path, "rich", _PROBE.replace('"probe"', '"rich"').replace(
        "/api/ext/probe", "/api/ext/rich"), static=("ext_rich.js", "ext_rich.css", "ext_other.js"))
    bare_ext, rich_ext = _load(app, bare, rich)
    assert (bare_ext.js, bare_ext.css) == (None, None)      # чужая статика не приписывается
    assert (rich_ext.js, rich_ext.css) == ("ext_rich.js", "ext_rich.css")


# --- ctx: API ядра для расширения ---------------------------------------------

def test_ctx_conf_env_over_panel_conf_over_default(app, client, tmp_path, monkeypatch):
    (ext,) = _load(app, _ext(tmp_path, "probe", _PROBE))
    assert ext.conf == ("NAIVEPANEL_PROBE_TOKEN", "NAIVEPANEL_PROBE_URL")
    data = client.get("/api/ext/probe").get_json()
    assert data == {"token": "default-token", "url": "default-url",
                    "id": "probe", "dir": str(app.cfg.PANEL_DIR)}
    monkeypatch.setenv("NAIVEPANEL_PROBE_TOKEN", "env-token")
    assert client.get("/api/ext/probe").get_json()["token"] == "env-token"


def test_declared_panel_conf_keys_are_read_by_the_extension_and_not_typos(
        app, tmp_path, monkeypatch, caplog):
    conf = tmp_path / "panel.conf"
    conf.write_text('NAIVEPANEL_PROBE_TOKEN="conf-token"\nNAIVEPANEL_TYPO=1\nNOT_OURS=2\n',
                    encoding="utf-8")
    monkeypatch.setenv("NAIVEPANEL_CONF", str(conf))
    saved = dict(os.environ)
    try:
        with caplog.at_level("WARNING"):
            importlib.reload(app)
        assert "NAIVEPANEL_PROBE_TOKEN" not in os.environ       # в окружение не попадает
        # сырой запас — все NAIVEPANEL_*-ключи файла; чужие префиксы ядро не хранит
        assert app.cfg._CONF_RAW == {"NAIVEPANEL_PROBE_TOKEN": "conf-token", "NAIVEPANEL_TYPO": "1"}
        (probe,) = _load(app, _ext(tmp_path, "probe", _PROBE))
        client = app.app.test_client()                            # после reload — новый app
        assert client.get("/api/ext/probe").get_json()["token"] == "conf-token"
        assert client.get("/api/ext/probe").get_json()["url"] == "default-url"
        # ядро не знает смысла ключа, но верит объявлению расширения: ключи
        # объявленного расширения уходят из списка «опечаток»
        # всё, чего не объявил ни один модуль, ядро по-прежнему считает опечаткой
        unknown = {"NAIVEPANEL_TYPO", "NOT_OURS"}
        assert set(app.cfg._CONF_SKIPPED) - app.ext.claimed_conf() == unknown
        assert set(app.cfg._CONF_SKIPPED) - set(probe.conf) == unknown
    finally:
        os.environ.clear()
        os.environ.update(saved)


def test_undeclared_conf_key_is_an_extension_bug(app, client, tmp_path):
    _load(app, _ext(tmp_path, "probe", _PROBE))
    r = client.get("/api/ext/probe?do=undeclared")
    assert r.status_code == 500            # ExtError из расширения — ошибка расширения, не ядра
    assert client.get("/api/status").status_code == 200


def test_ctx_audit_and_save_json_go_through_the_core(app, client, tmp_path):
    _load(app, _ext(tmp_path, "probe", _PROBE))
    assert client.get("/api/ext/probe?do=audit").status_code == 200
    last = json.loads(app.cfg.PANEL_AUDIT.read_text(encoding="utf-8").splitlines()[-1])
    assert last["event"] == "probe.hello" and last["answer"] == 42
    assert client.get("/api/ext/probe?do=save").status_code == 200
    state = app.cfg.PANEL_DIR / "probe-state.json"
    assert json.loads(state.read_text(encoding="utf-8")) == {"n": 1}
    assert oct(state.stat().st_mode & 0o777) == "0o600"


def test_extension_routes_inherit_csrf_and_auth(app, client, tmp_path):
    entry = _ext(tmp_path, "gated", '''
EXT = {"id": "gated", "title": "Gated", "version": "1.0.0", "api": 2}
def register(ctx):
    from flask import jsonify
    @ctx.route("/api/ext/gated", methods=["POST"])
    def run():
        return jsonify(done=True)
    @ctx.route("/api/ext/gated/read")
    def read():
        return jsonify(done=True)
''')
    _load(app, entry)
    assert client.post("/api/ext/gated").status_code == 403            # без CSRF-заголовка
    assert client.post("/api/ext/gated", headers=CSRF).status_code == 200
    # auth — как у всего /api: admin.pass на месте → без кредов не пускает
    import bcrypt
    app.cfg.PANEL_ADMIN_PASS.parent.mkdir(parents=True, exist_ok=True)
    app.cfg.PANEL_ADMIN_PASS.write_text(
        "admin:" + bcrypt.hashpw(b"s3cret", bcrypt.gensalt()).decode() + "\n", encoding="utf-8")
    assert client.get("/api/ext/gated/read").status_code == 401
    authed = app.app.test_client()
    r = authed.get("/api/ext/gated/read", auth=("admin", "s3cret"))
    assert r.status_code == 200 and r.get_json() == {"done": True}


# --- Self-update обновляет установленные расширения --------------------------

def _capture_installer(app, client, env, monkeypatch):
    captured = []

    class FakeProc:
        pid = 424242

    def rec(cmd, **kwargs):
        captured.append((cmd, kwargs.get("env")))
        return FakeProc()

    monkeypatch.setattr(app.subprocess, "Popen", rec)
    monkeypatch.setattr(app.upd, "_latest_release", lambda: {"tag": "v9.9.9", "notes": "", "url": ""})
    monkeypatch.setattr(app.mon, "_http_get", lambda url, timeout=6.0: "#!/bin/sh\n")
    monkeypatch.setattr(app.upd, "_start_update_waiter", lambda *a, **k: None)
    (env / "panel").mkdir(parents=True, exist_ok=True)
    assert client.post("/api/update/apply", headers=CSRF).status_code == 202
    return captured


def test_self_update_hands_installed_extensions_to_the_installer(app, client, env, monkeypatch):
    ((cmd, cenv),) = _capture_installer(app, client, env, monkeypatch)
    script = cmd[cmd.index("-c") + 1]
    assert '--ref "$NP_TAG" --ext "${NP_EXT:-}"' in script
    assert cenv["NP_EXT"] == "clients,ssh"
    assert not re.search(r"\$[0-9@*#]", script)        # аргументы — через env (busybox Keenetic)
    # список берётся по файлам, а не по загрузившимся: сломанное тоже обновить
    monkeypatch.setattr(app.ext, "installed_ids", lambda pkg_dir=None: ["clients", "broken"])
    ((_, cenv),) = _capture_installer(app, client, env, monkeypatch)
    assert cenv["NP_EXT"] == "clients,broken"


def test_self_update_without_extensions_passes_an_empty_list(app, client, env, monkeypatch):
    monkeypatch.setattr(app.ext, "installed_ids", lambda pkg_dir=None: [])
    ((cmd, cenv),) = _capture_installer(app, client, env, monkeypatch)
    assert cenv["NP_EXT"] == ""
    assert '--ext "${NP_EXT:-}"' in cmd[cmd.index("-c") + 1]


def test_backup_and_rollback_treat_extension_files_as_package(app, tmp_path):
    pkg = tmp_path / "panel" / "panel"
    (pkg / "static").mkdir(parents=True)
    for name in ("app.py", "ext_demo.py", "ext_demo_util.py"):
        (pkg / name).write_text("v1", encoding="utf-8")
    (pkg / "static" / "ext_demo.js").write_text("v1", encoding="utf-8")
    # каталог расширений — часть релиза: уходит в бэкап и возвращается откатом
    # вместе с панелью, иначе после отката UI предлагает расширения нового релиза
    (tmp_path / "panel" / "ext-catalog.json").write_text('{"api": 1, "extensions": []}',
                                                         encoding="utf-8")
    assert app.cfg.PANEL_DIR / "ext-catalog.json" in app.cfg.PANEL_UPDATE_FILES
    backup = app.upd._backup_panel_files()
    assert (backup / "ext-catalog.json").is_file()
    assert sorted(p.name for p in (backup / "panel").glob("*.py")) == [
        "app.py", "ext_demo.py", "ext_demo_util.py"]
    assert (backup / "panel" / "static" / "ext_demo.js").read_text(encoding="utf-8") == "v1"


# --- install.sh: --ext / --remove-ext -----------------------------------------

def test_installer_extension_contract():
    src = (APP_DIR / "install.sh").read_text(encoding="utf-8")
    usage = src.split("cat <<'EOF'", 1)[1].split("EOF", 1)[0]
    assert "--ext LIST" in usage and "--remove-ext LIST" in usage
    assert "--ext)            EXT=" in src and "--remove-ext)     REMOVE_EXT=" in src
    assert "grep -Eq '^[a-z0-9]+$'" in src                         # id — только [a-z0-9]+
    stage = src.split("stage_ext() {", 1)[1].split("\n}\n", 1)[0]
    # подпись — до загрузки файлов, суммы — после; и всё это до подмены файлов ядра
    assert stage.index('verify_release_signature "$ext_dir/SHA256SUMS.minisig"') \
        < stage.index('fetch "$BASE/$ext_rel"') < stage.index('verify_checksums "$ext_dir"')
    assert src.index('stage_ext "$ext_id"') < src.index("# --- install files")
    # файлы — только в пространстве имён расширения, плоские, без выхода за пакет
    check = src.split("ext_check_rel() {", 1)[1].split("\n}\n", 1)[0]
    for pattern in ('panel/ext_"$1".py|panel/ext_"$1"_*.py|panel/static/ext_"$1".*)',
                    '*../*|/*) die "ext $1: unsafe path',
                    '*/*) die "ext $1: nested path'):
        assert pattern in check, pattern
    # одна и та же проверка — при загрузке и при установке
    assert stage.count('ext_check_rel "$ext_id" "$ext_rel"') == 1
    assert src.split("# --- расширения: убрать снятые", 1)[1].count('ext_check_rel "$ext_id" "$ext_rel"') == 1
    # self-update на тег без расширения — предупреждение, файлы остаются
    assert '[ "$FROM_UPDATE" = 1 ]; then' in stage and "keeping the installed files" in stage
    assert "extension '$ext_id' not found in $REF" in stage
    # всё, что не 404 (сбой сети, иной ответ), — отказ с настоящей причиной
    assert "cannot download ext/$ext_id/SHA256SUMS from $REF" in stage
    status = src.split("fetch_status() {", 1)[1].split("\n}\n", 1)[0]
    assert "-w '%{http_code}'" in status and "echo 000" in status
    assert stage.index('fetch_status "$BASE/ext/$ext_id/SHA256SUMS"') < stage.index("404)")
    remove = src.split("remove_ext_files() {", 1)[1].split("\n}", 1)[0]
    for pattern in ('"$PANEL_DIR/panel/ext_$1.py"', '"$PANEL_DIR/panel/ext_$1"_*.py',
                    '"$PANEL_DIR/panel/static/ext_$1".*'):
        assert pattern in remove, pattern
    # ядро не стирает расширения при обычной установке
    assert "keenetic" not in src.split('PANEL_PKG="', 1)[1].split('"', 1)[0]
    # каталог расширений едет с ядром: скачивается и проверяется его подписью,
    # ставится рядом с panel.conf — по нему панель предлагает, что поставить из UI
    assert 'fetch "$BASE/ext/catalog.json" >"$STAGE/ext/catalog.json" || die "ext/catalog.json"' in src
    assert src.index('fetch "$BASE/ext/catalog.json"') < src.index('verify_checksums "$STAGE"')
    installed = src.split("# --- install files", 1)[1]
    assert 'putfile "$STAGE/ext/catalog.json" "$PANEL_DIR/ext-catalog.json" 0644' in installed
    # NAIVEPANEL_SSH_INIT читает расширение ssh, а не ядро: в шаблоне panel.conf
    # ключ остался подсказкой, но помечен как принадлежащий расширению
    assert '#NAIVEPANEL_SSH_INIT=""' in src
    assert '# the "ssh" extension (install.sh --ext ssh)' in src
    # один id в --ext и --remove-ext — отказ до любых действий с файлами
    both = src.index("is in both --ext and --remove-ext")
    assert both < src.index("# --- uninstall")


def _installer_functions(tmp_path, *names):
    """Вырезать из install.sh чистые функции в отдельный скрипт с заглушкой die.

    Сам установщик не запускается (он для роутера с opkg): проверяются только
    функции без побочных эффектов — и в том числе на macOS.
    """
    src = (APP_DIR / "install.sh").read_text(encoding="utf-8")
    out = ['die() { echo "DIE: $*"; exit 99; }']
    for name in names:
        found = re.search(rf"^{name}\(\) {{.*?^\}}", src, re.S | re.M)
        assert found, f"install.sh: функция {name} не найдена"
        out.append(found.group(0))
    path = tmp_path / "functions.sh"
    path.write_text("\n\n".join(out) + "\n", encoding="utf-8")
    return path


def test_installer_extension_paths_are_flat_and_in_their_namespace(tmp_path):
    functions = _installer_functions(tmp_path, "ext_check_rel")

    def check(ext_id, rel):
        return subprocess.run(["sh", "-c", '. "$1"; ext_check_rel "$2" "$3"', "sh",
                               str(functions), ext_id, rel], capture_output=True, text=True)

    for rel in ("panel/ext_clients.py", "panel/ext_clients_util.py", "panel/static/ext_clients.js",
                "panel/static/ext_clients.css"):
        assert check("clients", rel).returncode == 0, rel
    # case-шаблон «*» матчит и «/»: вложенный путь не должен проходить как «хвост»
    for rel, why in (("panel/ext_clients_foo/bar.py", "nested path"),
                     ("panel/static/ext_clients.js/x", "nested path"),
                     ("panel/ext_clients_x.py/y/z", "outside the extension namespace"),
                     ("panel/static/ext_clients.js/../../app.py", "unsafe path"),
                     ("/etc/passwd", "unsafe path"),
                     ("panel/app.py", "outside the extension namespace"),
                     ("panel/static/ext_other.js", "outside the extension namespace"),
                     ("panel/ext_clientsX.py", "outside the extension namespace")):
        r = check("clients", rel)
        assert r.returncode == 99 and why in r.stdout + r.stderr, (rel, r.stdout, r.stderr)
    # короткий id не захватывает файлы расширения с более длинным id
    assert check("a", "panel/ext_ab.py").returncode == 99
    assert check("a", "panel/ext_a_util.py").returncode == 0


def test_installer_fetch_status_tells_404_from_a_network_failure(tmp_path):
    if not shutil.which("curl"):
        pytest.skip("curl недоступен — ветку fetch_status с curl не проверить")
    import http.server
    import threading

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/missing":
                self.send_error(404)
            elif self.path == "/drop":
                self.close_connection = True
                self.connection.close()      # обрыв без ответа — не «нет в релизе»
            else:
                self.send_error(503)

        def log_message(self, *args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        functions = _installer_functions(tmp_path, "fetch_status")

        def status(url_path):
            body, log = tmp_path / "body", tmp_path / "fetch.log"
            url = f"http://127.0.0.1:{server.server_port}{url_path}"
            r = subprocess.run(["sh", "-c", '. "$1"; fetch_status "$2" "$3" "$4"', "sh",
                                str(functions), url, str(body), str(log)],
                               capture_output=True, text=True)
            return r.stdout.strip(), log.read_text(encoding="utf-8")

        assert status("/missing")[0] == "404"
        assert status("/error")[0] == "503"             # другой HTTP-код — не «нет в релизе»
        code, log = status("/drop")
        assert code == "000" and "curl:" in log         # транспортный сбой — с причиной в журнале
        assert status("http://127.0.0.1:1/refused")[0] == "000"
    finally:
        server.shutdown()
        server.server_close()


# --- install.sh: --ext-only -----------------------------------------------------

def test_installer_ext_only_contract():
    """--ext-only: расширения поверх установленной панели того же релиза — без
    загрузки и подмены ядра, но с проверкой подписи набора, гейтом зависимостей
    и рестартом панели."""
    src = (APP_DIR / "install.sh").read_text(encoding="utf-8")
    assert "--ext-only" in src.split("set -u", 1)[0]                 # флаг описан в шапке
    usage = src.split("cat <<'EOF'", 1)[1].split("EOF", 1)[0]
    assert "--ext-only" in usage and "EXT_ONLY=0" in src
    assert "--ext-only)       EXT_ONLY=1 ;;" in src
    # сверки — до подтверждения и до любых действий с файлами
    guards = src.index("# --- --ext-only: сверки до любых действий")
    assert guards < src.index("# --- validate values") < src.index("# --- uninstall") \
        < src.index("# --- preflight")
    checks = src[guards:src.index("# --- validate values")]
    for needle in ('die "--ext-only needs --ext LIST or --remove-ext LIST"',
                   'die "--ext-only touches extensions only:',
                   '[ -f "$PANEL_DIR/panel/config.py" ]',
                   'die "--ext-only: no installed panel found at $PANEL_DIR',
                   'die "--ext-only: cannot read APP_VERSION from $PANEL_DIR/panel/config.py"',
                   '[ "v$installed_version" = "$REF" ]',
                   "the installed panel is v$installed_version, but the extensions would come from $REF"):
        assert needle in checks, needle
    for flag in ('"$WITH_AUTH" = 1', '-n "$BIND"', '-n "$HOSTS"', '-n "$NAIVE_TARGET"',
                 '-n "$NAIVE_REF"', '"$NAIVE_FORCE" = 1', '"$SKIP_NAIVE" = 1',
                 '"$NO_NAIVE_INIT" = 1', '"$UNINSTALL" = 1', '"$PURGE" = 1'):
        assert flag in checks, flag
    branch_at = src.index("# --- --ext-only: только расширения поверх установленной панели")
    branch = src[branch_at:src.index("# --- ядро: скачать и проверить")]
    # ветка — после гейта зависимостей (тот же, что у ядра: рестарт панели обязан
    # её поднять) и до загрузки ядра
    assert src.index("#@np-deps-end") < branch_at < src.index('info "downloading @ $REF"')
    for call in ('stage_ext "$ext_id"', "apply_ext", "restart_panel", "smoke_check", "exit 0"):
        assert call in branch, call
    # в ней нет ничего ядрового: ни его файлов, ни init-скриптов, ни panel.conf, ни бинарника
    for core in ("putfile", "PANEL_PKG", "INIT_DIR", "PANEL_CONF", "NAIVEPROXY_DIR",
                 "conf_upsert", "install_naive"):
        assert core not in branch, core
    # общий хвост: применить расширения, перезапустить панель, smoke — определены
    # один раз и вызваны в обоих потоках
    for fn in ("apply_ext", "restart_panel", "smoke_check"):
        assert src.count(f"{fn}() {{") == 1, fn
    core = src[src.index('info "downloading @ $REF"'):]
    for fn in ("apply_ext", "restart_panel", "smoke_check"):
        assert core.count(f"\n{fn}\n") == 1, fn
    assert "verify_release_signature() {" in src and "verify_checksums() {" in src
    assert 'verify_release_signature "$STAGE/SHA256SUMS.minisig" "$STAGE/SHA256SUMS"' in core
    assert 'verify_checksums "$STAGE" "release"' in core
    # 404 набора в --ext-only — отказ: явному --ext нечего «оставлять как было»
    stage = src.split("stage_ext() {", 1)[1].split("\n}\n", 1)[0]
    assert stage.index('if [ "$EXT_ONLY" = 1 ]; then') < stage.index('elif [ "$FROM_UPDATE" = 1 ]; then') \
        < stage.index("die \"extension '$ext_id' not found in $REF")
    # подтверждение в этом режиме — про расширения; миграция pre-0.2.0 — не его дело
    assert 'Extensions only from %s @ %s: install [%s], remove [%s]? [y/N] ' in src
    assert 'if [ "$EXT_ONLY" != 1 ] && { [ -d "$OLD_PANEL_DIR" ]' in src


def _installer_piece(tmp_path, names, start, end, prologue="", epilogue=""):
    """Кусок install.sh между маркерами + вырезанные чистые функции → скрипт с
    заглушкой die. Сам установщик не запускается (он для роутера с opkg)."""
    src = (APP_DIR / "install.sh").read_text(encoding="utf-8")
    out = ['die() { echo "DIE: $*"; exit 99; }']
    for name in names:
        found = re.search(rf"^{name}\(\) {{.*?^\}}", src, re.S | re.M)
        assert found, f"install.sh: функция {name} не найдена"
        out.append(found.group(0))
    assert src.count(start) == 1 and src.count(end) == 1, (start, end)
    out += [prologue, src[src.index(start):src.index(end)], epilogue]
    path = tmp_path / "piece.sh"
    path.write_text("\n\n".join(out) + "\n", encoding="utf-8")
    return path


def _run_piece(path, **env):
    base = {"WITH_AUTH": "0", "BIND": "", "HOSTS": "", "NAIVE_TARGET": "", "NAIVE_REF": "",
            "NAIVE_FORCE": "0", "SKIP_NAIVE": "0", "NO_NAIVE_INIT": "0", "UNINSTALL": "0",
            "PURGE": "0", "EXT": "", "REMOVE_EXT": "", "EXT_ONLY": "1", "REF": "v0.49.1",
            "PANEL_DIR": str(path.parent / "panel"), "STAGE": str(path.parent)}
    base.update(env)
    r = subprocess.run(["/bin/sh", str(path)], env={**os.environ, **base},
                       capture_output=True, text=True)
    return r.returncode, (r.stdout + r.stderr).strip()


def test_installer_ext_only_guards_refuse_before_anything_runs(tmp_path):
    """Сверки --ext-only — до подтверждения и до подмены файлов: реальный кусок
    установщика под /bin/sh на стабах (macOS тоже)."""
    path = _installer_piece(tmp_path, ("ext_ids", "ext_list"),
                            "# --- --ext-only: сверки до любых действий", "# --- validate values",
                            epilogue='echo "GUARD PASSED"')
    panel = tmp_path / "panel"
    # без списка (в том числе из одних разделителей) режим бессмыслен
    for ext, rm in (("", ""), (" , ", ""), ("\t", "")):
        code, out = _run_piece(path, EXT=ext, REMOVE_EXT=rm)
        assert (code, out) == (99, "DIE: --ext-only needs --ext LIST or --remove-ext LIST"), (ext, out)
    # флаги, меняющие ядро, init-скрипты или panel.conf, с ним несовместимы — каждый
    clashing = ("DIE: --ext-only touches extensions only: --with-auth, --bind, --hosts, "
                "--naive-*, --skip-naive, --no-naive-init, --uninstall and --purge "
                "cannot be combined with it")
    for flag in ({"WITH_AUTH": "1"}, {"BIND": "1.2.3.4:8089"}, {"HOSTS": "h"}, {"NAIVE_TARGET": "t"},
                 {"NAIVE_REF": "r"}, {"NAIVE_FORCE": "1"}, {"SKIP_NAIVE": "1"},
                 {"NO_NAIVE_INIT": "1"}, {"UNINSTALL": "1"}, {"PURGE": "1"}):
        code, out = _run_piece(path, EXT="ssh", **flag)
        assert (code, out) == (99, clashing), (flag, out)
    # панели нет / версия не читается / другой релиз
    missing = f"DIE: --ext-only: no installed panel found at {panel} — run the installer without --ext-only first"
    assert _run_piece(path, EXT="ssh") == (99, missing)
    (panel / "panel").mkdir(parents=True)
    (panel / "panel" / "config.py").write_text("# no version here\n", encoding="utf-8")
    assert _run_piece(path, EXT="ssh") == (
        99, f"DIE: --ext-only: cannot read APP_VERSION from {panel}/panel/config.py")
    (panel / "panel" / "config.py").write_text('APP_VERSION = "0.49.1"\n', encoding="utf-8")
    other = ("DIE: --ext-only: the installed panel is v0.49.1, but the extensions would come from "
             "{ref} — they must be of the same release. Update the panel with a plain run "
             "(install.sh --ext clients) or pass --ref v0.49.1")
    assert _run_piece(path, EXT="ssh", REF="v0.49.2") == (99, other.format(ref="v0.49.2"))
    assert _run_piece(path, EXT="ssh", REF="main") == (99, other.format(ref="main"))
    # тот же релиз — сверка пройдена; без --ext-only блок инертен (панели может не быть)
    for ext, rm in (("ssh", ""), ("", "clients, ssh"), ("ssh", "gone")):
        assert _run_piece(path, EXT=ext, REMOVE_EXT=rm) == (0, "GUARD PASSED"), (ext, rm)
    shutil.rmtree(panel)
    assert _run_piece(path, EXT_ONLY="0") == (0, "GUARD PASSED")


def test_installer_ext_only_branch_stages_applies_and_restarts(tmp_path):
    """Сама ветка: скачать и проверить наборы, применить, перезапустить панель со
    smoke — и выйти, не дойдя до потока ядра; без --ext-only — не выполняться."""
    log = tmp_path / "calls.log"
    # вызов — строка «имя аргументы» в журнале (без лишних пробелов)
    body = ('printf \'%s\' "{name}" >>"{log}"; for a in "$@"; do printf \' %s\' "$a" >>"{log}"; done; '
            'echo >>"{log}"')
    stubs = "\n".join(f'{name}() {{ {body.format(name=name, log=log)}; }}' for name in
                      ("stage_ext", "apply_ext", "restart_panel"))
    # настоящий smoke_check оставляет BIND_ADDR адресу панели (общая область sh)
    stubs += f'\nsmoke_check() {{ {body.format(name="smoke_check", log=log)}; BIND_ADDR=127.0.0.1:8089; }}'
    path = _installer_piece(tmp_path, ("ext_ids", "ext_list", "info"),     # info — настоящий
                            "# --- --ext-only: только расширения поверх установленной панели",
                            "# --- ядро: скачать и проверить", prologue=stubs,
                            epilogue='echo "CORE FLOW"')
    code, out = _run_piece(path, EXT="clients, ssh", REMOVE_EXT="gone", REF="v1.2.3")
    assert (code, out) == (0, "==> extensions only @ v1.2.3: install [clients, ssh], remove [gone] "
                              "— the panel itself is not touched\n"
                              "==> done. Extensions only — panel core, init scripts, panel.conf "
                              "and the naive binary are untouched. Panel: http://127.0.0.1:8089"), out
    assert "CORE FLOW" not in out                            # exit 0 до загрузки ядра
    assert log.read_text(encoding="utf-8").splitlines() == [
        "stage_ext clients", "stage_ext ssh", "apply_ext", "restart_panel", "smoke_check"]
    log.unlink()
    assert _run_piece(path, EXT_ONLY="0", EXT="clients") == (0, "CORE FLOW")
    assert not log.exists()                                  # без флага ветка не работает


def test_installer_ext_list_joins_ids_for_messages(tmp_path):
    functions = _installer_functions(tmp_path, "ext_ids", "ext_list")
    script = '. "$1"; ext_list "$2"; printf "|"; ext_list "$3"; printf "|"; ext_list ""'
    r = subprocess.run(["sh", "-c", script, "sh", str(functions), "a,b", " c ,  d\te"],
                       capture_output=True, text=True)
    assert (r.returncode, r.stdout) == (0, "a, b|c, d, e|"), r.stdout + r.stderr


# --- Каталог релиза: что можно поставить из UI ---------------------------------

def _catalog(app, entries, raw=None):
    """Каталог этого релиза в окружении теста (по умолчанию файла нет)."""
    path = app.cfg.EXT_CATALOG
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(raw if raw is not None else json.dumps(
        {"api": 1, "extensions": entries}), encoding="utf-8")
    return path


_CATALOG = [
    {"id": "clients", "title": "Устройства и XKeen", "version": "1.2.0",
     "summary": "Кто ходит через XKeen.", "requires": "Keenetic с XKeen"},
    {"id": "ssh", "title": "SSH роутера", "version": "1.1.0", "summary": "  Перезапуск SSH.  "},
    {"id": "demo", "title": "Демо", "version": "1.0.0", "summary": "<b>черновик</b>",
     "requires": "ничего"},
]


def test_catalog_offers_what_is_not_installed_yet(app, client, monkeypatch):
    _catalog(app, _CATALOG)
    data = client.get("/api/extensions").get_json()
    assert (data["catalog_error"], data["operation"], data["updates"]) == (None, None, [])
    assert data["installed"] == [
        {**CLIENTS, "summary": "Кто ходит через XKeen.", "requires": "Keenetic с XKeen"},
        {**SSH, "summary": "Перезапуск SSH.", "requires": ""}]
    assert data["available"] == [{"id": "demo", "title": "Демо", "version": "1.0.0",
                                  "summary": "<b>черновик</b>", "requires": "ничего"}]
    assert app.ext.catalog_entry("ssh") == {"id": "ssh", "title": "SSH роутера",
                                            "version": "1.1.0", "summary": "Перезапуск SSH.",
                                            "requires": ""}
    assert app.ext.catalog_entry("nosuch") is None
    # «доступные» считаются по файлам, а не по загрузившимся: сломанное
    # расширение обновляет self-update, повторная установка из UI его не чинит
    monkeypatch.setattr(app.ext, "installed_ids", lambda pkg_dir=None: ["clients"])
    assert [e["id"] for e in client.get("/api/extensions").get_json()["available"]] == ["ssh", "demo"]


@pytest.mark.parametrize("raw, error", [
    (None, "catalog file is missing"),
    ("{not json", "catalog file is not valid JSON"),
    ("[]", "catalog has no extensions list"),
    ('{"api": 1}', "catalog has no extensions list"),
    ('{"extensions": []}', "catalog has unsupported api: None"),
    ('{"api": 2, "extensions": []}', "catalog has unsupported api: 2"),
    ('{"api": true, "extensions": []}', "catalog has unsupported api: True"),
    ('{"api": 1, "extensions": [[]]}', "catalog has a bad or duplicate id: None"),
    ('{"api": 1, "extensions": [{"id": "Bad_ID", "title": "t", "version": "1"}]}',
     "catalog has a bad or duplicate id: 'Bad_ID'"),
    ('{"api": 1, "extensions": [{"id": "a", "title": "t", "version": "1"},'
     ' {"id": "a", "title": "t", "version": "1"}]}',
     "catalog has a bad or duplicate id: 'a'"),
    ('{"api": 1, "extensions": [{"id": "a", "version": "1"}]}', "catalog entry 'a' has no title"),
    ('{"api": 1, "extensions": [{"id": "a", "title": 5, "version": "1"}]}',
     "catalog entry 'a' has no title"),
    ('{"api": 1, "extensions": [{"id": "a", "title": "   ", "version": "1"}]}',
     "catalog entry 'a' has no title"),
    ('{"api": 1, "extensions": [{"id": "a", "title": "t"}]}',
     "catalog entry 'a' has bad version: None"),
    ('{"api": 1, "extensions": [{"id": "a", "title": "t", "version": 1}]}',
     "catalog entry 'a' has bad version: 1"),
    ('{"api": 1, "extensions": [{"id": "a", "title": "t", "version": "  "}]}',
     "catalog entry 'a' has bad version: '  '"),
    ('{"api": 1, "extensions": [{"id": "a", "title": "t", "version": "x' + 'x' * 32 + '"}]}',
     "catalog entry 'a' has bad version: " + repr("x" * 33)),
])
def test_unreadable_catalog_disables_installing_but_not_the_panel(app, client, raw, error):
    if raw is not None:
        _catalog(app, None, raw=raw)
    data = client.get("/api/extensions").get_json()
    assert (data["available"], data["catalog_error"]) == ([], error)
    assert app.ext.catalog_entry("clients") is None
    assert [e["id"] for e in data["installed"]] == ["clients", "ssh"]
    assert client.get("/api/status").status_code == 200


def test_apply_removes_installed_extension_even_when_catalog_is_unreadable(app, client, monkeypatch):
    """Нечитаемый каталог блокирует установку из панели, но не выключение уже
    установленного: remove не зависит от каталога."""
    captured, _, _ = _capture_ext_installer(app, monkeypatch)
    r = client.post("/api/extensions/apply", headers=CSRF, json={"remove": ["ssh"]})
    assert r.status_code == 202, r.get_json()
    assert (r.get_json()["install"], r.get_json()["remove"]) == ([], ["ssh"])
    ((_, kw),) = captured
    assert (kw["env"]["NP_EXT_ID"], kw["env"]["NP_REMOVE_EXT_ID"]) == ("", "ssh")
    app.ext.op_write({})
    r = client.post("/api/extensions/apply", headers=CSRF, json={"install": ["demo"]})
    assert r.status_code == 404
    assert r.get_json()["error"] == "extension is not in the catalog of this release"


def test_invalid_utf8_catalog_is_reported_not_500(app, client):
    path = app.cfg.EXT_CATALOG
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b'{"api": 1, "extensions": [{"id": "a", "title": "\xff", "version": "1"}]}')
    r = client.get("/api/extensions")
    assert r.status_code == 200
    data = r.get_json()
    assert (data["available"], data["updates"]) == ([], [])
    assert data["catalog_error"] == "catalog file is not valid JSON"
    assert app.ext.catalog_entry("clients") is None
    assert client.get("/api/status").status_code == 200


def test_overview_reports_updatable_extensions(app, client):
    entries = [dict(e) for e in _CATALOG]
    entries[0]["version"] = "1.2.0"               # clients установлен 1.0.0 → есть обновление
    entries[1]["version"] = "1.1.0"               # ssh 1.1.0, но state=error → переустановка
    _catalog(app, entries)
    loaded = {e.id: e for e in app.ext.loaded()}
    loaded["clients"].version = "1.0.0"
    loaded["ssh"].state = "error"
    loaded["ssh"].error = "boom"
    data = client.get("/api/extensions").get_json()
    assert data["updates"] == [
        {"id": "clients", "title": "Устройства и XKeen", "version": "1.2.0",
         "installed_version": "1.0.0", "state": "ok"},
        {"id": "ssh", "title": "SSH роутера", "version": "1.1.0",
         "installed_version": "1.1.0", "state": "error"},
    ]
    # при совпадении версии и state=ok обновлений нет
    loaded["clients"].version = "1.2.0"
    loaded["ssh"].state = "ok"
    assert client.get("/api/extensions").get_json()["updates"] == []
    # при нечитаемом каталоге обновлений тоже нет
    _catalog(app, None, raw="{broken")
    data = client.get("/api/extensions").get_json()
    assert data["updates"] == [] and data["catalog_error"] == "catalog file is not valid JSON"


def test_release_changes_compares_catalog_with_installed(app, monkeypatch):
    urls = []
    raw = json.dumps({"api": 1, "extensions": [
        {"id": "clients", "title": "Устройства и XKeen", "version": "1.2.0", "summary": "x"},
        {"id": "ssh", "title": "SSH роутера", "version": "1.1.0"},
        {"id": "demo", "title": "Демо", "version": "1.0.0"},
        {"id": "ghost", "title": "Призрак", "version": "0.1.0"}]})

    def fake_get(url, timeout=6.0):
        urls.append(url)
        return raw

    monkeypatch.setattr(app.mon, "_http_get", fake_get)
    loaded = {e.id: e for e in app.ext.loaded()}
    loaded["clients"].version = "1.0.0"
    loaded["ssh"].state = "error"
    # дубли в списке установленных не дают дублей в изменениях; файл без
    # загруженного Extension (ghost) — from пустая строка, тоже обновление
    monkeypatch.setattr(app.ext, "installed_ids",
                        lambda pkg_dir=None: ["clients", "clients", "ssh", "ghost"])
    changes = app.ext.release_changes("v9.9.9")
    assert urls == [f"{app.cfg.UPDATE_RAW_BASE}/{app.cfg.UPDATE_REPO}/v9.9.9/ext/catalog.json"]
    assert changes == {
        "new": [{"id": "demo", "title": "Демо", "version": "1.0.0"}],
        "updated": [
            {"id": "clients", "title": "Устройства и XKeen", "from": "1.0.0", "to": "1.2.0"},
            {"id": "ssh", "title": "SSH роутера", "from": "1.1.0", "to": "1.1.0"},
            {"id": "ghost", "title": "Призрак", "from": "", "to": "0.1.0"},
        ],
    }
    # актуальные установленные (версия и state=ok) — не updated
    loaded["clients"].version = "1.2.0"
    loaded["ssh"].state = "ok"
    changes = app.ext.release_changes("v9.9.9")
    assert changes["new"] == [{"id": "demo", "title": "Демо", "version": "1.0.0"}]
    assert [u["id"] for u in changes["updated"]] == ["ghost"]


@pytest.mark.parametrize("raw, raises", [
    (None, True),                       # сеть недоступна
    ("{not json", False),
    ('{"api": 1}', False),              # нет списка extensions
    ('{"api": 2, "extensions": []}', False),
])
def test_release_changes_returns_none_on_unreadable_catalog(app, monkeypatch, raw, raises):
    def fake_get(url, timeout=6.0):
        if raises:
            raise RuntimeError("timeout")
        return raw

    monkeypatch.setattr(app.mon, "_http_get", fake_get)
    assert app.ext.release_changes("v9.9.9") is None


def test_release_changes_returns_none_when_http_body_is_not_utf8(app, monkeypatch):
    def fake_get(url, timeout=6.0):
        raise UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte")

    monkeypatch.setattr(app.mon, "_http_get", fake_get)
    assert app.ext.release_changes("v9.9.9") is None


def test_shipped_catalog_matches_the_shipped_extensions(app, monkeypatch):
    """ext/catalog.json подписан вместе с ядром: каждое расширение релиза
    (каталог ext/<id>/) описано — с тем же названием, что в его манифесте."""
    monkeypatch.setattr(app.cfg, "EXT_CATALOG", SHIPPED_CATALOG)
    entries, error = app.ext.catalog()
    assert error is None
    shipped = sorted(pth.name for pth in (APP_DIR / "ext").iterdir() if pth.is_dir())
    assert sorted(e["id"] for e in entries) == shipped == app.ext.installed_ids()
    titles = {e.id: e.title for e in app.ext.loaded()}
    versions = {e.id: e.version for e in app.ext.loaded()}
    for entry in entries:
        assert entry["title"] == titles[entry["id"]], entry
        assert entry["version"] == versions[entry["id"]], entry
        assert entry["summary"], entry                 # карточка в UI не пустая
        assert (APP_DIR / "ext" / entry["id"] / "SHA256SUMS").is_file(), entry


def test_docs_describe_extensions_hub_and_api2(app):
    """Документация фиксирует контракт api 2 и новую IA расширений: без неё
    следующий автор снова нарисует форму расширения в «Обзоре»/«Системе»."""
    ext = (APP_DIR / "docs" / "EXTENSIONS.md").read_text(encoding="utf-8")
    ui = (APP_DIR / "docs" / "UI-GUIDELINES.md").read_text(encoding="utf-8")
    readme = (APP_DIR / "README.md").read_text(encoding="utf-8")
    agents = (APP_DIR / "AGENTS.md").read_text(encoding="utf-8")
    for contract in ("API_VERSION = 2", "CATALOG_API_VERSION", "NP.open(fn)",
                     "installed_version", "Отдельной ленты/тегов расширений нет",
                     "state=incompatible", "/api/update/check", "api: 1", "api: 2",
                     "1.1.0"):
        assert contract in ext, contract
    assert "{id, title," in ext and "summary, requires" in ext
    for contract in ("Шесть представлений", "API_VERSION = 2", "NP.open(fn)",
                     "1.1.0", "extensions", "Предпросмотр нового релиза"):
        assert contract in readme, contract
    for contract in ("#extensions", "#navFlagExtensions", "notesExt",
                     "NP.open(fn)", "1.1.0", "updates", "Диалог «Устройства и XKeen»",
                     "Диалог «SSH роутера»"):
        assert contract in ui, contract
    for contract in ("API_VERSION = 2", "navFlagExtensions", "NP.open(fn)"):
        assert contract in agents, contract
    for doc in (readme, ui, agents, ext):
        assert "Система → Расширения" not in doc


def test_docs_describe_updates_and_reinstall_api(app):
    readme = (APP_DIR / "README.md").read_text(encoding="utf-8")
    for contract in ("`updates`", "installed_version", "`extensions: {new, updated}`",
                     "обновить/переустановить установленное", "переустановка/починка",
                     "API_VERSION = 2"):
        assert contract in readme, contract


# --- Установка и удаление из UI: установщик текущего релиза ---------------------

class _FakeProc:
    pid = 424242

    def __init__(self, rc=None):
        self.rc = rc                      # None — установщик ещё работает
        self.done = threading.Event()

    def wait(self, timeout=None):
        if self.rc is None:
            self.done.wait(10)
        return self.rc if self.rc is not None else 0


def _capture_ext_installer(app, monkeypatch, rc=None):
    """Подменить запуск установщика и его скачивание: (вызовы Popen, процессы, URL)."""
    captured, procs, urls = [], [], []

    def popen(cmd, **kwargs):
        proc = _FakeProc(rc)
        captured.append((cmd, kwargs))
        procs.append(proc)
        return proc

    def http_get(url, timeout=6.0):
        urls.append(url)
        return "#!/bin/sh\necho installer\n"

    monkeypatch.setattr(app.subprocess, "Popen", popen)
    monkeypatch.setattr(app.mon, "_http_get", http_get)
    return captured, procs, urls


def _wait_until(pred, timeout=5.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if pred():
            return
        time.sleep(0.02)
    raise AssertionError("условие не наступило за %.0f с" % timeout)


def _last_audit(app):
    return json.loads(app.cfg.PANEL_AUDIT.read_text(encoding="utf-8").splitlines()[-1])


def test_ext_install_and_remove_spawn_the_installer_of_the_current_release(
        app, client, monkeypatch):
    _catalog(app, _CATALOG)
    captured, _, urls = _capture_ext_installer(app, monkeypatch)
    r = client.post("/api/extensions/demo/install", headers=CSRF)
    assert r.status_code == 202
    d = r.get_json()
    assert d["started"] is True
    assert (d["op"], d["id"], d["ids"], d["target"], d["pid"], d["log"]) == (
        "install", "demo", ["demo"], TAG, 424242, str(app.cfg.UPDATE_LOG))
    assert isinstance(d["started_at"], float)
    ((cmd, kw),) = captured
    script = cmd[cmd.index("-c") + 1]
    # --ext-only: ядро не скачивается и не переписывается — только набор расширения
    assert 'if [ -n "$NP_EXT_ID" ] && [ -n "$NP_REMOVE_EXT_ID" ]; then ' in script
    assert '--ext "$NP_EXT_ID" --remove-ext "$NP_REMOVE_EXT_ID"' in script
    assert 'fi; rc=$?; echo "installer exit code: $rc" >>"$NP_LOG"; exit "$rc"' in script
    assert not re.search(r"\$[0-9@*#]", script)        # аргументы — через env (busybox Keenetic)
    assert (kw["env"]["NP_EXT_ID"], kw["env"]["NP_REMOVE_EXT_ID"]) == ("demo", "")
    assert (kw["env"]["NP_TAG"], kw["env"]["NP_LOG"]) == (TAG, str(app.cfg.UPDATE_LOG))
    assert kw["start_new_session"] is True              # переживает рестарт панели
    assert kw["stdout"] == kw["stderr"] == app.subprocess.DEVNULL
    # установщик скачан для СВОЕГО тега и лежит там, куда смотрит NP_STAGE (0700)
    assert urls == [f"{app.cfg.UPDATE_RAW_BASE}/{app.cfg.UPDATE_REPO}/{TAG}/install.sh"]
    stage = app.cfg.PANEL_DIR / ".update-install.sh"
    assert str(stage) == kw["env"]["NP_STAGE"]
    assert stage.read_text(encoding="utf-8") == "#!/bin/sh\necho installer\n"
    assert oct(stage.stat().st_mode & 0o777) == "0o700"
    # «running»: pid установщика и pid панели, которая его запустила
    st = app.ext.op_read()
    assert (st["phase"], st["op"], st["id"], st["ids"], st["target"]) == (
        "running", "install", "demo", ["demo"], TAG)
    assert (st["pid"], st["panel_pid"]) == (424242, os.getpid())
    assert st["started"] == d["started_at"]
    log = app.cfg.UPDATE_LOG.read_text(encoding="utf-8").splitlines()
    assert log[0].startswith(f"== ext install demo @ {TAG}, spawn ")
    assert (_last_audit(app)["event"], _last_audit(app)["id"], _last_audit(app)["ids"]) == (
        "extension.install", "demo", ["demo"])
    # пока операция идёт — другая не стартует
    r = client.post("/api/extensions/ssh/remove", headers=CSRF)
    assert r.status_code == 409
    assert r.get_json()["error"] == "extension operation already in progress (install demo)"
    assert len(captured) == 1

    # удаление — тот же установщик с другим флагом
    app.ext.op_write({})
    captured.clear()
    r = client.post("/api/extensions/ssh/remove", headers=CSRF)
    assert r.status_code == 202
    assert (r.get_json()["op"], r.get_json()["id"]) == ("remove", "ssh")
    ((_, kw),) = captured
    assert (kw["env"]["NP_EXT_ID"], kw["env"]["NP_REMOVE_EXT_ID"]) == ("", "ssh")
    assert (app.ext.op_read()["op"], app.ext.op_read()["id"]) == ("remove", "ssh")
    assert (_last_audit(app)["event"], _last_audit(app)["id"]) == ("extension.remove", "ssh")


def test_ext_installer_spawn_strips_panel_conf_keys(app, env, monkeypatch):
    """Установщик расширений перезапускает панель: файловые ключи panel.conf не
    едут к нему через окружение (cfg.child_env) — иначе новая панель сочла бы
    их env-перекрытиями и «Системные настройки» блокировались бы."""
    conf = env / "panel.conf"
    monkeypatch.setenv("NAIVEPANEL_CONF", str(conf))
    monkeypatch.delenv("NAIVEPANEL_E2E_URL", raising=False)
    monkeypatch.setenv("NAIVEPANEL_FAILOVER", "0")  # настоящее env-перекрытие остаётся
    conf.write_text('NAIVEPANEL_E2E_URL="https://ident.me/"\n')
    m = importlib.reload(app)
    _catalog(m, _CATALOG)
    captured, _, _ = _capture_ext_installer(m, monkeypatch)
    r = m.app.test_client().post("/api/extensions/demo/install", headers=CSRF)
    assert r.status_code == 202, r.get_json()
    ((_, kw),) = captured
    child = kw["env"]
    assert "NAIVEPANEL_E2E_URL" not in child
    assert child["NAIVEPANEL_FAILOVER"] == "0"
    assert (child["NP_EXT_ID"], child["NP_REMOVE_EXT_ID"], child["NP_TAG"]) == (
        "demo", "", TAG)


def test_ext_operations_are_gated(app, client, monkeypatch):
    _catalog(app, _CATALOG)
    captured, _, _ = _capture_ext_installer(app, monkeypatch)
    # CSRF — как у всех мутаций
    assert client.post("/api/extensions/demo/install").status_code == 403
    assert client.post("/api/extensions/ssh/remove").status_code == 403
    # ставится только то, что описано в подписанном каталоге релиза
    r = client.post("/api/extensions/nosuch/install", headers=CSRF)
    assert r.status_code == 404
    assert r.get_json()["error"] == "extension is not in the catalog of this release"
    # стоящее повторно не ставится, отсутствующее не снимается
    r = client.post("/api/extensions/ssh/install", headers=CSRF)
    assert r.status_code == 409 and r.get_json()["error"] == "extension is already installed"
    r = client.post("/api/extensions/demo/remove", headers=CSRF)
    assert r.status_code == 404 and r.get_json()["error"] == "extension is not installed"
    # установщик исполняется от root: на LAN-bind без пароля центральный guard
    # закрывает всё; _require_local_or_auth в роутах — вторая линия
    monkeypatch.setattr(app.cfg, "_bind_is_loopback", lambda: False)
    for method, path in (("post", "/api/extensions/demo/install"),
                         ("post", "/api/extensions/ssh/remove"),
                         ("get", "/api/extensions")):
        assert getattr(client, method)(path, headers=CSRF).status_code == 403, path
    # dev-сборка не имеет тега, откуда установщик взял бы набор расширения
    monkeypatch.setattr(app.cfg, "_bind_is_loopback", lambda: True)
    monkeypatch.setattr(app.cfg, "APP_VERSION", "0.0.0-dev")
    for op in ("install", "remove"):
        r = client.post(f"/api/extensions/{'demo' if op == 'install' else 'ssh'}/{op}", headers=CSRF)
        assert r.status_code == 409, op
        assert r.get_json()["error"] == "extension install or remove needs a released vX.Y.Z build"
    assert captured == [] and app.ext.op_read() == {}


def test_ext_installer_download_failure_is_502_and_leaves_no_state(app, client, monkeypatch):
    def unreachable(url, timeout=6.0):
        raise RuntimeError("GitHub unreachable")

    monkeypatch.setattr(app.mon, "_http_get", unreachable)
    r = client.post("/api/extensions/ssh/remove", headers=CSRF)
    assert r.status_code == 502
    assert r.get_json()["error"] == f"cannot download install.sh@{TAG}: GitHub unreachable"
    assert app.ext.op_read() == {}
    assert not (app.cfg.PANEL_DIR / ".update-install.sh").exists()


def test_ext_spawn_failure_is_recorded_and_does_not_block_the_next_try(app, client, monkeypatch):
    def nope(cmd, **kwargs):
        raise OSError("/bin/sh: No such file or directory")

    monkeypatch.setattr(app.subprocess, "Popen", nope)
    monkeypatch.setattr(app.mon, "_http_get", lambda url, timeout=6.0: "#!/bin/sh\n")
    r = client.post("/api/extensions/ssh/remove", headers=CSRF)
    assert r.status_code == 500
    assert r.get_json()["error"] == "cannot spawn installer: /bin/sh: No such file or directory"
    st = app.ext.op_read()
    assert (st["phase"], st["op"], st["id"]) == ("failed", "remove", "ssh")
    assert st["error"] == "cannot spawn installer: /bin/sh: No such file or directory"
    assert app.ext.op_view()["phase"] == "failed"        # «failed» не занимает слот
    captured, _, _ = _capture_ext_installer(app, monkeypatch)
    assert client.post("/api/extensions/ssh/remove", headers=CSRF).status_code == 202
    assert len(captured) == 1


def test_ext_operation_does_not_race_a_panel_update(app, client, monkeypatch):
    _capture_ext_installer(app, monkeypatch)
    app.upd._update_state_write({"phase": "running", "target": "v9.9.9",
                                 "started": time.time(), "pid": os.getpid()})
    r = client.post("/api/extensions/ssh/remove", headers=CSRF)
    assert r.status_code == 409
    assert r.get_json()["error"] == f"update to v9.9.9 already in progress — installer log: {app.cfg.UPDATE_LOG}"
    assert app.ext.op_read() == {}


def test_panel_update_and_rollback_do_not_race_an_ext_operation(app, client, monkeypatch):
    """Гейт симметричен: пока идёт установка/удаление расширения, self-update,
    ремонт и откат панели отказывают 409, не запуская второй установщик."""
    _catalog(app, _CATALOG)
    popen_calls = []
    monkeypatch.setattr(app.upd, "_latest_release",
                        lambda: {"tag": "v9.9.9", "notes": "", "url": ""})
    monkeypatch.setattr(app.mon, "_http_get",
                        lambda url, timeout=6.0: "#!/bin/sh\necho installer\n")
    monkeypatch.setattr(app.subprocess, "Popen",
                        lambda *a, **k: popen_calls.append((a, k)))
    app.ext.op_write({"phase": "running", "op": "install", "id": "demo",
                      "target": "v1.2.3", "started": time.time(),
                      "pid": os.getpid(), "panel_pid": os.getpid(),
                      "boot_id": app.upd._boot_id()})
    expected = "extension operation already in progress (install demo)"
    for path in ("/api/update/apply", "/api/update/repair"):
        r = client.post(path, headers=CSRF)
        assert r.status_code == 409, path
        assert r.get_json()["error"] == expected, path
    assert app.upd._update_state() == {}
    backup = app.cfg.PANEL_DIR / "backup" / "v0.40.0"
    backup.mkdir(parents=True)
    (backup / "naivepanel.py").write_text("old", encoding="utf-8")
    r = client.post("/api/rollback", json={"panel": "v0.40.0"}, headers=CSRF)
    assert r.status_code == 409
    assert r.get_json()["error"] == expected
    assert sorted(p.name for p in (app.cfg.PANEL_DIR / "backup").iterdir()) == ["v0.40.0"]
    assert popen_calls == []                                         # второй установщик не запущен
    assert app.ext.op_read()["phase"] == "running"                   # операция не тронута


def test_install_route_allows_update_and_repair(app, client, monkeypatch):
    entries = [dict(e) for e in _CATALOG]
    entries[0]["version"] = "1.3.0"               # клиент отстал от каталога
    _catalog(app, entries)
    captured, _, _ = _capture_ext_installer(app, monkeypatch, rc=0)
    # актуальное установленное расширение повторно не ставится
    r = client.post("/api/extensions/ssh/install", headers=CSRF)
    assert r.status_code == 409
    assert r.get_json()["error"] == "extension is already installed"
    # отсутствующее в каталоге — 404
    r = client.post("/api/extensions/nosuch/install", headers=CSRF)
    assert r.status_code == 404
    # отставшее по версии — обновляется тем же установщиком (--ext)
    r = client.post("/api/extensions/clients/install", headers=CSRF)
    assert r.status_code == 202
    d = r.get_json()
    assert (d["op"], d["id"], d["target"]) == ("install", "clients", TAG)
    ((_, kw),) = captured
    assert (kw["env"]["NP_EXT_ID"], kw["env"]["NP_REMOVE_EXT_ID"]) == ("clients", "")
    # сломанное/несовместимое с той же версией чинится переустановкой
    app.ext.op_write({})
    captured.clear()
    loaded = {e.id: e for e in app.ext.loaded()}
    loaded["ssh"].state = "incompatible"
    r = client.post("/api/extensions/ssh/install", headers=CSRF)
    assert r.status_code == 202
    ((_, kw),) = captured
    assert (kw["env"]["NP_EXT_ID"], kw["env"]["NP_REMOVE_EXT_ID"]) == ("ssh", "")
    assert app.ext.op_read()["id"] == "ssh"


def test_ext_batch_operations_spawn_one_installer_for_the_whole_list(app, client, monkeypatch):
    """Два и больше расширений — один запуск установщика: список id через запятую
    в NP_EXT_ID, режим --ext-only (ядро не скачивается и не переписывается), одна
    запись операции с ids, одно событие аудита."""
    _catalog(app, _CATALOG + [{"id": "demo2", "title": "Демо 2", "version": "0.2.0"}])
    captured, _, _ = _capture_ext_installer(app, monkeypatch)
    r = client.post("/api/extensions/install", headers=CSRF, json={"ids": ["demo2", "demo"]})
    assert r.status_code == 202
    d = r.get_json()
    assert (d["started"], d["op"], d["id"], d["ids"], d["target"]) == (
        True, "install", "demo2,demo", ["demo2", "demo"], TAG)
    assert isinstance(d["started_at"], float) and d["pid"] == 424242
    ((cmd, kw),) = captured                                  # один установщик на весь список
    script = cmd[cmd.index("-c") + 1]
    assert 'if [ -n "$NP_EXT_ID" ] && [ -n "$NP_REMOVE_EXT_ID" ]; then ' in script
    assert '--ext "$NP_EXT_ID" --remove-ext "$NP_REMOVE_EXT_ID"' in script
    assert not re.search(r"\$[0-9@*#]", script)        # значения — через env (busybox Keenetic)
    assert (kw["env"]["NP_EXT_ID"], kw["env"]["NP_REMOVE_EXT_ID"]) == ("demo2,demo", "")
    st = app.ext.op_read()
    assert (st["phase"], st["op"], st["id"], st["ids"], st["target"]) == (
        "running", "install", "demo2,demo", ["demo2", "demo"], TAG)
    assert app.cfg.UPDATE_LOG.read_text(encoding="utf-8").splitlines()[0].startswith(
        f"== ext install demo2,demo @ {TAG}, spawn ")
    assert app.ext.op_view()["ids"] == ["demo2", "demo"]
    audit = _last_audit(app)
    assert (audit["event"], audit["id"], audit["ids"]) == (
        "extension.install", "demo2,demo", ["demo2", "demo"])
    # пока пакет летит — второй установщик не стартует; отказ называет весь список
    r = client.post("/api/extensions/remove", headers=CSRF, json={"ids": ["clients", "ssh"]})
    assert r.status_code == 409
    assert r.get_json()["error"] == "extension operation already in progress (install demo2,demo)"
    assert len(captured) == 1

    # удаление пакета — тот же установщик с --remove-ext и списком
    app.ext.op_write({})
    captured.clear()
    r = client.post("/api/extensions/remove", headers=CSRF, json={"ids": ["ssh", "clients"]})
    assert r.status_code == 202
    assert (r.get_json()["op"], r.get_json()["id"], r.get_json()["ids"]) == (
        "remove", "ssh,clients", ["ssh", "clients"])
    ((_, kw),) = captured
    assert (kw["env"]["NP_EXT_ID"], kw["env"]["NP_REMOVE_EXT_ID"]) == ("", "ssh,clients")
    st = app.ext.op_read()
    assert (st["op"], st["id"], st["ids"]) == ("remove", "ssh,clients", ["ssh", "clients"])
    audit = _last_audit(app)
    assert (audit["event"], audit["id"], audit["ids"]) == (
        "extension.remove", "ssh,clients", ["ssh", "clients"])
    # повтор одного id в списке — одиночная операция: без повтора и с привычным текстом отказа
    app.ext.op_write({})
    r = client.post("/api/extensions/install", headers=CSRF, json={"ids": ["ssh", "ssh"]})
    assert r.status_code == 409 and r.get_json()["error"] == "extension is already installed"


def test_ext_batch_refuses_the_whole_list_naming_the_culprit(app, client, monkeypatch):
    """Гейты проверяются для всего списка до запуска: один виновный id — отказ с
    его именем, установщик не запускается, состояние не трогается."""
    _catalog(app, _CATALOG + [{"id": "demo2", "title": "Демо 2", "version": "0.2.0"}])
    captured, _, _ = _capture_ext_installer(app, monkeypatch)
    for ids, status, error in (
            (["demo", "nosuch"], 404, "extension 'nosuch' is not in the catalog of this release"),
            (["demo", "ssh"], 409, "extension 'ssh' is already installed"),
            # виновный — первый несостоятельный по порядку списка
            (["nosuch", "ssh"], 404, "extension 'nosuch' is not in the catalog of this release")):
        r = client.post("/api/extensions/install", headers=CSRF, json={"ids": ids})
        assert (r.status_code, r.get_json()["error"]) == (status, error), ids
    r = client.post("/api/extensions/remove", headers=CSRF, json={"ids": ["ssh", "demo"]})
    assert (r.status_code, r.get_json()["error"]) == (404, "extension 'demo' is not installed")
    # CSRF и LAN-гейт — как у всех мутаций: установщик исполняется от root
    assert client.post("/api/extensions/install", json={"ids": ["demo", "demo2"]}).status_code == 403
    monkeypatch.setattr(app.cfg, "_bind_is_loopback", lambda: False)
    for path in ("/api/extensions/install", "/api/extensions/remove"):
        r = client.post(path, headers=CSRF, json={"ids": ["demo", "demo2"]})
        assert r.status_code == 403, path
    # dev-сборка не имеет тега, откуда установщик взял бы наборы расширений
    monkeypatch.setattr(app.cfg, "_bind_is_loopback", lambda: True)
    monkeypatch.setattr(app.cfg, "APP_VERSION", "0.0.0-dev")
    for path, ids in (("/api/extensions/install", ["demo", "demo2"]),
                      ("/api/extensions/remove", ["clients", "ssh"])):
        r = client.post(path, headers=CSRF, json={"ids": ids})
        assert r.status_code == 409, path
        assert r.get_json()["error"] == "extension install or remove needs a released vX.Y.Z build"
    assert captured == [] and app.ext.op_read() == {}


def test_ext_batch_body_is_a_list_of_ids(app, client, monkeypatch):
    _catalog(app, _CATALOG)
    captured, _, _ = _capture_ext_installer(app, monkeypatch)
    bad = 'expected a JSON body {"ids": ["extension", …]}'
    for body in (None, {}, [], {"ids": []}, {"ids": "demo"}, {"ids": [1]}, {"ids": ["Demo"]},
                 {"ids": ["demo", "bad/id"]}, {"ids": ["demo", ""]}, {"ids": ["demo", None]}, "ids"):
        r = client.post("/api/extensions/install", headers=CSRF, json=body)
        assert r.status_code == 400, body
        assert r.get_json()["error"] == bad
        r = client.post("/api/extensions/remove", headers=CSRF, json=body)
        assert r.status_code == 400, body
    assert captured == [] and app.ext.op_read() == {}
    # что-нибудь перечислено — тело читается, дальше решают гейты списка
    r = client.post("/api/extensions/install", headers=CSRF, json={"ids": ["demo", "ssh"]})
    assert r.status_code == 409 and r.get_json()["error"] == "extension 'ssh' is already installed"


def test_ext_apply_mixes_install_and_remove_in_one_installer_run(app, client, monkeypatch):
    """Смешанное применение: один POST, один установщик, одна запись операции."""
    _catalog(app, _CATALOG)
    captured, _, _ = _capture_ext_installer(app, monkeypatch)
    r = client.post("/api/extensions/apply", headers=CSRF,
                    json={"install": ["demo"], "remove": ["ssh"]})
    assert r.status_code == 202, r.get_json()
    d = r.get_json()
    assert (d["started"], d["op"], d["install"], d["remove"], d["id"], d["ids"], d["target"]) == (
        True, "apply", ["demo"], ["ssh"], "demo,ssh", ["demo", "ssh"], TAG)
    assert isinstance(d["started_at"], float) and d["pid"] == 424242
    ((cmd, kw),) = captured
    script = cmd[cmd.index("-c") + 1]
    assert 'if [ -n "$NP_EXT_ID" ] && [ -n "$NP_REMOVE_EXT_ID" ]; then ' in script
    assert '--ext "$NP_EXT_ID" --remove-ext "$NP_REMOVE_EXT_ID"' in script
    assert 'elif [ -n "$NP_EXT_ID" ]; then ' in script and 'else ' in script
    assert 'fi; rc=$?; echo "installer exit code: $rc" >>"$NP_LOG"; exit "$rc"' in script
    assert not re.search(r"\$[0-9@*#]", script)        # значения — через env (busybox Keenetic)
    assert (kw["env"]["NP_EXT_ID"], kw["env"]["NP_REMOVE_EXT_ID"]) == ("demo", "ssh")
    assert kw["start_new_session"] is True
    st = app.ext.op_read()
    assert (st["phase"], st["op"], st["install"], st["remove"], st["id"], st["ids"]) == (
        "running", "apply", ["demo"], ["ssh"], "demo,ssh", ["demo", "ssh"])
    view = app.ext.op_view()
    assert (view["op"], view["install"], view["remove"], view["ids"]) == (
        "apply", ["demo"], ["ssh"], ["demo", "ssh"])
    log0 = app.cfg.UPDATE_LOG.read_text(encoding="utf-8").splitlines()[0]
    assert log0.startswith(f"== ext apply enable [demo] remove [ssh] @ {TAG}, spawn ")
    audit = _last_audit(app)
    assert (audit["event"], audit["install"], audit["remove"], audit["id"], audit["ids"]) == (
        "extension.apply", ["demo"], ["ssh"], "demo,ssh", ["demo", "ssh"])


def test_ext_apply_allows_one_sided_changes(app, client, monkeypatch):
    """Через apply можно только установить/обновить или только выключить."""
    _catalog(app, _CATALOG)
    captured, _, _ = _capture_ext_installer(app, monkeypatch)
    r = client.post("/api/extensions/apply", headers=CSRF, json={"install": ["demo"]})
    assert r.status_code == 202, r.get_json()
    d = r.get_json()
    assert (d["op"], d["install"], d["remove"], d["id"], d["ids"]) == (
        "apply", ["demo"], [], "demo", ["demo"])
    ((_, kw),) = captured
    assert (kw["env"]["NP_EXT_ID"], kw["env"]["NP_REMOVE_EXT_ID"]) == ("demo", "")
    assert kw["env"]["NP_EXT_ID"] and not kw["env"]["NP_REMOVE_EXT_ID"]
    app.ext.op_write({})
    captured.clear()
    r = client.post("/api/extensions/apply", headers=CSRF, json={"remove": ["ssh"]})
    assert r.status_code == 202, r.get_json()
    assert (r.get_json()["install"], r.get_json()["remove"]) == ([], ["ssh"])
    ((_, kw),) = captured
    assert (kw["env"]["NP_EXT_ID"], kw["env"]["NP_REMOVE_EXT_ID"]) == ("", "ssh")
    st = app.ext.op_read()
    assert (st["op"], st["install"], st["remove"]) == ("apply", [], ["ssh"])
    assert app.ext.op_view()["install"] == [] and app.ext.op_view()["remove"] == ["ssh"]


def test_ext_apply_gates_the_whole_batch_and_validates_body(app, client, monkeypatch):
    _catalog(app, _CATALOG)
    captured, _, _ = _capture_ext_installer(app, monkeypatch)
    bad = 'expected a JSON body {"install": ["extension", …], "remove": ["extension", …]}'
    for body in (None, {}, [], {"install": []}, {"remove": []},
                 {"install": "demo"}, {"install": [1]}, {"remove": ["Bad"]},
                 {"install": ["demo"], "remove": "ssh"}, {"install": None}):
        r = client.post("/api/extensions/apply", headers=CSRF, json=body)
        assert r.status_code == 400, body
        assert r.get_json()["error"] == bad, body
    # один id в обоих списках — противоречивая команда
    r = client.post("/api/extensions/apply", headers=CSRF,
                    json={"install": ["demo", "ssh"], "remove": ["ssh"]})
    assert r.status_code == 400
    assert r.get_json()["error"] == "extension 'ssh' is in both install and remove"
    # гейты — для всего списка до запуска; отказ называет виновного
    for body, status, error in (
            ({"install": ["nosuch"], "remove": ["ssh"]}, 404,
             "extension 'nosuch' is not in the catalog of this release"),
            ({"install": ["demo"], "remove": ["demo2"]}, 404,
             "extension 'demo2' is not installed"),
            ({"install": ["ssh"], "remove": ["clients"]}, 409,
             "extension 'ssh' is already installed"),
            ({"install": ["nosuch"]}, 404,
             "extension is not in the catalog of this release"),
            ({"install": ["ssh"]}, 409, "extension is already installed"),
            ({"remove": ["demo"]}, 404, "extension is not installed")):
        r = client.post("/api/extensions/apply", headers=CSRF, json=body)
        assert (r.status_code, r.get_json()["error"]) == (status, error), body
    # CSRF, LAN-гейт и dev-сборка — как у остальных операций
    assert client.post("/api/extensions/apply", json={"remove": ["ssh"]}).status_code == 403
    monkeypatch.setattr(app.cfg, "_bind_is_loopback", lambda: False)
    r = client.post("/api/extensions/apply", headers=CSRF,
                    json={"install": ["demo"], "remove": ["ssh"]})
    assert r.status_code == 403
    monkeypatch.setattr(app.cfg, "_bind_is_loopback", lambda: True)
    monkeypatch.setattr(app.cfg, "APP_VERSION", "0.0.0-dev")
    r = client.post("/api/extensions/apply", headers=CSRF,
                    json={"install": ["demo"], "remove": ["ssh"]})
    assert r.status_code == 409
    assert r.get_json()["error"] == "extension install or remove needs a released vX.Y.Z build"
    assert captured == [] and app.ext.op_read() == {}


def test_ext_apply_operation_closes_only_when_install_present_and_remove_gone(app, monkeypatch):
    alive = {"installer": True}
    installed = {"ids": ["clients", "ssh"]}
    monkeypatch.setattr(app.upd, "_pid_alive", lambda pid: alive["installer"])
    monkeypatch.setattr(app.upd, "_boot_id", lambda: "boot-1")
    monkeypatch.setattr(app.ext, "installed_ids", lambda pkg_dir=None: installed["ids"])

    def running(**over):
        st = {"phase": "running", "op": "apply", "id": "demo,ssh", "ids": ["demo", "ssh"],
              "install": ["demo"], "remove": ["ssh"], "target": "v1.2.3",
              "started": time.time(), "pid": 99999999, "panel_pid": os.getpid(),
              "boot_id": "boot-1"}
        st.update(over)
        app.ext.op_write(st)
        return st

    other = {"panel_pid": os.getpid() + 1}
    # ssh ещё на месте — операция идёт; остался только demo — закрыта
    installed["ids"] = ["clients", "ssh", "demo"]
    running(**other)
    assert app.ext.op_state()["phase"] == "running"
    installed["ids"] = ["clients", "demo"]
    running(**other)
    assert app.ext.op_state()["phase"] == "done"
    # установщик умер: demo не поставился — failed; оба условия сошлись — done
    alive["installer"] = False
    installed["ids"] = ["clients"]
    running()
    assert app.ext.op_state()["phase"] == "failed"
    installed["ids"] = ["clients", "demo"]
    running()
    assert app.ext.op_state()["phase"] == "done"
    # запись apply без ids читается по спискам install/remove
    app.ext.op_write({"phase": "failed", "op": "apply", "id": "demo,ssh",
                      "install": ["demo"], "remove": ["ssh"], "finished": time.time()})
    view = app.ext.op_view()
    assert (view["ids"], view["install"], view["remove"]) == (
        ["demo", "ssh"], ["demo"], ["ssh"])


def test_ext_waiter_keeps_the_installers_exit_code(app, client, env, monkeypatch):
    _capture_ext_installer(app, monkeypatch, rc=3)
    assert client.post("/api/extensions/ssh/remove", headers=CSRF).status_code == 202
    _wait_until(lambda: app.ext.op_read().get("phase") == "failed")
    with (env / "update.log").open("a", encoding="utf-8") as fh:
        fh.write("install.sh: ext ssh: cannot download (HTTP 000)\ninstaller exit code: 3\n")
    view = app.ext.op_view()
    assert (view["phase"], view["exit_code"]) == ("failed", 3)
    assert view["error"] == "installer exited with code 3"
    assert view["log_tail"].endswith("installer exit code: 3\n")
    assert client.get("/api/extensions").get_json()["operation"]["exit_code"] == 3


def test_ext_waiter_leaves_a_successful_installer_to_the_restarted_panel(app, client, monkeypatch):
    _, procs, _ = _capture_ext_installer(app, monkeypatch)        # rc=None — ещё работает
    assert client.post("/api/extensions/ssh/remove", headers=CSRF).status_code == 202
    procs[0].rc = 0
    procs[0].done.set()
    _wait_until(lambda: not app.ext._OP_WAITERS)
    assert app.ext.op_read()["phase"] == "running"       # закроет следующий процесс панели


def test_ext_operation_state_is_closed_by_files_pid_and_uptime(app, monkeypatch):
    alive, boot = {"installer": True}, {"id": "boot-1"}
    installed = {"ids": ["clients", "ssh"]}
    monkeypatch.setattr(app.upd, "_pid_alive", lambda pid: alive["installer"])
    monkeypatch.setattr(app.upd, "_boot_id", lambda: boot["id"])
    monkeypatch.setattr(app.ext, "installed_ids", lambda pkg_dir=None: installed["ids"])

    def running(op="install", ext_id="demo", **over):
        st = {"phase": "running", "op": op, "id": ext_id, "target": "v1.2.3",
              "started": time.time(), "pid": 99999999, "panel_pid": os.getpid(),
              "boot_id": "boot-1"}
        st.update(over)
        app.ext.op_write(st)
        return st

    # своё «running» с живым установщиком не трогаем
    mine = running()
    assert app.ext.op_state() == mine
    # та же панель, установщик умер (сеть/checksum/диск), файлов нет — «failed»,
    # чтобы не блокировать повтор фиктивным «already in progress»
    alive["installer"] = False
    st = app.ext.op_state()
    assert (st["phase"], st["error"]) == (
        "failed", "installer finished, but the extension files are not as expected")
    assert app.ext.op_read()["phase"] == "failed"          # записано — увидит и другой процесс
    # та же панель, установщик умер, файлы на месте — «done»
    installed["ids"].append("demo")
    running()
    assert app.ext.op_state()["phase"] == "done"
    # панель пережила рестарт (его сделал установщик): закрывает по файлам, не
    # дожидаясь смерти установщика; файлов нет — операция ещё идёт
    alive["installer"] = True
    other = {"panel_pid": os.getpid() + 1}
    installed["ids"] = ["clients", "ssh"]
    running(**other)
    assert app.ext.op_state()["phase"] == "running"
    installed["ids"].append("demo")
    running(**other)
    assert app.ext.op_state()["phase"] == "done"
    # удаление: «done» — когда файлов расширения больше нет
    installed["ids"] = ["clients", "ssh"]
    running(op="remove", ext_id="demo", **other)
    assert app.ext.op_state()["phase"] == "done"
    # в другой панели установщик умер, а файлы не те — «failed» с причиной
    alive["installer"] = False
    running(op="remove", ext_id="ssh", **other)
    assert app.ext.op_state()["error"] == "installer finished, but the extension files are not as expected"
    alive["installer"] = True
    # перезагрузка роутера оборвала операцию
    installed["ids"] = ["clients", "ssh"]
    boot["id"] = "boot-2"
    running(panel_pid=os.getpid() + 1)
    assert (app.ext.op_state()["phase"], app.ext.op_state()["error"]) == (
        "failed", "interrupted by router reboot")
    # висящее «running» с живым pid протухает: остаётся видимым, но не блокирует
    boot["id"] = "boot-1"
    st = running(started=time.time() - app.cfg._UPDATE_STALE_S - 1)
    view = app.ext.op_state()
    assert (view["phase"], view["stale"]) == ("running", True)
    # закрытый результат показываем час; неудачный — с кодом и причиной
    for phase in ("done", "failed"):
        app.ext.op_write({"phase": phase, "op": "install", "id": "demo",
                          "finished": time.time() - app.ext._OP_KEEP_S - 1})
        assert app.ext.op_view() is None
    app.ext.op_write({"phase": "failed", "op": "remove", "id": "ssh", "started": 1.5,
                      "finished": time.time(), "exit_code": 4, "error": "installer exited with code 4"})
    view = app.ext.op_view()
    assert view.pop("finished") > 0
    assert view == {"phase": "failed", "op": "remove", "id": "ssh", "ids": ["ssh"],
                    "target": None, "started": 1.5, "exit_code": 4,
                    "error": "installer exited with code 4", "stale": None, "log_tail": ""}
    # нечитаемое состояние — как отсутствие операции
    for junk in ("{", "[1, 2]"):
        app.cfg.EXT_OP_STATE.write_text(junk, encoding="utf-8")
        assert app.ext.op_state() == {} and app.ext.op_view() is None


def test_ext_batch_operation_is_closed_only_when_every_id_matches(app, monkeypatch):
    """Пакет закрыт, когда файлы сходятся по всему списку: недоставленное
    расширение держит операцию «running», а умерший установщик — «failed»."""
    alive = {"installer": True}
    installed = {"ids": ["clients", "ssh"]}
    monkeypatch.setattr(app.upd, "_pid_alive", lambda pid: alive["installer"])
    monkeypatch.setattr(app.upd, "_boot_id", lambda: "boot-1")
    monkeypatch.setattr(app.ext, "installed_ids", lambda pkg_dir=None: installed["ids"])

    def running(**over):
        st = {"phase": "running", "op": "install", "id": "demo,extra", "ids": ["demo", "extra"],
              "target": "v1.2.3", "started": time.time(), "pid": 99999999,
              "panel_pid": os.getpid(), "boot_id": "boot-1"}
        st.update(over)
        app.ext.op_write(st)
        return st

    other = {"panel_pid": os.getpid() + 1}          # закрывает перезапущенная панель
    # одно из двух на месте — ещё идёт; оба — «done»
    installed["ids"] = ["clients", "ssh", "demo"]
    running(**other)
    assert app.ext.op_state()["phase"] == "running"
    installed["ids"].append("extra")
    running(**other)
    assert app.ext.op_state()["phase"] == "done"
    # установщик умер, одно из двух не поставилось — «failed»
    alive["installer"] = False
    installed["ids"] = ["clients", "ssh", "extra"]
    running()
    st = app.ext.op_state()
    assert (st["phase"], st["error"]) == (
        "failed", "installer finished, but the extension files are not as expected")
    # удаление пакета: «done», только когда файлов нет ни у одного
    alive["installer"] = True
    installed["ids"] = ["clients", "ssh", "demo"]
    running(op="remove", id="demo,extra", ids=["demo", "extra"], **other)
    assert app.ext.op_state()["phase"] == "running"
    installed["ids"] = ["clients", "ssh"]
    running(op="remove", id="demo,extra", ids=["demo", "extra"], **other)
    assert app.ext.op_state()["phase"] == "done"
    # запись без ids (сделана до пакетных операций) читается по одному id
    app.ext.op_write({"phase": "failed", "op": "remove", "id": "demo", "finished": time.time()})
    assert app.ext.op_view()["ids"] == ["demo"]


def test_ext_state_file_is_private_and_written_atomically(app, client, monkeypatch):
    _capture_ext_installer(app, monkeypatch)
    assert client.post("/api/extensions/ssh/remove", headers=CSRF).status_code == 202
    path = app.cfg.EXT_OP_STATE
    assert oct(path.stat().st_mode & 0o777) == "0o600"
    assert json.loads(path.read_text(encoding="utf-8"))["op"] == "remove"
    assert list(path.parent.glob("*.tmp*")) == []          # атомарная запись без мусора


def test_ext_stale_operation_does_not_block_a_new_one(app, client, monkeypatch):
    _capture_ext_installer(app, monkeypatch)
    app.ext.op_write({"phase": "running", "op": "install", "id": "demo",
                      "started": time.time() - app.cfg._UPDATE_STALE_S - 1,
                      "pid": os.getpid(), "panel_pid": os.getpid()})
    assert client.post("/api/extensions/ssh/remove", headers=CSRF).status_code == 202
    assert app.ext.op_read()["id"] == "ssh"


# --- UI: менеджер расширений ---------------------------------------------------

# --- UI: реестр NaivePanel.ext() в node ---------------------------------------

def _registry() -> str:
    m = re.search(r"// --- Расширения -+\n.*?^const NaivePanel = Object\.freeze\(\{ext: NaivePanelExt\}\);",
                  UI_JS.read_text(encoding="utf-8"), re.S | re.M)
    assert m, "блок реестра расширений не найден в app.js"
    return m.group(0)


def test_ui_registry_strings(app):
    core = UI_JS.read_text(encoding="utf-8")
    ru = re.search(r"(?:async )?function ruError\(.*?\n\}", core, re.S).group(0)
    # расширение переводит только то, что ядро само не распознало: ни ключом, ни
    # префиксом, ни подсказкой по статусу — поэтому его спрашивают последним
    assert ru.index("ERROR_RU[msg]") < ru.index("status === 429") < ru.index("extErrorText(msg)")
    # собственные свойства: «constructor» не должен возвращать Object.prototype
    assert "Object.prototype.hasOwnProperty.call(ERROR_RU, msg)" in ru
    assert "Object.prototype.hasOwnProperty.call(ext.map, msg)" in core
    assert "EXT_HOOKS = {refresh: [], offline: []}" in core
    assert "EXT_OPENERS = new Map()" in core and "let EXT_OPENED_ID = null;" in core
    assert "mount(slot, html)" in core and "data-ext-slot" in core
    registry = _registry()
    assert "Object.freeze({" in registry                       # handle расширение не расширяет
    # opener: функция открытия диалога расширения из хаба; снимается откатом
    assert "open(fn) {" in registry and "EXT_OPENERS.set(id, guarded(fn))" in registry
    assert "EXT_OPENERS.delete(id)" in registry
    assert "function extOpen(id)" in registry
    assert "EXT_OPENED_ID = id" in registry
    # слот остался только dialogs
    assert "if (slot !== 'dialogs')" in registry
    # async setup: отказ промиса — тот же откат, что у синхронного выброса
    assert "out.catch((e) => { rollback(); extFailed(id, title, e); })" in registry
    assert "if (dead) throw new Error(" in registry            # упавшее расширение не оживает


def test_ui_registry_behaviour(app, tmp_path):
    node = shutil.which("node")
    if not node:
        pytest.skip("node недоступен — JS-поведение не проверить")
    script = """
const toasts = [], calls = [];
function flash(msg, ok) { toasts.push(msg); }
const escapeHtml = (s) => String(s), $ = (id) => document.getElementById(id);
async function jget() {} async function jpost() {} async function jput() {} async function jdel() {}
function askConfirm() {} function announce() {} function humanError(e) { return String(e); }
function skipCloseOnTab() {}
let offline = false;
const ACTIONS = {theme: () => 'theme'};
const ERROR_RU = {'core key': 'текст ядра'};
const mounted = [];
const document = {querySelector: (sel) => sel === '[data-ext-slot="dialogs"]'
  ? {insertAdjacentHTML: (pos, html) => mounted.push(html)} : null};
const ERRORS = [];
console.error = (...a) => ERRORS.push(a.map(String).join(' '));
""" + _registry() + """
""" + re.search(r"(?:async )?function ruError\(.*?\n\}", UI_JS.read_text(encoding="utf-8"),
              re.S).group(0) + """
let hookCalls = [];
const NP = NaivePanel.ext({id: 'demo', title: 'Демо',
  errors: {'demo key': 'демо-текст'},
  error: (m) => m.startsWith('demo prefix: ') ? 'демо-префикс' : null,
  setup(api) {
    api.mount('dialogs', '<b>x</b>');
    api.open(() => { calls.push('open'); return 'opened'; });
    api.action('demoGo', (arg) => { calls.push(arg); return 'done'; });
    api.action('demoThrow', () => { throw new Error('action boom'); });
    api.on('refresh', () => hookCalls.push('refresh'));
  }});
(async () => {
  const out = {};
  out.frozen = Object.isFrozen(NP);
  out.mounted = mounted.slice();
  out.click = ACTIONS.demoGo('arg1');
  out.open = [extOpen('demo'), extOpen('nosuch')];
  out.openedId = EXT_OPENED_ID;
  extEmit('refresh'); out.hooks = hookCalls.slice();
  offline = true; out.offline = NP.isOffline();
  try { NP.action('theme', () => {}); out.dup = 'allowed'; } catch (e) { out.dup = e.message; }
  toasts.length = 0;
  ACTIONS.demoThrow(); ACTIONS.demoThrow();
  out.actionToast = toasts.slice();
  toasts.length = 0;
  NaivePanel.ext({id: 'asyncx', title: 'Асинхронное', setup(api) {
    api.action('demoAsync', () => Promise.reject(new Error('async boom'))); }});
  ACTIONS.demoAsync();
  await new Promise(r => setTimeout(r, 0));
  out.asyncToasts = toasts.slice();
  let n = 0;
  NaivePanel.ext({id: 'hooky', title: 'Хук', setup(api) {
    api.on('offline', () => { n++; throw new Error('hook boom'); }); }});
  toasts.length = 0;
  extEmit('offline', true); extEmit('offline', false);
  out.hookToasts = toasts.slice(); out.hookRan = n;
  toasts.length = 0;
  const before = Object.keys(ACTIONS).length, hooksBefore = EXT_HOOKS.refresh.length;
  NaivePanel.ext({id: 'broken', title: 'Сломанное', setup(api) {
    api.open(() => {});
    api.action('brokenGo', () => {}); api.on('refresh', () => {}); throw new Error('setup boom'); }});
  out.afterFail = [Object.keys(ACTIONS).length - before, EXT_HOOKS.refresh.length - hooksBefore, toasts.slice(),
                   EXT_OPENERS.has('broken')];
  toasts.length = 0;
  // повторная регистрация opener — ошибка расширения, хаб не получает второй
  let dupOpen = '';
  NaivePanel.ext({id: 'dupopen', title: 'Dup', setup(api) {
    api.open(() => {});
    try { api.open(() => {}); } catch (e) { dupOpen = e.message; }
  }});
  out.dupOpen = [dupOpen, EXT_OPENERS.has('dupopen')];
  // ошибка opener — общий guarded-тост, хаб продолжает работать
  NaivePanel.ext({id: 'badopen', title: 'Плохой open', setup(api) {
    api.open(() => { throw new Error('open boom'); });
  }});
  toasts.length = 0;
  extOpen('badopen');
  out.openToast = toasts.slice();
  toasts.length = 0;
  // async setup: отказ промиса — тост и тот же откат, handle закрыт
  const beforeAsync = Object.keys(ACTIONS).length, hooksAsync = EXT_HOOKS.refresh.length;
  let asyncNP;
  NaivePanel.ext({id: 'asetup', title: 'Асинхронная настройка', async setup(api) {
    asyncNP = api;
    api.action('aSetupGo', () => {});
    api.on('refresh', () => {});
    await new Promise(r => setTimeout(r, 0));
    throw new Error('async setup boom');
  }});
  out.whilePending = [Object.keys(ACTIONS).length - beforeAsync, EXT_HOOKS.refresh.length - hooksAsync];
  await new Promise(r => setTimeout(r, 5));
  out.asyncSetup = [Object.keys(ACTIONS).length - beforeAsync, EXT_HOOKS.refresh.length - hooksAsync,
                    toasts.slice(), EXT_ERRORS.some((e) => e.id === 'asetup')];
  toasts.length = 0;
  let revived;
  try { asyncNP.action('aLate', () => {}); revived = 'allowed'; } catch (e) { revived = e.message; }
  out.revived = revived;
  // async setup без отказа — расширение остаётся
  NaivePanel.ext({id: 'aok', title: 'Целое', async setup(api) {
    api.action('aOkGo', () => 'fine');
    await Promise.resolve();
  }});
  await new Promise(r => setTimeout(r, 5));
  out.asyncOk = [typeof ACTIONS.aOkGo, toasts.slice()];
  toasts.length = 0;
  try { NP.mount('nowhere', 'x'); out.slot = 'ok'; } catch (e) { out.slot = e.message; }
  const oldSlots = [];
  for (const slot of ['overview', 'system']) {
    try { NP.mount(slot, 'x'); oldSlots.push('ok'); } catch (e) { oldSlots.push(e.message); }
  }
  out.oldSlots = oldSlots;
  try { asyncNP.open(() => {}); out.deadOpen = 'ok'; } catch (e) { out.deadOpen = e.message; }
  try { NaivePanel.ext({id: 'Bad_ID'}); out.badid = 'ok'; } catch (e) { out.badid = e.message; }
  try { NP.on('click', () => {}); out.hook = 'ok'; } catch (e) { out.hook = e.message; }
  out.err = [extErrorText('demo key'), extErrorText('demo prefix: tech'),
             extErrorText('unknown thing'), extErrorText(123)];
  out.url = [NP.url(''), NP.url('/' + encodeURIComponent('a:b'))];
  // перевод не подбирает Object.prototype и не ломается от чужого переводчика
  out.prototypeKeys = [extErrorText('constructor'), extErrorText('toString'),
                       extErrorText('hasOwnProperty'), extErrorText('__proto__')];
  ERRORS.length = 0;
  NaivePanel.ext({id: 'badtr', title: 'Плохой переводчик', error: () => { throw new Error('translator boom'); }});
  NaivePanel.ext({id: 'oddtr', title: 'Странный переводчик', error: () => ({})});
  out.badTranslators = [extErrorText('demo key'), extErrorText('demo prefix: tech'),
                        extErrorText('nobody knows this'), toasts.slice(), ERRORS.length];
  out.statusOf = [400, 401, 403, 404, 409, 429, 500].map((st) => ruError('demo key', st));
  out.ru = [ruError('core key', 409), ruError('demo key', 409),
            ruError('preset rename failed; changes rolled back: demo key'),
            ruError('preset demo key not found'), ruError('constructor', 500), ruError('', 502)];
  console.log(JSON.stringify(out));
})();
"""
    path = tmp_path / "registry.js"
    path.write_text(script, encoding="utf-8")
    result = subprocess.run([node, str(path)], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    out = json.loads(result.stdout)
    assert out["frozen"] and out["mounted"] == ["<b>x</b>"] and out["click"] == "done"
    assert out["open"] == ["opened", None] and out["openedId"] == "demo"
    assert out["hooks"] == ["refresh"] and out["offline"] is True
    assert "already taken" in out["dup"]
    # ошибка расширения — одним тостом на сессию, ядро продолжает работать
    assert out["actionToast"] == ["Расширение «Демо» работает с ошибкой"]
    assert out["asyncToasts"] == ["Расширение «Асинхронное» работает с ошибкой"]
    assert out["hookToasts"] == ["Расширение «Хук» работает с ошибкой"] and out["hookRan"] == 2
    # упавшее setup не оставляет половины: действий, хуков и opener не прибавилось
    assert out["afterFail"][:2] == [0, 0] and out["afterFail"][3] is False
    assert out["afterFail"][2] == ["Расширение «Сломанное» работает с ошибкой"]
    assert out["dupOpen"][0].startswith("NaivePanel.ext: open") and out["dupOpen"][1] is True
    assert out["openToast"] == ["Расширение «Плохой open» работает с ошибкой"]
    # упавшее setup закрывает handle: opener после отказа не регистрируется
    assert 'setup of "asetup" failed' in out["deadOpen"]
    # async setup: пока ждём — зарегистрировано; после отказа — снято, тост, handle закрыт
    assert out["whilePending"] == [1, 1]
    assert out["asyncSetup"] == [0, 0, ["Расширение «Асинхронная настройка» работает с ошибкой"], False]
    assert "setup of \"asetup\" failed" in out["revived"]
    assert out["asyncOk"] == ["function", []]
    assert "unknown slot" in out["slot"] and "[a-z0-9]+" in out["badid"]
    assert all("unknown slot" in m for m in out["oldSlots"])
    assert "unknown hook" in out["hook"]
    assert out["err"] == ["демо-текст", "демо-префикс", "", ""]
    assert out["url"] == ["/api/ext/demo", "/api/ext/demo/a%3Ab"]
    assert out["prototypeKeys"] == ["", "", "", ""]
    # переводчик, который бросается или возвращает не строку, не мешает остальным
    assert out["badTranslators"] == ["демо-текст", "демо-префикс", "", [], 1]
    # подсказки ядра по статусу важнее перевода расширения (400, 401, 403, 404, 409, 429, 500)
    assert out["statusOf"] == ["демо-текст", "Неверный пароль. Войдите заново.", "Доступ запрещён.",
                               "демо-текст", "демо-текст", "Слишком много запросов. Попробуйте позже.",
                               "демо-текст"]
    assert out["ru"][:2] == ["текст ядра", "демо-текст"]
    assert out["ru"][2].startswith("Не удалось применить изменения.")
    assert out["ru"][3] == "Пресет не найден — обновите список."
    assert out["ru"][4:] == ["constructor", "HTTP 502"]


# --- UI: менеджер расширений -------------------------------------------------

def _manager() -> str:
    core = UI_JS.read_text(encoding="utf-8")
    start = core.index("// --- Расширения: что стоит и что можно поставить")
    return core[start:core.index("function ruError(msg, status) {")]


# Заглушки DOM/сети для Node-проверок менеджера: реестр подменяется
# напрямую (extData), jpost — ответом postReply.
MANAGER_HARNESS = """const realTimeout = globalThis.setTimeout;
const toasts = [], store = {}, timers = [], posts = [], bodies = [], confirms = [];
const sessionStorage = {
  getItem: (k) => (k in store ? store[k] : null),
  setItem: (k, v) => { store[k] = String(v); },
  removeItem: (k) => { delete store[k]; },
};
let reloads = 0;
const location = {reload: () => { reloads++; }};
const setTimeout = (fn, ms) => { timers.push([fn, ms]); return timers.length; };
const clearTimeout = () => {};
let offline = false;
const escapeHtml = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
  .replace(/"/g, '&quot;');
const els = {};
const focusTargets = [];
function el(id) {
  if (!els[id]) {
    const e = {textContent: '', title: '', hidden: true, disabled: false,
               setCount: 0, classes: {}, listeners: {}};
    let html = '';
    Object.defineProperty(e, 'innerHTML', {get: () => html, set: (v) => { html = v; e.setCount++; }});
    e.classList = {toggle: (name, on) => { e.classes[name] = on; }};
    e.addEventListener = (type, fn) => { (e.listeners[type] = e.listeners[type] || []).push(fn); };
    e.focus = () => { focusTargets.push(id + '.focus'); };
    e.querySelector = (sel) => {
      focusTargets.push(sel);
      return {disabled: false, focus: () => { focusTargets.push('focus'); }};
    };
    els[id] = e;
  }
  return els[id];
}
const $ = (id) => el(id);
const document = {activeElement: null};
function flash(msg, ok, ms) { toasts.push([msg, ok, ms]); }
const gets = {data: null, fail: false};
async function jget(url) { if (gets.fail) throw new Error('нет связи с панелью'); return gets.data; }
let postReply = null;
async function jpost(url, body) {
  posts.push(url); bodies.push(body);
  if (postReply instanceof Error) throw postReply;
  return postReply;
}
let confirmAnswer = true;
async function askConfirm(msg, opts) { confirms.push([msg, opts]); return confirmAnswer; }
const flush = async () => { for (let i = 0; i < 8; i++) await Promise.resolve(); };
const EXT_OPENERS = new Map();
let EXT_OPENED_ID = null;
"""


def test_ui_extensions_toggle_css_contract(app):
    css = (APP_DIR / "panel" / "static" / "styles.css").read_text(encoding="utf-8")
    for needle in (".ext-row {", ".ext-row .ext-main", ".ext-row .ext-title",
                   ".ext-row .ext-name", ".ext-row .ext-summary", ".ext-row .ext-meta",
                   ".ext-upd", ".ext-switch {", ".ext-switch input", ".ext-switch .ext-track",
                   ".ext-switch input:checked + .ext-track", ".ext-apply {",
                   ".ext-apply-info", ".ext-apply button"):
        assert needle in css, needle
    assert ".ext-row .ext-title:enabled { color:var(--acc); border-color:var(--acc); }" in css
    assert (".ext-row .ext-title:hover:not(:disabled) { background:var(--acc-tint);"
            " border-color:var(--acc); }") in css
    mobile = "\n".join(re.findall(r"@media \(max-width:800px\) \{.*?\n  \}", css, re.S))
    assert ".ext-switch { width:44px; height:44px;" in mobile
    assert ".ext-apply button { width:100%; min-height:44px; }" in mobile
    assert ".ext-row .ext-meta > span { display:block; }" in mobile
    for old in (".ext-item", ".ext-pick", ".ext-batch", ".ext-btn"):
        assert old not in css, old


def test_ui_manager_strings(app):
    html = UI_HTML.read_text(encoding="utf-8")
    core = UI_JS.read_text(encoding="utf-8")
    ext = html.split('id="sec-extensions"', 1)[1].split("</section>", 1)[0]
    block = ext.split('<div id="extBlock" hidden>', 1)[1]
    for needle in ('<p class="hint ext-lead" id="extLead">',
                   '<div class="ext-list" id="extList"></div>',
                   '<div class="ext-apply" id="extApplyBar" hidden>',
                   '<div class="ext-apply-info" id="extApplyInfo"></div>',
                   '<button type="button" id="btnExtApply" data-action="extApply" disabled>Применить</button>'):
        assert needle in block, needle
    manager = _manager()
    assert "const EXT_OP_KEY = 'np.ext-op';" in manager
    assert "const EXT_RESULT_KEY = 'np.ext-op-result';" in manager
    assert "const extToggles = new Map();" in manager
    assert "extToggles.has(e.id) ? extToggles.get(e.id) : true" in manager
    assert "extToggles.has(e.id) ? extToggles.get(e.id) : false" in manager
    for fb in ("extButton(", "extPick(", "extSelected", "renderExtBatch(",
               "extInstall(", "extRemove(", "extBatchInstall(", "extBatchUpdate(",
               "extBatchRemove("):
        assert fb not in manager, fb
    # строка: переключатель role=switch, название-кнопка только у установленного,
    # описание и мета у всех; обновление — акцентная пометка → версия
    for needle in ('data-ext-toggle="', 'role="switch"', 'class="ext-track"',
                   'class="ext-name"', 'class="ext-summary"', 'class="ext-upd"',
                   '→ ',
                   'Доступно обновление до версии ',
                   'data-action="extOpen"', 'Не загрузилось: ошибка',
                   'Не загрузилось: не подходит к этой версии панели',
                   'У расширения нет открываемого окна'):
        assert needle in manager, needle
    assert "Не установлено — нажмите «Установить»" not in manager
    assert "extTitleButton(e, title, disabled, true)" not in manager
    assert "extTitleButton(e, title, locked)" in manager
    title_btn = re.search(r"function extTitleButton\(.*?\n\}", manager, re.S).group(0)
    assert "const open = e.state === 'ok' && EXT_OPENERS.has(e.id);" in title_btn
    assert "(on ? '' : ' disabled')" in title_btn
    # сводка и подтверждение — все четыре вида изменений
    for needle in ("Будет установлено: ", "Будет обновлено: ", "Будет переустановлено: ",
                   "Будет выключено: ",
                   "Установить расширение «", "Обновить расширение «",
                   "Переустановить расширение «", "Выключить расширение «",
                   "Применить изменения расширений?",
                   "Установщик скачает подписанный набор и перезапустит панель.",
                   "Установщик перезапустит панель.",
                   "Установщик скачает подписанные наборы, снимет файлы выключенных "
                   "расширений и один раз перезапустит панель."):
        assert needle in manager, needle
    assert "{ok: 'Применить', danger: ch.remove.length > 0}" in manager
    assert "jpost('/api/extensions/apply'" in manager
    assert "{install: ch.install.map((c) => c.id), remove: ch.remove.map((c) => c.id)}" in manager
    # операция apply: строка статуса и итог после перезагрузки
    assert "Применяю изменения расширений… Панель перезапустится, страница перезагрузится сама." in manager
    assert "Не удалось применить изменения расширений: " in manager
    for op_key in ("installed", "updated", "repaired", "removed"):
        assert op_key in manager
    assert "Расширения " in manager and "выключено" in manager and "выключены" in manager
    assert "extStore(EXT_OP_KEY, {...base, op: d.op || 'apply', id: d.id || base.id," in manager
    assert "Date.now() - mine.at > 20 * 60 * 1000" in manager
    # действия и listener: только extApply/extOpen, переключатель слушает change
    assert "extApply: () => extApply()" in core
    for gone in ("extInstall:", "extRemove:", "extBatchInstall:", "extBatchUpdate:",
                 "extBatchRemove:"):
        assert gone not in core, gone
    assert "extOpen: (arg) => extOpen(arg)" in core
    assert "$('extBlock').addEventListener('change', (e) => {" in core
    assert "e.target.closest('[data-ext-toggle]')" in core
    assert "extToggle(box.dataset.extToggle, box.checked)" in core
    # реестр читается в каждом цикле обновления; итог — после перезагрузки
    refresh = core[core.index("async function refreshAll()"):]
    refresh = refresh[:refresh.index("\n}\n")]
    assert "loadExtensions().then((ok) => { if (ok) extSyncOperation(); });" in refresh
    offline_fn = core[core.index("function setOffline(on)"):]
    offline_fn = offline_fn[:offline_fn.index("\n}\n")]
    assert "if (extData) renderExtensions(extData);" in offline_fn
    boot = core[core.rindex("function boot()"):]
    boot = boot[:boot.index("\n}\n")]
    assert "extShowResult();" in boot and "if (extStore(EXT_OP_KEY)) extWatch();" in boot
    # ошибки сервера — по-русски
    for key, text in (
            ("extension is not in the catalog of this release",
             "Этого расширения нет в каталоге текущего релиза."),
            ("extension is already installed", "Расширение уже установлено."),
            ("extension is not installed", "Расширение не установлено."),
            ("extension install or remove needs a released vX.Y.Z build",
             "Установка и удаление расширений доступны в релизной сборке vX.Y.Z."),
            ('expected a JSON body {"install": ["extension", …], "remove": ["extension", …]}',
             'Нужны списки расширений: {"install": […], "remove": […]}')):
        assert f"'{key}': '{text}'" in core or f"'{key}':\n    '{text}'" in core, key
    ru = core[core.index("function ruError(msg, status) {"):]
    ru = ru[:ru.index("\n}\n")]
    assert "msg.startsWith('extension operation already in progress')" in ru
    assert "is in both install and remove" in ru
    assert "нельзя одновременно установить и выключить" in ru
    assert "/^extension '([a-z0-9]+)' (is not in the catalog of this release|is already installed|is not installed)$/.exec(msg)" in ru
    assert 'expected a JSON body {"ids": ["extension", …]}' in ru
    # список и сводка — через escapeHtml
    assert "escapeHtml(" in manager
    assert "$('extList').innerHTML = listHtml" in manager
    assert "$('extApplyInfo').innerHTML = " in manager


def test_ui_async_opener_redraws_the_hub_and_rollback_hides_open(app, tmp_path):
    """Хаб даёт кнопке-названию data-action только при живом opener. Асинхронный
    setup может зарегистрировать его после await (кнопка должна включиться), а
    отказ setup после NP.open — снять opener и выключить название без ручной
    перерисовки."""
    node = shutil.which("node")
    if not node:
        pytest.skip("node недоступен — JS-поведение не проверить")
    script = """
const toasts = [], els = {};
function flash(msg, ok, ms) { toasts.push([msg, ok, ms]); }
const escapeHtml = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
  .replace(/"/g, '&quot;');
const ACTIONS = {};
function $el(id) {
  if (!els[id]) {
    const e = {textContent: '', title: '', hidden: true, disabled: false, classes: {}, _html: '',
               classList: {toggle(name, on) { e.classes[name] = on; }},
               querySelector() { return {disabled: false, focus() {}}; }};
    Object.defineProperty(e, 'innerHTML', {get() { return e._html; },
      set(v) { e._html = v; }});
    els[id] = e;
  }
  return els[id];
}
const $ = $el;
let offline = false;
async function jget() {} async function jpost() {} async function jput() {} async function jdel() {}
function askConfirm() { return true; }
function announce() {}
function humanError(e) { return String(e); }
function skipCloseOnTab() {}
const store = {};
const sessionStorage = {getItem: (k) => (k in store ? store[k] : null),
  setItem: (k, v) => { store[k] = String(v); }, removeItem: (k) => { delete store[k]; }};
const location = {reload() {}};
const document = {getElementById: $el, querySelector: () => null};
""" + _registry() + """
""" + _manager() + """
(async () => {
  const out = {};
  const d = {installed: [{id: 'late', title: 'Late', version: '1.0.0', state: 'ok', error: null}],
             available: [], updates: [], catalog_error: null, operation: null};
  extData = d;
  renderExtensions(d);
  const hasOpen = (id) => ($('extList').innerHTML || '')
    .indexOf('data-action="extOpen" data-arg="' + id + '"') >= 0;
  out.before = hasOpen('late');
  NaivePanel.ext({id: 'late', title: 'Late', async setup(api) {
    await Promise.resolve();
    api.open(() => 'opened');
  }});
  out.syncAfterCall = hasOpen('late');
  await new Promise((r) => setTimeout(r, 0));
  out.late = [hasOpen('late'), extOpen('late')];

  let rejectSetup;
  const failData = {...d, installed: [
    {id: 'fail2', title: 'Fail2', version: '1.0.0', state: 'ok', error: null}]};
  extData = failData;
  renderExtensions(failData);
  out.failBefore = hasOpen('fail2');
  NaivePanel.ext({id: 'fail2', title: 'Fail2', setup(api) {
    api.open(() => {});
    return new Promise((_, reject) => { rejectSetup = reject; });
  }});
  out.failOpen = hasOpen('fail2');
  rejectSetup(new Error('setup boom'));
  await new Promise((r) => setTimeout(r, 0));
  out.failAfter = [hasOpen('fail2'), EXT_OPENERS.has('fail2'),
                   toasts.map(([m, ok]) => [m, ok])];
  console.log(JSON.stringify(out));
})();
"""
    path = tmp_path / "hub-opener.js"
    path.write_text(script, encoding="utf-8")
    result = subprocess.run([node, str(path)], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    out = json.loads(result.stdout)
    assert out["before"] is False and out["syncAfterCall"] is False
    assert out["late"] == [True, "opened"]
    assert out["failBefore"] is False and out["failOpen"] is True
    assert out["failAfter"] == [False, False, [["Расширение «Fail2» работает с ошибкой", False]]]


def _manager_script(app, tmp_path, body, name="manager.js"):
    node = shutil.which("node")
    if not node:
        pytest.skip("node недоступен — JS-поведение не проверить")
    script = MANAGER_HARNESS + _manager() + body
    path = tmp_path / name
    path.write_text(script, encoding="utf-8")
    result = subprocess.run([node, str(path)], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


def test_ui_manager_renders_single_list_with_switches_and_updates(app, tmp_path):
    out = _manager_script(app, tmp_path, """
(async () => {
  const out = {};
  EXT_OPENERS.set('clients', () => {});
  const d = {installed: [
      {id: 'clients', title: 'Устройства и XKeen', version: '1.0.0', state: 'ok', error: null,
       summary: 'Кто ходит через XKeen.', requires: 'Keenetic'},
      {id: 'broken', title: 'Half <b>', version: '0.1.0', state: 'error',
       error: 'boom "at" import', summary: '', requires: ''},
      {id: 'old', title: 'Old', version: '9.0.0', state: 'incompatible',
       error: 'ExtError: api 99', summary: '', requires: ''}],
    available: [
      {id: 'ssh', title: 'SSH роутера', version: '1.1.0', summary: 'Перезапуск SSH.',
       requires: 'Keenetic'},
      {id: 'bare', title: 'Голое', version: '1.0.0',
       summary: '<img src=x onerror=1>', requires: ''}],
    updates: [
      {id: 'clients', title: 'Устройства и XKeen', version: '1.1.0',
       installed_version: '1.0.0', state: 'ok'},
      {id: 'old', title: 'Old', version: '9.0.0', installed_version: '9.0.0',
       state: 'incompatible'}],
    catalog_error: null, operation: null};
  extData = d;
  renderExtensions(d);
  const html = els.extList.innerHTML;
  const has = (needle) => html.indexOf(needle) >= 0;
  out.rows = (html.match(/class="ext-row/g) || []).length;
  out.switches = (html.match(/role="switch"/g) || []).length;
  out.checked = (html.match(/data-ext-toggle="[^"]+" aria-label="[^"]*" checked/g) || []).length;
  out.order = [...html.matchAll(/data-ext-toggle="([^"]+)"/g)].map((m) => m[1]);
  out.described = [has('<p class="ext-summary">Кто ходит через XKeen.</p>'),
                   has('<p class="ext-summary">Перезапуск SSH.</p>'),
                   has('<span>Требуется: Keenetic</span>')];
  out.availableMeta = has('<div class="ext-meta"><span>bare 1.0.0</span></div>')
    && has('<span>ssh 1.1.0</span>') && !has('<span class="ext-bad">ssh 1.1.0</span>');
  out.update = has('<span class="ext-upd" title="Доступно обновление до версии 1.1.0 — '
                   + 'применится кнопкой «Применить»">→ 1.1.0</span>');
  out.repair = has('<span class="ext-bad">old 9.0.0 — не загружено: не подходит к этой версии панели')
    && has('<span class="ext-upd" title="Переустановка версии 9.0.0 — '
           + 'применится кнопкой «Применить»">→ 9.0.0</span>');
  out.open = has('<button type="button" class="ghost ext-title" data-action="extOpen" '
                 + 'data-arg="clients" title="Открыть расширение «Устройства и XKeen»">'
                 + 'Устройства и XKeen</button>');
  out.errorTitle = has('<div class="ext-row" title="boom &quot;at&quot; import">'
                       + '<div class="ext-main"><div class="ext-head"><button type="button" '
                       + 'class="ghost ext-title" title="Не загрузилось: ошибка — причину видно '
                       + 'в строке состояния" disabled>Half &lt;b&gt;</button>');
  out.plainNames = has('<span class="ext-name">SSH роутера</span>')
    && has('<span class="ext-name">Голое</span>') && !has('data-arg="ssh"');
  out.noButtons = !has('ext-pick') && !has('ext-btn') && !has('data-action="extInstall"');
  out.xss = !html.includes('<img');
  out.n = (html.match(/class="ext-row/g) || []).length;
  out.block = [els.extBlock.hidden, els.extLead.hidden, els.extApplyBar.hidden,
               els.extCatalogError.hidden, els.extOp.hidden];
  out.apply = [els.btnExtApply.disabled, els.extApplyInfo.innerHTML.includes('Будет обновлено: '
                + '<strong>«Устройства и XKeen»</strong> 1.0.0 → 1.1.0'),
               els.extApplyInfo.innerHTML.includes('Будет переустановлено: <strong>«Old»</strong>'),
               els.extApplyInfo.innerHTML.includes('Установщик скачает подписанные наборы '
                + 'и один раз перезапустит панель.')];
  // повторный render без изменений не трогает DOM
  renderExtensions(d);
  out.noRedraw = els.extList.setCount === 1;
  // нет диалога — кнопка-название выключена и объясняет
  renderExtensions({...d, installed: [
    {id: 'silent', title: 'Silent', version: '1.0.0', state: 'ok', error: null,
     summary: '', requires: ''}], available: [], updates: []});
  out.noDialog = [els.extList.innerHTML.includes('class="ghost ext-title" '
                   + 'title="У расширения нет открываемого окна" disabled>Silent</button>'),
                  !els.extList.innerHTML.includes('data-action="extOpen"')];
  // пустой ответ и только ошибка каталога
  renderExtensions({installed: [], available: [], catalog_error: 'catalog file is not valid JSON',
                    operation: null});
  out.catalog = [els.extCatalogError.hidden, els.extCatalogError.textContent,
                 els.extCatalogError.title, els.extBlock.hidden,
                 els.extLead.hidden, els.extApplyBar.hidden];
  renderExtensions({installed: [], available: [], catalog_error: null, operation: null});
  out.empty = [els.extBlock.hidden, els.extList.innerHTML, els.extApplyBar.hidden];
  renderExtensions({});
  out.noKeys = els.extBlock.hidden;
  console.log(JSON.stringify(out));
})();
""")
    assert out["rows"] == 5 and out["switches"] == 5 and out["checked"] == 3
    assert out["order"] == ["clients", "broken", "old", "ssh", "bare"]
    assert out["described"] == [True, True, True]
    assert out["availableMeta"] is True
    assert out["update"] and out["repair"] and out["open"] and out["errorTitle"]
    assert out["plainNames"] and out["noButtons"] and out["xss"]
    assert out["block"] == [False, False, False, True, True]
    assert out["apply"] == [False, True, True, True]
    assert out["noRedraw"] is True
    assert out["noDialog"] == [True, True]
    assert out["catalog"] == [False,
                              "Каталог расширений этого релиза не читается — поставить из панели нельзя.",
                              "catalog file is not valid JSON", False, True, True]
    assert out["empty"] == [True, "", True] and out["noKeys"] is True


def test_ui_manager_toggle_reorders_applies_and_keeps_pending(app, tmp_path):
    core = UI_JS.read_text(encoding="utf-8")
    listener = core[core.index("$('extBlock').addEventListener('change'"):]
    listener = listener[:listener.index("\n});\n") + len("\n});\n")]
    assert "extToggle(box.dataset.extToggle, box.checked)" in listener
    out = _manager_script(app, tmp_path, """
""" + listener + """
(async () => {
  const out = {};
  const d = {installed: [
      {id: 'clients', title: 'Устройства и XKeen', version: '1.0.0', state: 'ok', error: null,
       summary: 'Кто ходит через XKeen.', requires: 'Keenetic'}],
    available: [{id: 'ssh', title: 'SSH роутера', version: '1.1.0', summary: 'Перезапуск SSH.',
                 requires: 'Keenetic'}],
    updates: [{id: 'clients', title: 'Устройства и XKeen', version: '1.1.0',
               installed_version: '1.0.0', state: 'ok'}],
    catalog_error: null, operation: null};
  EXT_OPENERS.set('clients', () => {});
  extData = d; gets.data = d;
  renderExtensions(d);
  const order = () => [...els.extList.innerHTML.matchAll(/data-ext-toggle="([^"]+)"/g)]
    .map((m) => m[1]);
  const checked = (id) => els.extList.innerHTML.includes(
    'data-ext-toggle="' + id + '" aria-label="Расширение «' + (id === 'ssh' ? 'SSH роутера'
      : 'Устройства и XKeen') + '»" checked');
  out.initial = [order(), checked('clients'), checked('ssh'), els.btnExtApply.disabled,
                 els.extApplyInfo.innerHTML.includes('Будет обновлено:')];

  // переключатель слушает change на #extBlock; фокус возвращается на тот же input
  focusTargets.length = 0;
  document.activeElement = {dataset: {extToggle: 'ssh'}};
  for (const fn of els.extBlock.listeners.change || [])
    fn({target: {closest: (sel) => (sel === '[data-ext-toggle]'
      ? {checked: true, dataset: {extToggle: 'ssh'}} : null)}});
  out.sshOn = [order(), checked('ssh'), extToggles.get('ssh'),
               els.extApplyInfo.innerHTML.includes('Будет установлено: '
                 + '<strong>«SSH роутера»</strong>'),
               els.extApplyInfo.innerHTML.includes('Будет обновлено:'),
               focusTargets.slice()];
  // выключение установленного: строка уезжает вниз, обновление снимается
  document.activeElement = {dataset: {extToggle: 'clients'}};
  extToggle('clients', false);
  out.clientsOff = [order(), checked('clients'), extToggles.get('clients'),
                    els.extList.innerHTML.includes('class="ext-row is-off"'),
                    els.extApplyInfo.innerHTML.includes('Будет выключено: '
                      + '<strong>«Устройства и XKeen»</strong>'),
                    !els.extApplyInfo.innerHTML.includes('Будет обновлено:'),
                    !els.extList.innerHTML.includes('ext-upd'),
                    els.extList.innerHTML.includes('<span class="ext-name">Устройства и XKeen</span>')
                    && !els.extList.innerHTML.includes('data-action="extOpen" data-arg="clients"'),
                    els.btnExtApply.disabled];
  // вернули назад — запись снята, обновление и кнопка-название снова на месте
  extToggle('clients', true);
  out.back = [extToggles.has('clients'), checked('clients'), order(),
              els.extApplyInfo.innerHTML.includes('Будет обновлено:'),
              els.extList.innerHTML.includes('ext-upd')
              && els.extList.innerHTML.includes('data-action="extOpen" data-arg="clients"')];
  // отмеченные id, которых нет в списке, снимаются; совпавшие с сервером — тоже
  extToggles.set('ghost', true);
  extBusy = true; renderExtensions(d); extBusy = false;
  out.pruned = extToggles.has('ghost');
  renderExtensions(d);
  // offline / busy выключают переключатели и «Применить», сводка остаётся
  extToggle('ssh', true);
  offline = true; renderExtensions(d);
  out.offline = [(els.extList.innerHTML.match(/data-ext-toggle="[^"]+"[^>]*disabled/g) || []).length,
                 els.btnExtApply.disabled, checked('ssh'), extToggles.get('ssh')];
  offline = false; extBusy = true; renderExtensions(d);
  out.busy = [(els.extList.innerHTML.match(/data-ext-toggle="[^"]+"[^>]*disabled/g) || []).length,
              els.btnExtApply.disabled];
  extBusy = false; renderExtensions(d);
  out.after = [els.btnExtApply.disabled, checked('ssh'), order()];
  console.log(JSON.stringify(out));
})();
""", name="manager-toggle.js")
    assert out["initial"] == [["clients", "ssh"], True, False, False, True]
    assert out["sshOn"] == [["clients", "ssh"], True, True, True, True,
                            ['[data-ext-toggle="ssh"]', "focus"]]
    assert out["clientsOff"] == [["ssh", "clients"], False, False, True, True, True, True,
                                 True, False]
    assert out["back"] == [False, True, ["clients", "ssh"], True, True]
    assert out["pruned"] is False
    assert out["offline"] == [2, True, True, True]
    assert out["busy"] == [2, True]
    assert out["after"] == [False, True, ["clients", "ssh"]]


def test_ui_manager_apply_flow_confirmation_mixed_and_result(app, tmp_path):
    out = _manager_script(app, tmp_path, """
(async () => {
  const out = {};
  const d = {installed: [
      {id: 'clients', title: 'Устройства и XKeen', version: '1.0.0', state: 'ok', error: null,
       summary: 'Кто ходит через XKeen.', requires: 'Keenetic'}],
    available: [{id: 'ssh', title: 'SSH роутера', version: '1.1.0', summary: 'Перезапуск SSH.',
                 requires: 'Keenetic'}],
    updates: [{id: 'clients', title: 'Устройства и XKeen', version: '1.1.0',
               installed_version: '1.0.0', state: 'ok'}],
    catalog_error: null, operation: null};
  extData = d; gets.data = d;
  renderExtensions(d);
  extToggle('ssh', true);

  // отмена — ни запроса, ни памятки
  toasts.length = 0; confirms.length = 0; posts.length = 0; timers.length = 0;
  delete store[EXT_OP_KEY]; delete store[EXT_RESULT_KEY];
  confirmAnswer = false;
  await extApply();
  out.cancelled = [confirms.length, posts.length];

  // успех: установка + обновление одним POST
  confirmAnswer = true;
  postReply = {op: 'apply', id: 'clients,ssh', started_at: 1.5};
  await extApply();
  const marker = JSON.parse(store[EXT_OP_KEY]);
  marker.at = 0;
  out.update = [confirms[0], posts.slice(), bodies.slice(), toasts.slice(),
                timers.map((t) => t[1]), marker,
                focusTargets.includes('btnExtApply.focus')];
  timers.length = 0;

  // опрос и итог после перезагрузки
  extData = {installed: [], available: [], operation:
    {phase: 'running', op: 'apply', id: 'clients,ssh', started: 1.5}};
  extSyncOperation();
  out.pending = [extStore(EXT_OP_KEY) !== null, reloads];
  extData.operation = {phase: 'done', op: 'apply', id: 'clients,ssh', started: 1.5};
  extSyncOperation();
  out.done = [extStore(EXT_OP_KEY), JSON.parse(store[EXT_RESULT_KEY]), reloads];
  extShowResult(); extShowResult();
  out.result = toasts.slice(-1);
  delete store[EXT_RESULT_KEY];
  // смешанный набор: установить SSH, выключить clients
  extToggles.clear(); extData = {...d, updates: []}; gets.data = extData;
  renderExtensions(extData);
  extToggle('ssh', true); extToggle('clients', false);
  toasts.length = 0; confirms.length = 0; posts.length = 0; bodies.length = 0;
  timers.length = 0; reloads = 0; focusTargets.length = 0;
  delete store[EXT_OP_KEY]; delete store[EXT_RESULT_KEY];
  postReply = {op: 'apply', id: 'ssh,clients', started_at: 3};
  await extApply();
  const mixed = JSON.parse(store[EXT_OP_KEY]); mixed.at = 0;
  out.mixed = [confirms[0], posts.slice(), bodies.slice(), toasts.slice(), mixed];
  // итог смешанного набора
  extStore(EXT_RESULT_KEY, {op: 'apply', title: '', titles: [],
    installed: ['SSH роутера'], updated: [], repaired: [], removed: ['Устройства и XKeen']});
  toasts.length = 0; extShowResult();
  out.mixedResult = toasts.slice();
  // отказ сервера: тост, памятки нет, переключатели и фокус на «Применить» целы
  extToggles.clear(); extData = {...d, updates: []}; gets.data = extData;
  renderExtensions(extData);
  extToggle('ssh', true); extToggle('clients', false);
  toasts.length = 0; confirms.length = 0; posts.length = 0; timers.length = 0;
  focusTargets.length = 0;
  delete store[EXT_OP_KEY]; delete store[EXT_RESULT_KEY];
  postReply = new Error('Доступ запрещён.');
  await extApply();
  out.rejected = [toasts.map(([m, ok]) => [m, ok]), extStore(EXT_OP_KEY), timers.length,
                  extToggles.get('ssh'), extToggles.get('clients'),
                  focusTargets.includes('btnExtApply.focus')];

  // одно выключение — свое подтверждение и danger-кнопка
  extToggles.clear(); extData = {...d, updates: []}; gets.data = extData;
  renderExtensions(extData);
  extToggle('clients', false);
  confirms.length = 0; toasts.length = 0; timers.length = 0; posts.length = 0; bodies.length = 0;
  delete store[EXT_OP_KEY];
  postReply = {op: 'apply', id: 'clients', started_at: 7};
  await extApply();
  out.removeOne = [confirms[0], posts.slice(), bodies.slice(), toasts.slice()];
  timers.length = 0;
  // одно обновление без переключателей
  extToggles.clear(); extData = d; gets.data = d;
  renderExtensions(d);
  confirms.length = 0; toasts.length = 0; timers.length = 0; posts.length = 0; bodies.length = 0;
  delete store[EXT_OP_KEY];
  postReply = {op: 'apply', id: 'clients', started_at: 8};
  await extApply();
  out.updateOne = [confirms[0], bodies.slice()];
  timers.length = 0;
  // одна установка
  extToggles.clear(); extData = {installed: [], available: [d.available[0]], updates: [],
                                 catalog_error: null, operation: null};
  gets.data = extData; renderExtensions(extData);
  extToggle('ssh', true);
  confirms.length = 0; timers.length = 0; posts.length = 0; bodies.length = 0;
  delete store[EXT_OP_KEY];
  postReply = {op: 'apply', id: 'ssh', started_at: 9};
  await extApply();
  out.installOne = [confirms[0], bodies.slice()];
  timers.length = 0;
  // старая запись результата (одиночная операция) — прежний текст
  extStore(EXT_RESULT_KEY, {op: 'install', title: 'X'}); toasts.length = 0; extShowResult();
  out.oldResult = toasts.slice();
  console.log(JSON.stringify(out));
})();
""", name="manager-apply.js")
    assert out["cancelled"] == [1, 0]
    confirm, posts, bodies, toasts, delays, marker, btnFocus = out["update"]
    assert confirm == [
        "Применить изменения расширений?\n"
        "Установить:\n«SSH роутера»\nПерезапуск SSH.\nТребуется: Keenetic.\n"
        "Обновить:\n«Устройства и XKeen» → 1.1.0\n"
        "Установщик скачает подписанные наборы и один раз перезапустит панель.",
        {"ok": "Применить", "danger": False}]
    assert posts == ["/api/extensions/apply"]
    assert bodies == [{"install": ["clients", "ssh"], "remove": []}]
    assert toasts == [["Применяю изменения расширений…", True, 6000]]
    assert delays == [2000] and btnFocus is True
    assert marker == {
        "op": "apply", "title": "Устройства и XKeen, SSH роутера",
        "titles": ["Устройства и XKeen", "SSH роутера"],
        "installed": ["SSH роутера"], "updated": ["Устройства и XKeen"],
        "repaired": [], "removed": [], "id": "clients,ssh", "started": 1.5, "at": 0}
    assert out["pending"] == [True, 0]
    assert out["done"] == [None, {
        "op": "apply", "title": "Устройства и XKeen, SSH роутера",
        "titles": ["Устройства и XKeen", "SSH роутера"],
        "installed": ["SSH роутера"], "updated": ["Устройства и XKeen"],
        "repaired": [], "removed": []}, 1]
    assert out["result"] == [["Расширение «SSH роутера» установлено. "
                              "Расширение «Устройства и XKeen» обновлено", True, None]]
    confirm, posts, bodies, toasts, marker = out["mixed"]
    assert confirm == [
        "Применить изменения расширений?\n"
        "Установить:\n«SSH роутера»\nПерезапуск SSH.\nТребуется: Keenetic.\n"
        "Выключить: «Устройства и XKeen»\n"
        "Его функции исчезнут из панели, файлы будут удалены. Включить можно снова переключателем.\n"
        "Установщик скачает подписанные наборы, снимет файлы выключенных расширений "
        "и один раз перезапустит панель.",
        {"ok": "Применить", "danger": True}]
    assert posts == ["/api/extensions/apply"] and bodies == [
        {"install": ["ssh"], "remove": ["clients"]}]
    assert toasts == [["Применяю изменения расширений…", True, 6000]]
    assert marker["installed"] == ["SSH роутера"] and marker["removed"] == ["Устройства и XKeen"]
    assert marker["id"] == "ssh,clients" and marker["started"] == 3
    assert out["mixedResult"] == [["Расширение «SSH роутера» установлено. "
                                   "Расширение «Устройства и XKeen» выключено", True, None]]
    assert out["rejected"] == [[["Доступ запрещён.", False]], None, 0, True, False, True]
    confirm, posts, bodies, toasts = out["removeOne"]
    assert confirm == [
        "Выключить расширение «Устройства и XKeen»?\n"
        "Его функции исчезнут из панели, файлы расширения будут удалены. "
        "Включить можно снова переключателем.\n"
        "Установщик перезапустит панель.",
        {"ok": "Применить", "danger": True}]
    assert posts == ["/api/extensions/apply"] and bodies == [{"install": [], "remove": ["clients"]}]
    assert toasts == [["Применяю изменения расширений…", True, 6000]]
    confirm, bodies = out["updateOne"]
    assert confirm == [
        "Обновить расширение «Устройства и XKeen» до версии 1.1.0?\n"
        "Установщик скачает подписанный набор и перезапустит панель.",
        {"ok": "Применить", "danger": False}]
    assert bodies == [{"install": ["clients"], "remove": []}]
    confirm, bodies = out["installOne"]
    assert confirm == [
        "Установить расширение «SSH роутера»?\nПерезапуск SSH.\nТребуется: Keenetic.\n"
        "Установщик скачает подписанный набор и перезапустит панель.",
        {"ok": "Применить", "danger": False}]
    assert bodies == [{"install": ["ssh"], "remove": []}]
    assert out["oldResult"] == [["Расширение «X» установлено", True, None]]


def test_ui_manager_operation_status_failure_and_old_texts(app, tmp_path):
    core = UI_JS.read_text(encoding="utf-8")
    listener = core[core.index("$('extBlock').addEventListener('change'"):]
    listener = listener[:listener.index("\n});\n") + len("\n});\n")]
    out = _manager_script(app, tmp_path, """
(async () => {
  const out = {};
  const d = {installed: [
      {id: 'clients', title: 'Устройства и XKeen', version: '1.0.0', state: 'ok', error: null,
       summary: 'Кто ходит через XKeen.', requires: 'Keenetic'}],
    available: [{id: 'ssh', title: 'SSH роутера', version: '1.1.0', summary: 'Перезапуск SSH.',
                 requires: 'Keenetic'}],
    updates: [], catalog_error: null, operation: null};
  extData = d; gets.data = d; renderExtensions(d);
  out.texts = [
    extOpText({phase: 'running', op: 'apply', id: 'ssh,clients'}, d),
    extOpText({phase: 'failed', op: 'apply', id: 'ssh,clients',
               error: 'installer exited with code 3'}, d),
    extOpText({phase: 'running', op: 'install', id: 'ssh'}, d),
    extOpText({phase: 'failed', op: 'remove', id: 'clients,ssh', ids: ['clients', 'ssh'],
               error: 'installer exited with code 3'}, d),
    extOpText({phase: 'failed', op: 'remove', id: 'gone', error: 'weird'}, d)];
  const running = {phase: 'running', op: 'apply', id: 'ssh,clients', started: 1.5,
                   install: ['ssh'], remove: ['clients']};
  renderExtensions({...d, operation: running});
  out.running = [els.extOp.hidden, els.extOp.textContent, els.extOp.classes['ext-bad'],
                 els.extOpLog.hidden,
                 (els.extList.innerHTML.match(/data-ext-toggle="[^"]+"[^>]*disabled/g) || []).length,
                 els.btnExtApply.disabled];
  renderExtensions({...d, operation: {phase: 'failed', op: 'apply', id: 'ssh,clients',
    started: 1, error: 'installer exited with code 3',
    log_tail: 'a\\ninstaller exit code: 3\\n'}});
  out.failed = [els.extOp.hidden, els.extOp.textContent, els.extOp.classes['ext-bad'],
                els.extOpLog.hidden, els.extOpLog.textContent];
  renderExtensions({...d, operation: {phase: 'done', op: 'apply', id: 'ssh,clients'}});
  out.done = els.extOp.hidden;
  out.errs = [extOpError({error: 'installer finished, but the extension files are not as expected'}),
              extOpError({error: 'interrupted by router reboot'}),
              extOpError({error: 'weird'}), extOpError({})];
  // старая памятка установки/удаления переживает обновление страницы
  extStore(EXT_RESULT_KEY, {op: 'remove', title: 'A, B', titles: ['A', 'B']});
  toasts.length = 0; extShowResult();
  out.oldRemove = toasts.slice();
  extStore(EXT_RESULT_KEY, {op: 'install', title: 'SSH роутера'});
  toasts.length = 0; extShowResult();
  out.oldInstall = toasts.slice();
  // истёкшая/чужая памятка операции снимается без перезагрузки
  extStore(EXT_OP_KEY, {op: 'apply', id: 'ssh,clients', started: 5, at: Date.now()});
  extData = {...d, operation: null};
  extSyncOperation();
  out.vanished = extStore(EXT_OP_KEY);
  extStore(EXT_OP_KEY, {op: 'apply', id: 'ssh,clients', started: 6, at: Date.now()});
  extData = {...d, operation: {phase: 'failed', op: 'apply', id: 'ssh,clients', started: 6,
                              error: 'e'}};
  extSyncOperation();
  out.failedSync = [extStore(EXT_OP_KEY), reloads, extStore(EXT_RESULT_KEY)];
  // старше 20 минут — поллинг не запускаем
  timers.length = 0;
  extStore(EXT_OP_KEY, {op: 'apply', id: 'ssh,clients', started: 6,
                        at: Date.now() - 21 * 60 * 1000});
  extWatch();
  await timers.shift()[0]();
  out.stale = [extStore(EXT_OP_KEY), timers.length];
  console.log(JSON.stringify(out));
})();
""", name="manager-status.js")
    assert out["texts"] == [
        "Применяю изменения расширений… Панель перезапустится, страница перезагрузится сама.",
        "Не удалось применить изменения расширений: установщик завершился с кодом 3.",
        "Устанавливаю расширение «SSH роутера»… Панель перезапустится, страница перезагрузится сама.",
        "Не удалось удалить расширения «Устройства и XKeen», «SSH роутера»: установщик завершился с кодом 3.",
        "Не удалось удалить расширение «gone»: weird"]
    assert out["running"] == [False,
                              "Применяю изменения расширений… Панель перезапустится, "
                              "страница перезагрузится сама.",
                              False, True, 2, True]
    assert out["failed"] == [False,
                             "Не удалось применить изменения расширений: установщик завершился с кодом 3.",
                             True, False, "a\ninstaller exit code: 3\n"]
    assert out["done"] is True
    assert out["errs"][:2] == ["установщик отработал, но файлы расширения не на месте.",
                               "прервано перезагрузкой роутера."]
    assert out["errs"][2:] == ["weird", ""]
    assert out["oldRemove"] == [["Расширения «A», «B» удалены", True, None]]
    assert out["oldInstall"] == [["Расширение «SSH роутера» установлено", True, None]]
    assert out["vanished"] is None
    assert out["failedSync"] == [None, 0, None]
    assert out["stale"] == [None, 0]


def test_docker_e2e_covers_installing_extensions_from_the_ui():
    e2e = (APP_DIR / "docker-e2e.sh").read_text(encoding="utf-8")
    # каталог — в docroot фейкового raw.githubusercontent.com, как и наборы расширений;
    # каталог $WWW/ext должен существовать до cp (иначе пустой релиз падает на cp)
    mkdir = 'mkdir -p "$WWW/templates" "$WWW/panel" "$WWW/ext"'
    cp = 'cp "$REPO_DIR/ext/catalog.json" "$WWW/ext/catalog.json"'
    assert mkdir in e2e and cp in e2e and e2e.index(mkdir) < e2e.index(cp)
    # метка следующего релиза дописывается в ext_clients.js один раз ДО пересчёта
    # сумм всех расширений: иначе на втором ext/*/SHA256SUMS (ssh) она допишется
    # второй раз, а суммы clients останутся от первой версии файла
    marker = '// e2e: next release'
    sums_loop = 'for ext_sums in sorted(root.glob("ext/*/SHA256SUMS")):'
    assert e2e.index(marker) < e2e.index(sums_loop)
    assert e2e[e2e.index(sums_loop):e2e.index("PY\nfor release in", e2e.index(sums_loop))].count(marker) == 0
    start = e2e.index('echo "==> extensions: install and remove from the panel UI"')
    block = e2e[start:e2e.index('echo "extensions: install and remove from the UI: OK"', start)]
    for needle in ("/api/extensions/ssh/install", "/api/extensions/ssh/remove",
                   "ext_wait \"clients:ok,ssh:ok\"", "ext_wait \"clients:ok\""):
        assert needle in block, needle
    # операцию после рестарта панели закрывает уже новый процесс — на настоящем рестарте
    assert block.count('assert d["operation"]["phase"] == "done"') == 2
    assert "installer exit code: 0" in block and "extension.install" in block \
        and "extension.remove" in block
    # панель поднимается раньше, чем установщик допишет exit-код (smoke/reminders):
    # журнал ждём циклом, а не одним grep сразу после ext_wait
    assert "wait_log 'installer exit code: 0'" in block
    assert "if grep -q \"\\$1\" /opt/var/log/naivepanel-update.log" in e2e
    # расширение ssh в контейнере честно отвечает и перезапускает заданный init-скрипт
    assert "/api/ext/ssh/restart" in block and 'NAIVEPANEL_SSH_INIT="/tmp/ssh-init-stub"' in block
    # смешанное применение из UI: один POST /apply с install/remove, один
    # установщик с --ext и --remove-ext, один рестарт
    mixed_at = e2e.index('echo "==> extensions: mixed apply (enable ssh, disable clients)"')
    mixed = e2e[mixed_at:e2e.index("==> extensions: batch operations and --ext-only", mixed_at)]
    for needle in ('-d \'{"install":["ssh"],"remove":["clients"]}\'',
                   "/api/extensions/apply", "extension.apply",
                   'assert (d["install"], d["remove"], d["id"], d["ids"]) == (',
                   'assert (op["op"], op["install"], op["remove"], op["ids"]) == (',
                   'assert op["phase"] == "done"', 'ext_wait "ssh:ok"',
                   "grep -cF '== ext apply enable [ssh] remove [clients] @ '",
                   "is in both install and remove",
                   'echo "mixed apply (enable ssh, disable clients): one installer run, both changed: OK"'):
        assert needle in mixed, needle
    # к сценариям апгрейда и self-update расширение clients остаётся единственным
    assert e2e.index('echo "extensions: install and remove from the UI: OK"') < e2e.index("==> upgrade:")
    batch = e2e.index('echo "==> extensions: batch operations and --ext-only"')
    block = e2e[batch:e2e.index('echo "extensions: batch operations and --ext-only: OK"', batch)]
    # пакет из UI — один POST со списком id на установку и на удаление
    for needle in ("-d '{\"ids\":[\"clients\",\"ssh\"]}' \\$H -X POST http://127.0.0.1:8089/api/extensions/install",
                   "-d '{\"ids\":[\"clients\",\"ssh\"]}' \\$H -X POST http://127.0.0.1:8089/api/extensions/remove"):
        assert needle in block, needle
    assert block.count('assert d["operation"]["phase"] == "done"') == 2
    assert 'assert d["operation"]["ids"] == ["clients", "ssh"]' in block
    # установщик из UI работает в режиме «только расширения»: ядро не запрашивается
    assert "ext-only" in block and "/tmp/raw-requests.log" in block
    # отказа режима: без списка, с несовместимым флагом и с чужим тегом
    for needle in ("ext-only needs --ext LIST or --remove-ext LIST", "ext-only touches extensions only",
                   "the installed panel is v0.49.1, but the extensions would come from $NEXT_REF"):
        assert needle in block, needle
    assert e2e.index('echo "extensions: batch operations and --ext-only: OK"') < e2e.index("==> SEC-04/05")
