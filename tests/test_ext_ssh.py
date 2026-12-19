"""Расширение «ssh» (panel/ext_ssh.py): init-скрипт SSH-сервера роутера, статус
и перезапуск через /api/ext/ssh, UI-контракты его скрипта.

SSH меняет роутер, а не NaiveProxy, поэтому его нет в ядре: здесь же проверено,
что ядро о нём больше не знает (ни роута, ни блока в /api/status, ни кнопки).
Сам загрузчик расширений — test_extensions.py.
"""
from __future__ import annotations

import importlib
import json
import os
import re
import shutil
import subprocess
import threading
from pathlib import Path

import pytest

APP_DIR = Path(__file__).resolve().parents[1]
CSRF = {"X-Requested-With": "naivepanel"}
UI_HTML = APP_DIR / "templates" / "index.html"
UI_JS = APP_DIR / "panel" / "static" / "app.js"
UI_CSS = APP_DIR / "panel" / "static" / "styles.css"
EXT_JS = APP_DIR / "panel" / "static" / "ext_ssh.js"
EXT_CSS = APP_DIR / "panel" / "static" / "ext_ssh.css"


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
    monkeypatch.delenv("NAIVEPANEL_SSH_INIT", raising=False)
    monkeypatch.syspath_prepend(str(APP_DIR))
    return tmp_path


@pytest.fixture()
def app(env):
    import naivepanel
    importlib.reload(naivepanel)
    return naivepanel


@pytest.fixture()
def ssh(app):
    """Модуль расширения — тот же объект, что загрузил panel.app: повторная
    загрузка делает reload на месте, поэтому патчи monkeypatch действуют."""
    return importlib.import_module("panel.ext_ssh")


@pytest.fixture()
def client(app):
    return app.app.test_client()


def _init_stub(env, body="exit 0\n"):
    """Исполняемый init-стаб: пишет аргумент (restart) в marker."""
    marker = env / "ssh-init-calls.txt"
    stub = env / "init-stub.sh"
    stub.write_text(f'#!/bin/sh\necho "$1" >> "{marker}"\n{body}', encoding="utf-8")
    stub.chmod(0o755)
    return stub, marker


def _audit_events(env):
    path = env / "panel" / "audit.jsonl"
    if not path.exists():
        return []
    return [json.loads(line)["event"]
            for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _no_candidates(ssh, env):
    ssh.INIT_CANDIDATES = (env / "absent-dropbear",)


# --- Состояние ----------------------------------------------------------------

def test_status_without_any_script(ssh, client, env):
    _no_candidates(ssh, env)
    r = client.get("/api/ext/ssh")
    assert r.status_code == 200 and r.headers["Cache-Control"] == "no-store"
    assert r.get_json() == {"available": False, "init_script": None}


def test_status_autodetects_first_existing_candidate(ssh, client, env):
    first, second = env / "S51dropbear", env / "S50dropbear"
    second.write_text("#!/bin/sh\n", encoding="utf-8")
    ssh.INIT_CANDIDATES = (first, second)
    assert client.get("/api/ext/ssh").get_json() == {"available": True, "init_script": str(second)}


def test_explicit_path_from_env_wins_even_when_missing(ssh, client, env, monkeypatch):
    # NAIVEPANEL_SSH_INIT важнее автопоиска — в том числе отсутствующий путь,
    # чтобы UI честно показал «не найден», а не подставил чужой dropbear
    (env / "S51dropbear").write_text("#!/bin/sh\n", encoding="utf-8")
    missing = env / "custom-ssh-init"
    monkeypatch.setenv("NAIVEPANEL_SSH_INIT", str(missing))
    assert client.get("/api/ext/ssh").get_json() == {"available": False, "init_script": str(missing)}


def test_explicit_path_from_panel_conf(ssh, app, client, env, monkeypatch, caplog):
    saved = dict(os.environ)
    try:
        conf = env / "panel.conf"
        conf.write_text('NAIVEPANEL_SSH_INIT="/opt/etc/init.d/S51dropbear"\n', encoding="utf-8")
        monkeypatch.setenv("NAIVEPANEL_CONF", str(conf))
        with caplog.at_level("WARNING"):
            importlib.reload(app)
        # ключ объявлен расширением (EXT['conf']): ядро не знает его смысла, в
        # окружение он не попадает — читается через ctx.conf; и это не опечатка
        assert "NAIVEPANEL_SSH_INIT" not in os.environ
        assert app.cfg._CONF_RAW["NAIVEPANEL_SSH_INIT"] == "/opt/etc/init.d/S51dropbear"
        assert "NAIVEPANEL_SSH_INIT" in app.ext.claimed_conf()
        assert "NAIVEPANEL_SSH_INIT" not in caplog.text
        fresh = app.app.test_client()                       # после reload — новый app
        assert fresh.get("/api/ext/ssh").get_json() == {
            "available": False, "init_script": "/opt/etc/init.d/S51dropbear"}
    finally:
        os.environ.clear()
        os.environ.update(saved)


# --- Перезапуск ---------------------------------------------------------------

def test_restart_requires_csrf(client):
    assert client.post("/api/ext/ssh/restart").status_code == 403


def test_restart_uses_configured_init_and_audits(ssh, client, env, monkeypatch):
    stub, marker = _init_stub(env)
    monkeypatch.setenv("NAIVEPANEL_SSH_INIT", str(stub))
    r = client.post("/api/ext/ssh/restart", headers=CSRF)
    assert r.status_code == 200
    d = r.get_json()
    assert d["rc"] == 0 and d["init_script"] == str(stub)
    assert marker.read_text(encoding="utf-8") == "restart\n"
    assert "ssh.restart" in _audit_events(env)


def test_restart_without_script_returns_503(ssh, client, env):
    _no_candidates(ssh, env)
    r = client.post("/api/ext/ssh/restart", headers=CSRF)
    assert r.status_code == 503
    assert "NAIVEPANEL_SSH_INIT" in r.get_json()["error"]


def test_restart_reports_failed_init(ssh, client, env, monkeypatch):
    # rc != 0 — не HTTP-ошибка: UI показывает stderr и не выдаёт рестарт за успех
    stub, _ = _init_stub(env, body='echo "dropbear: bad config" >&2\nexit 3\n')
    monkeypatch.setenv("NAIVEPANEL_SSH_INIT", str(stub))
    r = client.post("/api/ext/ssh/restart", headers=CSRF)
    assert r.status_code == 200
    d = r.get_json()
    assert d["rc"] == 3 and "bad config" in d["stderr"]
    assert _audit_events(env)[-1] == "ssh.restart"


def test_run_maps_missing_command_and_timeout(ssh, monkeypatch):
    from werkzeug.exceptions import HTTPException

    with pytest.raises(HTTPException) as missing:
        ssh._run(["/nonexistent-binary-xyz"], timeout=5)
    assert missing.value.code == 500 and "command not found" in missing.value.description

    def hang(cmd, capture_output, text, timeout):
        raise subprocess.TimeoutExpired(cmd, timeout)

    monkeypatch.setattr(ssh.subprocess, "run", hang)
    with pytest.raises(HTTPException) as slow:
        ssh._run(["/bin/true"], timeout=1)
    assert slow.value.code == 504 and "timeout running /bin/true" in slow.value.description


def test_restart_is_serialized(ssh, client, env, monkeypatch):
    guard = threading.Lock()
    state = {"depth": 0, "max": 0}

    def fake_run(cmd, timeout=10):
        with guard:
            state["depth"] += 1
            state["max"] = max(state["max"], state["depth"])
        import time
        time.sleep(0.05)
        with guard:
            state["depth"] -= 1
        return {"rc": 0, "stdout": "", "stderr": ""}

    monkeypatch.setattr(ssh, "_run", fake_run)
    monkeypatch.setenv("NAIVEPANEL_SSH_INIT", str(env / "any-init"))
    (env / "any-init").write_text("#!/bin/sh\n", encoding="utf-8")
    barrier = threading.Barrier(2, timeout=10)
    codes = []

    def hit():
        barrier.wait()
        codes.append(client.post("/api/ext/ssh/restart", headers=CSRF).status_code)

    threads = [threading.Thread(target=hit) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(10)
    assert codes == [200, 200]
    assert state["max"] == 1, "два рестарта SSH пошли одновременно"


# --- Ядро больше не знает про SSH ---------------------------------------------

def test_core_does_not_know_ssh_anymore(app, client):
    rules = {rule.rule for rule in app.app.url_map.iter_rules()}
    assert "/api/ssh/restart" not in rules
    assert {"/api/ext/ssh", "/api/ext/ssh/restart"} <= rules
    assert "ssh" not in client.get("/api/status").get_json()
    assert not hasattr(app.cfg, "SSH_INIT") and not hasattr(app.svc, "_ssh_restart")
    assert "NAIVEPANEL_SSH_INIT" not in app.cfg.CONF_KEYS


# --- UI: диалог едет с расширением, а не с ядром -------------------------------

def test_ui_dialog_ships_with_the_extension_not_the_core(app):
    html = UI_HTML.read_text(encoding="utf-8")
    assert '<div data-ext-slot="system"></div>' not in html
    assert '<div data-ext-slot="dialogs"></div>' in html
    core_js = UI_JS.read_text(encoding="utf-8")
    for needle in ("btnSshRestart", "sshInfo", "sshRestart", "Роутер / SSH"):
        assert needle not in html, needle
        assert needle not in core_js, needle
    js = EXT_JS.read_text(encoding="utf-8")
    assert "const CARD =" not in js
    dialog = re.search(r"const DIALOG = ([\s\S]*?);\n", js).group(1)
    assert '<dialog id="sshDlg" aria-labelledby="sshTitle" aria-describedby="sshInfo">' in dialog
    assert '<h2 id="sshTitle" tabindex="-1">SSH роутера</h2>' in dialog
    for needle in ('class="edlg-head"', 'class="edlg-body"', 'class="edlg-foot"',
                   'id="sshInfo"', 'id="sshReload"', 'data-action="sshReload"',
                   'id="btnSshRestart"', 'data-action="sshRestart"',
                   'data-action="sshClose"', 'id="btnSshClose"'):
        assert needle in dialog, needle
    assert 'data-action="sshRestart" id="btnSshRestart" disabled' in dialog, \
        "кнопка выключена, пока расширение не нашло init-скрипт"
    assert "api.mount('dialogs', DIALOG)" in js and "api.open(openSsh)" in js
    assert "api.mount('system'" not in js and "api.on('refresh'" not in js
    for act in ("sshClose", "sshReload", "sshRestart"):
        assert f"api.action('{act}'," in js, act
    assert "api.on('offline', renderSsh)" in js
    assert "NaivePanel.ext({id: 'ssh'" in js
    assert js.rstrip().endswith("setup: init,\n  });\n})();")
    assert "#sshInfo" in EXT_CSS.read_text(encoding="utf-8")
    assert "#sshInfo" not in UI_CSS.read_text(encoding="utf-8")   # стили — в файле расширения


def _ui_node(tmp_path, script: str):
    node = shutil.which("node")
    if not node:
        pytest.skip("node недоступен — JS-поведение не проверить")
    path = tmp_path / "ui-behavior.js"
    path.write_text(script, encoding="utf-8")
    result = subprocess.run([node, str(path)], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


def test_ui_script_renders_dialog_and_reports_result(tmp_path):
    out = _ui_node(tmp_path, """
const calls = {mounted: [], actions: {}, hooks: {}, flashes: [], offline: false, status: null,
               post: null, open: null, skip: null, shown: 0, closed: 0, focused: []};
const els = {};
const $ = (id) => els[id] || (els[id] = { disabled: true, textContent: '', title: '', open: false,
  showModal() { this.open = true; calls.shown++; },
  close() { this.open = false; calls.closed++; },
  focus() { calls.focused.push(id); }});
const NP = {
  $, url: (p) => '/api/ext/ssh' + p,
  jget: async () => { if (calls.status instanceof Error) throw calls.status; return calls.status; },
  jpost: async () => calls.post,
  askConfirm: async () => true,
  flash: (m, ok, ms) => calls.flashes.push([m, ok, ms]),
  isOffline: () => calls.offline,
};
const NaivePanel = { ext: (def) => {
  calls.def = def;
  def.setup({ $, url: NP.url, isOffline: NP.isOffline,
    mount: (slot, html) => calls.mounted.push([slot, html]),
    open: (fn) => { calls.open = fn; },
    action: (name, fn) => { calls.actions[name] = fn; },
    on: (event, fn) => { (calls.hooks[event] = calls.hooks[event] || []).push(fn); },
    skipCloseOnTab: (title, first) => { calls.skip = [title, first]; } });
  return NP;
} };
""" + EXT_JS.read_text(encoding="utf-8") + """
(async () => {
  const out = { initialDisabled: $('btnSshRestart').disabled };
  out.mounted = calls.mounted.map(([slot, html]) => [slot,
    html.indexOf('id="sshDlg"') >= 0 && html.indexOf('id="btnSshRestart"') >= 0]);
  out.skip = [calls.skip[0].textContent === '', typeof calls.skip[1]];
  calls.status = { available: true, init_script: '/opt/etc/init.d/S51dropbear' };
  await calls.open();
  out.ready = [calls.shown, $('sshDlg').open, $('btnSshRestart').disabled,
               $('sshInfo').textContent, $('sshInfo').title.indexOf('/opt/etc/init.d/S51dropbear') >= 0,
               calls.focused.includes('sshTitle')];
  calls.offline = true; calls.hooks.offline[0]();
  out.offline = [$('btnSshRestart').disabled, $('sshReload').disabled];
  calls.offline = false; calls.hooks.offline[0]();
  calls.post = { rc: 0, stdout: '', stderr: '' };
  await calls.actions.sshRestart();
  calls.post = { rc: 3, stdout: '', stderr: 'dropbear: bad config' };
  await calls.actions.sshRestart();
  out.flashes = calls.flashes.map(([m, ok]) => [m, ok]);
  calls.status = { available: false, init_script: '/opt/etc/init.d/S51dropbear' };
  await calls.actions.sshReload();
  out.missing = [$('btnSshRestart').disabled, $('sshInfo').textContent, $('sshInfo').title];
  calls.status = new Error('boom');
  await calls.actions.sshReload();
  out.noData = [$('btnSshRestart').disabled, $('sshInfo').textContent];
  calls.actions.sshClose();
  out.closed = [calls.closed, $('sshDlg').open];
  out.errors = [calls.def.error('SSH init script not found — set NAIVEPANEL_SSH_INIT in panel.conf (default: /opt/etc/init.d/S51dropbear)'),
                calls.def.error('timeout running /x restart'), calls.def.error('something else'), calls.def.error(42)];
  console.log(JSON.stringify(out));
})();
""")
    assert out["initialDisabled"] is True                     # до первого ответа кнопка выключена
    assert out["mounted"] == [["dialogs", True]]
    assert out["skip"][1] == "function"
    assert out["ready"][:3] == [1, True, False]
    assert out["ready"][3] == "SSH: S51dropbear" and out["ready"][4] is True and out["ready"][5] is True
    assert out["offline"] == [True, True]
    assert out["flashes"] == [["SSH-сервер перезапущен", True],
                              ["SSH-сервер НЕ перезапустился: dropbear: bad config", False]]
    assert out["missing"] == [True, "SSH: init-скрипт не найден",
                              "init-скрипт не найден: /opt/etc/init.d/S51dropbear"
                              " — проверьте NAIVEPANEL_SSH_INIT в panel.conf"]
    assert out["noData"] == [True, "SSH: init-скрипт не найден"]
    assert out["closed"] == [1, False]
    assert out["errors"][0].startswith("Init-скрипт SSH не найден")
    assert out["errors"][1].startswith("SSH-сервер не ответил")
    assert out["errors"][2:] == ["", ""]
