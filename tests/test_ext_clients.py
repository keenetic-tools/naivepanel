"""Расширение «clients» (panel/ext_clients.py): RCI-клиент, /api/ext/clients и
UI-контракты его скрипта и стилей.

Роутер — заглушка tests/fake_rci.py: формы ответов сняты с Keenetic Ultra
(KN-1811, KeeneticOS 5.02.C.2.0-1), поведение записи — с теста переключения на
нём. MAC устройств синтетические. Сам загрузчик расширений — test_extensions.py.
"""
from __future__ import annotations

import importlib
import json
import os
import re
import shutil
import socket
import subprocess
from pathlib import Path

import pytest

from fake_rci import HOSTS, FakeRci

APP_DIR = Path(__file__).resolve().parents[1]
CSRF = {"X-Requested-With": "naivepanel"}
UI_HTML = APP_DIR / "templates" / "index.html"
UI_JS = APP_DIR / "panel" / "static" / "app.js"            # ядро: кода расширения в нём быть не должно
UI_CSS = APP_DIR / "panel" / "static" / "styles.css"
EXT_JS = APP_DIR / "panel" / "static" / "ext_clients.js"
EXT_CSS = APP_DIR / "panel" / "static" / "ext_clients.css"

PHONE, TV, LAPTOP, NAS, TABLET, KID, BOX, CAM, ANDROID, CONSOLE = [h["mac"] for h in HOSTS]


@pytest.fixture()
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("NAIVEPROXY_DIR", str(tmp_path / "proxy"))
    monkeypatch.setenv("NAIVEPANEL_PASS", str(tmp_path / "admin.pass"))
    monkeypatch.setenv("NAIVEPANEL_INIT", str(tmp_path / "absent-init.sh"))
    monkeypatch.setenv("NAIVEPROXY_INIT", str(tmp_path / "absent-init.sh"))
    monkeypatch.setenv("NAIVEPANEL_LOG", str(tmp_path / "naivepanel.log"))
    monkeypatch.setenv("NAIVEPROXY_LOG", str(tmp_path / "naiveproxy.log"))
    monkeypatch.setenv("NAIVEPANEL_PID", str(tmp_path / "naiveproxy.pid"))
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
def kn(app):
    """Модуль расширения — тот же объект, что загрузил panel.app: повторная
    загрузка делает reload на месте, поэтому патчи monkeypatch действуют."""
    return importlib.import_module("panel.ext_clients")


@pytest.fixture()
def client(app):
    return app.app.test_client()


@pytest.fixture()
def rci(kn, tmp_path, monkeypatch):
    """XKeen «установлен», RCI — заглушка в потоке теста; токена нет."""
    fake = FakeRci().start()
    xkeen = tmp_path / "xkeen"
    xkeen.write_text("", encoding="utf-8")
    monkeypatch.setattr(kn, "XKEEN_BIN", xkeen)
    monkeypatch.setattr(kn, "XKEEN_JSON", tmp_path / "xkeen.json")
    monkeypatch.setattr(kn, "STATE_FILE", tmp_path / "keenetic-state.json")
    monkeypatch.setattr(kn, "RCI_BASE", fake.base)
    monkeypatch.setattr(kn, "_CACHE", {"at": 0.0, "data": None})
    monkeypatch.setattr(kn, "_pidof", lambda name: "4242" if name == "xray" else "")
    monkeypatch.delenv("NAIVEPANEL_KEENETIC_TOKEN", raising=False)
    yield fake
    fake.stop()


def _toggle(client, mac, enabled, headers=CSRF):
    return client.put(f"/api/ext/clients/{mac}", json={"enabled": enabled}, headers=headers)


def _get(client):
    assert client.get("/api/ext/clients").status_code == 200
    return client.get("/api/ext/clients").get_json()


def _device(data, mac):
    return next(d for d in data["devices"] if d["mac"] == mac)


def _state(kn):
    path = kn.STATE_FILE
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {"devices": {}}


def _fresh(kn):
    """Сбросить 2-секундный кэш снимка: заглушку поменяли — читаем заново."""
    kn._CACHE["at"] = 0.0


def _host_cmd(mac, **fields):
    return [{"ip": {"hotspot": {"host": dict({"mac": mac}, **fields)}}}]


def _known_cmd(mac, name):
    return [{"known": {"host": {"mac": mac, "name": name}}}]


_SAVE = [{"system": {"configuration": {"save": {}}}}]


def _closed_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


# --- Без XKeen / недоступный роутер --------------------------------------------

def test_clients_absent_without_xkeen(kn, client, monkeypatch, tmp_path):
    monkeypatch.setattr(kn, "XKEEN_BIN", tmp_path / "no-xkeen")
    r = client.get("/api/ext/clients")
    assert r.status_code == 200
    assert r.get_json() == {"available": False, "state": "off", "error": None,
                            "policy": None, "core": {"running": False},
                            "counts": {"total": 0, "online": 0, "in_xkeen": 0},
                            "devices": []}
    assert r.headers.get("Cache-Control") == "no-store"
    r = _toggle(client, PHONE, True)
    assert r.status_code == 409
    assert r.get_json()["error"] == "xkeen not installed"


def test_status_poll_does_not_touch_rci(rci, client):
    # RCI не должен попадать в 3-секундный опрос статуса
    client.get("/api/status")
    client.get("/api/configs")
    assert rci.requests == []


def test_unreachable_router_is_reported_not_raised(kn, rci, client, monkeypatch):
    monkeypatch.setattr(kn, "RCI_BASE", f"http://127.0.0.1:{_closed_port()}")
    r = client.get("/api/ext/clients")
    assert r.status_code == 200
    data = r.get_json()
    assert data["available"] is True
    assert data["state"] == "error"
    assert data["error"] == "unreachable"
    assert data["devices"] == []
    assert data["core"] == {"running": True}     # ядро xray видно и без RCI
    r = _toggle(client, LAPTOP, True)
    assert r.status_code == 502
    assert r.get_json()["error"] == "keenetic unavailable"
    # состояние устройства не тронуто, память о «прежнем» не оставлена
    assert not kn.STATE_FILE.exists()


def test_snapshot_cache_and_isolated_copies(kn, rci, client):
    client.get("/api/ext/clients")
    client.get("/api/ext/clients")
    assert len(rci.requests) == 3        # policies + живой список + running-config
    kn.api_snapshot(force=True)
    assert len(rci.requests) == 6
    # кэш отдаёт копию: правка ответа не отравляет следующий
    first = kn.api_snapshot()
    first["devices"].clear()
    first["counts"]["total"] = 0
    again = kn.api_snapshot()
    assert len(again["devices"]) == 10 and again["counts"]["total"] == 10


# --- Снимок --------------------------------------------------------------------

def test_snapshot_devices_counts_and_order(rci, client):
    r = client.get("/api/ext/clients")
    assert r.status_code == 200
    data = r.get_json()
    assert r.headers.get("Cache-Control") == "no-store"
    assert data["available"] is True and data["state"] == "ok" and data["error"] is None
    assert data["policy"] == {"id": "Policy0", "description": "xkeen"}
    assert data["core"] == {"running": True}
    assert data["counts"] == {"total": 10, "online": 8, "in_xkeen": 3}

    # сначала онлайн, затем по имени (без регистра), офлайн-устройства — в конце
    assert [d["mac"] for d in data["devices"]] == [ANDROID, CAM, CONSOLE, KID, LAPTOP, NAS,
                                                   PHONE, TABLET, BOX, TV]
    assert _device(data, PHONE) == {
        "mac": PHONE, "name": "Phone", "ip": "192.168.1.23", "active": True,
        "registered": True, "access": True, "schedule": "",
        "policy": "Policy0", "policy_desc": "XKeen", "in_xkeen": True, "conform": None}
    tv = _device(data, TV)                  # офлайн: адреса нет
    assert tv["active"] is False and tv["ip"] == "" and tv["in_xkeen"] is True
    box = _device(data, BOX)                # ни политики, ни conform
    assert box["ip"] == "" and box["policy"] == "" and box["in_xkeen"] is False
    tablet = _device(data, TABLET)          # не зарегистрировано: в running-config нет
    assert tablet["registered"] is False and tablet["conform"] is None
    android = _device(data, ANDROID)        # без имени — берём hostname
    assert android["name"] == "android-9f2a" and android["conform"] is True
    cam = _device(data, CAM)                # доступ запрещён; управлять можно
    assert cam["access"] is False and cam["conform"] is True
    console = _device(data, CONSOLE)        # другая политика: не XKeen
    assert console["policy"] == "Policy1" and console["policy_desc"] == "VPN"
    assert console["in_xkeen"] is False
    kid = _device(data, KID)                # в политике, но conform остался в конфиге
    assert kid["in_xkeen"] is True and kid["conform"] is True
    assert _device(data, NAS)["conform"] is None


def test_policy_lookup_is_by_description_not_by_id(kn, rci, client):
    # имя политики XKeen ищется по description без учёта регистра, не по PolicyN
    rci.policies = {"Policy7": {"description": " MyProxy "},
                    "Policy0": {"description": "Something else"}}
    rci.rc[PHONE]["policy"] = "Policy7"
    kn.XKEEN_JSON.write_text('{"xkeen": {"policy_name": "myproxy"}}', encoding="utf-8")
    data = _get(client)
    assert data["policy"] == {"id": "Policy7", "description": "myproxy"}
    phone = _device(data, PHONE)
    assert phone["policy"] == "Policy7" and phone["in_xkeen"] is True
    assert phone["policy_desc"] == " MyProxy "
    # xkeen.json с комментариями и висячей запятой (JSONC); токен — из него же
    kn.XKEEN_JSON.write_text(
        '{\n  // политика\n  "xkeen": {"policy_name": "myproxy", "rci_token": "json-token-42",},\n}\n',
        encoding="utf-8")
    rci.token = "json-token-42"
    seen = len(rci.requests)
    _fresh(kn)
    assert _get(client)["policy"]["id"] == "Policy7"
    assert {r["token"] for r in rci.requests[seen:]} == {"json-token-42"}


def test_policies_list_form_is_accepted(rci, client):
    rci.policy_form = "list"
    data = _get(client)
    assert data["state"] == "ok" and data["policy"]["id"] == "Policy0"


def test_no_policy_means_everyone_is_proxied(rci, client):
    rci.policies = {"Policy0": {"description": "Something else"}}
    data = _get(client)
    assert data["available"] is True and data["state"] == "no_policy"
    assert data["policy"] is None and data["error"] is None
    assert data["counts"] == {"total": 10, "online": 8, "in_xkeen": 0}
    assert not any(d["in_xkeen"] for d in data["devices"])
    r = _toggle(client, LAPTOP, True)
    assert r.status_code == 409
    assert r.get_json()["error"] == "keenetic policy not found"
    assert rci.posts() == []


def test_bad_replies_are_errors_not_crashes(kn, rci, client):
    rci.raw_get["/rci/show/ip/policy"] = '"not-an-object"'   # политики не разобрались
    data = _get(client)
    assert data["state"] == "no_policy"                      # переключателей нет
    rci.raw_get.clear()
    rci.raw_get["/rci/show/ip/hotspot"] = "<html>login</html>"   # не JSON на чтение
    _fresh(kn)
    data = _get(client)
    assert data["state"] == "error" and data["error"] == "unreachable"
    rci.raw_get.clear()
    rci.garbage = True                                       # не JSON на запись
    _fresh(kn)
    r = _toggle(client, LAPTOP, True)
    assert r.status_code == 502
    assert r.get_json()["error"] == "keenetic rci refused: non-JSON reply on /rci/"
    assert not kn.STATE_FILE.exists()


# --- Токен -----------------------------------------------------------------------

def test_token_from_env_is_sent_and_wins_over_xkeen_json(kn, rci, client, monkeypatch):
    rci.token = "env-token-123"
    kn.XKEEN_JSON.write_text('{"xkeen": {"rci_token": "json-token-42"}}', encoding="utf-8")
    monkeypatch.setenv("NAIVEPANEL_KEENETIC_TOKEN", "env-token-123")
    r = client.get("/api/ext/clients")
    assert r.status_code == 200 and r.get_json()["state"] == "ok"
    assert set(rci.sent_tokens()) == {"env-token-123"}
    assert "env-token-123" not in r.get_data(as_text=True)


def test_token_from_xkeen_json_is_used_when_env_is_empty(kn, rci, client):
    rci.token = "json-token-42"
    kn.XKEEN_JSON.write_text('{"xkeen": {"rci_token": "json-token-42"}}', encoding="utf-8")
    assert _get(client)["state"] == "ok"
    assert set(rci.sent_tokens()) == {"json-token-42"}


def test_token_with_illegal_characters_is_not_sent(rci, client, monkeypatch):
    # токен идёт в HTTP-заголовок: CR/LF/пробелы не должны доходить до запроса
    monkeypatch.setenv("NAIVEPANEL_KEENETIC_TOKEN", "bad token\r\nX-Injected: 1")
    assert _get(client)["state"] == "ok"    # заглушка без токена отвечает и так
    assert set(rci.sent_tokens()) == {None}


def test_auth_required_is_explained(kn, rci, client, caplog):
    rci.token = "needed-token"            # прошивка требует токен, у панели его нет
    with caplog.at_level("WARNING"):
        data = _get(client)
        put = _toggle(client, LAPTOP, True)
    assert data["state"] == "error" and data["error"] == "auth"
    assert put.status_code == 409
    assert put.get_json()["error"] == "keenetic token required"
    assert "needed-token" not in caplog.text
    assert "needed-token" not in json.dumps(data)
    assert rci.posts() == []               # без токена и читаем-то впустую — записи нет


def test_rejected_token_never_reaches_logs_or_responses(kn, rci, client, monkeypatch, caplog):
    monkeypatch.setenv("NAIVEPANEL_KEENETIC_TOKEN", "rejected-token-77")
    rci.token = "other-token"
    with caplog.at_level("DEBUG"):
        data = _get(client)
        put = _toggle(client, LAPTOP, True)
    for text in (caplog.text, json.dumps(data), put.get_data(as_text=True)):
        assert "rejected-token-77" not in text
    assert put.get_json()["error"] == "keenetic token required"


def test_token_key_is_allowed_in_panel_conf(app, tmp_path, monkeypatch, caplog):
    saved = dict(os.environ)
    try:
        conf = tmp_path / "panel.conf"
        conf.write_text('NAIVEPANEL_KEENETIC_TOKEN="from-conf-token"\n', encoding="utf-8")
        monkeypatch.setenv("NAIVEPANEL_CONF", str(conf))
        with caplog.at_level("WARNING"):
            importlib.reload(app)
        # ключ объявлен расширением (EXT['conf']): ядро не знает его смысла, в
        # окружение он не попадает — читается через ctx.conf; и это не опечатка
        assert "NAIVEPANEL_KEENETIC_TOKEN" not in os.environ
        assert app.cfg._CONF_RAW["NAIVEPANEL_KEENETIC_TOKEN"] == "from-conf-token"
        assert "NAIVEPANEL_KEENETIC_TOKEN" in app.ext.claimed_conf()   # полный набор — в test_extensions
        assert set(app.cfg._CONF_SKIPPED or ()) - app.ext.claimed_conf() == set()
        assert importlib.import_module("panel.ext_clients")._token() == "from-conf-token"
        assert "NAIVEPANEL_KEENETIC_TOKEN" not in caplog.text
    finally:
        os.environ.clear()
        os.environ.update(saved)


# --- Переключение ---------------------------------------------------------------

def test_enable_unregistered_registers_then_applies_policy(kn, rci, client):
    assert _device(_get(client), TABLET)["registered"] is False
    r = _toggle(client, TABLET, True)
    assert r.status_code == 200
    body = r.get_json()
    assert body["enabled"] is True and body["saved"] is True
    assert body["device"]["registered"] is True and body["device"]["in_xkeen"] is True
    assert rci.posts() == [_known_cmd(TABLET, "Tablet"),
                           _host_cmd(TABLET, policy="Policy0"), _SAVE]
    assert rci.rc[TABLET]["policy"] == "Policy0"
    assert rci.saves == 1 and rci.sc == rci.rc
    assert _state(kn)["devices"] == {TABLET: {"conform": None, "policy": ""}}
    assert _device(_get(client), TABLET)["registered"] is True

    # выключение снимает политику, но оставляет регистрацию
    done = len(rci.posts())
    r = _toggle(client, TABLET, False)
    assert r.status_code == 200 and r.get_json()["enabled"] is False
    assert rci.posts()[done:] == [_host_cmd(TABLET, policy={"no": True}), _SAVE]
    assert rci.rc[TABLET] == {"mac": TABLET, "access": "permit", "policy": False}
    assert TABLET not in _state(kn)["devices"]
    assert _device(_get(client), TABLET)["registered"] is True


def test_toggle_unregistered_off_is_idempotent(rci, client):
    r = _toggle(client, TABLET, False)
    assert r.status_code == 200
    assert r.get_json()["enabled"] is False
    assert r.get_json()["device"]["registered"] is False
    assert rci.posts() == [] and rci.saves == 0


def test_registration_refused_leaves_device_unregistered(kn, rci, client):
    rci.mode = "refuse"
    r = _toggle(client, TABLET, True)
    assert r.status_code == 502
    assert r.get_json()["error"] == "keenetic rci refused: refused by fake"
    assert rci.posts() == [_known_cmd(TABLET, "Tablet")]
    assert TABLET not in rci.rc and rci.saves == 0
    assert not kn.STATE_FILE.exists()


def test_registration_silent_is_refused_before_policy(kn, rci, client):
    rci.mode = "silent"
    r = _toggle(client, TABLET, True)
    assert r.status_code == 502
    assert r.get_json()["error"] == (
        "keenetic rci refused: router accepted the command but the device did not change")
    assert rci.posts() == [_known_cmd(TABLET, "Tablet")]
    assert not kn.STATE_FILE.exists() and rci.saves == 0
    rci.mode = "ok"
    _fresh(kn)
    assert _device(_get(client), TABLET)["registered"] is False


def test_enable_writes_policy_and_saves(kn, app, rci, client):
    r = _toggle(client, LAPTOP, True)
    assert r.status_code == 200
    body = r.get_json()
    assert body["enabled"] is True and body["saved"] is True
    assert body["device"]["in_xkeen"] is True
    assert r.headers.get("Cache-Control") == "no-store"
    assert rci.posts() == [_host_cmd(LAPTOP, policy="Policy0"), _SAVE]
    assert rci.rc[LAPTOP]["policy"] == "Policy0"
    assert "conform" not in rci.rc[LAPTOP]      # роутер снимает conform сам
    assert rci.saves == 1 and rci.sc == rci.rc  # конфигурация сохранена
    # память о прежнем состоянии — чтобы вернуть точно; файл — 0600
    assert _state(kn)["devices"] == {LAPTOP: {"conform": True, "policy": ""}}
    assert oct(kn.STATE_FILE.stat().st_mode & 0o777) == "0o600"
    # снимок больше не из кэша: устройство уже в политике
    assert _device(_get(client), LAPTOP)["in_xkeen"] is True
    last = json.loads(app.cfg.PANEL_AUDIT.read_text(encoding="utf-8").splitlines()[-1])
    assert last["event"] == "clients.policy"
    assert last["mac"] == LAPTOP and last["enabled"] is True


def test_disable_restores_remembered_conform(kn, app, rci, client):
    original = dict(rci.rc[LAPTOP])
    assert _toggle(client, LAPTOP, True).status_code == 200
    done = len(rci.posts())
    r = _toggle(client, LAPTOP, False)
    assert r.status_code == 200 and r.get_json()["enabled"] is False
    # политика снята, conform возвращён (роутер сам его не возвращает), save
    assert rci.posts()[done:] == [_host_cmd(LAPTOP, policy={"no": True}),
                          _host_cmd(LAPTOP, conform=True), _SAVE]
    assert rci.rc[LAPTOP] == original
    assert LAPTOP not in _state(kn)["devices"]
    assert rci.sc == rci.rc
    last = json.loads(app.cfg.PANEL_AUDIT.read_text(encoding="utf-8").splitlines()[-1])
    assert last["enabled"] is False


def test_disable_restores_previous_other_policy(kn, rci, client):
    assert _toggle(client, CONSOLE, True).status_code == 200
    assert _state(kn)["devices"] == {CONSOLE: {"conform": None, "policy": "Policy1"}}
    done = len(rci.posts())
    assert _toggle(client, CONSOLE, False).status_code == 200
    assert rci.posts()[done:] == [_host_cmd(CONSOLE, policy="Policy1"), _SAVE]
    assert rci.rc[CONSOLE] == {"mac": CONSOLE, "access": "permit", "policy": "Policy1"}
    assert CONSOLE not in _state(kn)["devices"]


def test_disable_without_memory_sets_conform_like_keenetic_ui(kn, rci, client):
    # файла-памяти нет (устройство включали в веб-интерфейсе) — как Keenetic
    assert _toggle(client, PHONE, False).status_code == 200
    assert rci.posts() == [_host_cmd(PHONE, policy={"no": True}),
                          _host_cmd(PHONE, conform=True), _SAVE]
    assert rci.rc[PHONE] == {"mac": PHONE, "access": "permit", "policy": False,
                             "conform": True}


def test_disable_keeps_absent_conform_absent(kn, rci, client):
    # у устройства не было ни политики, ни conform — таким и должно остаться
    assert _toggle(client, NAS, True).status_code == 200
    assert _state(kn)["devices"] == {NAS: {"conform": None, "policy": ""}}
    done = len(rci.posts())
    assert _toggle(client, NAS, False).status_code == 200
    assert rci.posts()[done:] == [_host_cmd(NAS, policy={"no": True}), _SAVE]
    assert rci.rc[NAS] == {"mac": NAS, "access": "permit", "policy": False}


def test_disable_leaves_existing_conform_alone(kn, rci, client):
    # в политике, conform в конфиге уже стоит — дописывать нечего
    assert _toggle(client, KID, False).status_code == 200
    assert rci.posts() == [_host_cmd(KID, policy={"no": True}), _SAVE]
    assert rci.rc[KID] == {"mac": KID, "access": "permit", "policy": False, "conform": True}


def test_toggle_idempotent(rci, client):
    r = _toggle(client, PHONE, True)      # уже в политике
    assert r.status_code == 200 and r.get_json()["enabled"] is True
    r = _toggle(client, LAPTOP, False)    # уже вне политики
    assert r.status_code == 200 and r.get_json()["enabled"] is False
    assert rci.posts() == [] and rci.saves == 0


def test_validation(rci, client):
    r = client.put("/api/ext/clients/not-a-mac", json={"enabled": True}, headers=CSRF)
    assert r.status_code == 400 and r.get_json()["error"] == "invalid mac"
    r = _toggle(client, "aa:bb:cc:dd:ee:ff", True)
    assert r.status_code == 404 and r.get_json()["error"] == "device not found"
    for body in ({}, {"enabled": "yes"}, {"enabled": 1}, None):
        r = client.put(f"/api/ext/clients/{LAPTOP}", json=body, headers=CSRF)
        assert r.status_code == 400, body
        assert r.get_json()["error"] == "enabled must be true or false"
    assert rci.posts() == []
    # MAC в URL регистронезависим; закодированные двоеточия (encodeURIComponent
    # на фронте) раскодируются маршрутом
    r = client.put("/api/ext/clients/" + LAPTOP.upper().replace(":", "%3A"),
                   json={"enabled": True}, headers=CSRF)
    assert r.status_code == 200 and r.get_json()["device"]["mac"] == LAPTOP


def test_toggle_requires_csrf_header(rci, client):
    r = client.put(f"/api/ext/clients/{LAPTOP}", json={"enabled": True})
    assert r.status_code == 403
    assert rci.posts() == []


def test_refused_write_leaves_device_alone(kn, rci, client):
    rci.mode = "refuse"
    r = _toggle(client, LAPTOP, True)
    assert r.status_code == 502
    assert r.get_json()["error"] == "keenetic rci refused: refused by fake"
    assert rci.rc[LAPTOP]["policy"] is False
    assert not kn.STATE_FILE.exists()    # включить не вышло — память не нужна
    # отказ при выключении: состояние устройства не изменилось — память остаётся
    rci.mode = "ok"
    assert _toggle(client, LAPTOP, True).status_code == 200
    rci.mode = "refuse"
    r = _toggle(client, LAPTOP, False)
    assert r.status_code == 502
    assert rci.rc[LAPTOP]["policy"] == "Policy0"
    assert LAPTOP in _state(kn)["devices"]


def test_silent_write_is_treated_as_refused(kn, rci, client):
    rci.mode = "silent"                      # 200 и «accepted», но эффекта нет
    r = _toggle(client, LAPTOP, True)
    assert r.status_code == 502
    assert "did not change" in r.get_json()["error"]
    assert rci.rc[LAPTOP]["policy"] is False
    assert not kn.STATE_FILE.exists()


def test_save_refused_reports_unsaved_but_keeps_toggle(kn, rci, client):
    rci.save_refused = True
    r = _toggle(client, LAPTOP, True)
    assert r.status_code == 502
    assert r.get_json()["error"] == "keenetic config not saved: flash is full"
    # политика применена в running-config, но не сохранена — говорим именно об этом
    assert rci.rc[LAPTOP]["policy"] == "Policy0"
    assert rci.sc[LAPTOP]["policy"] is False
    assert LAPTOP in _state(kn)["devices"]
    assert _device(_get(client), LAPTOP)["in_xkeen"] is True


def test_save_silent_is_detected_by_startup_config(kn, rci, client):
    rci.sc_stale = True                      # save отвечает «saving», но не сохраняет
    r = _toggle(client, LAPTOP, True)
    assert r.status_code == 502
    assert r.get_json()["error"] == (
        "keenetic config not saved: startup-config differs from running-config")
    # когда роутер не отдаёт startup-config — верим ответу на save
    rci.sc_stale = False
    rci.sc_available = False
    assert _toggle(client, LAPTOP, False).status_code == 200


def test_unreachable_during_save_is_reported_as_unsaved(kn, rci, client, monkeypatch):
    # политика применена, потом RCI умер: честнее «не сохранено», а не «недоступен»
    assert _toggle(client, LAPTOP, True).status_code == 200
    real = kn._call

    def flaky(path, payload=None):
        if path == "/rci/" and payload and "system" in payload[0]:
            raise kn.RciError("unreachable", "URLError")
        return real(path, payload)
    monkeypatch.setattr(kn, "_call", flaky)
    r = _toggle(client, LAPTOP, False)
    assert r.status_code == 502
    assert r.get_json()["error"] == "keenetic config not saved: URLError"
    assert rci.rc[LAPTOP]["policy"] is False     # политика-то снята


def test_lost_write_reply_is_resolved_by_readback(kn, rci, client, monkeypatch):
    # обрыв после записи: команда могла примениться — решает чтение, а не догадка
    real = kn._post

    def lost(cmds):
        real(cmds)                       # роутер применил…
        raise kn.RciError("unreachable", "connection reset")   # …но ответ не дошёл
    monkeypatch.setattr(kn, "_post", lost)
    r = _toggle(client, LAPTOP, True)
    assert r.status_code == 200 and r.get_json()["enabled"] is True
    assert rci.rc[LAPTOP]["policy"] == "Policy0" and rci.saves == 1
    assert LAPTOP in _state(kn)["devices"]


def test_state_file_survives_corruption(kn, rci, client):
    kn.STATE_FILE.write_text("{not json", encoding="utf-8")
    assert _toggle(client, PHONE, False).status_code == 200
    assert rci.posts() == [_host_cmd(PHONE, policy={"no": True}),
                          _host_cmd(PHONE, conform=True), _SAVE]


def test_core_state_from_pidof(kn, rci, client, monkeypatch):
    monkeypatch.setattr(kn, "_pidof", lambda name: "")
    assert _get(client)["core"] == {"running": False}
    monkeypatch.setattr(kn, "_pidof", lambda name: "7 9" if name == "mihomo" else "")
    _fresh(kn)
    assert _get(client)["core"] == {"running": True}


def test_pidof_tries_path_then_absolute_candidates(kn, monkeypatch):
    seen = []

    def fake_run(cmd, **kw):
        seen.append(cmd)
        found = cmd[0] == "/bin/pidof"
        return subprocess.CompletedProcess(cmd, 0 if found else 1, stdout="123\n" if found else "")
    monkeypatch.setattr(kn.subprocess, "run", fake_run)
    assert kn._pidof("xray") == "123"
    assert seen == [["pidof", "xray"], ["/opt/bin/pidof", "xray"], ["/bin/pidof", "xray"]]


def test_pidof_survives_missing_binary_and_timeout(kn, monkeypatch):
    def missing(cmd, **kw):
        raise OSError("no such file")
    monkeypatch.setattr(kn.subprocess, "run", missing)
    assert kn._pidof("xray") == ""

    def slow(cmd, **kw):
        raise subprocess.TimeoutExpired(cmd, 5)
    monkeypatch.setattr(kn.subprocess, "run", slow)
    assert kn._pidof("xray") == ""


# --- UI: строковые контракты ------------------------------------------------

def _core_fn(name: str) -> str:
    m = re.search(rf"(?:async )?function {re.escape(name)}\(.*?\n\}}",
                  UI_JS.read_text(encoding="utf-8"), re.S)
    assert m, f"{name}() не найден в ядре"
    return m.group(0)


def _ext_fn(name: str) -> str:
    """Функция расширения по имени. Скрипт расширения — IIFE: тело с отступом,
    закрывающая скобка ищется с тем же отступом."""
    m = re.search(rf"^( *)(?:async )?function {re.escape(name)}\(.*?\n\1\}}",
                  EXT_JS.read_text(encoding="utf-8"), re.S | re.M)
    assert m, f"{name}() не найден"
    return m.group(0)


def _ui_node(tmp_path, script: str):
    node = shutil.which("node")
    if not node:
        pytest.skip("node недоступен — JS-поведение не проверить")
    path = tmp_path / "ui-behavior.js"
    path.write_text(script, encoding="utf-8")
    result = subprocess.run([node, str(path)], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


def _escaper() -> str:
    """escapeHtml() ядра — расширение получает его как NP.esc."""
    return re.search(r"^function escapeHtml\(.*$", UI_JS.read_text(encoding="utf-8"), re.M).group(0)



def test_ui_card_and_dialog_ship_with_the_extension_not_the_core(app):
    html = UI_HTML.read_text(encoding="utf-8")
    assert len(re.findall(r'<a [^>]*data-view="', html)) == 6   # шесть разделов, включая «Расширения»
    assert 'data-ext-slot="overview"' not in html and 'data-ext-slot="system"' not in html
    assert '<div data-ext-slot="dialogs"></div>' in html
    for needle in ("clientsDlg", "clientsSection", "clientsTitle", "clientList", "XKeen"):
        assert needle not in html, needle
    # id не совпадает с hash представлений — браузер не будет скроллить к элементу
    assert 'id="overview"' not in html and 'id="settings"' not in html

    js = EXT_JS.read_text(encoding="utf-8")
    assert "const CARD =" not in js and "clientsSection" not in js
    assert "api.mount('dialogs', DIALOG)" in js and "api.open(openClients)" in js
    assert "api.mount('overview'" not in js and "api.on('refresh'" not in js
    assert "api.action('clientsOpen'" not in js
    dialog = re.search(r"const DIALOG = ([\s\S]*?);\n", js).group(1)
    assert '<dialog id="clientsDlg" aria-labelledby="clientsTitle" aria-describedby="clientsState">' in dialog, \
        "устройства управляются из нативного dialog"
    for needle in ('<h2 id="clientsTitle" tabindex="-1"', 'id="btnClientsCancel"',
                   'data-action="clientsClose"', 'id="clientsState"', 'id="clientList"',
                   'id="clientsWarn"', 'id="clientsMsg"', 'role="status"',
                   'data-action="clientsReload"', 'id="btnClientsReload"',
                   'class="edlg-head"', 'class="edlg-body"', 'class="edlg-foot"'):
        assert needle in dialog, needle
    # nonce-CSP: inline-обработчиков нет ни в разметке расширения
    assert not re.search(r'\son(click|change)=', dialog)
    assert "innerHTML" not in _ext_fn("init")
    # шаблон подключает скрипт и стили расширения после своих и только у загрузившихся
    assert re.search(r"\{% if e\.js %\}<script src=\"\{\{ url_for\('static', filename=e\.js, v=e\.version\) \}\}\"></script>",
                     html)
    assert "filename=ext.css, v=ext.version" in html


def test_ui_extension_js_contracts(app):
    js = EXT_JS.read_text(encoding="utf-8")
    for name in ("plural", "clientsStateText",
                 "clientByMac", "clientLocked", "clientBadges", "renderClientRow",
                 "renderClientList", "renderClients", "loadClients", "openClients",
                 "clientToggle", "init", "errorText"):
        assert _ext_fn(name), name
    init = _ext_fn("init")
    assert "api.mount('dialogs', DIALOG)" in init and "api.open(openClients)" in init
    assert "api.mount('overview'" not in init and "api.on('refresh'" not in init
    for act in ("clientsClose", "clientsReload"):
        assert f"api.action('{act}'," in init, act
    assert "api.action('clientsOpen'" not in init
    assert "api.on('offline', renderClients)" in init
    assert "NP.jget(NP.url(''))" in _ext_fn("loadClients")
    assert "clientsStateText(clientsData)" in _ext_fn("renderClientList")
    assert "if (!d.available)" in _ext_fn("clientsStateText")
    toggle = _ext_fn("clientToggle")
    assert "NP.jput(NP.url('/' + encodeURIComponent(mac)), {enabled: want})" in toggle
    assert "NP.askConfirm(" in toggle and "{ok: want ? 'Включить' : 'Выключить'}" in toggle
    assert "if (!ok) { input.checked = !want; return; }" in toggle   # отмена → чекбокс назад
    assert "await loadClients()" in toggle                           # состояние — с роутера
    # каждое переключение предупреждает о разрыве соединений устройства;
    # незарегистрированное при включении сначала регистрируется в Keenetic
    assert toggle.count("Его текущие соединения будут перезапущены.") == 1
    assert "не зарегистрировано в Keenetic — панель зарегистрирует его и включит XKeen." in toggle
    assert "зарегистрировано в Keenetic и ходит через XKeen" in toggle
    for key in ("keenetic unavailable", "keenetic token required", "keenetic policy not found",
                "xkeen not installed", "device not found",
                "invalid mac", "enabled must be true or false"):
        assert f"'{key}':" in js, key
    err = _ext_fn("errorText")
    assert "'keenetic rci refused: '" in err and "'keenetic config not saved: '" in err
    assert "Роутер отклонил команду. " in err and "конфигурация роутера не сохранилась" in err
    assert re.search(r"return null;\s+}$", err)          # чужое сообщение ядро переводит само
    # регистрация — последним выражением файла: register() зовёт init() сразу,
    # а state и разметка выше (let/const) должны быть уже объявлены
    assert js.rstrip().endswith("setup: init,\n  });\n})();")
    assert "const NP = NaivePanel.ext({" in js and js.index("const DIALOG =") < js.index("const NP =")

    # ядро: только хуки и реестр — ни одного знания о расширении
    core = UI_JS.read_text(encoding="utf-8")
    assert "extEmit('refresh')" in _core_fn("refreshAll")
    assert "extEmit('offline', on)" in _core_fn("setOffline")
    for needle in ("clients", "keenetic", "XKeen"):
        assert needle not in core, needle
    assert "const NaivePanel = Object.freeze({ext: NaivePanelExt});" in core
    for hook in ("on('refresh'", "on('offline'"):
        assert f"EXT_HOOKS.{hook[3:-1]}" not in core   # хуки — не по именам расширений


def test_ui_extension_css_uses_dialog_frame_and_tokens(app):
    css = EXT_CSS.read_text(encoding="utf-8")
    assert ".status-clients" not in css                  # карточки «Обзора» больше нет
    assert re.search(r"#clientsDlg\[open\] \{ display:flex; flex-direction:column; \}", css)
    assert re.search(r"@media \(max-width:800px\) \{[\s\S]*?"
                     r"#clientsDlg \{ position:fixed; inset:0; width:100%; height:100dvh;", css)
    assert re.search(r"ul\.clients \.client-row \{[^}]*min-height:44px", css)   # тап-цель
    assert re.search(r"#clientsWarn \{ color:var\(--warn\);", css)
    # ✕ и заголовок — те же объявления, что у диалогов ядра (styles.css): каркас
    # один, расширение приносит только свои селекторы
    core = UI_CSS.read_text(encoding="utf-8")

    def decls(pattern, text):
        return re.search(pattern, text, re.S).group(1).split()

    assert decls(r"#editorTitle \.close, #listenerDlg \.close \{([^}]*)\}", core) == \
        decls(r"#clientsDlg \.close \{([^}]*)\}", css)
    assert decls(r"#editorTitle, #listenerTitle \{([^}]*)\}", core) == \
        decls(r"#clientsTitle \{([^}]*)\}", css)
    assert "#clientsTitle:focus { outline:none; }" in css
    # стили расширения — только по токенам темы и каркасу ядра
    assert not re.search(r"#[0-9a-fA-F]{3,8}\b|rgba?\(", css), "в стилях расширения есть цвет мимо токенов"


# --- UI: поведение в node -----------------------------------------------------

def test_ui_clients_text_helpers(app, tmp_path):
    script = "\n".join(_ext_fn(name) for name in ("plural", "clientsStateText")) + """
console.log(JSON.stringify({
  plural: [22, 1, 2, 5, 11, 14, 21, 0].map(n => plural(n, ['устройств', 'устройство', 'устройства'])),
  state: [
    clientsStateText({available: false}),
    clientsStateText({available: true, state: 'ok', core: {running: true}}),
    clientsStateText({available: true, state: 'ok', core: {running: false}}),
    clientsStateText({available: true, state: 'no_policy'}),
    clientsStateText({available: true, state: 'error', error: 'auth'}),
    clientsStateText({available: true, state: 'error', error: 'unreachable'}),
    clientsStateText(null),
  ],
}));
"""
    out = _ui_node(tmp_path, script)
    assert out["plural"] == ["устройства", "устройство", "устройства", "устройств",
                             "устройств", "устройств", "устройство", "устройств"]
    unavailable, running, stopped, no_policy, auth, unreachable, empty = out["state"]
    assert "XKeen не установлен" in unavailable
    hint = "Отметьте устройства, которые должны ходить в интернет через XKeen. " \
        "Переключение перезапускает соединения устройства."
    assert running == hint
    assert stopped == hint               # предупреждение о ядре — отдельная строка
    assert "переключать нечего" in no_policy
    assert "NAIVEPANEL_KEENETIC_TOKEN" in auth and "Токены доступа" in auth
    assert "«Обновить»" in unreachable and "NAIVEPANEL_KEENETIC_TOKEN" not in unreachable
    assert empty == ""


def test_ui_client_row_renders_state_as_text_and_escapes(app, tmp_path):
    script = _escaper() + "\n" + """let offline = false;
const NP = {esc: escapeHtml, isOffline: () => offline};
""" + "\n".join(_ext_fn(name) for name in ("clientLocked", "clientBadges",
                                                   "renderClientRow")) + """
let clientsBusy = false;
const base = {mac: 'a4:cf:12:00:00:01', name: 'Phone', ip: '192.168.1.23', active: true,
              registered: true, access: true, schedule: '', policy: 'Policy0',
              policy_desc: 'XKeen', in_xkeen: true, conform: null};
const row = (over) => renderClientRow(Object.assign({}, base, over));
const busy = (over) => { clientsBusy = true; const r = row(over); clientsBusy = false; return r; };
const off = (over) => { offline = true; const r = row(over); offline = false; return r; };
console.log(JSON.stringify({
  inXkeen: row({}),
  direct: row({policy: '', policy_desc: '', in_xkeen: false}),
  otherPolicy: row({policy: 'Policy1', policy_desc: 'VPN', in_xkeen: false}),
  offlineRow: row({active: false, ip: ''}),
  denied: row({access: false}),
  unregistered: row({registered: false, in_xkeen: false, policy: '', policy_desc: ''}),
  schedule: row({schedule: 'Schedule1'}),
  xss: row({name: '<img src=x onerror=alert(1)>'}),
  busy: busy({}),
  busyUnregistered: busy({registered: false, in_xkeen: false, policy: '', policy_desc: ''}),
  offline: off({}),
}));
"""
    out = _ui_node(tmp_path, script)
    assert 'class="badge">через XKeen</span>' in out["inXkeen"]
    assert " checked" in out["inXkeen"] and "disabled" not in out["inXkeen"]
    assert 'aria-label="Phone — через XKeen"' in out["inXkeen"]
    assert ">напрямую</span>" in out["direct"] and " checked" not in out["direct"]
    assert ">VPN</span>" in out["otherPolicy"] and "XKeen</span>" not in out["otherPolicy"]
    assert "offline" in out["offlineRow"] and ">офлайн</span>" in out["offlineRow"]
    assert "192.168.1.23 · онлайн" in out["inXkeen"]
    assert "без доступа" in out["denied"] and "badge check fail" in out["denied"]
    # незарегистрированное доступно для включения: панель зарегистрирует его
    assert "не зарегистрировано" in out["unregistered"]
    assert "disabled" not in out["unregistered"]
    assert "панель зарегистрирует" in out["unregistered"]
    assert "только зарегистрированному" not in out["unregistered"]
    assert "расписание" in out["schedule"]
    assert "<img" not in out["xss"] and "&lt;img src=x onerror=alert(1)&gt;" in out["xss"]
    assert 'aria-label="&lt;img src=x onerror=alert(1)&gt; — через XKeen"' in out["xss"]
    assert "disabled" in out["busy"] and "disabled" in out["busyUnregistered"]
    assert "disabled" in out["offline"]   # PUT в полёте / нет связи


def test_ui_clients_dialog_flow(app, tmp_path):
    """Диалог на стабах: открытие при отсутствии XKeen/ошибке RCI, список,
    переключение, отмена, ошибка, offline и закрытый диалог."""
    script = _escaper() + "\n" + "\n".join(_ext_fn(name) for name in (
        "plural", "clientsStateText", "clientByMac", "clientLocked", "clientBadges",
        "renderClientRow", "renderClientList", "renderClients", "loadClients",
        "openClients", "clientToggle")) + """
const els = {}, focusLog = [];
function el(id) {
  if (!els[id]) {
    const e = {id, hidden: false, disabled: false, open: false, textContent: '', title: '',
               cls: new Set(), attrs: {}, renders: 0, _html: '', _q: null,
               classList: {toggle(c, on) { if (on) e.cls.add(c); else e.cls.delete(c); }},
               setAttribute(k, v) { e.attrs[k] = v; },
               showModal() { e.open = true; }, close() { e.open = false; },
               focus() { focusLog.push(id); },
               querySelector(sel) { return e._q ? e._q(sel) : null; }};
    Object.defineProperty(e, 'innerHTML', {get() { return e._html; },
                                           set(v) { e._html = v; e.renders++; }});
    els[id] = e;
  }
  return els[id];
}
let clientsData = null, clientsBusy = false, clientsOpening = false, offline = false;
let lastClientsKey = '';
const log = {puts: [], gets: 0, confirms: [], flashes: []};
let data = null, failGet = false, confirmAnswer = true, putFails = false, busySeen = null;
async function jget(url) {
  log.gets++;
  if (failGet) throw new Error('нет связи с панелью');
  return JSON.parse(JSON.stringify(data));
}
function jput(url, body) {
  busySeen = /data-client="a4:cf:12:00:00:02"[^>]*disabled/.test(el('clientList').innerHTML);
  log.puts.push([url, body]);
  return putFails ? Promise.reject(new Error('Роутер отклонил команду. x')) : Promise.resolve({});
}
const NP = {$: (id) => el(id), esc: escapeHtml, isOffline: () => offline,
            url: (path) => '/api/ext/clients' + path, jget, jput,
            askConfirm: (msg, opts) => { log.confirms.push([msg, opts]); return Promise.resolve(confirmAnswer); },
            flash: (msg, ok) => { log.flashes.push([msg, ok]); }};
const dev = (over) => Object.assign({mac: 'a4:cf:12:00:00:01', name: 'Phone', ip: '192.168.1.23',
  active: true, registered: true, access: true, schedule: '', policy: 'Policy0', policy_desc: 'XKeen',
  in_xkeen: true, conform: null}, over);
const dataOk = {available: true, state: 'ok', error: null, policy: {id: 'Policy0', description: 'xkeen'},
  core: {running: true}, counts: {total: 3, online: 2, in_xkeen: 1},
  devices: [dev({}),
            dev({mac: 'a4:cf:12:00:00:02', name: 'TV', ip: '', active: false, in_xkeen: false, policy: '', policy_desc: ''}),
            dev({mac: 'a4:cf:12:00:00:03', name: 'Tablet', registered: false, in_xkeen: false, policy: '', policy_desc: ''})]};
const out = {};
(async () => {
  // XKeen не установлен — диалог всё равно открывается и объясняет состояние
  data = {available: false, state: 'off', error: null, policy: null, core: {running: false},
          counts: {total: 0, online: 0, in_xkeen: 0}, devices: []};
  await openClients();
  out.absentOpen = el('clientsDlg').open;
  out.absentState = el('clientsState').textContent;
  out.absentListHidden = el('clientList').hidden === true;
  out.absentReloadEnabled = el('btnClientsReload').disabled === false;
  out.focusedTitle = focusLog.includes('clientsTitle');
  el('clientsDlg').close();

  // ошибка RCI (нет токена) — тоже открытый диалог с объяснением
  data = {available: true, state: 'error', error: 'auth', policy: null,
          core: {running: false}, counts: {total: 0, online: 0, in_xkeen: 0}, devices: []};
  await openClients();
  out.authState = el('clientsState').textContent;
  out.authListHidden = el('clientList').hidden === true;
  el('clientsDlg').close();

  // нормальный список устройств
  data = dataOk;
  await openClients();
  out.dialogOpen = el('clientsDlg').open === true;
  out.rows = (el('clientList').innerHTML.match(/<label /g) || []).length;
  out.head = el('clientList').innerHTML.includes('<span>Устройство</span><span>через XKeen</span></li>');
  out.stateText = el('clientsState').textContent;
  out.warnOff = el('clientsWarn').hidden === true && el('clientsWarn').textContent === '';
  out.unregisteredDisabled = /data-client="a4:cf:12:00:00:03"[^>]*disabled/.test(el('clientList').innerHTML);
  out.unregisteredEnabled = /data-client="a4:cf:12:00:00:03"/.test(el('clientList').innerHTML)
    && !out.unregisteredDisabled;
  const renders = el('clientList').renders;
  renderClients();
  out.noRerenderOnSameData = el('clientList').renders === renders;
  clientsData = Object.assign({}, dataOk, {core: {running: false}});
  lastClientsKey = '';
  renderClientList();
  out.warnOnWhenCoreStopped = el('clientsWarn').hidden === false
    && el('clientsWarn').textContent === 'Ядро XKeen не запущено: устройства в политике идут напрямую, минуя прокси.'
    && el('clientsState').textContent === out.stateText;
  clientsData = JSON.parse(JSON.stringify(dataOk));
  lastClientsKey = '';
  renderClientList();
  renderClients();
  offline = true;
  renderClients();
  out.offline = el('btnClientsReload').disabled === true
    && /data-client="a4:cf:12:00:00:01"[^>]*disabled/.test(el('clientList').innerHTML);
  offline = false;

  el('clientList')._q = (sel) => ({disabled: false, focus() { focusLog.push('input:' + sel); }});
  await clientToggle({dataset: {client: 'a4:cf:12:00:00:02'}, checked: true});
  out.confirmOn = log.confirms[0];
  out.put = log.puts[0];
  out.busyDisablesInputs = busySeen;
  out.msgOk = el('clientsMsg').textContent;
  out.flashOk = log.flashes[0];
  out.refocused = focusLog.includes('input:[data-client="a4:cf:12:00:00:02"]');
  out.busyCleared = clientsBusy === false;

  // включение незарегистрированного: подтверждение и итог говорят о регистрации
  log.confirms.length = 0; log.puts.length = 0; log.flashes.length = 0;
  el('clientList')._q = (sel) => ({disabled: false, focus() { focusLog.push('input:' + sel); }});
  await clientToggle({dataset: {client: 'a4:cf:12:00:00:03'}, checked: true});
  out.confirmUnregistered = log.confirms[0];
  out.putUnregistered = log.puts[0];
  out.msgUnregistered = el('clientsMsg').textContent;
  out.flashUnregistered = log.flashes[0];

  log.confirms.length = 0; log.puts.length = 0;
  confirmAnswer = false;
  const cancelled = {dataset: {client: 'a4:cf:12:00:00:01'}, checked: false};
  await clientToggle(cancelled);
  out.confirmOff = log.confirms[0];
  out.cancelReverts = cancelled.checked === true && log.puts.length === 0;
  confirmAnswer = true;

  const getsBefore = log.gets;
  putFails = true;
  await clientToggle({dataset: {client: 'a4:cf:12:00:00:02'}, checked: true});
  out.msgErr = el('clientsMsg').textContent;
  out.flashErr = log.flashes[log.flashes.length - 1];
  out.refetchAfterError = log.gets > getsBefore;
  putFails = false;

  clientsBusy = true;
  const guarded = {dataset: {client: 'a4:cf:12:00:00:02'}, checked: true};
  await clientToggle(guarded);
  out.busyGuard = guarded.checked === false;
  clientsBusy = false;

  // закрытый диалог renderClients не трогает
  el('clientsDlg').close();
  const rendersClosed = el('clientList').renders;
  renderClients();
  out.closedNoRender = el('clientList').renders === rendersClosed;
  // offline запрещает открытие из хаба
  offline = true;
  await openClients();
  out.openRefused = el('clientsDlg').open === false;
  offline = false;
  console.log(JSON.stringify(out));
})();
"""
    out = _ui_node(tmp_path, script)
    assert out["absentOpen"] is True and "XKeen не установлен" in out["absentState"]
    assert out["absentListHidden"] and out["absentReloadEnabled"]
    assert "NAIVEPANEL_KEENETIC_TOKEN" in out["authState"] and out["authListHidden"]
    assert out["focusedTitle"] and out["dialogOpen"]
    assert out["rows"] == 3 and out["head"]
    assert out["warnOff"] and out["warnOnWhenCoreStopped"]
    assert out["unregisteredEnabled"] and out["noRerenderOnSameData"]
    assert out["closedNoRender"] and out["openRefused"]
    assert out["stateText"].startswith("Отметьте устройства")
    msg, opts = out["confirmOn"]
    assert msg == ("Устройство «TV» будет ходить в интернет через XKeen.\n"
                   "Его текущие соединения будут перезапущены.")
    assert opts == {"ok": "Включить"}
    assert out["confirmUnregistered"] == [
        "Устройство «Tablet» не зарегистрировано в Keenetic — панель зарегистрирует "
        "его и включит XKeen.\nЕго текущие соединения будут перезапущены.",
        {"ok": "Включить"}]
    assert out["putUnregistered"] == [
        "/api/ext/clients/a4%3Acf%3A12%3A00%3A00%3A03", {"enabled": True}]
    assert out["msgUnregistered"] == "Устройство «Tablet» зарегистрировано в Keenetic и ходит через XKeen"
    assert out["flashUnregistered"] == [out["msgUnregistered"], True]
    assert out["confirmOff"][0].startswith("Устройство «Phone» будет ходить в интернет напрямую")
    assert out["confirmOff"][1] == {"ok": "Выключить"}
    # MAC уходит encodeURIComponent'ом, путь — из NP.url(): расширение не знает
    # своего id дважды; сервер получает MAC раскодированным
    assert out["put"] == ["/api/ext/clients/a4%3Acf%3A12%3A00%3A00%3A02", {"enabled": True}]
    assert out["busyDisablesInputs"] and out["busyCleared"] and out["refocused"]
    assert out["msgOk"] == "Устройство «TV» ходит через XKeen" and out["flashOk"] == [out["msgOk"], True]
    assert out["cancelReverts"]
    assert out["msgErr"] == "Роутер отклонил команду. x" and out["flashErr"] == [out["msgErr"], False]
    assert out["refetchAfterError"] and out["busyGuard"] and out["offline"]
