"""Клиенты роутера и политика XKeen: RCI-клиент, /api/clients и UI-контракты.

Роутер — заглушка tests/fake_rci.py: формы ответов сняты с Keenetic Ultra
(KN-1811, KeeneticOS 5.02.C.2.0-1), поведение записи — с теста переключения на
нём. MAC устройств синтетические.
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
UI_JS = APP_DIR / "panel" / "static" / "app.js"
UI_CSS = APP_DIR / "panel" / "static" / "styles.css"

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
def client(app):
    return app.app.test_client()


@pytest.fixture()
def rci(app, tmp_path, monkeypatch):
    """XKeen «установлен», RCI — заглушка в потоке теста; токена нет."""
    fake = FakeRci().start()
    xkeen = tmp_path / "xkeen"
    xkeen.write_text("", encoding="utf-8")
    monkeypatch.setattr(app.kn, "XKEEN_BIN", xkeen)
    monkeypatch.setattr(app.kn, "XKEEN_JSON", tmp_path / "xkeen.json")
    monkeypatch.setattr(app.kn, "STATE_FILE", tmp_path / "keenetic-state.json")
    monkeypatch.setattr(app.kn, "RCI_BASE", fake.base)
    monkeypatch.setattr(app.kn, "_CACHE", {"at": 0.0, "data": None})
    monkeypatch.setattr(app.kn, "_pidof", lambda name: "4242" if name == "xray" else "")
    monkeypatch.delenv("NAIVEPANEL_KEENETIC_TOKEN", raising=False)
    yield fake
    fake.stop()


def _toggle(client, mac, enabled, headers=CSRF):
    return client.put(f"/api/clients/{mac}", json={"enabled": enabled}, headers=headers)


def _get(client):
    assert client.get("/api/clients").status_code == 200
    return client.get("/api/clients").get_json()


def _device(data, mac):
    return next(d for d in data["devices"] if d["mac"] == mac)


def _state(app):
    path = app.kn.STATE_FILE
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {"devices": {}}


def _fresh(app):
    """Сбросить 2-секундный кэш снимка: заглушку поменяли — читаем заново."""
    app.kn._CACHE["at"] = 0.0


def _host_cmd(mac, **fields):
    return [{"ip": {"hotspot": {"host": dict({"mac": mac}, **fields)}}}]


_SAVE = [{"system": {"configuration": {"save": {}}}}]


def _closed_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


# --- Без XKeen / недоступный роутер --------------------------------------------

def test_clients_absent_without_xkeen(app, client, monkeypatch, tmp_path):
    monkeypatch.setattr(app.kn, "XKEEN_BIN", tmp_path / "no-xkeen")
    r = client.get("/api/clients")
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


def test_unreachable_router_is_reported_not_raised(app, rci, client, monkeypatch):
    monkeypatch.setattr(app.kn, "RCI_BASE", f"http://127.0.0.1:{_closed_port()}")
    r = client.get("/api/clients")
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
    assert not app.kn.STATE_FILE.exists()


def test_snapshot_cache_and_isolated_copies(app, rci, client):
    client.get("/api/clients")
    client.get("/api/clients")
    assert len(rci.requests) == 3        # policies + живой список + running-config
    app.kn.api_snapshot(force=True)
    assert len(rci.requests) == 6
    # кэш отдаёт копию: правка ответа не отравляет следующий
    first = app.kn.api_snapshot()
    first["devices"].clear()
    first["counts"]["total"] = 0
    again = app.kn.api_snapshot()
    assert len(again["devices"]) == 10 and again["counts"]["total"] == 10


# --- Снимок --------------------------------------------------------------------

def test_snapshot_devices_counts_and_order(rci, client):
    r = client.get("/api/clients")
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


def test_policy_lookup_is_by_description_not_by_id(app, rci, client):
    # имя политики XKeen ищется по description без учёта регистра, не по PolicyN
    rci.policies = {"Policy7": {"description": " MyProxy "},
                    "Policy0": {"description": "Something else"}}
    rci.rc[PHONE]["policy"] = "Policy7"
    app.kn.XKEEN_JSON.write_text('{"xkeen": {"policy_name": "myproxy"}}', encoding="utf-8")
    data = _get(client)
    assert data["policy"] == {"id": "Policy7", "description": "myproxy"}
    phone = _device(data, PHONE)
    assert phone["policy"] == "Policy7" and phone["in_xkeen"] is True
    assert phone["policy_desc"] == " MyProxy "
    # xkeen.json с комментариями и висячей запятой (JSONC); токен — из него же
    app.kn.XKEEN_JSON.write_text(
        '{\n  // политика\n  "xkeen": {"policy_name": "myproxy", "rci_token": "json-token-42",},\n}\n',
        encoding="utf-8")
    rci.token = "json-token-42"
    seen = len(rci.requests)
    _fresh(app)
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


def test_bad_replies_are_errors_not_crashes(app, rci, client):
    rci.raw_get["/rci/show/ip/policy"] = '"not-an-object"'   # политики не разобрались
    data = _get(client)
    assert data["state"] == "no_policy"                      # переключателей нет
    rci.raw_get.clear()
    rci.raw_get["/rci/show/ip/hotspot"] = "<html>login</html>"   # не JSON на чтение
    _fresh(app)
    data = _get(client)
    assert data["state"] == "error" and data["error"] == "unreachable"
    rci.raw_get.clear()
    rci.garbage = True                                       # не JSON на запись
    _fresh(app)
    r = _toggle(client, LAPTOP, True)
    assert r.status_code == 502
    assert r.get_json()["error"] == "keenetic rci refused: non-JSON reply on /rci/"
    assert not app.kn.STATE_FILE.exists()


# --- Токен -----------------------------------------------------------------------

def test_token_from_env_is_sent_and_wins_over_xkeen_json(app, rci, client, monkeypatch):
    rci.token = "env-token-123"
    app.kn.XKEEN_JSON.write_text('{"xkeen": {"rci_token": "json-token-42"}}', encoding="utf-8")
    monkeypatch.setenv("NAIVEPANEL_KEENETIC_TOKEN", "env-token-123")
    r = client.get("/api/clients")
    assert r.status_code == 200 and r.get_json()["state"] == "ok"
    assert set(rci.sent_tokens()) == {"env-token-123"}
    assert "env-token-123" not in r.get_data(as_text=True)


def test_token_from_xkeen_json_is_used_when_env_is_empty(app, rci, client):
    rci.token = "json-token-42"
    app.kn.XKEEN_JSON.write_text('{"xkeen": {"rci_token": "json-token-42"}}', encoding="utf-8")
    assert _get(client)["state"] == "ok"
    assert set(rci.sent_tokens()) == {"json-token-42"}


def test_token_with_illegal_characters_is_not_sent(rci, client, monkeypatch):
    # токен идёт в HTTP-заголовок: CR/LF/пробелы не должны доходить до запроса
    monkeypatch.setenv("NAIVEPANEL_KEENETIC_TOKEN", "bad token\r\nX-Injected: 1")
    assert _get(client)["state"] == "ok"    # заглушка без токена отвечает и так
    assert set(rci.sent_tokens()) == {None}


def test_auth_required_is_explained(app, rci, client, caplog):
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


def test_rejected_token_never_reaches_logs_or_responses(app, rci, client, monkeypatch, caplog):
    monkeypatch.setenv("NAIVEPANEL_KEENETIC_TOKEN", "rejected-token-77")
    rci.token = "other-token"
    with caplog.at_level("DEBUG"):
        data = _get(client)
        put = _toggle(client, LAPTOP, True)
    for text in (caplog.text, json.dumps(data), put.get_data(as_text=True)):
        assert "rejected-token-77" not in text
    assert put.get_json()["error"] == "keenetic token required"


def test_token_key_is_allowed_in_panel_conf(app, tmp_path, monkeypatch):
    saved = dict(os.environ)
    try:
        conf = tmp_path / "panel.conf"
        conf.write_text('NAIVEPANEL_KEENETIC_TOKEN="from-conf-token"\n', encoding="utf-8")
        monkeypatch.setenv("NAIVEPANEL_CONF", str(conf))
        importlib.reload(app)
        assert os.environ["NAIVEPANEL_KEENETIC_TOKEN"] == "from-conf-token"
        assert "NAIVEPANEL_KEENETIC_TOKEN" not in app._CONF_SKIPPED
        assert app.kn._token() == "from-conf-token"
    finally:
        os.environ.clear()
        os.environ.update(saved)


# --- Переключение ---------------------------------------------------------------

def test_enable_writes_policy_and_saves(app, rci, client):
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
    assert _state(app)["devices"] == {LAPTOP: {"conform": True, "policy": ""}}
    assert oct(app.kn.STATE_FILE.stat().st_mode & 0o777) == "0o600"
    # снимок больше не из кэша: устройство уже в политике
    assert _device(_get(client), LAPTOP)["in_xkeen"] is True
    last = json.loads(app.cfg.PANEL_AUDIT.read_text(encoding="utf-8").splitlines()[-1])
    assert last["event"] == "clients.policy"
    assert last["mac"] == LAPTOP and last["enabled"] is True


def test_disable_restores_remembered_conform(app, rci, client):
    original = dict(rci.rc[LAPTOP])
    assert _toggle(client, LAPTOP, True).status_code == 200
    done = len(rci.posts())
    r = _toggle(client, LAPTOP, False)
    assert r.status_code == 200 and r.get_json()["enabled"] is False
    # политика снята, conform возвращён (роутер сам его не возвращает), save
    assert rci.posts()[done:] == [_host_cmd(LAPTOP, policy={"no": True}),
                          _host_cmd(LAPTOP, conform=True), _SAVE]
    assert rci.rc[LAPTOP] == original
    assert LAPTOP not in _state(app)["devices"]
    assert rci.sc == rci.rc
    last = json.loads(app.cfg.PANEL_AUDIT.read_text(encoding="utf-8").splitlines()[-1])
    assert last["enabled"] is False


def test_disable_restores_previous_other_policy(app, rci, client):
    assert _toggle(client, CONSOLE, True).status_code == 200
    assert _state(app)["devices"] == {CONSOLE: {"conform": None, "policy": "Policy1"}}
    done = len(rci.posts())
    assert _toggle(client, CONSOLE, False).status_code == 200
    assert rci.posts()[done:] == [_host_cmd(CONSOLE, policy="Policy1"), _SAVE]
    assert rci.rc[CONSOLE] == {"mac": CONSOLE, "access": "permit", "policy": "Policy1"}
    assert CONSOLE not in _state(app)["devices"]


def test_disable_without_memory_sets_conform_like_keenetic_ui(app, rci, client):
    # файла-памяти нет (устройство включали в веб-интерфейсе) — как Keenetic
    assert _toggle(client, PHONE, False).status_code == 200
    assert rci.posts() == [_host_cmd(PHONE, policy={"no": True}),
                          _host_cmd(PHONE, conform=True), _SAVE]
    assert rci.rc[PHONE] == {"mac": PHONE, "access": "permit", "policy": False,
                             "conform": True}


def test_disable_keeps_absent_conform_absent(app, rci, client):
    # у устройства не было ни политики, ни conform — таким и должно остаться
    assert _toggle(client, NAS, True).status_code == 200
    assert _state(app)["devices"] == {NAS: {"conform": None, "policy": ""}}
    done = len(rci.posts())
    assert _toggle(client, NAS, False).status_code == 200
    assert rci.posts()[done:] == [_host_cmd(NAS, policy={"no": True}), _SAVE]
    assert rci.rc[NAS] == {"mac": NAS, "access": "permit", "policy": False}


def test_disable_leaves_existing_conform_alone(app, rci, client):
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
    r = client.put("/api/clients/not-a-mac", json={"enabled": True}, headers=CSRF)
    assert r.status_code == 400 and r.get_json()["error"] == "invalid mac"
    r = _toggle(client, "aa:bb:cc:dd:ee:ff", True)
    assert r.status_code == 404 and r.get_json()["error"] == "device not found"
    r = _toggle(client, TABLET, True)
    assert r.status_code == 409 and r.get_json()["error"] == "device is not registered"
    for body in ({}, {"enabled": "yes"}, {"enabled": 1}, None):
        r = client.put(f"/api/clients/{LAPTOP}", json=body, headers=CSRF)
        assert r.status_code == 400, body
        assert r.get_json()["error"] == "enabled must be true or false"
    assert rci.posts() == []
    # MAC в URL регистронезависим; закодированные двоеточия (encodeURIComponent
    # на фронте) раскодируются маршрутом
    r = client.put("/api/clients/" + LAPTOP.upper().replace(":", "%3A"),
                   json={"enabled": True}, headers=CSRF)
    assert r.status_code == 200 and r.get_json()["device"]["mac"] == LAPTOP


def test_toggle_requires_csrf_header(rci, client):
    r = client.put(f"/api/clients/{LAPTOP}", json={"enabled": True})
    assert r.status_code == 403
    assert rci.posts() == []


def test_refused_write_leaves_device_alone(app, rci, client):
    rci.mode = "refuse"
    r = _toggle(client, LAPTOP, True)
    assert r.status_code == 502
    assert r.get_json()["error"] == "keenetic rci refused: refused by fake"
    assert rci.rc[LAPTOP]["policy"] is False
    assert not app.kn.STATE_FILE.exists()    # включить не вышло — память не нужна
    # отказ при выключении: состояние устройства не изменилось — память остаётся
    rci.mode = "ok"
    assert _toggle(client, LAPTOP, True).status_code == 200
    rci.mode = "refuse"
    r = _toggle(client, LAPTOP, False)
    assert r.status_code == 502
    assert rci.rc[LAPTOP]["policy"] == "Policy0"
    assert LAPTOP in _state(app)["devices"]


def test_silent_write_is_treated_as_refused(app, rci, client):
    rci.mode = "silent"                      # 200 и «accepted», но эффекта нет
    r = _toggle(client, LAPTOP, True)
    assert r.status_code == 502
    assert "did not change" in r.get_json()["error"]
    assert rci.rc[LAPTOP]["policy"] is False
    assert not app.kn.STATE_FILE.exists()


def test_save_refused_reports_unsaved_but_keeps_toggle(app, rci, client):
    rci.save_refused = True
    r = _toggle(client, LAPTOP, True)
    assert r.status_code == 502
    assert r.get_json()["error"] == "keenetic config not saved: flash is full"
    # политика применена в running-config, но не сохранена — говорим именно об этом
    assert rci.rc[LAPTOP]["policy"] == "Policy0"
    assert rci.sc[LAPTOP]["policy"] is False
    assert LAPTOP in _state(app)["devices"]
    assert _device(_get(client), LAPTOP)["in_xkeen"] is True


def test_save_silent_is_detected_by_startup_config(app, rci, client):
    rci.sc_stale = True                      # save отвечает «saving», но не сохраняет
    r = _toggle(client, LAPTOP, True)
    assert r.status_code == 502
    assert r.get_json()["error"] == (
        "keenetic config not saved: startup-config differs from running-config")
    # когда роутер не отдаёт startup-config — верим ответу на save
    rci.sc_stale = False
    rci.sc_available = False
    assert _toggle(client, LAPTOP, False).status_code == 200


def test_unreachable_during_save_is_reported_as_unsaved(app, rci, client, monkeypatch):
    # политика применена, потом RCI умер: честнее «не сохранено», а не «недоступен»
    assert _toggle(client, LAPTOP, True).status_code == 200
    real = app.kn._call

    def flaky(path, payload=None):
        if path == "/rci/" and payload and "system" in payload[0]:
            raise app.kn.RciError("unreachable", "URLError")
        return real(path, payload)
    monkeypatch.setattr(app.kn, "_call", flaky)
    r = _toggle(client, LAPTOP, False)
    assert r.status_code == 502
    assert r.get_json()["error"] == "keenetic config not saved: URLError"
    assert rci.rc[LAPTOP]["policy"] is False     # политика-то снята


def test_lost_write_reply_is_resolved_by_readback(app, rci, client, monkeypatch):
    # обрыв после записи: команда могла примениться — решает чтение, а не догадка
    real = app.kn._post

    def lost(cmds):
        real(cmds)                       # роутер применил…
        raise app.kn.RciError("unreachable", "connection reset")   # …но ответ не дошёл
    monkeypatch.setattr(app.kn, "_post", lost)
    r = _toggle(client, LAPTOP, True)
    assert r.status_code == 200 and r.get_json()["enabled"] is True
    assert rci.rc[LAPTOP]["policy"] == "Policy0" and rci.saves == 1
    assert LAPTOP in _state(app)["devices"]


def test_state_file_survives_corruption(app, rci, client):
    app.kn.STATE_FILE.write_text("{not json", encoding="utf-8")
    assert _toggle(client, PHONE, False).status_code == 200
    assert rci.posts() == [_host_cmd(PHONE, policy={"no": True}),
                          _host_cmd(PHONE, conform=True), _SAVE]


def test_core_state_from_pidof(app, rci, client, monkeypatch):
    monkeypatch.setattr(app.kn, "_pidof", lambda name: "")
    assert _get(client)["core"] == {"running": False}
    monkeypatch.setattr(app.kn, "_pidof", lambda name: "7 9" if name == "mihomo" else "")
    _fresh(app)
    assert _get(client)["core"] == {"running": True}


def test_pidof_tries_path_then_absolute_candidates(app, monkeypatch):
    seen = []

    def fake_run(cmd, **kw):
        seen.append(cmd)
        found = cmd[0] == "/bin/pidof"
        return subprocess.CompletedProcess(cmd, 0 if found else 1, stdout="123\n" if found else "")
    monkeypatch.setattr(app.kn.subprocess, "run", fake_run)
    assert app.kn._pidof("xray") == "123"
    assert seen == [["pidof", "xray"], ["/opt/bin/pidof", "xray"], ["/bin/pidof", "xray"]]


def test_pidof_survives_missing_binary_and_timeout(app, monkeypatch):
    def missing(cmd, **kw):
        raise OSError("no such file")
    monkeypatch.setattr(app.kn.subprocess, "run", missing)
    assert app.kn._pidof("xray") == ""

    def slow(cmd, **kw):
        raise subprocess.TimeoutExpired(cmd, 5)
    monkeypatch.setattr(app.kn.subprocess, "run", slow)
    assert app.kn._pidof("xray") == ""


# --- UI: строковые контракты ------------------------------------------------

def _ui_html() -> str:
    return "\n".join(f.read_text(encoding="utf-8") for f in (UI_HTML, UI_JS, UI_CSS))


def _ui_fn(html: str, name: str) -> str:
    m = re.search(rf"(?:async )?function {re.escape(name)}\(.*?\n\}}", html, re.S)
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


# --- UI: строковые контракты ------------------------------------------------

def test_ui_clients_block_lives_on_overview_not_in_nav(app):
    html = UI_HTML.read_text(encoding="utf-8")
    overview = re.search(r'<section[^>]*id="sec-overview"[\s\S]*?</section>', html).group(0)
    assert 'id="clientsSection"' in overview         # карточка «Обзора», не шестой раздел
    assert len(re.findall(r'<a [^>]*data-view="', html)) == 5   # лента навигации не растёт
    sec = re.search(r'<div class="status-clients panel-section" id="clientsSection" hidden>'
                    r'[\s\S]*?<div class="hint" id="clientsInfo">[\s\S]*?</div>\s*</div>', html)
    assert sec, "блок устройств скрыт, пока /api/clients не подтвердил XKeen"
    assert 'data-action="clientsOpen"' in sec.group(0) and 'id="btnClients"' in sec.group(0)
    dlg = re.search(r'<dialog id="clientsDlg" aria-labelledby="clientsTitle"[\s\S]*?</dialog>', html)
    assert dlg, "устройства управляются из нативного dialog"
    body = dlg.group(0)
    for needle in ('<h2 id="clientsTitle" tabindex="-1"', 'id="btnClientsCancel"',
                   'data-action="clientsClose"', 'id="clientsState"', 'id="clientList"',
                   'id="clientsWarn"', 'id="clientsMsg"', 'role="status"',
                   'data-action="clientsReload"', 'id="btnClientsReload"',
                   'class="edlg-head"', 'class="edlg-body"', 'class="edlg-foot"'):
        assert needle in body, needle
    # подсказка — описание диалога для скринридера; предупреждение о ядре — отдельная строка
    assert 'aria-describedby="clientsState"' in body
    # nonce-CSP: inline-обработчиков в новых элементах нет
    assert not re.search(r'\son(click|change)=', sec.group(0) + body)
    # id не совпадает с hash представлений — браузер не будет скроллить к элементу
    assert 'id="overview"' not in html and 'id="settings"' not in html


def test_ui_clients_js_contracts(app):
    js = UI_JS.read_text(encoding="utf-8")
    for name in ("plural", "clientsInfoText", "clientsInfoTitle", "clientsStateText",
                 "clientByMac", "clientLocked", "clientBadges", "renderClientRow",
                 "renderClientList", "renderClients", "loadClients", "openClients",
                 "clientToggle"):
        assert f"function {name}(" in js, name
    actions = re.search(r"const ACTIONS = \{[\s\S]*?\n\};", js).group(0)
    for act in ("clientsOpen", "clientsClose", "clientsReload"):
        assert f"{act}:" in actions, act
    assert "jget('/api/clients')" in js
    assert "loadClients()" in _ui_fn(js, "refreshAll")
    assert "loadClients" not in _ui_fn(js, "pollStatus")      # RCI вне 3-секундного опроса
    toggle = _ui_fn(js, "clientToggle")
    assert "jput('/api/clients/' + encodeURIComponent(mac), {enabled: want})" in toggle
    assert "askConfirm(" in toggle and "{ok: want ? 'Включить' : 'Выключить'}" in toggle
    assert "if (!ok) { input.checked = !want; return; }" in toggle   # отмена → чекбокс назад
    assert "await loadClients()" in toggle                           # состояние — с роутера
    # каждое переключение предупреждает о разрыве соединений устройства
    assert toggle.count("Его текущие соединения будут перезапущены.") == 2
    assert "renderClients(clientsData)" in _ui_fn(js, "setOffline")
    for key in ("keenetic unavailable", "keenetic token required", "keenetic policy not found",
                "xkeen not installed", "device not found", "device is not registered",
                "invalid mac", "enabled must be true or false"):
        assert f"'{key}':" in js, key
    ru = _ui_fn(js, "ruError")
    assert "'keenetic rci refused: '" in ru and "'keenetic config not saved: '" in ru
    assert "Роутер отклонил команду. " in ru and "конфигурация роутера не сохранилась" in ru


def test_ui_clients_css_uses_dialog_frame_and_tokens(app):
    css = UI_CSS.read_text(encoding="utf-8")
    assert re.search(r"#clientsDlg\[open\] \{ display:flex; flex-direction:column; \}", css)
    assert re.search(r"@media \(max-width:800px\) \{[\s\S]*?"
                     r"#clientsDlg \{ position:fixed; inset:0; width:100%; height:100dvh;", css)
    assert re.search(r"ul\.clients \.client-row \{[^}]*min-height:44px", css)   # тап-цель
    assert re.search(r"#clientsWarn \{ color:var\(--warn\);", css)
    # правила списка устройств — только по токенам
    block = css[css.index("/* Устройства роутера"):css.index("#confirmMsg {")]
    assert not re.search(r"#[0-9a-fA-F]{3,8}\b|rgba?\(|\b\d+px [^;]*#[0-9a-fA-F]", block), block


# --- UI: поведение в node -----------------------------------------------------

def test_ui_clients_text_helpers(app, tmp_path):
    js = UI_JS.read_text(encoding="utf-8")
    script = "\n".join(_ui_fn(js, name) for name in ("plural", "clientsInfoText",
                                                     "clientsStateText")) + """
const counts = (total, in_xkeen) => ({total, in_xkeen});
console.log(JSON.stringify({
  plural: [22, 1, 2, 5, 11, 14, 21, 0].map(n => plural(n, ['устройств', 'устройство', 'устройства'])),
  info: [
    clientsInfoText(null),
    clientsInfoText({available: false}),
    clientsInfoText({available: true, state: 'ok', counts: counts(22, 12)}),
    clientsInfoText({available: true, state: 'ok', counts: counts(1, 0)}),
    clientsInfoText({available: true, state: 'ok', counts: counts(2, 2)}),
    clientsInfoText({available: true, state: 'no_policy'}),
    clientsInfoText({available: true, state: 'error', error: 'auth'}),
    clientsInfoText({available: true, state: 'error', error: 'unreachable'}),
  ],
  state: [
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
    assert out["info"] == [
        "", "",
        "в сети: 22 устройства · через XKeen: 12",
        "в сети: 1 устройство · через XKeen: 0",
        "в сети: 2 устройства · через XKeen: 2",
        "XKeen проксирует всех устройств — политики доступа в роутере нет",
        "XKeen: API роутера требует токен доступа",
        "XKeen: API роутера не отвечает",
    ]
    running, stopped, no_policy, auth, unreachable, empty = out["state"]
    hint = "Отметьте устройства, которые должны ходить в интернет через XKeen. " \
        "Переключение перезапускает соединения устройства."
    assert running == hint
    assert stopped == hint               # предупреждение о ядре — отдельная строка
    assert "переключать нечего" in no_policy
    assert "NAIVEPANEL_KEENETIC_TOKEN" in auth and "Токены доступа" in auth
    assert "«Обновить»" in unreachable and "NAIVEPANEL_KEENETIC_TOKEN" not in unreachable
    assert empty == ""


def test_ui_client_row_renders_state_as_text_and_escapes(app, tmp_path):
    html = _ui_html()
    script = re.search(r"^function escapeHtml\(.*$", html, re.M).group(0) + "\n" + \
        "\n".join(_ui_fn(html, name) for name in ("clientLocked", "clientBadges",
                                                   "renderClientRow")) + """
let clientsBusy = false, offline = false;
const base = {mac: 'a4:cf:12:00:00:01', name: 'Phone', ip: '192.168.1.23', active: true,
              registered: true, access: true, schedule: '', policy: 'Policy0',
              policy_desc: 'XKeen', in_xkeen: true, conform: null};
const row = (over) => renderClientRow(Object.assign({}, base, over));
const busy = (over) => { clientsBusy = true; const r = row(over); clientsBusy = false; return r; };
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
    assert "не зарегистрировано" in out["unregistered"] and "disabled" in out["unregistered"]
    assert "расписание" in out["schedule"]
    assert "<img" not in out["xss"] and "&lt;img src=x onerror=alert(1)&gt;" in out["xss"]
    assert 'aria-label="&lt;img src=x onerror=alert(1)&gt; — через XKeen"' in out["xss"]
    assert "disabled" in out["busy"]                     # пока летит PUT — чекбоксы выключены


def test_ui_clients_dialog_flow(app, tmp_path):
    """Диалог на стабах: карточка, открытие, переключение, отмена, ошибка, offline."""
    html = _ui_html()
    script = re.search(r"^function escapeHtml\(.*$", html, re.M).group(0) + "\n" + \
        "\n".join(_ui_fn(html, name) for name in (
            "plural", "clientsInfoText", "clientsInfoTitle", "clientsStateText",
            "clientByMac", "clientLocked", "clientBadges", "renderClientRow",
            "renderClientList", "renderClients", "loadClients", "openClients",
            "clientToggle")) + """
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
const $ = (id) => el(id);
let clientsData = null, clientsBusy = false, clientsOpening = false, offline = false;
let lastClientsInfo = '', lastClientsKey = '';
const log = {puts: [], gets: 0, confirms: [], flashes: []};
let opening = null;   // что с кнопкой-триггером во время загрузки диалога
const jgetReal = async (url) => { log.gets++; return Promise.resolve(JSON.parse(JSON.stringify(data))); };
let confirmAnswer = true, putFails = false, busySeen = null;
const askConfirm = (msg, opts) => { log.confirms.push([msg, opts]); return Promise.resolve(confirmAnswer); };
const flash = (msg, ok) => { log.flashes.push([msg, ok]); };
const jget = async (url) => {
  opening = {disabled: el('btnClients').disabled};
  return jgetReal(url);
};
const jput = (url, body) => {
  busySeen = /data-client="a4:cf:12:00:00:02"[^>]*disabled/.test(el('clientList').innerHTML);
  log.puts.push([url, body]);
  return putFails ? Promise.reject(new Error('Роутер отклонил команду. x')) : Promise.resolve({});
};
const dev = (over) => Object.assign({mac: 'a4:cf:12:00:00:01', name: 'Phone', ip: '192.168.1.23',
  active: true, registered: true, access: true, schedule: '', policy: 'Policy0', policy_desc: 'XKeen',
  in_xkeen: true, conform: null}, over);
const data = {available: true, state: 'ok', error: null, policy: {id: 'Policy0', description: 'xkeen'},
  core: {running: true}, counts: {total: 3, online: 2, in_xkeen: 1},
  devices: [dev({}),
            dev({mac: 'a4:cf:12:00:00:02', name: 'TV', ip: '', active: false, in_xkeen: false, policy: '', policy_desc: ''}),
            dev({mac: 'a4:cf:12:00:00:03', name: 'Tablet', registered: false, in_xkeen: false, policy: '', policy_desc: ''})]};
const out = {};
(async () => {
  renderClients({available: false, state: 'off', devices: []});
  out.hiddenWhenAbsent = el('clientsSection').hidden === true;
  renderClients(data);
  out.info = el('clientsInfo').textContent;
  out.title = el('clientsInfo').title;
  out.shown = el('clientsSection').hidden === false && el('btnClients').hidden === false;
  out.listUntouchedWhileClosed = el('clientList').renders === 0;
  renderClients(Object.assign({}, data, {state: 'no_policy', policy: null}));
  out.noPolicy = el('btnClients').hidden === true && el('clientsInfo').textContent;
  el('btnClients').focused = true;
  await openClients();
  out.triggerKeepsFocus = opening && opening.disabled === false;
  out.dialogOpen = el('clientsDlg').open === true;
  out.stateText = el('clientsState').textContent;
  out.warnOff = el('clientsWarn').hidden === true && el('clientsWarn').textContent === '';
  out.rows = (el('clientList').innerHTML.match(/<label /g) || []).length;
  out.head = el('clientList').innerHTML.includes('<span>Устройство</span><span>через XKeen</span></li>');
  out.unregisteredDisabled = /data-client="a4:cf:12:00:00:03"[^>]*disabled/.test(el('clientList').innerHTML);
  out.focusedTitle = focusLog.includes('clientsTitle');
  const renders = el('clientList').renders;
  renderClients(JSON.parse(JSON.stringify(data)));
  out.noRerenderOnSameData = el('clientList').renders === renders;
  renderClients(Object.assign({}, data, {core: {running: false}}));
  out.warnOnWhenCoreStopped = el('clientsWarn').hidden === false
    && el('clientsWarn').textContent === 'Ядро XKeen не запущено: устройства в политике идут напрямую, минуя прокси.'
    && el('clientsState').textContent === out.stateText;
  renderClients(Object.assign({}, data, {core: {running: false}, state: 'error', error: 'auth'}));
  out.warnOnlyWhenReady = el('clientsWarn').hidden === true;
  renderClients(JSON.parse(JSON.stringify(data)));

  el('clientList')._q = (sel) => ({disabled: false, focus() { focusLog.push('input:' + sel); }});
  await clientToggle({dataset: {client: 'a4:cf:12:00:00:02'}, checked: true});
  out.confirmOn = log.confirms[0];
  out.put = log.puts[0];
  out.busyDisablesInputs = busySeen;
  out.msgOk = el('clientsMsg').textContent;
  out.flashOk = log.flashes[0];
  out.refocused = focusLog.includes('input:[data-client="a4:cf:12:00:00:02"]');
  out.busyCleared = clientsBusy === false;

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

  offline = true;
  renderClients(JSON.parse(JSON.stringify(data)));
  out.offline = el('btnClients').disabled === true
    && /data-client="a4:cf:12:00:00:01"[^>]*disabled/.test(el('clientList').innerHTML);
  offline = false;
  console.log(JSON.stringify(out));
})();
"""
    out = _ui_node(tmp_path, script)
    assert out["hiddenWhenAbsent"] and out["shown"] and out["listUntouchedWhileClosed"]
    assert out["info"] == "в сети: 3 устройства · через XKeen: 1"
    assert "напрямую" in out["title"] and "не запущено" not in out["title"]
    assert out["noPolicy"] == "XKeen проксирует всех устройств — политики доступа в роутере нет"
    assert out["triggerKeepsFocus"]                      # disabled на триггере роняет фокус в body
    assert out["dialogOpen"] and out["rows"] == 3 and out["head"]
    assert out["warnOff"] and out["warnOnWhenCoreStopped"] and out["warnOnlyWhenReady"]
    assert out["unregisteredDisabled"] and out["focusedTitle"] and out["noRerenderOnSameData"]
    assert out["stateText"].startswith("Отметьте устройства")
    msg, opts = out["confirmOn"]
    assert msg == ("Устройство «TV» будет ходить в интернет через XKeen.\n"
                   "Его текущие соединения будут перезапущены.")
    assert opts == {"ok": "Включить"}
    assert out["confirmOff"][0].startswith("Устройство «Phone» будет ходить в интернет напрямую")
    assert out["confirmOff"][1] == {"ok": "Выключить"}
    # MAC уходит encodeURIComponent'ом — сервер получает его раскодированным
    assert out["put"] == ["/api/clients/a4%3Acf%3A12%3A00%3A00%3A02", {"enabled": True}]
    assert out["busyDisablesInputs"] and out["busyCleared"] and out["refocused"]
    assert out["msgOk"] == "Устройство «TV» ходит через XKeen" and out["flashOk"] == [out["msgOk"], True]
    assert out["cancelReverts"]
    assert out["msgErr"] == "Роутер отклонил команду. x" and out["flashErr"] == [out["msgErr"], False]
    assert out["refetchAfterError"] and out["busyGuard"] and out["offline"]
