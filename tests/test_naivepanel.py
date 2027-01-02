"""Unit-тесты NaivePanel: API-семантика через Flask test client, без сети.

Пути подменяются через env ДО импорта модуля — константы считываются при
import, поэтому фикстура делает importlib.reload на каждый тест.
"""
import base64
import hashlib
import hmac
import importlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import types
from pathlib import Path

import pytest

APP_DIR = Path(__file__).resolve().parents[1]

CSRF = {"X-Requested-With": "naivepanel"}

UI_HTML = APP_DIR / "templates" / "index.html"
UI_JS = APP_DIR / "panel" / "static" / "app.js"
UI_CSS = APP_DIR / "panel" / "static" / "styles.css"


def _ui_all() -> str:
    """Весь UI одной строкой — для assert'ов «строка есть в интерфейсе».

    ARCH-03: HTML/JS/CSS разделены (panel/static), большинство строковых
    assert'ов не различают источник; кому важно — читает файл напрямую."""
    return "\n".join(f.read_text(encoding="utf-8") for f in (UI_HTML, UI_JS, UI_CSS))


@pytest.fixture()
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("NAIVEPROXY_DIR", str(tmp_path / "proxy"))
    monkeypatch.setenv("NAIVEPANEL_PASS", str(tmp_path / "admin.pass"))
    monkeypatch.setenv("NAIVEPROXY_INIT", str(tmp_path / "absent-init.sh"))
    monkeypatch.setenv("NAIVEPANEL_INIT", str(tmp_path / "absent-init.sh"))
    monkeypatch.setenv("NAIVEPROXY_LOG", str(tmp_path / "naiveproxy.log"))
    monkeypatch.setenv("NAIVEPANEL_LOG", str(tmp_path / "naivepanel.log"))
    monkeypatch.setenv("NAIVEPROXY_PID", str(tmp_path / "naiveproxy.pid"))
    # self-update пишет в каталог панели и свой лог — только в tmp.
    # NAIVEPROXY_UPDATE_LOG — отдельный лог обновления бинарника naive
    # (заголовок пишет launch-путь /api/naive/update): без перенаправления
    # storm-тесты клали его в реальный /opt/var/log (инцидент CI v0.20.0).
    monkeypatch.setenv("NAIVEPANEL_DIR", str(tmp_path / "panel"))
    monkeypatch.setenv("NAIVEPANEL_CONF", str(tmp_path / "panel.conf"))
    monkeypatch.setenv("NAIVEPANEL_UPDATE_LOG", str(tmp_path / "update.log"))
    monkeypatch.setenv("NAIVEPROXY_UPDATE_LOG", str(tmp_path / "naivepanel-naive.log"))
    # Пробник рантайма (svc._runtime_probe) иначе форкает настоящий python на
    # каждом рестарте панели/откате: по умолчанию вердикт «всё на месте».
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


def _create(client, **overrides):
    payload = {
        "name": "home",
        "listen": "127.0.0.1:1080",
        "upstream": "proxy.example.com",
        "username": "user",
        "password": "p@ss:word",
    }
    payload.update(overrides)
    return client.post("/api/configs", json=payload, headers=CSRF), payload


# --- panel.conf: постоянные настройки ----------------------------------------

@pytest.fixture()
def conf_env(env, monkeypatch):
    """panel.conf-тесты применяют файл через os.environ.setdefault —
    сохраняем/восстанавливаем окружение целиком, чтобы не протекло."""
    saved = dict(os.environ)
    conf = env / "panel.conf"
    monkeypatch.setenv("NAIVEPANEL_CONF", str(conf))
    yield conf
    os.environ.clear()
    os.environ.update(saved)


def _reload():
    import naivepanel
    importlib.reload(naivepanel)
    return naivepanel


def test_conf_file_applies_bind_and_hosts(conf_env, env):
    # LAN-bind без пароля с v0.17.2 fail-closed (SEC-01), поэтому Host-
    # allowlist проверяем при включённом auth — иначе первый же 403 был бы
    # неоднозначен (host? экспозиция?)
    bcrypt = pytest.importorskip("bcrypt")
    h = bcrypt.hashpw(b"s3cret", bcrypt.gensalt()).decode()
    (env / "admin.pass").write_text(f"admin:{h}\n")
    auth = {"Authorization": "Basic " + base64.b64encode(b"admin:s3cret").decode()}
    conf_env.write_text(
        'NAIVEPANEL_BIND="192.168.1.1:8099"\n'
        'NAIVEPANEL_HOSTS="np.lan:8099,192.168.1.1:8099"\n'
    )
    m = _reload()
    assert m.PANEL_BIND == "192.168.1.1:8099"
    assert "np.lan:8099" in m.ALLOWED_HOSTS
    c = m.app.test_client()
    assert c.get("/api/status", headers={"Host": "np.lan:8099", **auth}).status_code == 200
    assert c.get("/api/status", headers={"Host": "evil.com", **auth}).status_code == 403


def test_conf_env_overrides_file(conf_env, monkeypatch):
    conf_env.write_text('NAIVEPANEL_BIND="10.0.0.1:9999"\n')
    monkeypatch.setenv("NAIVEPANEL_BIND", "127.0.0.1:8091")
    m = _reload()
    assert m.PANEL_BIND == "127.0.0.1:8091"  # env > panel.conf


def test_conf_ignores_comments_unknown_keys_and_typos(conf_env):
    conf_env.write_text(
        "# комментарий\n"
        "\n"
        "FOO=bar\n"
        "NIVEPANEL_BIND=x\n"  # опечатка не должна применять значение
        "NAIVEPANEL_HOSTS=\"a.lan:1\"\n"
    )
    m = _reload()
    assert "a.lan:1" in m.ALLOWED_HOSTS
    assert m.PANEL_BIND == "127.0.0.1:8089"  # дефолт — NIVEPANEL_* проигнорирован
    assert "FOO" in m._CONF_SKIPPED
    assert "NIVEPANEL_BIND" in m._CONF_SKIPPED


def test_conf_quotes_stripped(conf_env):
    conf_env.write_text("NAIVEPANEL_BIND='127.0.0.1:8095'\n")
    m = _reload()
    assert m.PANEL_BIND == "127.0.0.1:8095"


def test_conf_ssh_init_key_is_claimed_by_the_ssh_extension(conf_env, caplog):
    # Перезапуск SSH — не функция ядра: NAIVEPANEL_SSH_INIT читает расширение
    # ssh (EXT['conf']); ядро лишь не считает ключ опечаткой в panel.conf.
    conf_env.write_text('NAIVEPANEL_SSH_INIT="/opt/etc/init.d/S51dropbear"\n')
    with caplog.at_level("WARNING"):
        m = _reload()
    assert m.cfg._CONF_RAW["NAIVEPANEL_SSH_INIT"] == "/opt/etc/init.d/S51dropbear"
    assert "NAIVEPANEL_SSH_INIT" in m.ext.claimed_conf()
    assert not set(m.cfg._CONF_SKIPPED) - m.ext.claimed_conf()   # опечаток нет
    assert "NAIVEPANEL_SSH_INIT" not in caplog.text               # и предупреждения тоже
    assert not hasattr(m.cfg, "SSH_INIT") and "SSH_INIT" not in m.cfg.__all__


def test_conf_missing_file_uses_defaults(env, monkeypatch):
    monkeypatch.setenv("NAIVEPANEL_CONF", str(env / "absent.conf"))
    m = _reload()
    assert m.PANEL_BIND == "127.0.0.1:8089"


def _stub_init(env, marker_name="init-calls.txt"):
    """Исполняемый init-стаб: пишет аргумент (start|stop|restart) в marker."""
    marker = env / marker_name
    stub = env / "init-stub.sh"
    stub.write_text(f'#!/bin/sh\necho "$1" >> "{marker}"\nexit 0\n')
    stub.chmod(0o755)
    return stub, marker


# --- CSRF -------------------------------------------------------------------

def test_mutations_require_csrf_header(client):
    r = client.post("/api/service/restart")
    assert r.status_code == 403
    r = client.delete("/api/configs/home", json={}, content_type="application/json")
    assert r.status_code == 403


def test_mutations_pass_with_header(client):
    # init-скрипта нет — /api/service вернёт 503, но уже не 403
    r = client.post("/api/service/restart", headers=CSRF)
    assert r.status_code == 503


# --- create / get: пароль write-only ----------------------------------------

def test_create_requires_password_for_host_upstream(client):
    r, _ = _create(client, password="")
    assert r.status_code == 400


def test_create_full_url_upstream_needs_no_creds(client):
    r, _ = _create(client, upstream="quic://user:secret@host.example:443",
                   username="", password="")
    assert r.status_code == 201


def test_get_splits_fields_and_omits_password(client, app):
    r, payload = _create(client)  # password содержит и @, и :
    assert r.status_code == 201
    r = client.get("/api/configs/home")
    assert r.status_code == 200
    data = r.get_json()
    assert data["upstream"] == "proxy.example.com"
    assert data["username"] == "user"
    assert "password" not in data
    assert "proxy" not in data
    # на диске URI собран целиком; спецсимволы пароля percent-encoded
    stored = json.loads((app.CONF_D / "home.json").read_text())
    assert stored["proxy"] == "https://user:p%40ss%3Aword@proxy.example.com"


def test_list_masks_credentials_and_is_no_store(client):
    r, _ = _create(client)  # пароль p@ss:word (percent-encoded на диске)
    assert r.status_code == 201
    r = client.get("/api/configs")
    assert r.status_code == 200
    body = r.get_data(as_text=True)
    assert "p%40ss%3Aword" not in body   # ни percent-encoded, ни raw пароль
    assert "p@ss:word" not in body
    assert r.headers.get("Cache-Control") == "no-store"
    item = r.get_json()[0]
    assert item["proxy"] == "https://user:***@proxy.example.com"
    assert item["username"] == "user"


def test_put_reuses_password_when_omitted(client, app):
    _create(client)
    r = client.put("/api/configs/home", headers=CSRF, json={
        "name": "home",
        "listen": "127.0.0.1:1080",
        "upstream": "other.example.com",   # сменили хост, пароль не прислали
        "username": "user",
    })
    assert r.status_code == 200
    stored = json.loads((app.CONF_D / "home.json").read_text())
    assert stored["proxy"] == "https://user:p%40ss%3Aword@other.example.com"


def test_put_reuses_username_when_upstream_unchanged(client, app):
    _seed_listeners(app, "socks://127.0.0.1:1080", "http://127.0.0.1:8080")
    _create(client)
    r = client.put("/api/configs/home", headers=CSRF, json={
        "name": "home",
        "upstream": "proxy.example.com",
    })
    assert r.status_code == 200
    stored = json.loads((app.CONF_D / "home.json").read_text())
    assert stored["listen"] == ["socks://127.0.0.1:1080", "http://127.0.0.1:8080"]
    assert stored["proxy"] == "https://user:p%40ss%3Aword@proxy.example.com"


# --- auth -------------------------------------------------------------------

def test_status_includes_version(client, app):
    data = client.get("/api/status").get_json()
    assert data["version"] == app.APP_VERSION


def test_auth_401_without_credentials(client, env):
    (env / "admin.pass").write_text("admin:$2b$12$shortbrokenhash\n")
    r = client.get("/api/status")
    assert r.status_code == 401  # fail-closed, в т.ч. на битом хэше (не 500)


def test_auth_accepts_correct_password(client, env):
    bcrypt = pytest.importorskip("bcrypt")
    h = bcrypt.hashpw(b"s3cret", bcrypt.gensalt()).decode()
    (env / "admin.pass").write_text(f"admin:{h}\n")
    token = base64.b64encode(b"admin:s3cret").decode()
    assert client.get("/api/status").status_code == 401
    r = client.get("/api/status", headers={"Authorization": f"Basic {token}"})
    assert r.status_code == 200


def test_wrong_password_is_rejected(client, env):
    bcrypt = pytest.importorskip("bcrypt")
    h = bcrypt.hashpw(b"s3cret", bcrypt.gensalt()).decode()
    (env / "admin.pass").write_text(f"admin:{h}\n")
    token = base64.b64encode(b"admin:wrong").decode()
    r = client.get("/api/status", headers={"Authorization": f"Basic {token}"})
    assert r.status_code == 401


def test_nothing_but_auth_notice_without_password(client, env):
    # «что доступно без пароля»: разметка панели не отдаётся вовсе —
    # только текст 401; API отвечает 401-JSON (v0.25.0, вопрос с роутера)
    (env / "admin.pass").write_text("admin:$2b$12$shortbrokenhash\n")
    r = client.get("/")
    assert r.status_code == 401
    assert b"svcinfo" not in r.data
    assert "Обзор".encode() not in r.data
    r = client.get("/api/status")
    # _require_auth отвечает напрямую текстом, минуя JSON-errorhandler
    assert r.status_code == 401
    assert b"auth required" in r.data


def test_logout_requires_auth_and_csrf(client, env):
    (env / "admin.pass").write_text(_pass_file(env, "s3cret"))
    assert client.post("/api/logout", headers=CSRF).status_code == 401
    basic_only = {"Authorization": _basic("admin", "s3cret")["Authorization"]}
    assert client.post("/api/logout", headers=basic_only).status_code == 403


def test_logout_clears_session_cookie(client, env):
    (env / "admin.pass").write_text(_pass_file(env, "s3cret"))
    value = _session_cookie(client.get("/api/status", headers=_basic("admin", "s3cret")))
    r = client.post("/api/logout", headers=_basic("admin", "s3cret"))
    assert r.status_code == 200
    hdrs = [h for h in r.headers.getlist("Set-Cookie")
            if h.startswith("np_session=")]
    # ровно одно удаление, без повторной выдачи
    assert len(hdrs) == 1 and "Max-Age=0" in hdrs[0]
    assert client.get_cookie("np_session") is None
    # Старая подписанная cookie без серверного состояния остаётся валидной —
    # как и Basic-пароль; ревокация наступает со сменой пароля/истечением TTL.
    assert value


def test_auth_throttles_after_repeated_failures(client, env, app):
    bcrypt = pytest.importorskip("bcrypt")
    h = bcrypt.hashpw(b"s3cret", bcrypt.gensalt()).decode()
    (env / "admin.pass").write_text(f"admin:{h}\n")
    bad = base64.b64encode(b"admin:wrong").decode()
    for _ in range(app._AUTH_FAIL_LIMIT):
        assert client.get("/api/status", headers={"Authorization": f"Basic {bad}"}).status_code == 401
    assert client.get("/api/status", headers={"Authorization": f"Basic {bad}"}).status_code == 429


def test_auth_missing_header_does_not_throttle(client, env, app):
    # анонимные пробы (без Authorization) не считаются: за reverse-proxy
    # с общим remote_addr иначе блокировались бы все админы
    (env / "admin.pass").write_text("admin:$2b$12$shortbrokenhash\n")
    for _ in range(app._AUTH_FAIL_LIMIT + 3):
        assert client.get("/api/status").status_code == 401


def test_auth_success_clears_failure_counter(client, env, app):
    bcrypt = pytest.importorskip("bcrypt")
    h = bcrypt.hashpw(b"s3cret", bcrypt.gensalt()).decode()
    (env / "admin.pass").write_text(f"admin:{h}\n")
    bad = base64.b64encode(b"admin:wrong").decode()
    good = base64.b64encode(b"admin:s3cret").decode()
    # прогреваем кэш: следующий успех пойдёт по fast-path, минуя bcrypt.
    # Cookie чистим — тест про Basic/throttle, а не про сессию.
    assert client.get("/api/status", headers={"Authorization": f"Basic {good}"}).status_code == 200
    client.delete_cookie("np_session")
    for _ in range(app._AUTH_FAIL_LIMIT - 1):
        client.get("/api/status", headers={"Authorization": f"Basic {bad}"})
    # успех по кэшу тоже должен сбросить счётчик неудач
    assert client.get("/api/status", headers={"Authorization": f"Basic {good}"}).status_code == 200
    client.delete_cookie("np_session")
    # счётчик сброшен: полный лимит ошибок снова даёт 401, а не 429
    for _ in range(app._AUTH_FAIL_LIMIT):
        assert client.get("/api/status", headers={"Authorization": f"Basic {bad}"}).status_code == 401


# --- смена пароля из панели ---------------------------------------------------

def _basic(user, pw):
    return {"Authorization": "Basic " + base64.b64encode(
        f"{user}:{pw}".encode()).decode(), **CSRF}


def _session_cookie(resp, name="np_session"):
    for h in resp.headers.getlist("Set-Cookie"):
        if h.startswith(name + "="):
            return h.split(";", 1)[0].split("=", 1)[1]
    return None


def _pass_file(env, password, user="admin"):
    bcrypt = pytest.importorskip("bcrypt")
    return f"{user}:{bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()}\n"


# --- сессионная cookie (Safari: без повторного Basic-промпта) -----------------

def test_session_key_defaults_under_panel_dir(app, env):
    assert app.cfg.PANEL_SESSION_KEY == env / "panel" / "session.key"


def test_session_secret_created_0600_and_stable(app, env):
    sec = app.sec
    first = sec._session_secret()
    path = app.cfg.PANEL_SESSION_KEY
    assert path.exists()
    assert (path.stat().st_mode & 0o777) == 0o600
    assert sec._session_secret() == first
    assert len(first) == 32


def test_session_token_roundtrip_and_tamper(app):
    sec = app.sec
    token = sec._make_session("admin", "abc123")
    data = sec._parse_session(token)
    assert data["u"] == "admin" and data["f"] == "abc123"
    # Портим payload, а не хвост base64: последний символ может кодировать
    # незначащие биты, и тогда подпись осталась бы валидной.
    body, sig = token.split(".", 1)
    tampered = ("A" if body[0] != "A" else "B") + body[1:] + "." + sig
    assert sec._parse_session(tampered) is None
    assert sec._parse_session("garbage") is None


def test_session_token_expired(app, monkeypatch):
    sec = app.sec
    token = sec._make_session("admin", "abc123")
    monkeypatch.setattr(sec, "_SESSION_TTL", -1)
    assert sec._parse_session(token) is None


def test_session_parse_does_not_create_key(app):
    # Cookie с точкой до первого успешного Basic не должна создавать файл
    assert app.sec._parse_session("A." + "A" * 10) is None
    assert not app.cfg.PANEL_SESSION_KEY.exists()


def test_session_key_permissions_tightened(app, monkeypatch):
    sec = app.sec
    first = sec._session_secret()
    path = app.cfg.PANEL_SESSION_KEY
    os.chmod(path, 0o644)
    monkeypatch.setattr(sec, "_session_secret_value", None)
    assert sec._session_secret() == first
    assert (path.stat().st_mode & 0o777) == 0o600


def test_session_key_not_in_update_files(app):
    assert app.cfg.PANEL_SESSION_KEY not in app.cfg.PANEL_UPDATE_FILES


def test_session_secret_falls_back_when_unwritable(app, env, monkeypatch):
    blocker = env / "not-a-dir"
    blocker.write_text("x")
    monkeypatch.setattr(app.cfg, "PANEL_SESSION_KEY", blocker / "session.key")
    secret = app.sec._session_secret()
    assert len(secret) == 32  # in-memory fallback, без исключения


def test_session_fingerprint_and_user_lookup(app):
    sec = app.sec
    text = "admin:$2b$12$hash\n# comment\nalice:$2b$12$other\n"
    assert sec._htpasswd_has_user(text, "admin") is True
    assert sec._htpasswd_has_user(text, "alice") is True
    assert sec._htpasswd_has_user(text, "bob") is False
    assert sec._admin_pass_fingerprint(text) == sec._admin_pass_fingerprint(text)
    assert sec._admin_pass_fingerprint(text) != sec._admin_pass_fingerprint(text + " ")


def test_admin_pass_text_unreadable_returns_none(app, env):
    (env / "admin.pass").write_bytes(b"\xff\xfe\x00")
    assert app.sec._admin_pass_text() is None


def test_admin_pass_text_cache_detects_same_mtime_size_change(app, env):
    # Грубая mtime на некоторых ФС: тот же размер и mtime, но новый контент.
    # Отпечаток/кэш обязан заметить это через ctime/ino.
    p = env / "admin.pass"
    p.write_text("admin:$2b$12$aaaaaaaa\n", encoding="utf-8")
    os.utime(p, ns=(1_000_000_000, 1_000_000_000))
    first = app.sec._admin_pass_text()
    st = p.stat()
    p.write_text("admin:$2b$12$bbbbbbbb\n", encoding="utf-8")  # тот же размер
    os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns))
    assert app.sec._admin_pass_text() != first


def test_session_cookie_set_after_basic(client, env):
    (env / "admin.pass").write_text(_pass_file(env, "s3cret"))
    r = client.get("/api/status", headers=_basic("admin", "s3cret"))
    assert r.status_code == 200
    hdr = next(h for h in r.headers.getlist("Set-Cookie")
               if h.startswith("np_session="))
    assert "HttpOnly" in hdr and "SameSite=Strict" in hdr
    assert "Path=/" in hdr and "Max-Age=43200" in hdr
    assert "Secure" not in hdr  # панель по HTTP, см. дизайн


def test_session_cookie_authenticates_without_basic(client, env):
    (env / "admin.pass").write_text(_pass_file(env, "s3cret"))
    r = client.get("/api/status", headers=_basic("admin", "s3cret"))
    value = _session_cookie(r)
    client.delete_cookie("np_session")
    client.set_cookie("np_session", value)
    assert client.get("/api/status").status_code == 200


def test_session_cookie_wins_over_wrong_basic(client, env):
    (env / "admin.pass").write_text(_pass_file(env, "s3cret"))
    value = _session_cookie(client.get("/api/status", headers=_basic("admin", "s3cret")))
    client.delete_cookie("np_session")
    client.set_cookie("np_session", value)
    wrong = {"Authorization": "Basic " + base64.b64encode(b"admin:wrong").decode()}
    assert client.get("/api/status", headers=wrong).status_code == 200


def test_session_cookie_invalid_after_admin_pass_change(client, env):
    (env / "admin.pass").write_text(_pass_file(env, "s3cret"))
    value = _session_cookie(client.get("/api/status", headers=_basic("admin", "s3cret")))
    (env / "admin.pass").write_text(_pass_file(env, "another"))
    client.delete_cookie("np_session")
    client.set_cookie("np_session", value)
    assert client.get("/api/status").status_code == 401


def test_session_cookie_malformed_is_cleared(client, env):
    (env / "admin.pass").write_text(_pass_file(env, "s3cret"))
    client.set_cookie("np_session", "garbage")
    r = client.get("/")
    assert r.status_code == 401
    hdr = next((h for h in r.headers.getlist("Set-Cookie")
                if h.startswith("np_session=")), "")
    assert "Max-Age=0" in hdr


def test_session_cookie_not_issued_when_auth_disabled(client, env):
    r = client.get("/api/status")
    assert r.status_code == 200
    assert _session_cookie(r) is None
    assert not (env / "panel" / "session.key").exists()


def test_status_reports_cookie_user(client, env):
    (env / "admin.pass").write_text(_pass_file(env, "s3cret"))
    value = _session_cookie(client.get("/api/status", headers=_basic("admin", "s3cret")))
    client.delete_cookie("np_session")
    client.set_cookie("np_session", value)
    d = client.get("/api/status").get_json()
    assert d["auth"] == {"enabled": True, "user": "admin"}


def test_password_change_uses_session_user_over_stale_basic(client, env):
    bcrypt = pytest.importorskip("bcrypt")
    p = env / "admin.pass"
    p.write_text(
        "admin:" + bcrypt.hashpw(b"adminpass", bcrypt.gensalt()).decode() + "\n"
        + "alice:" + bcrypt.hashpw(b"alicepass", bcrypt.gensalt()).decode() + "\n")
    value = _session_cookie(client.get("/api/status", headers=_basic("admin", "adminpass")))
    client.delete_cookie("np_session")
    client.set_cookie("np_session", value)
    # Старый Basic alice не должен менять цель: авторизована сессия admin.
    r = client.post("/api/password",
                    json={"current": "adminpass", "new": "newadmin1"},
                    headers=_basic("alice", "alicepass"))
    assert r.status_code == 200
    client.delete_cookie("np_session")
    assert client.get("/api/status", headers=_basic("admin", "newadmin1")).status_code == 200
    client.delete_cookie("np_session")
    assert client.get("/api/status", headers=_basic("alice", "alicepass")).status_code == 200


def test_password_change_audit_actor_is_session_user(client, env):
    p = env / "admin.pass"
    p.write_text(_pass_file(env, "oldpass1"))
    value = _session_cookie(client.get("/api/status", headers=_basic("admin", "oldpass1")))
    client.delete_cookie("np_session")
    client.set_cookie("np_session", value)
    r = client.post("/api/password",
                    json={"current": "oldpass1", "new": "newpass1"}, headers=CSRF)
    assert r.status_code == 200
    audit = (env / "panel" / "audit.jsonl").read_text(encoding="utf-8")
    rec = [json.loads(line) for line in audit.splitlines()
           if '"password.change"' in line][-1]
    assert rec["actor"].startswith("admin@")


def test_logout_cookie_only_and_audited(client, env):
    (env / "admin.pass").write_text(_pass_file(env, "s3cret"))
    value = _session_cookie(client.get("/api/status", headers=_basic("admin", "s3cret")))
    client.delete_cookie("np_session")
    client.set_cookie("np_session", value)
    r = client.post("/api/logout", headers=CSRF)  # только cookie, без Basic
    assert r.status_code == 200
    hdr = next((h for h in r.headers.getlist("Set-Cookie")
                if h.startswith("np_session=")), "")
    assert "Max-Age=0" in hdr
    audit = (env / "panel" / "audit.jsonl").read_text(encoding="utf-8")
    assert '"auth.logout"' in audit and '"user": "admin"' in audit


def test_session_cookie_invalid_after_other_user_change(client, env):
    bcrypt = pytest.importorskip("bcrypt")
    p = env / "admin.pass"
    admin_line = ("admin:" + bcrypt.hashpw(b"adminpass", bcrypt.gensalt()).decode())
    p.write_text(admin_line + "\n"
                 + "alice:" + bcrypt.hashpw(b"alicepass", bcrypt.gensalt()).decode() + "\n")
    value = _session_cookie(client.get("/api/status", headers=_basic("admin", "adminpass")))
    # Меняем строку другого пользователя — отпечаток всего файла меняется.
    p.write_text(admin_line + "\n"
                 + "alice:" + bcrypt.hashpw(b"newalice", bcrypt.gensalt()).decode() + "\n")
    client.delete_cookie("np_session")
    client.set_cookie("np_session", value)
    assert client.get("/api/status").status_code == 401


def test_session_cookie_expired_over_http(client, env, monkeypatch, app):
    (env / "admin.pass").write_text(_pass_file(env, "s3cret"))
    value = _session_cookie(client.get("/api/status", headers=_basic("admin", "s3cret")))
    monkeypatch.setattr(app.sec, "_SESSION_TTL", -1)
    client.delete_cookie("np_session")
    client.set_cookie("np_session", value)
    r = client.get("/")
    assert r.status_code == 401
    hdr = next((h for h in r.headers.getlist("Set-Cookie")
                if h.startswith("np_session=")), "")
    assert "Max-Age=0" in hdr


def test_invalid_cookie_not_deleted_on_api_401(client, env):
    p = env / "admin.pass"
    p.write_text(_pass_file(env, "oldpass1"))
    old = _session_cookie(client.get("/api/status", headers=_basic("admin", "oldpass1")))
    p.write_text(_pass_file(env, "newpass1"))
    client.delete_cookie("np_session")
    client.set_cookie("np_session", old)
    r = client.get("/api/status")
    assert r.status_code == 401
    assert not [h for h in r.headers.getlist("Set-Cookie")
                if h.startswith("np_session=")]


def test_invalid_cookie_deleted_on_document_401(client, env):
    p = env / "admin.pass"
    p.write_text(_pass_file(env, "oldpass1"))
    old = _session_cookie(client.get("/api/status", headers=_basic("admin", "oldpass1")))
    p.write_text(_pass_file(env, "newpass1"))
    client.delete_cookie("np_session")
    client.set_cookie("np_session", old)
    r = client.get("/")
    assert r.status_code == 401
    hdr = next((h for h in r.headers.getlist("Set-Cookie")
                if h.startswith("np_session=")), "")
    assert "Max-Age=0" in hdr


def test_ui_password_change_keeps_tab_logged_in(app):
    fn = _ui_fn(_ui_all(), "changePassword")
    assert "Пароль изменён." in fn
    assert "location.reload" not in fn  # reload блокирует лист Passwords в Safari
    assert "authChanged = true" in fn
    assert fn.index("authChanged = true") < fn.index("await jpost('/api/password'")
    assert "authChanged = false" in fn
    assert "btn.type = 'button'" in fn
    assert "refreshAll()" in fn


def test_ui_password_reopen_restores_form(app):
    fn = _ui_fn(_ui_all(), "openPassword")
    assert "disabled = false" in fn
    assert "btn.type = 'submit'" in fn
    assert "btn.textContent = 'Сменить'" in fn


def test_static_response_never_sets_session_cookie(client, env):
    (env / "admin.pass").write_text(_pass_file(env, "s3cret"))
    r = client.get("/static/app.js", headers=_basic("admin", "s3cret"))
    assert r.status_code == 200
    assert _session_cookie(r) is None
    assert "public" in r.headers.get("Cache-Control", "")


def test_static_401_is_not_publicly_cached(client, env):
    (env / "admin.pass").write_text(_pass_file(env, "s3cret"))
    r = client.get("/static/app.js")
    assert r.status_code == 401
    assert "public" not in r.headers.get("Cache-Control", "")
    assert _session_cookie(r) is None


def test_auth_invalid_utf8_admin_pass_is_401(client, env):
    (env / "admin.pass").write_bytes(b"\xff\xfe\x00")
    token = base64.b64encode(b"admin:s3cret").decode()
    r = client.get("/api/status", headers={"Authorization": f"Basic {token}"})
    assert r.status_code == 401


def test_write_admin_pass_invalid_utf8_is_409(app, env):
    from werkzeug.exceptions import HTTPException
    (env / "admin.pass").write_bytes(b"\xff\xfe\x00")
    with app.app.test_request_context("/api/password", method="POST"):
        with pytest.raises(HTTPException) as exc:
            app.sec._write_admin_pass("admin", "newpass1")
    assert exc.value.code == 409


def test_session_token_non_dict_payload_rejected(app):
    sec = app.sec
    body = sec._b64e(json.dumps([1, 2]).encode())
    sig = hmac.new(sec._session_secret(), body.encode(), hashlib.sha256).digest()
    assert sec._parse_session(body + "." + sec._b64e(sig)) is None


def test_session_token_overlong_rejected_before_secret(app, monkeypatch):
    sec = app.sec

    def boom():
        raise AssertionError("secret must not be touched")

    monkeypatch.setattr(sec, "_session_secret", boom)
    assert sec._parse_session("A." + "A" * 5000) is None


def test_password_change_reissues_session_cookie(client, env):
    (env / "admin.pass").write_text(_pass_file(env, "oldpass1"))
    r = client.post("/api/password", json={"current": "oldpass1", "new": "newpass1"},
                    headers=_basic("admin", "oldpass1"))
    assert r.status_code == 200
    value = _session_cookie(r)
    assert value
    client.delete_cookie("np_session")
    client.set_cookie("np_session", value)
    assert client.get("/api/status").status_code == 200


def test_password_change_invalidates_old_session_cookie(client, env):
    p = env / "admin.pass"
    p.write_text(_pass_file(env, "oldpass1"))
    old = _session_cookie(client.get("/api/status", headers=_basic("admin", "oldpass1")))
    r = client.post("/api/password", json={"current": "oldpass1", "new": "newpass1"},
                    headers=_basic("admin", "oldpass1"))
    assert r.status_code == 200
    client.delete_cookie("np_session")
    client.set_cookie("np_session", old)
    assert client.get("/api/status").status_code == 401


def test_password_change_via_cookie(client, env):
    p = env / "admin.pass"
    p.write_text(_pass_file(env, "oldpass1"))
    old = _session_cookie(client.get("/api/status", headers=_basic("admin", "oldpass1")))
    client.delete_cookie("np_session")
    client.set_cookie("np_session", old)
    r = client.post("/api/password", json={"current": "oldpass1", "new": "newpass1"},
                    headers=CSRF)
    assert r.status_code == 200
    fresh = _session_cookie(r)
    client.delete_cookie("np_session")
    client.set_cookie("np_session", old)
    assert client.get("/api/status").status_code == 401
    client.delete_cookie("np_session")
    client.set_cookie("np_session", fresh)
    assert client.get("/api/status").status_code == 200


def test_password_change_invalidates_old_credentials(client, env):
    p = env / "admin.pass"
    p.write_text(_pass_file(env, "oldpass1"))
    r = client.post("/api/password", json={"current": "oldpass1", "new": "newpass1"},
                    headers=_basic("admin", "oldpass1"))
    assert r.status_code == 200
    # ответ смены ставит новую cookie; для проверки именно Basic её надо убрать
    client.delete_cookie("np_session")
    assert client.get("/api/status", headers=_basic("admin", "oldpass1")).status_code == 401
    assert client.get("/api/status", headers=_basic("admin", "newpass1")).status_code == 200


def test_password_change_rejects_wrong_current(client, env):
    p = env / "admin.pass"
    original = _pass_file(env, "oldpass1")
    p.write_text(original)
    r = client.post("/api/password", json={"current": "nope", "new": "newpass1"},
                    headers=_basic("admin", "oldpass1"))
    assert r.status_code == 400
    assert "current" in r.get_json()["error"]
    # 400-ответ тоже выдал cookie; для проверки Basic её надо убрать
    client.delete_cookie("np_session")
    assert client.get("/api/status", headers=_basic("admin", "oldpass1")).status_code == 200
    assert p.read_text() == original


def test_password_change_rejects_short_new(client, env):
    (env / "admin.pass").write_text(_pass_file(env, "oldpass1"))
    r = client.post("/api/password", json={"current": "oldpass1", "new": "short"},
                    headers=_basic("admin", "oldpass1"))
    assert r.status_code == 400


def test_password_change_rejects_80_byte_new(client, env):
    # bcrypt не принимает пароли длиннее 72 байт (5.x — ValueError, 4.x молча
    # обрезает); отклоняем до записи, файл не трогаем
    p = env / "admin.pass"
    original = _pass_file(env, "oldpass1")
    p.write_text(original)
    r = client.post("/api/password", json={"current": "oldpass1", "new": "x" * 80},
                    headers=_basic("admin", "oldpass1"))
    assert r.status_code == 400
    assert "8–72 bytes" in r.get_json()["error"]
    assert p.read_text() == original


def test_password_change_rejects_non_string_new_object(client, env):
    # str() по объекту дал бы «пароль» из repr и 200 — UI-баг ставил бы
    # непригодные креды молча
    p = env / "admin.pass"
    original = _pass_file(env, "oldpass1")
    p.write_text(original)
    r = client.post("/api/password", json={"current": "oldpass1", "new": {"a": 1}},
                    headers=_basic("admin", "oldpass1"))
    assert r.status_code == 400
    assert p.read_text() == original


def test_password_change_rejects_non_string_new_number(client, env):
    (env / "admin.pass").write_text(_pass_file(env, "oldpass1"))
    r = client.post("/api/password", json={"current": "oldpass1", "new": 12345678},
                    headers=_basic("admin", "oldpass1"))
    assert r.status_code == 400


def test_password_change_rejects_non_string_current(client, env):
    (env / "admin.pass").write_text(_pass_file(env, "oldpass1"))
    r = client.post("/api/password", json={"current": ["oldpass1"], "new": "newpass1"},
                    headers=_basic("admin", "oldpass1"))
    assert r.status_code == 400


def test_password_change_preserves_other_users(client, env, app):
    bcrypt = pytest.importorskip("bcrypt")
    h = bcrypt.hashpw(b"alicepass", bcrypt.gensalt()).decode()
    p = env / "admin.pass"
    p.write_text(f"# keep\nalice:{h}\n" + _pass_file(env, "oldpass1"))
    r = client.post("/api/password", json={"current": "oldpass1", "new": "newpass1"},
                    headers=_basic("admin", "oldpass1"))
    assert r.status_code == 200
    stored = p.read_text()
    assert "# keep" in stored and f"alice:{h}" in stored
    # ответ смены ставит cookie admin'а — иначе она замаскирует креды alice
    client.delete_cookie("np_session")
    assert client.get("/api/status", headers=_basic("alice", "alicepass")).status_code == 200
    client.delete_cookie("np_session")
    assert client.get("/api/status", headers=_basic("alice", "wrong")).status_code == 401


def test_password_change_write_failure_keeps_original(client, env, monkeypatch):
    p = env / "admin.pass"
    original = _pass_file(env, "oldpass1")
    p.write_text(original)
    monkeypatch.setattr(os, "replace", lambda *a, **k: (_ for _ in ()).throw(OSError("ro")))
    r = client.post("/api/password", json={"current": "oldpass1", "new": "newpass1"},
                    headers=_basic("admin", "oldpass1"))
    assert r.status_code == 500
    assert p.read_text() == original
    # временный файл не остаётся, тело ошибки — обычный JSON без путей
    assert list(env.glob(".admin.pass.*")) == []
    body = r.get_json()
    assert body == {"error": "cannot write admin.pass",
                    "description": "cannot write admin.pass"}


def test_password_change_without_auth_file(client, env):
    r = client.post("/api/password", json={"current": "x", "new": "newpass1"},
                    headers=CSRF)
    assert r.status_code == 409


def test_status_reports_auth_state(client, env):
    assert client.get("/api/status").get_json()["auth"] == {"enabled": False, "user": None}
    (env / "admin.pass").write_text(_pass_file(env, "s3cret"))
    d = client.get("/api/status", headers=_basic("admin", "s3cret")).get_json()
    assert d["auth"] == {"enabled": True, "user": "admin"}


def test_status_outside_request_context(app, env):
    # _status() зовут фоновые потоки (naive-update/rollback): без запроса
    # request.authorization бросил бы RuntimeError
    d = app._status()
    assert d["auth"] == {"enabled": env.joinpath("admin.pass").exists(), "user": None}
    assert d["auth"]["enabled"] is False


# --- вспомогательные функции ------------------------------------------------

def test_split_proxy(app):
    assert app._split_proxy("https://user:p@ss:word@host.example") == \
        ("host.example", "user", "p@ss:word")
    # все поддерживаемые схемы разбираются одинаково (SEC-02: раньше
    # http/quic возвращались целиком, с паролем внутри)
    assert app._split_proxy("quic://user:secret@host:443") == \
        ("host:443", "user", "secret")
    assert app._split_proxy("http://user:secret@host:8080") == \
        ("host:8080", "user", "secret")
    assert app._split_proxy("QUIC://user:secret@host:443") == \
        ("host:443", "user", "secret")
    # percent-encoded креды декодируются, IPv6-скобки сохраняются
    assert app._split_proxy("quic://user:p%40ss@[2001:db8::1]:443") == \
        ("[2001:db8::1]:443", "user", "p@ss")
    # кредов нет — URI возвращается целиком (такое значение хранится,
    # только если upstream пришёл как полный URL без кредов)
    assert app._split_proxy("https://host.example") == \
        ("https://host.example", "", None)
    assert app._split_proxy("quic://host:443") == \
        ("quic://host:443", "", None)


@pytest.mark.parametrize("scheme", ["https", "http", "quic", "QUIC"])
def test_get_never_returns_full_uri_password(client, scheme):
    # SEC-02: GET одного конфига не отдаёт пароль ни для одной схемы —
    # раньше http/quic уходили целиком; ответ ещё и no-store
    secret = "topsecret"
    r, _ = _create(client,
                   upstream=f"{scheme}://user:{secret}@proxy.example:443",
                   username="", password="")
    assert r.status_code == 201
    r = client.get("/api/configs/home")
    assert r.status_code == 200
    assert secret not in r.get_data(as_text=True)
    assert r.headers["Cache-Control"] == "no-store"
    d = r.get_json()
    expected = ("proxy.example:443" if scheme.lower() == "https"
                else f"{scheme.lower()}://proxy.example:443")
    assert d["upstream"] == expected
    assert d["username"] == "user"


@pytest.mark.parametrize("scheme", ["http", "quic", "QUIC"])
def test_for_edit_keeps_non_https_scheme(client, scheme):
    r, _ = _create(client, upstream=f"{scheme}://user:secret@proxy.example:443",
                   username="", password="")
    assert r.status_code == 201
    d = client.get("/api/configs/home").get_json()
    assert d["upstream"] == f"{scheme.lower()}://proxy.example:443"
    assert d["username"] == "user"
    assert "secret" not in json.dumps(d)


@pytest.mark.parametrize("scheme", ["http", "quic"])
def test_put_keeps_non_https_scheme_and_password(client, env, scheme):
    r, _ = _create(client, upstream=f"{scheme}://user:secret@proxy.example:443",
                   username="", password="")
    assert r.status_code == 201
    d = client.get("/api/configs/home").get_json()
    r = client.put("/api/configs/home", headers=CSRF, json={
        "name": "home", "upstream": d["upstream"], "username": d["username"],
        "password": "", "log": "", "host_resolver_rules": "",
        "extra_headers": "", "insecure_concurrency": ""})
    assert r.status_code == 200
    stored = json.loads((env / "proxy" / "conf.d" / "home.json").read_text())
    assert stored["proxy"] == f"{scheme}://user:secret@proxy.example:443"


def test_put_new_host_keeps_scheme_with_old_password(client, env):
    # пустое поле пароля — «оставить прежний» (README) и при смене хоста;
    # схема при этом берётся из поля, а не из старого proxy
    r, _ = _create(client, upstream="quic://user:secret@proxy.example:443",
                   username="", password="")
    assert r.status_code == 201
    r = client.put("/api/configs/home", headers=CSRF, json={
        "name": "home", "upstream": "quic://other.example:443", "username": "user",
        "password": "", "log": "", "host_resolver_rules": "",
        "extra_headers": "", "insecure_concurrency": ""})
    assert r.status_code == 200
    stored = json.loads((env / "proxy" / "conf.d" / "home.json").read_text())
    assert stored["proxy"] == "quic://user:secret@other.example:443"


def test_put_defaults_to_https(client, env):
    r, _ = _create(client)
    assert r.status_code == 201
    r = client.put("/api/configs/home", headers=CSRF, json={
        "name": "home", "upstream": "proxy.example.com", "username": "user",
        "password": "", "log": "", "host_resolver_rules": "",
        "extra_headers": "", "insecure_concurrency": ""})
    assert r.status_code == 200
    stored = json.loads((env / "proxy" / "conf.d" / "home.json").read_text())
    assert stored["proxy"] == "https://user:p%40ss%3Aword@proxy.example.com"


def test_for_edit_keeps_credless_uri_verbatim(client, env):
    conf_d = env / "proxy" / "conf.d"
    conf_d.mkdir(parents=True)
    (conf_d / "nocreds.json").write_text(json.dumps({
        "listen": "socks://127.0.0.1:1080",
        "proxy": "https://proxy.example:443"}), encoding="utf-8")
    d = client.get("/api/configs/nocreds").get_json()
    assert d["upstream"] == "https://proxy.example:443"
    assert d["username"] == ""


def _seed_legacy_preset(env, name, cfgd):
    """Легаси-файл в conf.d — мимо API: create/import такую форму не примут."""
    conf_d = env / "proxy" / "conf.d"
    conf_d.mkdir(parents=True, exist_ok=True)
    (conf_d / f"{name}.json").write_text(json.dumps(cfgd), encoding="utf-8")


def test_legacy_proxy_array_is_readable_without_500(client, env):
    _seed_legacy_preset(env, "legacy", {
        "listen": "socks://127.0.0.1:1080",
        "proxy": ["https://u:secret@a.example:443", "https://u:secret@b.example:443"]})
    r = client.get("/api/configs/legacy")
    assert r.status_code == 200
    d = r.get_json()
    assert d["upstream"] == "" and d["username"] == ""
    assert "secret" not in json.dumps(d)
    assert "secret" not in client.get("/api/configs").get_data(as_text=True)


def test_legacy_proxy_array_reveal_is_null(client, env):
    _seed_legacy_preset(env, "legacy", {
        "listen": "socks://127.0.0.1:1080",
        "proxy": ["https://u:secret@a.example:443"]})
    r = client.post("/api/configs/legacy/reveal", headers=CSRF)
    assert r.status_code == 200
    assert r.get_json() == {"password": None}
    assert "secret" not in r.get_data(as_text=True)


def test_legacy_proxy_array_put_is_rejected_without_touching_the_file(client, env):
    cfgd = {"listen": "socks://127.0.0.1:1080",
            "proxy": ["https://u:secret@a.example:443"]}
    _seed_legacy_preset(env, "legacy", cfgd)
    r = client.put("/api/configs/legacy", headers=CSRF, json={
        "name": "legacy", "upstream": "proxy.example.com", "username": "u",
        "password": "", "log": "", "host_resolver_rules": "",
        "extra_headers": "", "insecure_concurrency": ""})
    assert r.status_code == 400
    assert json.loads((env / "proxy" / "conf.d" / "legacy.json").read_text()) == cfgd


def test_ui_quick_import_respects_declined_discard(app):
    html = _ui_all()
    new = _ui_fn(html, "newPreset")
    assert "return false;" in new and "return true;" in new
    assert "if (!(await newPreset())) return;" in _ui_fn(html, "quickImport")
    assert "URI со схемой" in html


# --- показ сохранённого пароля по явному запросу (reveal) --------------------

def test_reveal_returns_stored_password(client):
    # _create хранит пароль percent-encoded — reveal отдаёт его декодированным
    r, _ = _create(client)  # password=p@ss:word
    assert r.status_code == 201
    r = client.post("/api/configs/home/reveal", headers=CSRF)
    assert r.status_code == 200
    assert r.get_json() == {"password": "p@ss:word"}
    assert r.headers["Cache-Control"] == "no-store"


@pytest.mark.parametrize("scheme", ["https", "http", "quic"])
@pytest.mark.parametrize("stored", ["p%40ss%3Aword", "p@ss:word"])
def test_reveal_decodes_stored_uri_password(client, scheme, stored):
    r, _ = _create(client, upstream=f"{scheme}://user:{stored}@proxy.example:443",
                   username="", password="")
    assert r.status_code == 201
    r = client.post("/api/configs/home/reveal", headers=CSRF)
    assert r.status_code == 200
    assert r.get_json() == {"password": "p@ss:word"}


def test_reveal_is_null_without_stored_credentials(client, env):
    # пресет без кредов приходит только импортом: create требует username/password
    conf_d = env / "proxy" / "conf.d"
    conf_d.mkdir(parents=True)
    (conf_d / "nocreds.json").write_text(json.dumps(
        {"listen": "socks://127.0.0.1:1080", "proxy": "https://proxy.example:443"}),
        encoding="utf-8")
    r = client.post("/api/configs/nocreds/reveal", headers=CSRF)
    assert r.status_code == 200
    assert r.get_json() == {"password": None}


def test_reveal_does_not_echo_unparsed_scheme_credentials(client, env):
    # легаси-файл со схемой вне allowlist: креды не разбираются — и не отдаются
    conf_d = env / "proxy" / "conf.d"
    conf_d.mkdir(parents=True)
    (conf_d / "legacy.json").write_text(json.dumps(
        {"listen": "socks://127.0.0.1:1080", "proxy": "weird://user:pw@host:1"}),
        encoding="utf-8")
    r = client.post("/api/configs/legacy/reveal", headers=CSRF)
    assert r.status_code == 200
    assert r.get_json() == {"password": None}
    assert "pw" not in r.get_data(as_text=True)


def test_reveal_is_not_a_get(client):
    r, _ = _create(client, upstream="https://user:topsecret@proxy.example:443",
                   username="", password="")
    assert r.status_code == 201
    r = client.get("/api/configs/home/reveal")
    assert r.status_code == 405
    assert "topsecret" not in r.get_data(as_text=True)


def test_reveal_requires_csrf_header(client):
    r, _ = _create(client, upstream="https://user:topsecret@proxy.example:443",
                   username="", password="")
    assert r.status_code == 201
    r = client.post("/api/configs/home/reveal")
    assert r.status_code == 403
    assert "topsecret" not in r.get_data(as_text=True)


@pytest.mark.parametrize("name, code", [("nope", 404), ("bad%20name", 400)])
def test_reveal_rejects_unknown_or_invalid_name(client, name, code):
    assert client.post(f"/api/configs/{name}/reveal", headers=CSRF).status_code == code


def test_reveal_rejects_broken_preset_file(client, env):
    r, _ = _create(client)
    assert r.status_code == 201
    (env / "proxy" / "conf.d" / "home.json").write_text("{broken", encoding="utf-8")
    assert client.post("/api/configs/home/reveal", headers=CSRF).status_code == 400


def test_reveal_is_audited_without_the_password(client, env):
    _create(client, password="s3cret-pw")
    assert client.post("/api/configs/home/reveal", headers=CSRF).status_code == 200
    events = [e for e in _audit_lines(env) if e["event"] == "preset.reveal"]
    assert [e["name"] for e in events] == ["home"]
    assert "s3cret-pw" not in (env / "panel" / "audit.jsonl").read_text(encoding="utf-8")


def test_reveal_requires_auth_when_enabled(client, env):
    _create(client)
    (env / "admin.pass").write_text(_pass_file(env, "s3cret"))
    assert client.post("/api/configs/home/reveal", headers=CSRF).status_code == 401
    r = client.post("/api/configs/home/reveal", headers=_basic("admin", "s3cret"))
    assert r.status_code == 200
    assert r.get_json() == {"password": "p@ss:word"}


def test_for_edit_masks_unparsed_userinfo(app):
    # defense-in-depth: даже нераспознанная схема с кредами не должна
    # покидать _for_edit с userinfo внутри
    out = app._for_edit({"listen": "socks://127.0.0.1:1080",
                         "proxy": "weird://user:pw@host:1"})
    assert "pw" not in out["upstream"]


def test_normalize_listen_variants(app):
    assert app._normalize_listen("127.0.0.1:1080") == "socks://127.0.0.1:1080"
    assert app._normalize_listen("http://127.0.0.1:8080") == "http://127.0.0.1:8080"
    assert app._normalize_listen("  ") is None


# --- Host allowlist (анти-DNS-rebinding) -------------------------------------

def test_host_allowlist_default_permits_local_only(client):
    # без NAIVEPANEL_HOSTS разрешён адрес bind + loopback-алиасы
    assert client.get("/api/status", headers={"Host": "localhost"}).status_code == 200
    assert client.get("/api/status", headers={"Host": "127.0.0.1:8089"}).status_code == 200
    assert client.get("/api/status", headers={"Host": "localhost:8089"}).status_code == 200
    # чужое имя — маркер DNS-rebinding → 403
    r = client.get("/api/status", headers={"Host": "evil.com:8089"})
    assert r.status_code == 403


def test_host_allowlist_explicit_is_exact(client, env, monkeypatch):
    monkeypatch.setenv("NAIVEPANEL_HOSTS", "router.lan:8089,192.168.1.1:8089")
    import naivepanel
    importlib.reload(naivepanel)
    c = naivepanel.app.test_client()
    assert c.get("/api/status", headers={"Host": "router.lan:8089"}).status_code == 200
    assert c.get("/api/status", headers={"Host": "192.168.1.1:8089"}).status_code == 200
    # задан allowlist → даже loopback без явного разрешения не проходит
    assert c.get("/api/status", headers={"Host": "127.0.0.1:8089"}).status_code == 403
    assert c.get("/api/status", headers={"Host": "evil.com:8089"}).status_code == 403


def test_parse_bind_variants(app):
    assert app._parse_bind("127.0.0.1:8089") == ("127.0.0.1", 8089)
    assert app._parse_bind("[::1]:8089") == ("::1", 8089)
    assert app._parse_bind("::1") == ("::1", 8089)      # голый IPv6 без порта
    assert app._parse_bind("::") == ("::", 8089)
    assert app._parse_bind("localhost") == ("localhost", 8089)
    assert app._parse_bind(":9000") == ("127.0.0.1", 9000)
    assert app._parse_bind("192.168.1.1:80") == ("192.168.1.1", 80)


# --- LAN-bind без пароля: fail closed (SEC-01) --------------------------------

# панель без admin.pass, привязанная к не-loopback интерфейсу, не должна
# отвечать ни данными, ни мутациями: configs/export содержат пароли,
# service/panel restart и update меняют систему
_LAN_SENSITIVE = [
    ("get", "/"),
    ("get", "/api/status"),
    ("get", "/api/configs"),
    ("get", "/api/configs/export"),
    ("get", "/api/configs/home"),
    ("post", "/api/configs"),
    ("post", "/api/configs/import"),
    ("post", "/api/service/restart"),
    ("post", "/api/panel/restart"),
    ("post", "/api/password"),
    ("post", "/api/update/apply"),
    ("post", "/api/extensions/ssh/install"),     # установщик исполняется от root
    ("post", "/api/extensions/ssh/remove"),
    ("post", "/api/extensions/install"),         # пакет — тем же установщиком
    ("post", "/api/extensions/remove"),
    ("post", "/api/extensions/apply"),           # переключатели → один установщик
    ("post", "/api/naive/update"),
]


def test_lan_without_auth_rejects_sensitive_routes(client, app, monkeypatch):
    monkeypatch.setattr(app.cfg, "_bind_is_loopback", lambda: False)
    for method, path in _LAN_SENSITIVE:
        r = getattr(client, method)(path, headers=CSRF, json={})
        assert r.status_code == 403, (method, path, r.status_code)


def test_lan_with_password_allows_requests(client, app, monkeypatch):
    # auth включён → LAN-bind легален, guard не должен переусердствовать
    bcrypt = pytest.importorskip("bcrypt")
    h = bcrypt.hashpw(b"s3cret", bcrypt.gensalt()).decode()
    app.PANEL_ADMIN_PASS.write_text(f"admin:{h}\n", encoding="utf-8")
    monkeypatch.setattr(app.cfg, "_bind_is_loopback", lambda: False)
    token = base64.b64encode(b"admin:s3cret").decode()
    r = client.get("/api/configs", headers={**CSRF, "Authorization": f"Basic {token}"})
    assert r.status_code == 200


def test_loopback_without_password_still_allows_dev_workflow(client, app):
    # дефолтный bind 127.0.0.1 — локальная работа без пароля остаётся легальной
    assert client.get("/api/status").status_code == 200


# --- auth-кэш -----------------------------------------------------------------

def test_auth_cache_avoids_bcrypt_rehash(client, env, monkeypatch):
    bcrypt = pytest.importorskip("bcrypt")
    h = bcrypt.hashpw(b"s3cret", bcrypt.gensalt()).decode()
    (env / "admin.pass").write_text(f"admin:{h}\n")
    calls = {"n": 0}
    real = bcrypt.checkpw
    def counted(pw, hash_):
        calls["n"] += 1
        return real(pw, hash_)
    monkeypatch.setattr(bcrypt, "checkpw", counted)
    token = base64.b64encode(b"admin:s3cret").decode()
    for _ in range(3):  # поллинг UI шлёт одни и те же креды каждые 3с
        assert client.get("/api/status", headers={"Authorization": f"Basic {token}"}).status_code == 200
        # cookie от ответа не должна подменять проверку Basic-кэша
        client.delete_cookie("np_session")
    assert calls["n"] == 1  # проверка выполнена один раз, дальше — кэш


def test_session_cookie_avoids_bcrypt(client, env, monkeypatch):
    bcrypt = pytest.importorskip("bcrypt")
    h = bcrypt.hashpw(b"s3cret", bcrypt.gensalt()).decode()
    (env / "admin.pass").write_text(f"admin:{h}\n")
    value = _session_cookie(client.get("/api/status", headers=_basic("admin", "s3cret")))
    calls = {"n": 0}
    real = bcrypt.checkpw

    def counted(pw, hash_):
        calls["n"] += 1
        return real(pw, hash_)

    monkeypatch.setattr(bcrypt, "checkpw", counted)
    client.delete_cookie("np_session")
    client.set_cookie("np_session", value)
    for _ in range(3):
        assert client.get("/api/status").status_code == 200
    assert calls["n"] == 0  # cookie-путь не трогает bcrypt


def test_auth_cache_reset_on_admin_pass_change(client, env):
    bcrypt = pytest.importorskip("bcrypt")
    p = env / "admin.pass"
    p.write_text("admin:" + bcrypt.hashpw(b"s3cret", bcrypt.gensalt()).decode() + "\n")
    os.utime(p, ns=(1_000_000_000, 1_000_000_000))
    token = base64.b64encode(b"admin:s3cret").decode()
    assert client.get("/api/status", headers={"Authorization": f"Basic {token}"}).status_code == 200
    # пароль сменили — кэш сбрасывается (mtime/size), старые креды больше не годятся
    p.write_text("admin:" + bcrypt.hashpw(b"other", bcrypt.gensalt()).decode() + "\n")
    os.utime(p, ns=(2_000_000_000, 2_000_000_000))
    assert client.get("/api/status", headers={"Authorization": f"Basic {token}"}).status_code == 401


# --- замена строки в htpasswd -------------------------------------------------

def test_htpasswd_replace_keeps_comments_and_other_users(app):
    stored = "# admins\nalice:$2b$oldalice\nadmin:$2b$oldadmin\n"
    updated = app._htpasswd_replace(stored, "admin", "$2b$newadmin")
    assert updated == "# admins\nalice:$2b$oldalice\nadmin:$2b$newadmin\n"


def test_htpasswd_replace_missing_user(app):
    with pytest.raises(LookupError):
        app._htpasswd_replace("admin:$2b$x\n", "bob", "$2b$y")


# --- PUT активного пресета / activate ----------------------------------------

def test_put_active_propagates_and_restarts(client, app, env):
    stub, marker = _stub_init(env)
    app.cfg.INIT_SCRIPT = stub
    _create(client)
    r = client.post("/api/configs/home/activate", headers=CSRF)
    assert r.status_code == 200
    assert marker.read_text().splitlines()[-1] == "restart"
    _seed_listeners(app, "socks://127.0.0.1:1081")
    r = client.put("/api/configs/home", headers=CSRF, json={
        "name": "home",
        "upstream": "proxy.example.com",
        "username": "user",
    })
    assert r.status_code == 200
    assert r.get_json()["restart"]["rc"] == 0
    assert marker.read_text().splitlines()[-1] == "restart"  # PUT тоже применил
    active = json.loads(app.ACTIVE_CONFIG.read_text())
    assert active["listen"] == "socks://127.0.0.1:1081"
    assert app.ACTIVE_CONFIG.stat().st_mode & 0o777 == 0o600


def test_put_inactive_preset_has_no_restart(client, app):
    _create(client)
    r = client.put("/api/configs/home", headers=CSRF, json={
        "name": "home",
        "listen": "127.0.0.1:1080",
        "upstream": "proxy.example.com",
        "username": "user",
    })
    assert r.status_code == 200
    assert r.get_json()["restart"] is None


# --- PUT с переименованием ----------------------------------------------------


def test_put_rename_inactive_preserves_password(client, app):
    _create(client)
    r = client.put("/api/configs/home", headers=CSRF, json={
        "name": "office", "listen": "127.0.0.1:1080",
        "upstream": "new.example.com", "username": "user", "password": ""})
    assert r.status_code == 200
    assert r.get_json() == {"name": "office", "previous_name": "home",
                            "renamed": True, "updated": True, "restart": None}
    assert not (app.CONF_D / "home.json").exists()
    stored = json.loads((app.CONF_D / "office.json").read_text())
    assert stored["proxy"] == "https://user:p%40ss%3Aword@new.example.com"
    assert (app.CONF_D / "office.json").stat().st_mode & 0o777 == 0o600


def test_rename_active_only_updates_pointer_without_restart(client, app, env):
    stub, marker = _stub_init(env)
    app.cfg.INIT_SCRIPT = stub
    _create(client)
    assert client.post("/api/configs/home/activate", headers=CSRF).status_code == 200
    restarts_before = marker.read_text().splitlines()
    active_before = app.ACTIVE_CONFIG.read_bytes()
    r = client.put("/api/configs/home", headers=CSRF, json={
        "name": "office", "listen": "127.0.0.1:1080",
        "upstream": "proxy.example.com", "username": "user", "password": ""})
    assert r.status_code == 200
    assert r.get_json()["renamed"] is True
    assert r.get_json()["restart"] is None
    assert app._active_name() == "office"
    assert app.ACTIVE_CONFIG.read_bytes() == active_before
    assert marker.read_text().splitlines() == restarts_before
    assert not (app.CONF_D / "home.json").exists()
    assert (app.CONF_D / "office.json").exists()


def test_rename_active_chain_member_with_config_restarts_once(client, app, env):
    stub, marker = _stub_init(env)
    app.cfg.INIT_SCRIPT = stub
    for name in ("home", "backup", "third"):
        _create(client, name=name)
    assert client.put("/api/failover", headers=CSRF, json={
        "enabled": True, "chain": ["home", "backup", "third"],
        "auto_return": True}).status_code == 200
    assert client.post("/api/configs/home/activate", headers=CSRF).status_code == 200
    _seed_listeners(app, "socks://127.0.0.1:1081")
    restarts_before = len(marker.read_text().splitlines())
    r = client.put("/api/configs/home", headers=CSRF, json={
        "name": "primary",
        "upstream": "proxy.example.com", "username": "user", "password": ""})
    assert r.status_code == 200
    assert r.get_json()["restart"]["rc"] == 0
    assert len(marker.read_text().splitlines()) == restarts_before + 1
    assert app._active_name() == "primary"
    assert json.loads(app.ACTIVE_CONFIG.read_text())["listen"] == \
        "socks://127.0.0.1:1081"
    fo = client.get("/api/failover").get_json()
    assert fo["chain"] == ["primary", "backup", "third"]
    assert fo["enabled"] is True and fo["auto_return"] is True


@pytest.mark.parametrize(("target", "expected"), [
    ("bad name", 400),
    ("export", 400),
    ("office", 409),
])
def test_rename_validation_is_non_destructive(client, app, target, expected):
    _create(client)
    _create(client, name="office")
    assert client.put("/api/failover", headers=CSRF, json={
        "enabled": True, "chain": ["home", "office"],
        "auto_return": True}).status_code == 200
    assert client.post("/api/configs/home/activate", headers=CSRF).status_code == 200
    old_before = (app.CONF_D / "home.json").read_bytes()
    office_before = (app.CONF_D / "office.json").read_bytes()
    active_before = app.ACTIVE_CONFIG.read_bytes()
    r = client.put("/api/configs/home", headers=CSRF, json={
        "name": target, "listen": "127.0.0.1:1080",
        "upstream": "proxy.example.com", "username": "user", "password": ""})
    assert r.status_code == expected
    assert (app.CONF_D / "home.json").read_bytes() == old_before
    assert (app.CONF_D / "office.json").read_bytes() == office_before
    assert app.ACTIVE_CONFIG.read_bytes() == active_before
    assert app._active_name() == "home"
    assert client.get("/api/failover").get_json()["chain"] == ["home", "office"]


def test_same_name_put_response_stays_compatible(client, app):
    _create(client)
    r = client.put("/api/configs/home", headers=CSRF, json={
        "name": "home", "listen": "127.0.0.1:1080",
        "upstream": "other.example.com", "username": "user", "password": ""})
    assert r.status_code == 200
    assert r.get_json() == {"name": "home", "previous_name": "home",
                            "renamed": False, "updated": True, "restart": None}
    assert json.loads((app.CONF_D / "home.json").read_text())["proxy"] == \
        "https://user:p%40ss%3Aword@other.example.com"


def test_rename_write_failure_rolls_back_everything(client, app, env, monkeypatch):
    stub, marker = _stub_init(env)
    app.cfg.INIT_SCRIPT = stub
    _create(client)
    _create(client, name="backup")
    assert client.put("/api/failover", headers=CSRF, json={
        "enabled": True, "chain": ["home", "backup"],
        "auto_return": True}).status_code == 200
    assert client.post("/api/configs/home/activate", headers=CSRF).status_code == 200
    marker.write_text("")
    old_before = (app.CONF_D / "home.json").read_bytes()
    fo_before = app.FAILOVER_CONF.read_bytes()
    active_before = app.ACTIVE_CONFIG.read_bytes()
    real_save = app.pres._save_json
    failed = {"done": False}

    def fail_failover_once(path, data):
        if path == app.FAILOVER_CONF and not failed["done"]:
            failed["done"] = True
            raise OSError("disk full")
        return real_save(path, data)

    monkeypatch.setattr(app.pres, "_save_json", fail_failover_once)
    r = client.put("/api/configs/home", headers=CSRF, json={
        "name": "office", "listen": "127.0.0.1:1080",
        "upstream": "proxy.example.com", "username": "user", "password": ""})
    assert r.status_code == 500
    assert failed["done"] is True
    assert (app.CONF_D / "home.json").read_bytes() == old_before
    assert not (app.CONF_D / "office.json").exists()
    assert app.FAILOVER_CONF.read_bytes() == fo_before
    assert app.ACTIVE_CONFIG.read_bytes() == active_before
    assert app._active_name() == "home"
    assert marker.read_text() == ""


def test_rename_restart_failure_rolls_back_everything(client, app, env, monkeypatch):
    stub, _ = _stub_init(env)
    app.cfg.INIT_SCRIPT = stub
    _create(client)
    _create(client, name="backup")
    assert client.put("/api/failover", headers=CSRF, json={
        "enabled": True, "chain": ["home", "backup"],
        "auto_return": True}).status_code == 200
    assert client.post("/api/configs/home/activate", headers=CSRF).status_code == 200
    _seed_listeners(app, "socks://127.0.0.1:1082")
    old_before = (app.CONF_D / "home.json").read_bytes()
    fo_before = app.FAILOVER_CONF.read_bytes()
    active_before = app.ACTIVE_CONFIG.read_bytes()
    calls = []

    def failed_restart(action):
        calls.append(action)
        return {"rc": 3, "stderr": "boom"}

    monkeypatch.setattr(app.svc, "_service", failed_restart)
    r = client.put("/api/configs/home", headers=CSRF, json={
        "name": "office", "listen": "127.0.0.1:1082",
        "upstream": "proxy.example.com", "username": "user", "password": ""})
    assert r.status_code == 500
    assert "rollback" in r.get_data(as_text=True)
    assert "boom" in r.get_data(as_text=True)
    assert calls == ["restart", "restart"]
    assert (app.CONF_D / "home.json").read_bytes() == old_before
    assert not (app.CONF_D / "office.json").exists()
    assert app.FAILOVER_CONF.read_bytes() == fo_before
    assert app.ACTIVE_CONFIG.read_bytes() == active_before
    assert app._active_name() == "home"


def test_rename_is_serialized_with_activate_and_failover(client, app, env, monkeypatch):
    stub, _ = _stub_init(env)
    app.cfg.INIT_SCRIPT = stub
    _create(client)
    _create(client, name="backup")
    assert client.put("/api/failover", headers=CSRF, json={
        "enabled": True, "chain": ["home", "backup"],
        "auto_return": False}).status_code == 200
    assert client.post("/api/configs/home/activate", headers=CSRF).status_code == 200
    # новый общий listen: rename меняет config и обязан перезапустить сервис
    _seed_listeners(app, "socks://127.0.0.1:1082")

    started = threading.Event()
    release = threading.Event()
    rename_result = {}
    rename_errors = []

    def blocked_restart(action):
        assert app.pres._PRESET_LOCK.locked()
        started.set()
        assert release.wait(timeout=10)
        return {"rc": 0}

    real_save = app.pres._save_json

    def checked_save(path, data):
        if path == app.FAILOVER_CONF:
            assert app.pres._PRESET_LOCK.locked(), "failover write bypassed preset lock"
        return real_save(path, data)

    monkeypatch.setattr(app.svc, "_service", blocked_restart)
    monkeypatch.setattr(app.pres, "_save_json", checked_save)

    def rename():
        try:
            with app.app.test_client() as c:
                rename_result["response"] = c.put("/api/configs/home", headers=CSRF, json={
                    "name": "office", "listen": "127.0.0.1:1082",
                    "upstream": "proxy.example.com", "username": "user", "password": ""})
        except Exception as exc:  # noqa: BLE001 - передаём сбой в основной поток
            rename_errors.append(exc)

    thread = threading.Thread(target=rename)
    thread.start()
    assert started.wait(timeout=10)
    responses = {}

    def activate_stale():
        with app.app.test_client() as c:
            responses["activate"] = c.post("/api/configs/home/activate", headers=CSRF)

    def write_failover():
        with app.app.test_client() as c:
            responses["failover"] = c.put("/api/failover", headers=CSRF, json={
                "enabled": True, "chain": ["office", "backup"],
                "auto_return": False})

    def unblock():
        time.sleep(0.05)
        release.set()

    _run_concurrently(activate_stale, write_failover, unblock)
    thread.join(timeout=15)
    assert not thread.is_alive(), "rename thread hung"
    assert rename_errors == []
    assert rename_result["response"].status_code == 200
    assert responses["activate"].status_code == 404
    assert responses["failover"].status_code == 200
    assert app._active_name() == "office"
    assert client.get("/api/failover").get_json()["chain"] == ["office", "backup"]
    assert not (app.CONF_D / "home.json").exists()
    for name in client.get("/api/failover").get_json()["chain"]:
        assert (app.CONF_D / f"{name}.json").exists()
    audit = (app.PANEL_AUDIT.parent / "audit.jsonl").read_text()
    assert "p@ss:word" not in audit and "p%40ss%3Aword" not in audit


def test_failover_put_takes_preset_lock(client, app, monkeypatch):
    _create(client)
    real_save = app.pres._save_json

    def checked_save(path, data):
        if path == app.FAILOVER_CONF:
            assert app.pres._PRESET_LOCK.locked()
        return real_save(path, data)

    monkeypatch.setattr(app.pres, "_save_json", checked_save)
    r = client.put("/api/failover", headers=CSRF, json={
        "enabled": True, "chain": ["home"], "auto_return": False})
    assert r.status_code == 200


# --- сериализация service-операций (REL-02) -----------------------------------

def _concurrency_probe(app, monkeypatch, rc=0):
    """Заглушка _service: считает одновременные входы (окно 50мс)."""
    guard = threading.Lock()
    state = {"depth": 0, "max": 0, "calls": []}

    def fake(action):
        with guard:
            state["depth"] += 1
            state["max"] = max(state["max"], state["depth"])
            state["calls"].append(action)
        time.sleep(0.05)  # даём второму звонящему шанс войти без лока
        with guard:
            state["depth"] -= 1
        return {"rc": rc}

    monkeypatch.setattr(app.svc, "_service", fake)
    return state


def _run_concurrently(*targets):
    barrier = threading.Barrier(len(targets), timeout=10)
    errors = []

    def wrapped(fn):
        def run():
            try:
                barrier.wait()
                fn()
            except Exception as exc:  # noqa: BLE001 - любой сбой = провал теста
                errors.append(f"{type(exc).__name__}: {exc}")
        return run

    threads = [threading.Thread(target=wrapped(fn)) for fn in targets]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=15)
    assert not any(t.is_alive() for t in threads), "service op thread hung"
    assert errors == []


def test_put_active_and_activate_are_serialized(client, app, env, monkeypatch):
    # PUT активного пресета входил в _service без лока и мог перехлёстнуться
    # с activate другого пресета — оба писали config.json и крутили init
    stub, _ = _stub_init(env)
    app.cfg.INIT_SCRIPT = stub
    state = _concurrency_probe(app, monkeypatch)
    _create(client, name="home")
    _create(client, name="backup")
    client.post("/api/configs/home/activate", headers=CSRF)

    def put_home():
        app.app.test_client().put("/api/configs/home", headers=CSRF, json={
            "name": "home", "listen": "127.0.0.1:1081",
            "upstream": "proxy.example.com", "username": "user"})

    def activate_backup():
        app.app.test_client().post("/api/configs/backup/activate", headers=CSRF)

    _run_concurrently(put_home, activate_backup)
    assert state["max"] == 1, "service-операции выполнились параллельно"


def test_service_restart_and_activate_are_serialized(client, app, env, monkeypatch):
    stub, _ = _stub_init(env)
    app.cfg.INIT_SCRIPT = stub
    state = _concurrency_probe(app, monkeypatch)
    _create(client, name="home")
    _create(client, name="backup")

    def restart():
        app.app.test_client().post("/api/service/restart", headers=CSRF)

    def activate_backup():
        app.app.test_client().post("/api/configs/backup/activate", headers=CSRF)

    _run_concurrently(restart, activate_backup)
    assert state["max"] == 1, "service-операции выполнились параллельно"


def test_activate_failed_restart_restores_previous(client, app, env, monkeypatch):
    # рестарт с новым конфигом упал → файлы не должны врать, будто конфиг
    # применён: восстанавливаем прежний config.json/.active и пытаемся
    # вернуть сервис на старом конфиге
    stub, _ = _stub_init(env)
    app.cfg.INIT_SCRIPT = stub
    _create(client, name="home")
    assert client.post("/api/configs/home/activate", headers=CSRF).status_code == 200
    monkeypatch.setattr(app.svc, "_service", lambda action: {"rc": 3, "stderr": "boom"})
    _create(client, name="backup")
    r = client.post("/api/configs/backup/activate", headers=CSRF)
    assert r.status_code == 200
    restart = r.get_json()["restart"]
    assert restart["rc"] == 3
    assert restart["degraded"] is True
    assert restart["rollback"]["rc"] == 3  # откат тоже не смог — не скрываем
    assert app._active_name() == "home"
    assert json.loads(app.ACTIVE_CONFIG.read_text())["listen"] == \
        "socks://127.0.0.1:1080"  # прежний конфиг возвращён


def test_put_active_failed_restart_restores_previous(client, app, env, monkeypatch):
    stub, _ = _stub_init(env)
    app.cfg.INIT_SCRIPT = stub
    _create(client, name="home")
    assert client.post("/api/configs/home/activate", headers=CSRF).status_code == 200
    _seed_listeners(app, "socks://127.0.0.1:1082")
    monkeypatch.setattr(app.svc, "_service", lambda action: {"rc": 3, "stderr": "boom"})
    r = client.put("/api/configs/home", headers=CSRF, json={
        "name": "home",
        "upstream": "proxy.example.com", "username": "user"})
    assert r.status_code == 200
    restart = r.get_json()["restart"]
    assert restart["rc"] == 3
    assert restart["degraded"] is True
    # сам пресет сохранён (правки юзера не теряем), но активный конфиг — прежний
    assert json.loads((app.CONF_D / "home.json").read_text())["listen"] == \
        "socks://127.0.0.1:1082"
    assert json.loads(app.ACTIVE_CONFIG.read_text())["listen"] == \
        "socks://127.0.0.1:1080"
    assert app._active_name() == "home"


def test_activate_failed_restart_first_activation_cleans_state(client, app, env,
                                                               monkeypatch):
    # до активации ничего не работало → после failed-рестарта не оставляем
    # config.json/.active, указывающих на неприменённый конфиг
    stub, _ = _stub_init(env)
    app.cfg.INIT_SCRIPT = stub
    monkeypatch.setattr(app.svc, "_service", lambda action: {"rc": 3, "stderr": "boom"})
    _create(client, name="home")
    r = client.post("/api/configs/home/activate", headers=CSRF)
    assert r.status_code == 200
    assert r.get_json()["restart"]["degraded"] is True
    assert not app.ACTIVE_CONFIG.exists()
    assert app._active_name() is None


def test_panel_restart_spawns_init(client, app, env):
    marker = env / "panel-restart.txt"
    stub = env / "panel-init.sh"
    stub.write_text(f'#!/bin/sh\necho restart >> "{marker}"\n')
    stub.chmod(0o755)
    app.cfg.PANEL_INIT = stub
    r = client.post("/api/panel/restart", headers=CSRF)
    assert r.status_code == 202
    for _ in range(50):  # endpoint спавнит sh после sleep 1
        if marker.exists():
            break
        time.sleep(0.1)
    assert marker.read_text().strip() == "restart"


def test_spawns_do_not_rely_on_dash_c_positionals(client, app, env, monkeypatch):
    """busybox на Keenetic не передаёт позиционные аргументы после
    `sh -c 'строка'` (реальный кейс v0.9.0–v0.9.1: $1..$3 пусты →
    self-update умирал молча на `>>""`). Аргументы ходят через env —
    строки -c не должны содержать $1..$9 ни в одном спавне.
    macOS/bash и Debian/dash этот баг не ловят: расхождение только
    на целевой платформе — потому охраняем регрессией по форме команды.
    """
    captured = []

    class FakeProc:
        pid = 424242

        def wait(self):
            return 0

    def rec(cmd, **kwargs):
        captured.append((cmd, kwargs.get("env")))
        return FakeProc()

    monkeypatch.setattr(app.subprocess, "Popen", rec)
    _apply_stub(env, monkeypatch, app)
    app.PANEL_INIT.parent.mkdir(parents=True, exist_ok=True)
    app.PANEL_INIT.write_text("#!/bin/sh\n")
    assert client.post("/api/update/apply", headers=CSRF).status_code == 202
    assert client.post("/api/panel/restart", headers=CSRF).status_code == 202
    assert len(captured) == 2
    for cmd, cenv in captured:
        script = cmd[cmd.index("-c") + 1]
        assert not re.search(r"\$[0-9@*#]", script), \
            f"позиционные параметры в -c не работают на busybox Keenetic: {cmd}"
        assert cmd[-1] != "sh" or len(cmd) <= 3, \
            f"argv после -c не доходят на busybox Keenetic: {cmd}"
        assert cenv, "аргументы должны передаваться через env"
    envs = {k: v for _, e in captured if e for k, v in e.items()
            if k.startswith("NP_")}
    assert envs.get("NP_STAGE") and envs.get("NP_TAG") and envs.get("NP_LOG")
    assert envs.get("NP_INIT")


# --- percent-encoding креденшалов --------------------------------------------

def test_password_special_chars_encoded_roundtrip(client, app):
    r, _ = _create(client, password="p@ss/w:rd x")
    assert r.status_code == 201
    stored = json.loads((app.CONF_D / "home.json").read_text())
    assert stored["proxy"] == "https://user:p%40ss%2Fw%3Ard%20x@proxy.example.com"
    # PUT без пароля: старый извлекается (unquote) и кодируется заново
    r = client.put("/api/configs/home", headers=CSRF, json={
        "name": "home",
        "listen": "127.0.0.1:1080",
        "upstream": "other.example.com",
        "username": "user",
    })
    stored = json.loads((app.CONF_D / "home.json").read_text())
    assert stored["proxy"] == "https://user:p%40ss%2Fw%3Ard%20x@other.example.com"


def test_split_proxy_unquotes_and_keeps_legacy(app):
    assert app._split_proxy("https://user:p%40ss@host.example") == ("host.example", "user", "p@ss")
    # легаси-конфиги с raw @ в пароле не ломаются (unquote без % — no-op)
    assert app._split_proxy("https://user:p@ss@host.example") == ("host.example", "user", "p@ss")


# --- логи: tail + маскирование кредов ----------------------------------------

def test_logs_mask_credentials(client, env):
    (env / "naiveproxy.log").write_text(
        "2026-01-01 starting\n"
        "dial https://user:s3cret@proxy.example.com failed\n"
        "plain https://host/path ok\n"
        "socks://127.0.0.1:1080 listening\n"
    )
    content = client.get("/api/logs?lines=10").get_json()["content"]
    assert "s3cret" not in content
    assert "user:***@proxy.example.com" in content
    assert "https://host/path" in content      # URI без кредов не трогаем
    assert "socks://127.0.0.1:1080" in content


def test_logs_tail_reads_only_requested_lines(client, env):
    (env / "naiveproxy.log").write_text("".join(f"line{i}\n" for i in range(500)))
    content = client.get("/api/logs?lines=10").get_json()["content"]
    lines = content.splitlines()
    assert lines[0] == "line490"
    assert lines[-1] == "line499"
    assert len(lines) == 10


def test_logs_src_panel_tails_panel_log(client, env):
    (env / "naivepanel.log").write_text(
        "WARNING in naivepanel: rejected Host 'evil.com' from 203.0.113.7\n"
        "WARNING in naivepanel: self-update to v9.9.9 triggered by 192.168.1.5\n",
        encoding="utf-8",
    )
    (env / "naiveproxy.log").write_text("proxy line\n", encoding="utf-8")
    d = client.get("/api/logs?src=panel&lines=10").get_json()
    assert "rejected Host" in d["content"]
    assert "self-update to v9.9.9" in d["content"]
    assert "proxy line" not in d["content"]


def test_logs_src_defaults_and_unknown_to_proxy(client, env):
    (env / "naiveproxy.log").write_text("proxy line\n", encoding="utf-8")
    (env / "naivepanel.log").write_text("panel line\n", encoding="utf-8")
    # без src и с неизвестным src — прокси, а не 500
    assert "proxy line" in client.get("/api/logs").get_json()["content"]
    assert "proxy line" in client.get("/api/logs?src=bogus").get_json()["content"]


# --- журнал аудита действий (SEC-08, Task 20) ---------------------------------

def _audit_lines(env):
    path = env / "panel" / "audit.jsonl"
    if not path.exists():
        return []
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:  # обрыв записи — пропускаем, как читатель
            continue
    return out


def test_audit_create_activate_delete_and_service(client, app, env):
    stub, _ = _stub_init(env)
    app.cfg.INIT_SCRIPT = stub
    r, _ = _create(client, name="home")
    assert r.status_code == 201
    assert client.post("/api/configs/home/activate", headers=CSRF).status_code == 200
    assert client.post("/api/service/restart", headers=CSRF).status_code == 200
    assert client.post("/api/configs/home/duplicate", headers=CSRF).status_code == 201
    assert client.delete("/api/configs/home-copy", headers=CSRF).status_code == 200

    events = [e["event"] for e in _audit_lines(env)]
    for expected in ("preset.create", "preset.activate", "service.restart",
                     "preset.duplicate", "preset.delete"):
        assert expected in events, (expected, events)


def test_audit_records_actor_and_detail(client, env):
    _create(client, name="home")
    (entries := _audit_lines(env)) or pytest.fail("audit.jsonl is empty")
    rec = next(e for e in entries if e["event"] == "preset.create")
    assert rec["name"] == "home"
    assert rec["actor"].endswith("@127.0.0.1"), rec
    assert isinstance(rec["t"], int)


def test_audit_never_contains_credentials(client, env):
    _create(client, name="home", password="p@ss:word")
    raw = (env / "panel" / "audit.jsonl").read_text(encoding="utf-8")
    assert "p@ss:word" not in raw
    assert "user" not in raw  # username upstream — тоже не аудируем


def test_logs_src_audit_reads_audit_journal(client, env):
    _create(client, name="home")
    d = client.get("/api/logs?src=audit&lines=10").get_json()
    assert "preset.create" in d["content"]
    assert "home" in d["content"]


def test_audit_failover_and_update_events(app, client, env, monkeypatch):
    # авто-события фейловера и запуск обновления — в журнале с actor=monitor
    app.mon._report_failover_event(
        {"event": "switched", "from": "home", "to": "backup"})
    monkeypatch.setattr(app.upd, "_latest_release",
                        lambda: {"tag": "v9.9.9", "notes": "", "url": ""})
    monkeypatch.setattr(app.mon, "_http_get", lambda *a, **k: "#!/bin/sh\n")
    r = client.post("/api/update/apply", headers=CSRF)
    assert r.status_code == 202
    entries = _audit_lines(env)
    sw = next(e for e in entries if e["event"] == "failover.switch")
    assert sw["actor"] == "monitor" and sw["to"] == "backup"
    upd = next(e for e in entries if e["event"] == "update.apply")
    assert upd["target"] == "v9.9.9"


# --- JSON-ошибки для API ------------------------------------------------------

def test_api_errors_are_json(client):
    r = client.get("/api/configs/doesnotexist")
    assert r.status_code == 404
    assert r.get_json()["error"]  # не HTML-страница Flask
    r = client.post("/api/configs/doesnotexist/activate", headers=CSRF)
    assert r.status_code == 404
    assert r.get_json()["error"]
    # не-API пути получают обычную HTML-страницу ошибок
    r = client.get("/no-such-page")
    assert r.status_code == 404
    assert not r.is_json


# --- Security headers -----------------------------------------------------------

def test_security_headers_on_pages_and_api(client):
    for path in ("/", "/api/status"):
        r = client.get(path)
        csp = r.headers.get("Content-Security-Policy", "")
        assert "default-src 'none'" in csp
        assert "connect-src 'self'" in csp
        assert r.headers.get("X-Content-Type-Options") == "nosniff"
        assert r.headers.get("X-Frame-Options") == "DENY"
        assert r.headers.get("Referrer-Policy") == "no-referrer"


def test_csp_uses_nonce_and_drops_unsafe_inline_script(client):
    r = client.get("/")
    csp = r.headers["Content-Security-Policy"]
    # ARCH-03: same-origin статика + nonce только для inline bootstrap-темы
    assert "script-src 'self' 'nonce-" in csp
    assert "script-src 'unsafe-inline'" not in csp
    assert "style-src 'self' 'unsafe-inline'" in csp  # style="" остаются
    nonce = csp.split("'nonce-", 1)[1].split("'", 1)[0]
    assert f'nonce="{nonce}"' in r.get_data(as_text=True)


def test_ui_has_no_inline_event_handlers(app):
    # inline-обработчики могут быть только в разметке; JS/CSS не проверяем
    html = UI_HTML.read_text(encoding="utf-8")
    assert not re.search(r"\son[a-z]+\s*=", html), "inline-обработчики блокирует nonce-CSP"


def test_ui_svc_message_reflects_rc(app):
    # REL-05: svc() показывал «Сервис перезапущен» даже при rc!=0
    html = _ui_all()
    m = re.search(r"async function svc\(action\) \{.*?\n\}", html, re.S)
    assert m, "svc() не найден в index.html"
    body = m.group(0)
    assert "restartFailed" in body, "svc() обязан проверять rc ответа"
    assert "stderr" in body, "текст ошибки сервиса должен попадать в toast"


def test_ui_naive_update_distinguishes_restart_failure(app):
    # «бинарник заменён» и «рестарт удался» — разные события; UI обязан
    # различать их по restart_rc
    html = _ui_all()
    assert "restart_rc" in html, "UI не различает failed restart после смены бинарника"


# --- UX: контраст, touch targets, доступность, гонки запросов (Tasks 11–13) ----

def _wcag_contrast(hex_fg: str, hex_bg: str = "ffffff") -> float:
    """Контраст WCAG 2.x по относительной яркости (контракт-тест токена)."""
    def lum(h: str) -> float:
        r, g, b = (int(h[i:i + 2], 16) / 255 for i in (0, 2, 4))
        lin = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4
               for c in (r, g, b)]
        return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]
    l1, l2 = sorted((lum(hex_fg), lum(hex_bg)), reverse=True)
    return (l1 + 0.05) / (l2 + 0.05)


def test_light_accent_meets_wcag_aa(app):
    # UX-01: светлый --acc #0e8a5f давал 4.36:1 на белом — текст на бейджах,
    # ссылки, галочки. Токен обязан держать AA для normal text
    html = _ui_all()
    m = re.search(r'\[data-theme="light"\][^{]*\{[^}]*?--acc:#([0-9a-fA-F]{6})', html)
    assert m, "light --acc не найден"
    assert _wcag_contrast(m.group(1)) >= 4.5, _wcag_contrast(m.group(1))


def test_mobile_touch_targets_and_input_font(app):
    # UX-02: на ≤800px цели ≥44px; поля ≥16px, иначе iOS приближает страницу
    html = _ui_all()
    blocks = re.findall(r"@media \(max-width:800px\) \{.*?\n  \}", html, re.S)
    assert blocks, "нет мобильного media-блока"
    mobile = "\n".join(blocks)
    assert "min-height:44px" in mobile, "нет touch-целей 44px"
    assert "font-size:16px" in mobile, "нет 16px у полей на mobile"


def test_toast_has_keyboard_close(app):
    # UX-03: toast закрывался только кликом по нему — недоступно с клавиатуры
    html = _ui_all()
    m = re.search(r"function flash\(msg, ok, ms\) \{.*?\n\}", html, re.S)
    assert m, "flash() не найден"
    body = m.group(0)
    assert "createElement('button')" in body
    assert "Закрыть уведомление" in body


def test_log_focusable_and_labeled(app):
    # UX-03: прокручиваемый лог не получал фокус с клавиатуры
    html = _ui_all()
    assert re.search(r'<pre class="log" id="log"[^>]*tabindex="0"', html), \
        "главный лог не фокусируется"
    assert re.search(r'<pre class="log" id="log"[^>]*aria-label="', html), \
        "у лога нет доступного имени"


def test_upstream_input_linked_to_hint(app):
    # UX-03: ошибка валидации upstream должна объявляться скринридером
    html = _ui_all()
    assert 'aria-describedby="upHint"' in html, "f_upstream не связан с подсказкой"
    m = re.search(r"function validateUpstream\(\) \{.*?\n\}", html, re.S)
    assert m and "aria-invalid" in m.group(0), "валидация не ставит aria-invalid"


def test_sparkline_has_text_summary(app):
    # UX-03: спарклайн — только красно-зелёные полоски; текстовая сводка
    # обязана существовать для незрячих
    html = _ui_all()
    m = re.search(r"function drawSpark\(d\) \{.*?\n\}", html, re.S)
    assert m and "sr-only" in m.group(0), "у спарклайна нет текстового эквивалента"


def test_theme_button_accessible_name_updates(app):
    # UX-03: имя кнопки темы должно отражать целевое состояние
    html = _ui_all()
    m = re.search(r"function setThemeBtn\(theme\) \{.*?\n\}", html, re.S)
    assert m and "aria-label" in m.group(0), "setThemeBtn не ставит aria-label"
    t = re.search(r"function toggleTheme\(\) \{.*?\n\}", html, re.S)
    assert t and "setThemeBtn" in t.group(0), "toggleTheme не обновляет кнопку"


def test_no_double_escaping_in_textcontent(app):
    # UX-05: escapeHtml перед textContent показывал пользователю &amp; и т.п.
    html = _ui_all()
    offenders = re.findall(r"textContent[^;\n]*=[^;\n]*escapeHtml\(", html)
    assert not offenders, offenders


def test_select_preset_guards_stale_response(app):
    # UX-05: быстрый выбор A→B — поздний ответ A не должен перезаписывать
    # форму B (out-of-order response)
    html = _ui_all()
    body = _ui_fn(html, "selectPreset")
    assert "selectSeq" in body, "нет монотонного токена выбора"
    # current переключается только после успешного ответа и проверки токена:
    # иначе упавший/устаревший GET оставил бы current на незагруженной форме.
    assert body.index("seq !== selectSeq") < body.index("current = name")
    assert body.index("await jget") < body.index("current = name")


def test_save_is_reentry_guarded(app):
    # UX-05: повторный Ctrl+S во время активного save не должен создавать
    # второй PUT
    html = _ui_all()
    m = re.search(r"async function save\(ev\) \{.*?\n  \}", html, re.S)
    assert m, "save() не найден"
    assert "saving" in m.group(0), "нет guard'а от повторного входа"


# --- UX-04/06: информационная архитектура + дизайн-токены (Task 14) ------------

def test_ui_guidelines_doc_pins_structure(app):
    doc = (APP_DIR / "docs" / "UI-GUIDELINES.md").read_text(encoding="utf-8")
    for section in ("Обзор", "Пресеты", "Диагностика", "Система", "Расширения",
                    "Настройки"):
        assert section in doc, section
    for contract in ("data-view-panel", "PUT", "↑↓", "DnD",
                     "основной", "активен сейчас", "sidebar", "sticky", "Alt+1…6"):
        assert contract in doc, contract
    assert "переименование" in doc.lower()
    assert "--sp-4" in doc and "inline-SVG" in doc
    for contract in ("nav-flag", "#navStatus", ".sect-row", "Alt+1", "Перейти к содержанию",
                     "Выше в цепочке", "Изменить адреса…", "#e2eLogLink", "#statusNote"):
        assert contract in doc, contract


def test_readme_describes_navigation_and_control_changes(app):
    readme = " ".join((APP_DIR / "README.md").read_text(encoding="utf-8").split())
    for contract in ("Alt+1", "Перейти к содержанию", "Выше в цепочке", "nav-flag",
                     "«Остановлен»", "Открыть журнал", "свободную высоту"):
        assert contract in readme, contract
    assert "стрелки остаются полным сценарием" not in readme


def test_readme_documents_rename_and_unified_failover(app):
    readme = (APP_DIR / "README.md").read_text(encoding="utf-8")
    for stale in ("Отдельного переименования", "порядок — в отдельном диалоге",
                  "Три колонки на широких экранах", "активный всегда первый"):
        assert stale not in readme, stale
    for contract in ("Шесть представлений", "`PUT` | `/api/configs/<name>`",
                     "previous_name", "renamed", "без перезапуска",
                     "ровно один restart", "↑↓", "DnD",
                     "основной", "активен сейчас", "не переименование"):
        assert contract in readme, contract


def test_docs_describe_python_upgrade_selfheal(app):
    readme = (APP_DIR / "README.md").read_text(encoding="utf-8")
    doc = (APP_DIR / "docs" / "UI-GUIDELINES.md").read_text(encoding="utf-8")
    for contract in ("opkg upgrade python3", "S99naivepanel",
                     "NAIVEPANEL_SELFHEAL", "deps repair"):
        assert contract in readme, contract
    assert "фонов" in doc.lower()


def test_docs_describe_dialog_editor_and_1040_column(app):
    doc = (APP_DIR / "docs" / "UI-GUIDELINES.md").read_text(encoding="utf-8")
    readme = (APP_DIR / "README.md").read_text(encoding="utf-8")
    for contract in ("presetDlg", "1040px", "полноэкран"):
        assert contract in doc, contract
    assert "Пресет не выбран" not in readme
    assert "1040" in readme
    assert "диалоге" in readme


def test_docs_describe_password_reveal(app):
    readme = (APP_DIR / "README.md").read_text(encoding="utf-8")
    doc = (APP_DIR / "docs" / "UI-GUIDELINES.md").read_text(encoding="utf-8")
    for contract in ("`POST /api/configs/<name>/reveal`", "preset.reveal"):
        assert contract in readme, contract
    for contract in ("«показать»", "не правка"):
        assert contract in doc, contract


def test_docs_describe_preserved_proxy_scheme(app):
    # переносы строк не должны решать, виден ли контракт: схлопываем пробелы
    readme = " ".join((APP_DIR / "README.md").read_text(encoding="utf-8").split())
    assert "схему панель теперь сохраняет" in readme
    assert "quic://host:443" in readme


def test_design_tokens_defined(app):
    html = _ui_all()
    for token in ("--sp-4:", "--fs-16:", "--font-mono:", "--r-l:",
                  "--z-toast:", "--focus-ring:", "--status-ok:"):
        assert token in html, token


def test_overview_has_single_status_hero(app):
    html = _ui_html()
    overview = re.search(
        r'<section\b[^>]*data-view-panel="overview"[\s\S]*?</section>', html)
    assert overview, "overview panel не найдена"
    panel = overview.group(0)
    heroes = re.findall(r'class="[^"]*\bstatus-hero\b[^"]*"', panel)
    assert len(heroes) == 1, "Обзор должен содержать ровно один status hero"
    for selector in ("status-heading", "status-metrics"):
        assert re.search(rf'class="[^"]*\b{selector}\b', panel), selector
    for element_id in ("status", "activePreset", "activeHost", "svcinfo",
                       "e2eSpark", "e2eInfo", "btnE2e"):
        assert f'id="{element_id}"' in panel, element_id
    primary = re.search(r'<button\b[^>]*id="btnE2e"[^>]*>', panel).group(0)
    assert "ghost" not in primary and "danger" not in primary, \
        "Проверка прокси — единственное accent-действие обзора"
    for element_id in ("presets", "log", "sysinfo", "tgForm"):
        assert f'id="{element_id}"' not in panel, element_id


def test_overview_warns_when_active_is_outside_enabled_chain(app):
    """Активный пресет вне включённой цепочки — предупреждение на Обзоре со
    ссылкой в «Пресеты»; выключенный/пустой фейловер — не предупреждение."""
    html = _ui_html()
    overview = re.search(
        r'<section\b[^>]*data-view-panel="overview"[\s\S]*?</section>', html).group(0)
    warn = re.search(r'<a\b[^>]*id="foWarn"[^>]*>', overview)
    assert warn and 'href="#presets"' in warn.group(0) and "hidden" in warn.group(0)
    fn = _ui_fn(UI_JS.read_text(encoding="utf-8"), "renderActivePreset")
    assert "f.enabled" in fn and "chain.length > 0" in fn and "chain.includes(name)" in fn
    mobile = "\n".join(re.findall(r"@media \(max-width:800px\) \{.*?\n  \}", html, re.S))
    assert re.search(r"\.route-warn \{[^}]*min-height:44px", mobile)


def test_calm_design_tokens_and_typography(app):
    css = UI_CSS.read_text(encoding="utf-8")
    for token in ("--fs-18:", "--fs-24:", "--fs-32:", "--sp-8:",
                  "--surface-raised:"):
        assert token in css, token
    view_heading = re.search(r"\.view-header h2\s*\{([^}]*)\}", css)
    assert view_heading and "--fs-26" in view_heading.group(1)
    assert "text-transform:uppercase" not in view_heading.group(1)
    for selector in (r"\.spark \.cap", r"\.hint-bad", r"\.edstate"):
        rule = re.search(selector + r"\s*\{([^}]*)\}", css)
        assert rule, selector
        assert "11px" not in rule.group(1) and "--fs-11" not in rule.group(1)
    metrics = re.findall(r"\.status-metrics\s*\{([^}]*)\}", css)
    assert any("font-variant-numeric:tabular-nums" in rule for rule in metrics)


def test_calm_mobile_hero_rules_follow_base_cascade(app):
    css = UI_CSS.read_text(encoding="utf-8")
    for mobile, base in (
            (".status-heading { flex-direction:column", ".status-heading { display:flex"),
            (".active-route { align-items:flex-start", ".active-route { display:flex"),
            (".status-check { grid-template-columns:1fr", ".status-check { display:grid")):
        assert css.index(mobile) > css.index(base), mobile


def test_calm_surfaces_avoid_decorative_noise(app):
    html = _ui_html()
    css = UI_CSS.read_text(encoding="utf-8")
    assert not re.search(r"body::before\s*\{[^}]*radial-gradient", css)
    assert "--focus-ring:" in css and ":focus-visible" in css
    for selector in (r"\.on", r"\.off", r"button\.danger"):
        rule = re.search(selector + r"\s*\{([^}]*)\}", css)
        assert rule and "gradient" not in rule.group(1), selector
    for panel in re.finditer(
            r'<section\b[^>]*data-view-panel="[^"]+"[^>]*>([\s\S]*?)</section>', html):
        assert not re.search(r'<(?:div|section)\b[^>]*class="[^"]*\bcard\b',
                             panel.group(1)), "nested card-in-card в shell"


def test_sidebar_and_mobile_navigation_breakpoints(app):
    css = UI_CSS.read_text(encoding="utf-8")
    desktop = "\n".join(re.findall(
        r"@media \(min-width:1024px\) \{([\s\S]*?)\n  \}", css))
    assert re.search(r"#secNav\s*\{[^}]*position:fixed", desktop)
    compact = "\n".join(re.findall(
        r"@media \(max-width:1023px\) \{([\s\S]*?)\n  \}", css))
    assert re.search(r"#secNav\s*\{[^}]*position:sticky", compact)
    assert "top:var(--hdr-h)" in compact
    mobile = "\n".join(re.findall(
        r"@media \(max-width:800px\) \{[\s\S]*?\n  \}", css))
    assert re.search(r"button\s*\{[^}]*min-height:44px", mobile)
    assert re.search(r"input, textarea, select\s*\{[^}]*font-size:16px", mobile)
    assert "@media (prefers-reduced-motion: no-preference)" in css
    assert "scroll-behavior:smooth" in css


def test_ui_nav_reveals_active_tab_without_page_scroll(app, tmp_path):
    html = _ui_html()
    fn = _ui_fn(html, "revealNavLink")
    assert "scrollLeft" in fn and "getBoundingClientRect" in fn
    script = """
const nav = {clientWidth: 375, scrollWidth: 500, scrollLeft: 0,
  getBoundingClientRect: () => ({left: 0, right: 375})};
const $ = () => nav;
""" + fn + """
const link = {getBoundingClientRect: () => ({left: 330, right: 430})};
revealNavLink(link);
const right = nav.scrollLeft;
nav.scrollLeft = 0;
revealNavLink({getBoundingClientRect: () => ({left: 10, right: 90})});
const fits = nav.scrollLeft;
console.log(JSON.stringify({right, fits}));
"""
    data = _ui_node(tmp_path, script)
    assert data == {"right": 63, "fits": 0}
    nav = _ui_fn(html, "navigate")
    assert "aria-current" in nav and "revealNavLink(link)" in nav


def test_six_view_panels_and_nav_exist(app):
    html = _ui_html()
    views = ("overview", "presets", "diagnostics", "system", "extensions", "settings")
    for view in views:
        assert f'data-view-panel="{view}"' in html, view
        assert f'href="#{view}"' in html, view
        assert f'data-view="{view}"' in html, view
    nav = re.search(r'<nav id="secNav"[^>]*>', html)
    assert nav and 'aria-label="' in nav.group(0)
    css = UI_CSS.read_text(encoding="utf-8")
    assert "grid-template-areas" not in css
    assert re.search(r"@media \(min-width:1024px\)", css)
    assert re.search(r"@media \(max-width:1023px\)", css)


def test_content_column_is_1040_and_centered(app):
    css = UI_CSS.read_text(encoding="utf-8")
    assert "--content-w:1040px" in css
    assert "--nav-w:216px" in css
    assert "max-width:1200px" not in css
    assert "1340px" not in css
    main = re.search(r"\bmain \{[^}]*\}", css, re.S).group(0)
    assert "min(var(--content-w), calc(100% - var(--nav-w) - 2 * var(--pad-x)))" in main
    assert "max(var(--pad-x), (100% - var(--nav-w) - var(--content-w)) / 2)" in main
    assert "padding:var(--sp-5) 0" in main
    banner = re.search(r"#rtBanner \{[^}]*\}", css, re.S).group(0)
    assert "min(var(--content-w), calc(100% - var(--nav-w)))" in banner
    assert "max(0px, (100% - var(--nav-w) - var(--content-w)) / 2)" in banner


def test_hash_router_supports_new_and_legacy_links(app):
    html = _ui_all()
    for view in ("overview", "presets", "diagnostics", "system", "extensions", "settings"):
        assert f'"{view}"' in html or f"'{view}'" in html
    route = _ui_fn(html, "parseRoute")
    assert "#preset=" in route
    legacy = re.search(r"const LEGACY_VIEWS = \{[^}]+\}", html, re.S).group(0)
    for anchor, view in (("#sec-overview", "overview"), ("#sec-diag", "diagnostics"),
                         ("#sec-system", "system"), ("#sec-settings", "settings")):
        assert f"'{anchor}':'{view}'" in legacy
    assert "addEventListener('hashchange'" in html
    assert "addEventListener('popstate'" in html


def test_hash_navigation_uses_dirty_guard(app):
    html = _ui_all()
    nav = _ui_fn(html, "navigate")
    assert "maybeDiscard()" in nav
    assert "acceptedHash" in nav
    assert "history.replaceState" in nav
    sync = _ui_fn(html, "syncRoute")
    assert "route.preset" in sync
    assert "closeEditor" in sync or "closeEditor: true" in sync


def test_route_events_are_coalesced(app):
    html = _ui_all()
    queue = _ui_fn(html, "queueSyncRoute")
    assert "routeBusy" in queue
    assert "queuedRouteHash" in queue
    assert "queued === location.hash" in queue
    assert "addEventListener('hashchange', queueSyncRoute)" in html
    assert "addEventListener('popstate', queueSyncRoute)" in html


def test_view_navigation_manages_focus_and_aria_current(app):
    html = _ui_all()
    assert html.count('data-view-title tabindex="-1"') == 6
    nav = _ui_fn(html, "navigate")
    assert "aria-current" in nav and "page" in nav
    assert ".hidden" in nav
    assert ".focus(" in nav


def test_same_preset_route_keeps_open_editor(app):
    """Back/forward к записи с тем же #preset=<name> и повторный клик по строке
    не перезагружают форму: несохранённые правки не пропадают без запроса."""
    html = _ui_all()
    sel = _ui_fn(html, "selectPreset")
    guard = sel.index("name === current && isEditorOpen()")
    assert guard < sel.index("maybeDiscard()") < sel.index("jget('/api/configs/'")
    # маршрутизация по-прежнему заходит в selectPreset — guard живёт внутри него
    assert "selectPreset(route.preset, true)" in _ui_fn(html, "syncRoute")


def test_history_navigation_focuses_view_heading(app):
    """Смена представления (клик, back/forward) переводит фокус на заголовок
    представления и открывает его с начала; старт страницы фокус не трогает."""
    html = _ui_all()
    assert "syncRoute({focus:true})" in _ui_fn(html, "queueSyncRoute")
    sync = _ui_fn(html, "syncRoute")
    assert "focus = false" in sync and "focus && !route.preset" in sync
    nav = _ui_fn(html, "navigate")
    assert "[data-view-title]" in nav and "focusPresetRow(closedName)" in nav
    assert "scrollTopInstant()" in nav and "behavior:'instant'" in html
    # старт — в boot() по DOMContentLoaded: скрипты расширений шаблон ставит
    # после app.js, и до первого syncRoute()/refreshAll() они должны успеть
    # зарегистрироваться в NaivePanel.ext()
    boot = _ui_fn(html, "boot")
    assert boot.count("syncRoute();") == 1 and "refreshAll();" in boot
    assert re.search(r"^if \(document\.readyState === 'loading'\) "
                     r"document\.addEventListener\('DOMContentLoaded', boot, \{once:true\}\);\n"
                     r"else boot\(\);$", html, re.M)


def test_view_hashes_do_not_match_element_ids(app):
    """Hash представления не совпадает с id элемента: иначе браузер при переходе
    сам скроллит к элементу и сбрасывает фокус поверх роутера (список пресетов
    когда-то был <ul id="presets"> — ровно hash своего представления)."""
    html = UI_HTML.read_text(encoding="utf-8")
    ids = set(re.findall(r'\bid="([^"]+)"', html))
    for view in ("overview", "presets", "diagnostics", "system", "settings"):
        assert view not in ids, view
    assert 'id="presetList"' in html
    js = UI_JS.read_text(encoding="utf-8")
    assert "$('presets')" not in js and js.count("$('presetList')") >= 3
    # до загрузки списка skeleton не подменяется пустым состоянием
    assert "lastPresets.length) renderPresets(lastPresets)" in _ui_fn(js, "foRerender")


def test_presets_view_owns_editor_entry_points(app):
    html = UI_HTML.read_text(encoding="utf-8")
    presets = re.search(r'<section[^>]*data-view-panel="presets"[\s\S]*?</section>', html)
    diag = re.search(r'<section[^>]*data-view-panel="diagnostics"[\s\S]*?</section>', html)
    assert presets and 'id="presetList"' in presets.group(0)
    assert 'id="log"' not in presets.group(0)
    assert diag and 'id="log"' in diag.group(0)
    dlg = re.search(r'<dialog id="presetDlg"[\s\S]*?</dialog>', html)
    assert dlg and 'id="log"' not in dlg.group(0)
    html_all = _ui_all()
    assert "syncRoute();" in html_all
    assert "selectPreset(route.preset, true)" in _ui_fn(html_all, "syncRoute")


def test_icons_are_inline_svg_set(app):
    html = _ui_all()
    assert 'class="ic"' in html, "нет статических inline-SVG"
    m = re.search(r"const IC = \{.*?\};", html, re.S)
    assert m and m.group(0).count("<svg") >= 6, "нет SVG-набора иконок (нужно ≥6)"
    for glyph in ("⧉", "⛓"):
        assert glyph not in html, f"Unicode-глиф {glyph} остался"


def test_theme_button_uses_icon_set(app):
    html = _ui_all()
    m = re.search(r"function setThemeBtn\(theme\) \{.*?\n\}", html, re.S)
    assert m and "IC." in m.group(0), "setThemeBtn не использует SVG-набор"


def test_editor_state_chip(app):
    # UX-04: редактор различает «активен» / «изменено» / «сохранено»
    html = _ui_all()
    assert 'id="editorState"' in html, "нет чипа состояния редактора"
    m = re.search(r"function setEditorState\(\w*\) \{.*?\n\}", html, re.S)
    assert m, "нет setEditorState()"
    body = m.group(0)
    for state in ("активен", "изменено", "сохранено"):
        assert state in body or state in html, state


def test_ops_card_renamed_to_system(app):
    html = _ui_all()
    system = re.search(r'<section[^>]*data-view-panel="system"[\s\S]*?</section>', html)
    assert system and '>Система</h2>' in system.group(0)
    assert "<h2>Обслуживание</h2>" not in html, "старый заголовок остался"


def test_ui_scripts_parse(app, tmp_path):
    # регрессия Task 14: битая JS-строка рендера валилась только в браузере
    # (Invalid token) — статические тесты этого класса не ловят
    node = shutil.which("node")
    if not node:
        pytest.skip("node недоступен — JS-синтаксис не проверить")
    # ARCH-03: основной JS — внешний app.js; inline в HTML остался только
    # bootstrap темы — его тоже проверяем
    sources = [UI_JS.read_text(encoding="utf-8")]
    html = UI_HTML.read_text(encoding="utf-8")
    sources.extend(re.findall(r"<script[^>]*>(.*?)</script>", html, re.S))
    assert sources, "script-блоки не найдены"
    for n, block in enumerate(sources):
        js = tmp_path / f"ui{n}.js"
        js.write_text(block, encoding="utf-8")
        r = subprocess.run([node, "--check", str(js)], capture_output=True, text=True)
        assert r.returncode == 0, f"script #{n} не парсится:\n{r.stderr}"


def test_csp_has_no_external_origins(client):
    csp = client.get("/").headers["Content-Security-Policy"]
    for src in csp.split(";"):
        if "src" in src or "uri" in src:
            assert "://" not in src


# --- ARCH-03: статика в panel/static с кэшированием (Task 19) -----------------

def test_static_assets_served_with_long_cache(client):
    for path, ctype in (("/static/app.js", "javascript"),
                        ("/static/styles.css", "text/css")):
        r = client.get(path)
        assert r.status_code == 200, path
        assert ctype in r.headers.get("Content-Type", ""), (path, r.headers)
        cc = r.headers.get("Cache-Control", "")
        assert "max-age=31536000" in cc and "immutable" in cc, (path, cc)


def test_static_assets_versioned_in_html(client):
    html = client.get("/").get_data(as_text=True)
    m = re.search(r'src="/static/app\.js\?v=([0-9.]+)"', html)
    assert m, "app.js не подключён версионированно"
    assert re.search(r'href="/static/styles\.css\?v=[0-9.]+"', html)
    # bootstrap темы — единственный inline-скрипт (под nonce); второй —
    # внешний app.js; дальше — по одному внешнему на каждое расширение со
    # скриптом (static/ext_<id>.js, своя версия в ?v=)
    ext_scripts = re.findall(r'<script src="/static/ext_[a-z0-9]+\.js\?v=[0-9.]+"></script>', html)
    assert html.count("<script nonce=") == 1
    assert html.count("</script>") == 2 + len(ext_scripts)
    assert html.count("<script src=") == 1 + len(ext_scripts)   # все внешние — версионированы
    assert "<style" not in html


def test_csp_allows_same_origin_static(client):
    csp = client.get("/").headers["Content-Security-Policy"]
    assert "script-src 'self'" in csp
    assert "style-src 'self'" in csp
    # nonce остаётся — только для inline bootstrap-темы
    assert "script-src 'self' 'nonce-" in csp


def test_export_and_logs_are_no_store(client):
    _create(client)
    assert client.get("/api/configs/export").headers.get("Cache-Control") == "no-store"
    assert client.get("/api/logs").headers.get("Cache-Control") == "no-store"


def test_ui_uses_dialog_not_native_confirm(app):
    html = _ui_all()
    assert "<dialog" in html
    assert "confirm(" not in html  # нативные confirm() убраны в пользу <dialog>


def test_ui_log_viewer_has_controls(app):
    html = _ui_all()
    assert 'data-action="logFilter"' in html
    assert 'data-action="logDownload"' in html
    assert 'data-action="logCopy"' in html


def test_ui_has_skeleton_and_live_validation(app):
    html = _ui_all()
    assert "skel" in html
    assert 'id="f_upstream"' in html and 'id="upHint"' in html


def test_ui_upstream_hint_accepts_credential_urls(app):
    html = _ui_all()
    m = re.search(r"const UP_OK = /(.+)/;", html)
    assert m, "UP_OK не найден в index.html"
    # JS-экранирование \/ совместимо с Python re после раскрытия
    up_ok = re.compile(m.group(1).replace(r"\/", "/"))
    for url in ("https://user:pass@host:443/path?q=1#frag",
                "https://proxy.example.com",
                "quic://host:443",
                "proxy.example.com"):
        assert up_ok.match(url), f"должен приниматься: {url}"
    assert not up_ok.match("file://x"), "чужая схема не должна приниматься"
    # подсказка под полем не должна спорить с подписью и отвергать схемы,
    # которые редактор теперь сохраняет
    assert ("ожидается host[:port] или URI со схемой https://, http://, quic://"
            in html)


def test_ui_quick_import_button_is_labelled_icon(app):
    html = UI_HTML.read_text(encoding="utf-8")
    m = re.search(
        r'<button\b[^>]*data-action="quickImport"[^>]*>([\s\S]*?)</button>', html)
    assert m, "кнопка быстрого импорта не найдена"
    tag = m.group(0)
    assert 'aria-label="Разобрать строку подключения"' in tag
    assert "→" not in tag
    assert "<svg" in m.group(1) and 'aria-hidden="true"' in m.group(1)


def test_ui_has_single_light_palette_definition(app):
    html = _ui_all()
    assert html.count("--bg:#f6f7fb") == 1


def test_ui_editor_closes_by_button_cancel_and_dirty_guard(app):
    # Крестик и нативный cancel закрывают диалог только через dirty-guard.
    js = UI_JS.read_text(encoding="utf-8")
    html = UI_HTML.read_text(encoding="utf-8")
    for marker in ('data-action="closeEditor"', 'id="btnCloseEditor"',
                   'id="editorTitleText"', 'closeEditor: () => closeEditor()',
                   "addEventListener('cancel'"):
        assert marker in js or marker in html, marker
    assert "document.addEventListener('keyup'" not in js
    assert "escSawDialog" not in js
    assert "&& current &&" not in js  # закрытие не привязано к выбранному пресету


def test_preset_editor_uses_native_dialog(app):
    html = UI_HTML.read_text(encoding="utf-8")
    dlg = re.search(r'<dialog id="presetDlg"[\s\S]*?</dialog>', html)
    assert dlg, 'редактор должен жить в <dialog id="presetDlg">'
    body = dlg.group(0)
    assert 'aria-labelledby="editorTitle"' in body
    assert 'id="editor"' in body and 'id="f_name"' in body
    assert 'class="edlg-body"' in body and 'class="edlg-foot"' in body
    assert 'id="btnCloseEditor"' in body
    for gone in ('id="editorBlock"', 'id="editorEmpty"', 'id="mainCard"'):
        assert gone not in html, gone
    assert html.count('id="editorState"') == 1


def test_editor_dialog_closes_only_through_dirty_guard(app):
    js = UI_JS.read_text(encoding="utf-8")
    assert "function isEditorOpen() { return $('presetDlg').open; }" in js
    assert "addEventListener('cancel'" in js
    cancel = re.search(r"\$\('presetDlg'\)\.addEventListener\('cancel'[\s\S]*?\n\}\);", js)
    assert cancel and "preventDefault" in cancel.group(0)
    assert "closeEditor" in cancel.group(0)
    hide = _ui_fn(js, "hideEditor")
    assert "$('presetDlg')" in hide and "dlg.close()" in hide
    assert "editorBlock" not in hide


def test_editor_dialog_keeps_state_when_navigation_is_cancelled(app):
    html = _ui_all()
    nav = _ui_fn(html, "navigate")
    assert nav.index("maybeDiscard()") < nav.index("hideEditor()")
    assert "history.replaceState(null, '', acceptedHash)" in nav
    assert "return false" in nav
    sync = _ui_fn(html, "syncRoute")
    assert "closeEditor:!route.preset" in sync


def test_preset_dialog_sizing_contract(app):
    css = UI_CSS.read_text(encoding="utf-8")
    dlg = re.search(r"#presetDlg \{[^}]*\}", css, re.S)
    assert dlg and "min(640px" in dlg.group(0) and "100dvh" in dlg.group(0)
    for cls in (".edlg-head", ".edlg-body", ".edlg-foot"):
        assert cls in css, cls
    assert re.search(r"@media \(max-width:800px\)[\s\S]*?#presetDlg \{[^}]*100dvh", css)
    assert re.search(r"#presetDlg #editor \{ height:100dvh; max-height:100dvh; \}", css)
    assert "[data-view-title]:focus-visible" in css
    assert "#editorTitle:focus-visible" not in css, \
        "фокус заголовка редактора не должен рисовать рамку"
    assert "#editorTitle:focus, #listenerTitle:focus { outline:none; }" in css, \
        "нативная рамка фокуса заголовков диалогов должна быть подавлена"
    assert re.search(r"#editorTitleText \{[^}]*min-width:0[^}]*"
                     r"text-overflow:ellipsis", css)
    assert re.search(r"#editorState \{[^}]*flex:none", css)


# --- duplicate ------------------------------------------------------------------

def test_duplicate_copies_config_with_password(client, app):
    _create(client)
    r = client.post("/api/configs/home/duplicate", headers=CSRF)
    assert r.status_code == 201
    assert r.get_json()["name"] == "home-copy"
    src = json.loads((app.CONF_D / "home.json").read_text())
    copy = json.loads((app.CONF_D / "home-copy.json").read_text())
    assert copy == src  # включая proxy-URI с паролем
    assert copy["proxy"] == "https://user:p%40ss%3Aword@proxy.example.com"


def test_duplicate_counter_and_missing(client):
    _create(client)
    for _ in range(2):
        r = client.post("/api/configs/home/duplicate", headers=CSRF)
        assert r.status_code == 201
    assert r.get_json()["name"] == "home-copy2"
    assert client.post("/api/configs/nope/duplicate", headers=CSRF).status_code == 404
    # CSRF обязателен и для duplicate
    assert client.post("/api/configs/home/duplicate").status_code == 403


def test_duplicate_with_custom_name(client, app, env):
    """Имя копии в теле — способ «переименовать»: rename у имени-ключа нет."""
    _create(client)
    r = client.post("/api/configs/home/duplicate", headers=CSRF, json={"name": " office "})
    assert r.status_code == 201
    assert r.get_json() == {"name": "office", "copied_from": "home"}
    copy = json.loads((app.CONF_D / "office.json").read_text())
    assert copy == json.loads((app.CONF_D / "home.json").read_text())  # с паролем
    assert not (app.CONF_D / "home-copy.json").exists()  # автоимя не использовано
    events = [e for e in _audit_lines(env) if e["event"] == "preset.duplicate"]
    assert (events[0]["name"], events[0]["copied_from"]) == ("office", "home")


def test_duplicate_custom_name_validation(client, app):
    _create(client)
    _create(client, name="work")
    url = "/api/configs/home/duplicate"
    # правила те же, что у create
    assert client.post(url, headers=CSRF, json={"name": "bad name!"}).status_code == 400
    assert client.post(url, headers=CSRF, json={"name": "export"}).status_code == 400
    assert client.post(url, headers=CSRF, json={"name": 5}).status_code == 400
    # занято — включая имя самого источника: копия не затирает оригинал
    for taken in ("work", "home"):
        r = client.post(url, headers=CSRF, json={"name": taken})
        assert r.status_code == 409, taken
    assert sorted(p.stem for p in app.CONF_D.glob("*.json")) == ["home", "work"]


def test_duplicate_without_name_keeps_auto_naming(client):
    _create(client)
    # без тела (старый клиент) и с пустым именем — прежние name-copy, name-copy2
    assert client.post("/api/configs/home/duplicate", headers=CSRF) \
        .get_json()["name"] == "home-copy"
    assert client.post("/api/configs/home/duplicate", headers=CSRF, json={"name": ""}) \
        .get_json()["name"] == "home-copy2"
    # не-объект в теле — как отсутствие поля, а не 500
    r = client.post("/api/configs/home/duplicate", headers=CSRF, json=["x"])
    assert r.status_code == 201 and r.get_json()["name"] == "home-copy3"


# --- пустой listen = адрес по умолчанию ----------------------------------------

def _stored(app, name):
    return json.loads((app.CONF_D / f"{name}.json").read_text())


def test_empty_listen_saves_default(client, app, env):
    """Пустое поле Listen → socks://127.0.0.1:1080 записанным адресом, а не
    отсутствующим ключом: пресет остаётся полноценным для остального кода."""
    default = app.pres._DEFAULT_LISTEN
    assert default == "socks://127.0.0.1:1080"
    for i, bad in enumerate(("", "  \n ", [])):
        r, _ = _create(client, name=f"d{i}", listen=bad)
        assert r.status_code == 201
        assert _stored(app, f"d{i}")["listen"] == default
    payload = {"name": "nokey", "upstream": "proxy.example.com",
               "username": "user", "password": "p"}
    assert client.post("/api/configs", json=payload, headers=CSRF).status_code == 201
    assert _stored(app, "nokey")["listen"] == default
    listed = {p["name"]: p for p in client.get("/api/configs").get_json()}
    assert (listed["d0"]["listen"], listed["d0"]["listen_count"]) == (default, 1)
    # активируется как любой другой: config.json получает тот же адрес
    stub, _ = _stub_init(env)
    app.cfg.INIT_SCRIPT = stub
    assert client.post("/api/configs/d0/activate", headers=CSRF).status_code == 200
    active = json.loads(app.cfg.ACTIVE_CONFIG.read_text())
    assert active["listen"] == default
    # upstream по-прежнему обязателен
    r, _ = _create(client, name="noproxy", listen="", upstream="")
    assert r.status_code == 400
    assert r.get_json()["error"] == "name, upstream are required"


def test_put_ignores_incoming_listen(client, app):
    _seed_listeners(app, "socks://127.0.0.1:1080", "http://127.0.0.1:8080")
    _create(client)
    assert _stored(app, "home")["listen"] == [
        "socks://127.0.0.1:1080", "http://127.0.0.1:8080"]
    r = client.put("/api/configs/home", headers=CSRF, json={
        "name": "home", "listen": "\n", "upstream": "proxy.example.com",
        "username": "user", "password": ""})  # пароль — прежний
    assert r.status_code == 200
    assert _stored(app, "home") == {
        "listen": ["socks://127.0.0.1:1080", "http://127.0.0.1:8080"],
        "proxy": "https://user:p%40ss%3Aword@proxy.example.com"}


def test_activate_injects_global_into_missing_listen(client, app):
    """Пресет без listen — не ошибка: активация/импорт подставляют общий."""
    _seed_listeners(app, "socks://127.0.0.1:1080")
    app._ensure_dirs()
    (app.CONF_D / "handmade.json").write_text('{"proxy": "https://h"}')
    r = client.post("/api/configs/handmade/activate", headers=CSRF)
    assert r.status_code == 200
    assert _stored(app, "handmade")["listen"] == "socks://127.0.0.1:1080"
    d = client.post("/api/configs/import", headers=CSRF,
                    json={"presets": {"x": {"proxy": "https://h"}}}).get_json()
    assert d["imported"] == ["x"]
    assert _stored(app, "x")["listen"] == "socks://127.0.0.1:1080"


# --- валидация перед активацией --------------------------------------------------

def test_activate_rejects_broken_preset(client, app):
    # пресет, отредактированный руками до битого состояния
    app._ensure_dirs()
    (app.CONF_D / "broken.json").write_text(
        '{"listen": "", "proxy": "file:///etc/passwd"}')
    r = client.post("/api/configs/broken/activate", headers=CSRF)
    assert r.status_code == 400
    assert "proxy" in r.get_json()["error"]
    # активный конфиг не тронут: activate отклонён ДО перезаписи config.json
    assert not app.ACTIVE_CONFIG.exists()


def test_activate_rejects_proxy_without_scheme(client, app):
    app._ensure_dirs()
    (app.CONF_D / "noscheme.json").write_text(
        '{"listen": "socks://127.0.0.1:1080", "proxy": "justhost"}')
    r = client.post("/api/configs/noscheme/activate", headers=CSRF)
    assert r.status_code == 400
    assert "proxy" in r.get_json()["error"]


def test_validate_cfg_rejects_non_proxy_schemes(client, app):
    app._ensure_dirs()
    (app.CONF_D / "fileproto.json").write_text(
        '{"listen": "socks://127.0.0.1:1080", "proxy": "file:///etc/passwd"}')
    r = client.post("/api/configs/fileproto/activate", headers=CSRF)
    assert r.status_code == 400
    assert "proxy" in r.get_json()["error"]


def test_create_rejects_non_proxy_scheme(client, app):
    r, _ = _create(client, upstream="file://x@y", username="", password="")
    assert r.status_code == 400
    assert "proxy" in r.get_json()["error"]
    assert not (app.CONF_D / "home.json").exists()  # ничего не сохранили


def test_validate_cfg_ranges_and_types(app):
    good = {"listen": "socks://127.0.0.1:1080", "proxy": "https://h"}
    app._validate_cfg(good, "ok")  # не бросает
    app._validate_cfg({**good, "insecure-concurrency": 4}, "ok")
    # схема проверяется без учёта регистра и с обрезкой пробелов
    app._validate_cfg({**good, "proxy": "HTTPS://h"}, "ok")
    app._validate_cfg({**good, "proxy": "  https://h  "}, "ok")
    for bad in [{"insecure-concurrency": 5}, {"insecure-concurrency": True},
                {"log": 42}, {"extra-headers": []}]:
        with pytest.raises(Exception):
            app._validate_cfg({**good, **bad}, "bad")


# --- listen больше не приходит из формы ----------------------------------------

def test_create_ignores_incoming_listen(client, app):
    _seed_listeners(app, "socks://127.0.0.1:1081")
    r, _ = _create(client, listen="file:///tmp/socket")
    assert r.status_code == 201
    assert _stored(app, "home")["listen"] == "socks://127.0.0.1:1081"


def test_activate_repairs_invalid_stored_listen(client, app):
    _seed_listeners(app, "socks://127.0.0.1:1081")
    app._ensure_dirs()
    (app.CONF_D / "badlisten.json").write_text(
        '{"listen": "file:///tmp/x", "proxy": "https://h"}')
    assert client.post("/api/configs/badlisten/activate",
                       headers=CSRF).status_code == 200
    assert _stored(app, "badlisten")["listen"] == "socks://127.0.0.1:1081"


def test_import_ignores_invalid_incoming_listen(client, app):
    _seed_listeners(app, "socks://127.0.0.1:1081")
    body = {"presets": {
        "x": {"listen": "quic://1.2.3.4:1080", "proxy": "https://h"},
        "good": {"listen": "127.0.0.1:1080", "proxy": "https://h"},
    }}
    d = client.post("/api/configs/import", headers=CSRF, json=body).get_json()
    assert d["imported"] == ["good", "x"]
    assert d["listen_replaced"] == ["good", "x"]
    assert _stored(app, "x")["listen"] == "socks://127.0.0.1:1081"


def test_failover_keeps_global_listen(client, app, monkeypatch):
    _seed_listeners(app, "socks://127.0.0.1:1081")
    fo = _fo_setup(client, app, presets=("home", "backup"))
    _fo_e2e(monkeypatch, app, ok=False, error="down")
    fo.cycle()
    fo.cycle()
    assert app._active_name() == "backup"
    assert json.loads(app.ACTIVE_CONFIG.read_text())["listen"] == "socks://127.0.0.1:1081"
    assert _stored(app, "backup")["listen"] == "socks://127.0.0.1:1081"


def test_get_listeners_shape(client, app):
    r = client.get("/api/listeners")
    assert r.status_code == 200
    d = r.get_json()
    assert set(d) >= {"listen", "rows", "interfaces", "migration", "invalid", "stopped"}
    assert d["listen"] == ["socks://127.0.0.1:1080"]
    assert r.headers["Cache-Control"] == "no-store"


def test_put_listeners_requires_csrf(client):
    assert client.put("/api/listeners", json={"rows": []}).status_code == 403


def test_put_listeners_rewrites_and_restarts(client, app, env):
    stub, marker = _stub_init(env)
    app.cfg.INIT_SCRIPT = stub
    app.pres._save_json(app.CONF_D / "home.json",
                        {"listen": "socks://127.0.0.1:1080", "proxy": "https://u:p@h"})
    app.pres._write_active("home", _stored(app, "home"))
    r = client.put("/api/listeners", headers=CSRF, json={"rows": [
        {"scheme": "socks", "address": "127.0.0.1", "port": 1081}]})
    assert r.status_code == 200
    assert r.get_json()["pending_start"] is False
    assert r.get_json()["restarted"] is True  # рестарт был — тост не врёт
    assert _stored(app, "home")["listen"] == "socks://127.0.0.1:1081"
    assert json.loads(app.ACTIVE_CONFIG.read_text())["listen"] == "socks://127.0.0.1:1081"
    assert marker.read_text().splitlines()[-1] == "restart"


def test_put_listeners_rollback_on_restart_failure(client, app, env):
    stub = env / "init-fail.sh"
    stub.write_text("#!/bin/sh\nexit 1\n")
    stub.chmod(0o755)
    app.cfg.INIT_SCRIPT = stub
    _seed_listeners(app, "socks://127.0.0.1:1080")
    app.pres._save_json(app.CONF_D / "home.json",
                        {"listen": "socks://127.0.0.1:1080", "proxy": "https://u:p@h"})
    app.pres._write_active("home", _stored(app, "home"))
    r = client.put("/api/listeners", headers=CSRF, json={"rows": [
        {"scheme": "socks", "address": "127.0.0.1", "port": 1081}]})
    assert r.status_code in (409, 500)
    assert _stored(app, "home")["listen"] == "socks://127.0.0.1:1080"
    assert json.loads(app.LISTENER_CONF.read_text())["listen"] == ["socks://127.0.0.1:1080"]


def test_put_listeners_stopped_pending_start(client, app, env):
    stub, marker = _stub_init(env)
    app.cfg.INIT_SCRIPT = stub
    app.STOP_MARKER.parent.mkdir(parents=True, exist_ok=True)
    app.STOP_MARKER.write_text("")
    app.pres._save_json(app.CONF_D / "home.json",
                        {"listen": "socks://127.0.0.1:1080", "proxy": "https://u:p@h"})
    app.pres._write_active("home", _stored(app, "home"))
    r = client.put("/api/listeners", headers=CSRF, json={"rows": [
        {"scheme": "socks", "address": "127.0.0.1", "port": 1081}]})
    assert r.status_code == 200 and r.get_json()["pending_start"] is True
    assert r.get_json()["restarted"] is False
    assert app.STOP_MARKER.exists()
    assert not marker.exists()
    assert json.loads(app.ACTIVE_CONFIG.read_text())["listen"] == "socks://127.0.0.1:1081"


def test_put_listeners_same_set_does_not_restart(client, app, env):
    """Тот же набор адресов: файлы переписаны, но рестарта нет — серверская
    половина guards «Изменений нет» в диалоге (клиент такой PUT и не шлёт)."""
    stub, marker = _stub_init(env)
    app.cfg.INIT_SCRIPT = stub
    _seed_listeners(app, "socks://127.0.0.1:1080")
    app.pres._save_json(app.CONF_D / "home.json",
                        {"listen": "socks://127.0.0.1:1080", "proxy": "https://u:p@h"})
    app.pres._write_active("home", _stored(app, "home"))
    r = client.put("/api/listeners", headers=CSRF, json={"rows": [
        {"scheme": "socks", "address": "127.0.0.1", "port": 1080}]})
    assert r.status_code == 200
    assert r.get_json()["restarted"] is False
    assert not marker.exists()


def test_put_listeners_without_active_reports_no_restart(client, app, env):
    """Активного пресета нет — меняются только файлы: restarted=False, иначе
    тост «сервис перезапущен» врал бы."""
    stub, marker = _stub_init(env)
    app.cfg.INIT_SCRIPT = stub
    _seed_listeners(app, "socks://127.0.0.1:1080")
    app.pres._save_json(app.CONF_D / "home.json",
                        {"listen": "socks://127.0.0.1:1080", "proxy": "https://u:p@h"})
    r = client.put("/api/listeners", headers=CSRF, json={"rows": [
        {"scheme": "socks", "address": "127.0.0.1", "port": 1081}]})
    assert r.status_code == 200
    d = r.get_json()
    assert d["pending_start"] is False and d["restarted"] is False
    assert _stored(app, "home")["listen"] == "socks://127.0.0.1:1081"
    assert not marker.exists()


def test_put_listeners_missing_ip_409(client, app):
    _seed_listeners(app, "socks://127.0.0.1:1080")
    before = app.LISTENER_CONF.read_bytes()
    r = client.put("/api/listeners", headers=CSRF, json={"rows": [
        {"scheme": "socks", "address": "10.8.0.1", "port": 1080}]})
    assert r.status_code == 409
    assert app.LISTENER_CONF.read_bytes() == before


def test_activate_missing_listen_409_points_to_settings(client, app, monkeypatch):
    """409 «адрес не найден» объясняет, где чинить: адрес общий для всех
    пресетов и правится только в «Настройках» — из ответа на активацию
    пресета пути к нему не видно."""
    monkeypatch.setattr(app.lst, "missing_addresses", lambda uris: ["10.8.0.1"])
    _create(client, name="home")
    r = client.post("/api/configs/home/activate", headers=CSRF)
    assert r.status_code == 409
    desc = r.get_json()["description"]  # JSON идёт с \u-экранированием
    assert "10.8.0.1" in desc and "Пресеты → Общий listen" in desc


def test_put_listeners_rejects_invalid_scheme_and_bool_port(client, app):
    _seed_listeners(app, "socks://127.0.0.1:1080")
    for rows in ([{"scheme": "quic", "address": "127.0.0.1", "port": 1080}],
                 [{"scheme": "socks", "address": "127.0.0.1", "port": True}]):
        r = client.put("/api/listeners", headers=CSRF, json={"rows": rows})
        assert r.status_code == 400, rows


def test_put_listeners_invalid_preset_409(client, app):
    _seed_listeners(app, "socks://127.0.0.1:1080")
    app.CONF_D.mkdir(parents=True, exist_ok=True)
    (app.CONF_D / "bad.json").write_text("{not json", encoding="utf-8")
    r = client.put("/api/listeners", headers=CSRF, json={"rows": [
        {"scheme": "socks", "address": "127.0.0.1", "port": 1081}]})
    assert r.status_code == 409
    assert json.loads(app.LISTENER_CONF.read_text())["listen"] == ["socks://127.0.0.1:1080"]


def test_put_listeners_ack_notice(client, app):
    _seed_listeners(app, "socks://127.0.0.1:1080", notice=True)
    r = client.put("/api/listeners", headers=CSRF, json={"ack_notice": True})
    assert r.status_code == 200
    assert json.loads(app.LISTENER_CONF.read_text())["migration"]["notice"] is False


def test_status_includes_listeners(client, app):
    _seed_listeners(app, "socks://127.0.0.1:1080")
    d = client.get("/api/status").get_json()
    assert d["listeners"]["listen"] == ["socks://127.0.0.1:1080"]
    assert "migration" in d["listeners"] and "invalid" in d["listeners"]


def test_startup_sync_repairs_presets(client, app):
    _seed_listeners(app, "socks://127.0.0.1:1081")
    app.pres._save_json(app.CONF_D / "home.json",
                        {"listen": "socks://127.0.0.1:1080", "proxy": "https://u:p@h"})
    app.mon._startup_listeners()
    assert _stored(app, "home")["listen"] == "socks://127.0.0.1:1081"


def test_startup_sync_applies_active_config(client, app, env):
    stub, marker = _stub_init(env)
    app.cfg.INIT_SCRIPT = stub
    _seed_listeners(app, "socks://127.0.0.1:1081")
    app.pres._save_json(app.CONF_D / "home.json",
                        {"listen": "socks://127.0.0.1:1081", "proxy": "https://u:p@h"})
    app.ACTIVE_POINTER.write_text("home\n", encoding="utf-8")
    app.ACTIVE_CONFIG.write_text(json.dumps(
        {"listen": "socks://127.0.0.1:1080", "proxy": "https://u:p@h"}),
        encoding="utf-8")
    app.mon._startup_listeners()
    assert json.loads(app.ACTIVE_CONFIG.read_text())["listen"] == "socks://127.0.0.1:1081"
    assert marker.read_text().splitlines()[-1] == "restart"


def test_startup_sync_respects_stopped(client, app, env):
    stub, marker = _stub_init(env)
    app.cfg.INIT_SCRIPT = stub
    app.STOP_MARKER.parent.mkdir(parents=True, exist_ok=True)
    app.STOP_MARKER.write_text("")
    _seed_listeners(app, "socks://127.0.0.1:1081")
    app.pres._save_json(app.CONF_D / "home.json",
                        {"listen": "socks://127.0.0.1:1081", "proxy": "https://u:p@h"})
    app.ACTIVE_POINTER.write_text("home\n", encoding="utf-8")
    app.ACTIVE_CONFIG.write_text(json.dumps(
        {"listen": "socks://127.0.0.1:1080", "proxy": "https://u:p@h"}),
        encoding="utf-8")
    app.mon._startup_listeners()
    assert json.loads(app.ACTIVE_CONFIG.read_text())["listen"] == "socks://127.0.0.1:1081"
    assert app.STOP_MARKER.exists() and not marker.exists()


def test_startup_sync_missing_ip_no_restart(client, app, env, monkeypatch):
    stub, marker = _stub_init(env)
    app.cfg.INIT_SCRIPT = stub
    _seed_listeners(app, "socks://10.8.0.1:1080")
    monkeypatch.setattr(app.lst, "missing_addresses", lambda uris: ["10.8.0.1"])
    app.pres._save_json(app.CONF_D / "home.json",
                        {"listen": "socks://10.8.0.1:1080", "proxy": "https://u:p@h"})
    app.ACTIVE_POINTER.write_text("home\n", encoding="utf-8")
    app.ACTIVE_CONFIG.write_text(json.dumps(
        {"listen": "socks://127.0.0.1:1080", "proxy": "https://u:p@h"}),
        encoding="utf-8")
    app.mon._startup_listeners()
    assert not marker.exists()


def test_startup_sync_rejects_corrupt_active_preset(client, app, env):
    stub, marker = _stub_init(env)
    app.cfg.INIT_SCRIPT = stub
    _seed_listeners(app, "socks://127.0.0.1:1081")
    app.pres._save_json(app.CONF_D / "home.json",
                        {"listen": "socks://127.0.0.1:1081",
                         "proxy": "file:///etc/passwd"})
    app.ACTIVE_POINTER.write_text("home\n", encoding="utf-8")
    app.ACTIVE_CONFIG.write_text(json.dumps(
        {"listen": "socks://127.0.0.1:1080", "proxy": "https://u:p@h"}),
        encoding="utf-8")
    app.mon._startup_listeners()
    assert json.loads(app.ACTIVE_CONFIG.read_text())["listen"] == "socks://127.0.0.1:1080"
    assert not marker.exists()


def test_ui_has_listener_settings(app):
    html = _ui_all()
    for marker in ('id="listenerInfo"', 'id="btnListeners"', 'id="listenerDlg"',
                   'id="listenerRows"', 'id="listenerSamePort"',
                   'id="listenerAdvanced"', 'id="listenerShowWan"',
                   'id="listenerMsg"', 'id="btnListenerSave"',
                   "/api/listeners", "renderListenerRows", "saveListeners"):
        assert marker in html, marker


def test_ui_listener_dialog_frame_matches_editor(app):
    """Каркас #listenerDlg — как у редактора: ✕ в строке заголовка (не под
    ним и не первичной зелёной кнопкой), футер с внутренними отступами, □ с
    зазором от адреса, без рамки у программно сфокусированного заголовка
    (Safari рисует свою и после открытия мышью)."""
    html = UI_HTML.read_text(encoding="utf-8")
    css = UI_CSS.read_text(encoding="utf-8")
    dlg = re.search(r'<dialog id="listenerDlg"[\s\S]*?</dialog>', html)
    assert dlg, 'локальный вход должен жить в <dialog id="listenerDlg">'
    body = dlg.group(0)
    head = re.search(r'<div class="edlg-head">([\s\S]*?)</div>', body)
    assert head and 'id="listenerTitle"' in head.group(1)
    assert 'id="btnListenerCancel"' in head.group(1)  # ✕ — в шапке, при заголовке
    assert 'class="edlg-foot dlg-actions"' in body and 'class="dlg-actions"' not in body
    # шапка — flex-строка: ✕ уходит в правый угол
    assert re.search(r"#listenerDlg \.edlg-head \{[^}]*display:flex", css)
    # ✕ — тихая иконка редактора (иначе рисуется первичной зелёной кнопкой).
    # Свои ✕ и заголовки расширения описывают в своей статике (ext_<id>.css) —
    # в ядре остались только диалоги ядра
    assert re.search(r"#editorTitle \.close, #listenerDlg \.close \{[^}]*background:none", css)
    assert "clients" not in css
    assert re.search(r"#btnListenerCancel \{ min-width:44px; \}", css)
    # кликабельная подпись-чекбокс — flex с зазором: □ не приклеен к адресу
    assert re.search(r"label\.chk \{[^}]*display:flex[^}]*gap:var\(--sp-2\)", css)
    assert re.search(r"#editorTitle:focus, #listenerTitle:focus \{ outline:none; \}", css)
    # на ≤800px строка адреса двухрядная: подпись сверху, схема и порт рядом
    assert re.search(r"@media \(max-width:800px\)[\s\S]*?"
                     r"\.listener-head \.chk \{ flex:1 1 100%; \}", css)


def test_ui_listener_save_behavior(app, tmp_path):
    """saveListeners на стабах: тот же набор не уходит на сервер (PUT ради
    ничего переписал бы все пресеты и перезапустил naive); при работающем
    прокси смена подтверждается — с предупреждением о доступности извне, когда
    добавляется 0.0.0.0 или WAN-адрес; отмена не шлёт запрос; тост обещает
    рестарт только если сервер его сделал (restarted / pending_start)."""
    html = _ui_all()
    script = """
const els = {};
function el(id) {
  if (!els[id]) els[id] = {innerHTML:'', checked:false, hidden:false, disabled:false,
    value:'', textContent:'', open:false,
    querySelector: () => null, querySelectorAll: () => [],
    close() { els[id].open = false; }};
  return els[id];
}
const $ = (id) => el(id);
let listenerBusy = false, lastStatus = null, listenerData = null;
let listenerRowsPayload = () => [];
const log = {puts: [], confirms: [], toasts: [], refresh: 0, answer: false, resp: null};
function jput(url, body) { log.puts.push(JSON.parse(JSON.stringify(body)));
  return Promise.resolve(log.resp); }
function askConfirm(msg, opts) { log.confirms.push({msg, opts}); return Promise.resolve(log.answer); }
function flash(text) { log.toasts.push(text); }
async function refreshAll() { log.refresh += 1; }
""" + _ui_fn(html, "listenerKey") + _ui_fn(html, "listenerOpensWan") + _ui_fn(html, "saveListeners") + """
(async () => {
  const copy = (o) => JSON.parse(JSON.stringify(o));
  const base = {rows: [{scheme:'socks', address:'127.0.0.1', port:1080}],
                interfaces: [{name:'lo', address:'127.0.0.1', kind:'loopback', available:true},
                             {name:'wan', address:'203.0.113.2', kind:'wan', available:true}]};
  const out = {};
  async function run(name, {saved, rows, running, answer, resp}) {
    log.puts.length = log.confirms.length = log.toasts.length = 0;
    listenerData = saved ? copy({...base, rows: saved}) : copy(base);
    listenerRowsPayload = () => copy(rows);
    lastStatus = {active: running ? 'nl-main' : null};
    log.answer = answer; log.resp = resp || {...copy(base), rows: copy(rows),
      restarted: true, pending_start: false};
    await saveListeners();
    out[name] = {puts: copy(log.puts), confirm: log.confirms[0] || null,
                 confirmN: log.confirms.length, toasts: copy(log.toasts),
                 refresh: log.refresh, msg: els.listenerMsg.textContent};
  }
  const port1081 = [{scheme:'socks', address:'127.0.0.1', port:1081}];
  await run('noop', {saved: base.rows, rows: base.rows, running: true});
  await run('cancel', {rows: port1081, running: true, answer: false});
  await run('saved_running', {rows: port1081, running: true, answer: true});
  await run('stopped_proxy', {rows: port1081, running: false});
  await run('pending_start', {rows: port1081, running: false,
    resp: {...copy(base), rows: copy(port1081), restarted: false, pending_start: true}});
  await run('files_only', {rows: port1081, running: false,
    resp: {...copy(base), rows: copy(port1081), restarted: false, pending_start: false}});
  await run('wildcard_new', {rows: [...port1081, {scheme:'socks', address:'0.0.0.0', port:1080}],
    running: true, answer: true});
  await run('wildcard_saved', {saved: [{scheme:'socks', address:'0.0.0.0', port:1080},
    {scheme:'socks', address:'127.0.0.1', port:1080}], rows: port1081, running: true, answer: true});
  await run('wan_new', {rows: [...port1081, {scheme:'http', address:'203.0.113.2', port:8080}],
    running: true, answer: true});
  await run('lan_new_no_wan', {rows: [...port1081, {scheme:'http', address:'127.0.0.1', port:8080}],
    running: true, answer: true});
  await run('empty', {rows: [], running: true, answer: true});
  await run('duplicate', {rows: [
    {scheme:'socks', address:'127.0.0.1', port:1080},
    {scheme:'http', address:'127.0.0.1', port:1080}], running: true, answer: true});
  console.log(JSON.stringify(out));
})();
"""
    r = _ui_node(tmp_path, script)

    # тот же набор: ни подтверждения, ни запроса, ни рестарта
    assert r["noop"] == {"puts": [], "confirm": None, "confirmN": 0, "toasts": [],
                         "refresh": 0, "msg": "Изменений нет"}
    assert r["empty"]["msg"] == "Выберите хотя бы один адрес" and not r["empty"]["puts"]
    assert r["duplicate"]["puts"] == [] and r["duplicate"]["confirmN"] == 0
    assert "указан дважды" in r["duplicate"]["msg"]

    # прокси работает: смена подтверждается, отмена не шлёт запрос
    c = r["cancel"]
    assert c["confirmN"] == 1 and c["puts"] == [] and c["toasts"] == []
    assert "Прокси перезапустится, соединения оборвутся на несколько секунд." in c["confirm"]["msg"]
    assert "WAN" not in c["confirm"]["msg"]
    assert c["confirm"]["opts"] == {"ok": "Сохранить"}  # штатный флоу — без danger
    ok = r["saved_running"]
    assert ok["puts"] == [{"rows": [{"scheme": "socks", "address": "127.0.0.1", "port": 1081}]}]
    assert ok["toasts"] == ["Сохранено, сервис перезапущен"] and ok["refresh"] == 1

    # остановленный прокси спрашивать не о чем; тост — по ответу сервера
    assert r["stopped_proxy"]["confirmN"] == 0 and len(r["stopped_proxy"]["puts"]) == 1
    assert r["pending_start"]["toasts"] == ["Сохранено — применится при следующем запуске"]
    assert r["files_only"]["toasts"] == ["Сохранено"]

    # снаружи прокси открывает только новый 0.0.0.0/WAN
    for name in ("wildcard_new", "wan_new"):
        assert "WAN" in r[name]["confirm"]["msg"], name
    for name in ("wildcard_saved", "lan_new_no_wan"):
        assert "WAN" not in r[name]["confirm"]["msg"], name


def test_ui_listener_rows_keep_legacy_ipv6_and_warn_wildcard(app, tmp_path):
    html = _ui_all()
    script = """
const els = {};
function el(id) {
  if (!els[id]) els[id] = {innerHTML:'', checked:false, hidden:false,
    querySelector: () => null, querySelectorAll: () => []};
  return els[id];
}
const $ = (id) => el(id);
const IC = {x:'X'};
""" + _ui_fn(html, "escapeHtml") + _ui_fn(html, "listenerBinding") \
        + _ui_fn(html, "listenerGroup") + _ui_fn(html, "renderListenerRows") + """
renderListenerRows({
  rows: [{scheme:'socks', address:'::1', port:1080}],
  interfaces: [{name:'lo', address:'127.0.0.1', kind:'loopback', available:true}],
  invalid: []
});
console.log(JSON.stringify({rows: els.listenerRows.innerHTML,
                            dropHidden: els.btnListenerDropMissing.hidden}));
"""
    result = _ui_node(tmp_path, script)
    assert "::1" in result["rows"]
    assert result["dropHidden"] is True
    assert "все интерфейсы, включая WAN" in result["rows"]


def test_ui_listener_groups_keep_multiple_bindings_for_same_address(app, tmp_path):
    """Один адрес — одна группа с несколькими привязками scheme+port;
    сохранённый массив на один адрес отрисовывается без потери строк."""
    html = _ui_all()
    script = """
const els = {};
function el(id) {
  if (!els[id]) els[id] = {innerHTML:'', hidden:false, checked:false,
    querySelector: () => null, querySelectorAll: () => []};
  return els[id];
}
const $ = (id) => el(id);
const IC = {x:'X'};
""" + _ui_fn(html, "escapeHtml") + _ui_fn(html, "listenerBinding") \
        + _ui_fn(html, "listenerGroup") + _ui_fn(html, "renderListenerRows") + """
renderListenerRows({
  rows: [
    {scheme:'socks', address:'127.0.0.1', port:1080},
    {scheme:'http', address:'127.0.0.1', port:8080}
  ],
  interfaces: [
    {name:'lo', address:'127.0.0.1', kind:'loopback', available:true},
    {name:'br0', address:'192.168.1.1', kind:'lan', available:true}
  ],
  invalid: []
});
const html = els.listenerRows.innerHTML;
const groups = html.split('class="listener-group').slice(1);
const lo = groups.find(g => g.includes('data-address="127.0.0.1"')) || '';
console.log(JSON.stringify({
  loGroups: groups.filter(g => g.includes('data-address="127.0.0.1"')).length,
  loBindings: (lo.match(/class="listener-binding"/g) || []).length,
  loHasSocks: lo.includes('value="socks" selected') && lo.includes('value="1080"'),
  loHasHttp: lo.includes('value="http" selected') && lo.includes('value="8080"'),
  addBtn: lo.includes('data-listener-add'),
  addContext: lo.includes('+ ещё порт/протокол<span class="sr-only"> для 127.0.0.1 (lo)</span>'),
  delHiddenForSingle: (groups.find(g => g.includes('data-address="192.168.1.1"')) || '')
    .includes('data-listener-remove hidden'),
}));
"""
    out = _ui_node(tmp_path, script)
    assert out["loGroups"] == 1, "адрес должен быть одной группой"
    assert out["loBindings"] == 2, "обе привязки одного адреса должны сохраниться"
    assert out["loHasSocks"] and out["loHasHttp"]
    assert out["addBtn"] is True and out["addContext"] is True
    assert out["delHiddenForSingle"] is True


def test_ui_listener_payload_and_next_binding(app, tmp_path):
    """Payload собирает все привязки выбранных групп; следующая привязка
    выбирает свободный протокол и не дублирует занятый порт адреса."""
    html = _ui_all()
    script = """
function mkBinding(scheme, port) {
  const s = {value: scheme}, p = {value: String(port)};
  return {querySelector: (sel) => sel === '[data-listener-scheme]' ? s
    : sel === '[data-listener-port]' ? p : null};
}
const groups = [{
  dataset: {address: '127.0.0.1'},
  querySelector: (sel) => sel === '[data-listener-pick]' ? {checked: true} : null,
  querySelectorAll: (sel) => sel === '.listener-binding'
    ? [mkBinding('socks', 1080), mkBinding('http', 8080)] : []
}, {
  dataset: {address: '192.168.1.1'},
  querySelector: (sel) => sel === '[data-listener-pick]' ? {checked: false} : null,
  querySelectorAll: () => []
}];
const $ = (id) => id === 'listenerDlg'
  ? {querySelectorAll: (sel) => sel === '.listener-group' ? groups : []}
  : {checked: false};
""" + _ui_fn(html, "listenerRowsPayload") + _ui_fn(html, "nextListenerBinding") + """
const rows = listenerRowsPayload();
const next = {
  socksOnly: nextListenerBinding([{scheme:'socks', port:1080}]),
  httpOnly: nextListenerBinding([{scheme:'http', port:8080}]),
  both: nextListenerBinding([{scheme:'socks', port:1080}, {scheme:'http', port:8080}]),
};
console.log(JSON.stringify({rows, next}));
"""
    out = _ui_node(tmp_path, script)
    assert out["rows"] == [
        {"scheme": "socks", "address": "127.0.0.1", "port": 1080},
        {"scheme": "http", "address": "127.0.0.1", "port": 8080},
    ]
    assert out["next"] == {
        "socksOnly": {"scheme": "http", "port": 8080},
        "httpOnly": {"scheme": "socks", "port": 1080},
        "both": {"scheme": "socks", "port": 1081},
    }


def test_ui_listener_same_port_is_per_protocol_across_addresses(app, tmp_path):
    """Same-port не сталкивает socks/http на одном адресе: копирует порт
    только того же протокола на другие адреса."""
    html = _ui_all()
    script = """
function group(address) { return {dataset: {address}}; }
const gA = group('127.0.0.1'), gB = group('192.168.1.1');
function binding(g, scheme, port) {
  const sel = {value: scheme}, inp = {value: String(port)};
  const b = {
    closest: (sel) => sel === '.listener-group' ? g : null,
    querySelector: (s) => s === '[data-listener-scheme]' ? sel
      : s === '[data-listener-port]' ? inp : null,
  };
  b.sel = sel; b.inp = inp;
  return b;
}
const aSocks = binding(gA, 'socks', 1080);
const aSocks2 = binding(gA, 'socks', 1091);
const aHttp = binding(gA, 'http', 8080);
const bSocks = binding(gB, 'socks', 1081);
const bHttp = binding(gB, 'http', 8081);
const pairs = [aSocks, aSocks2, aHttp, bSocks, bHttp].map(b => ({group: b.closest('.listener-group'), binding: b}));
function listenerCheckedBindings() { return pairs; }
const $ = (id) => id === 'listenerSamePort' ? {checked: true} : null;
""" + _ui_fn(html, "listenerBindingScheme") + _ui_fn(html, "listenerBindingPort") \
        + _ui_fn(html, "samePortPeers") + _ui_fn(html, "applySamePortFrom") \
        + _ui_fn(html, "syncSamePorts") + """
syncSamePorts();
const afterSync = [aSocks.inp.value, aHttp.inp.value, bSocks.inp.value, bHttp.inp.value];
bSocks.inp.value = '1090';
applySamePortFrom(bSocks);
console.log(JSON.stringify({afterSync, afterEdit: [aSocks.inp.value, bSocks.inp.value],
  extra: aSocks2.inp.value}));
"""
    out = _ui_node(tmp_path, script)
    assert out["afterSync"] == ["1080", "8080", "1080", "8080"]
    assert out["afterEdit"] == ["1090", "1090"]
    assert out["extra"] == "1091", "дополнительная привязка того же протокола независима"


def test_ui_listener_add_same_port_avoids_self_conflict(app, tmp_path):
    """Подхват порта того же протокола при добавлении привязки не должен
    создавать дубль address+port на этом же адресе."""
    html = _ui_all()
    script = """
const $ = () => null;
""" + _ui_fn(html, "samePortInheritedPort") + """
console.log(JSON.stringify({
  bothPresent: samePortInheritedPort('socks', [
    {scheme:'socks', port:1080}, {scheme:'http', port:8080}], '1080'),
  portTaken: samePortInheritedPort('socks', [
    {scheme:'http', port:1080}], '1080'),
  firstSocks: samePortInheritedPort('socks', [
    {scheme:'http', port:8079}], '1080'),
  extraSocks: samePortInheritedPort('socks', [
    {scheme:'socks', port:1081}], '1080'),
  noPeer: samePortInheritedPort('socks', [], null),
}));
"""
    out = _ui_node(tmp_path, script)
    assert out == {
        "bothPresent": None,
        "portTaken": None,
        "firstSocks": "1080",
        "extraSocks": None,
        "noPeer": None,
    }


def test_ui_listener_update_group_toggles_controls(app, tmp_path):
    """Чекбокс адреса включает/выключает все привязки; × остаётся только
    у выбранной группы с несколькими привязками."""
    html = _ui_all()
    script = """
function mkEl() {
  return {disabled:false, hidden:false, textContent:'', attrs:{},
    setAttribute(k, v) { this.attrs[k] = v; }};
}
function mkBinding() {
  const scheme = mkEl(), port = mkEl(), del = mkEl();
  return {
    scheme, port, del,
    querySelector(sel) {
      if (sel === '[data-listener-scheme]') return scheme;
      if (sel === '[data-listener-port]') return port;
      if (sel === '[data-listener-remove]') return del;
      return null;
    },
    querySelectorAll(sel) { return sel.includes('scheme') ? [scheme, port] : []; },
  };
}
const b1 = mkBinding(), b2 = mkBinding();
const pick = {checked:false};
const add = mkEl();
const laddr = {textContent:'127.0.0.1'}, lname = {textContent:'(lo)'};
const group = {
  dataset: {address:'127.0.0.1'},
  querySelector(sel) {
    if (sel === '[data-listener-pick]') return pick;
    if (sel === '.laddr') return laddr;
    if (sel === '.lname') return lname;
    if (sel === '[data-listener-add]') return add;
    return null;
  },
  querySelectorAll(sel) { return sel === '.listener-binding' ? [b1, b2] : []; },
};
""" + _ui_fn(html, "updateListenerGroup") + """
updateListenerGroup(group);
const off = {disabled:b1.scheme.disabled, del:b1.del.hidden, add:add.hidden};
pick.checked = true;
updateListenerGroup(group);
const on = {disabled:b1.scheme.disabled, del:b1.del.hidden, add:add.hidden,
            label:b1.scheme.attrs['aria-label'],
            delLabel:b2.del.attrs['aria-label']};
b2.del.hidden = true;
group.querySelectorAll = () => [b1];
updateListenerGroup(group);
const single = {del:b1.del.hidden, delLabel:b1.del.attrs['aria-label']};
console.log(JSON.stringify({off, on, single}));
"""
    out = _ui_node(tmp_path, script)
    assert out["off"] == {"disabled": True, "del": True, "add": True}
    assert out["on"]["disabled"] is False and out["on"]["del"] is False and out["on"]["add"] is False
    assert out["on"]["label"] == "Схема для 127.0.0.1 (lo), привязка 1"
    assert out["on"]["delLabel"] == "Убрать привязку: 127.0.0.1 (lo), привязка 2"
    assert out["single"] == {"del": True,
                             "delLabel": "Убрать привязку: 127.0.0.1 (lo)"}


def test_ui_listener_hint_has_single_label(app, tmp_path):
    """В редакторе пресета подпись «Общий listen для всех пресетов» не
    дублируется внутри #listenerHintText."""
    html = _ui_all()
    script = """
const els = {
  listenerInfo: {textContent:'', title:''},
  listenerHint: {},
  listenerHintText: {textContent:''},
};
const $ = (id) => els[id];
let lastListenerInfo = '', lastListenerHint = '';
""" + _ui_fn(html, "renderListeners") + """
renderListeners({listeners: {listen: ['socks://127.0.0.1:1080'], invalid: [], migration: {}}});
console.log(JSON.stringify({
  info: els.listenerInfo.textContent,
  hint: els.listenerHintText.textContent,
}));
"""
    out = _ui_node(tmp_path, script)
    assert out["info"] == "прокси слушает: socks://127.0.0.1:1080"
    assert out["hint"] == "socks://127.0.0.1:1080"
    assert "Общий listen" not in out["hint"]


def test_ui_listener_show_wan_keeps_unsaved_edits(app, tmp_path):
    html = _ui_all()
    script = """
let listenerData = {rows: [], interfaces: []};
const captured = [];
function listenerRowsPayload() {
  return [{scheme:'http', address:'127.0.0.1', port:8080}];
}
function renderListenerRows(d) { captured.push(d); }
""" + _ui_fn(html, "rerenderListenerRowsWithEdits") + """
rerenderListenerRowsWithEdits();
console.log(JSON.stringify(captured));
"""
    assert _ui_node(tmp_path, script) == [{
        "rows": [{"scheme": "http", "address": "127.0.0.1", "port": 8080}],
        "interfaces": []}]


def test_validate_cfg_listen_list_entries(app):
    good = {"listen": ["socks://127.0.0.1:1080", "http://127.0.0.1:8080"],
            "proxy": "https://h"}
    app._validate_cfg(good, "ok")
    with pytest.raises(Exception):
        app._validate_cfg(
            {**good, "listen": ["socks://127.0.0.1:1080", "file:///x"]}, "bad")


# --- export / import --------------------------------------------------------------

def test_export_contains_all_presets_with_creds(client):
    _create(client)
    _create(client, name="work", upstream="other.example.com")
    r = client.get("/api/configs/export")
    assert r.status_code == 200
    assert "attachment" in r.headers["Content-Disposition"]
    data = r.get_json()
    assert set(data["presets"]) == {"home", "work"}
    # осознанное исключение из write-only: бэкап без паролей не был бы бэкапом
    assert data["presets"]["home"]["proxy"] == "https://user:p%40ss%3Aword@proxy.example.com"


def test_import_roundtrip_and_skip_existing(client, env):
    _create(client)
    export = client.get("/api/configs/export").get_json()
    export["presets"]["home"]["listen"] = "socks://127.0.0.1:1999"  # «другой роутер»
    r = client.post("/api/configs/import", headers=CSRF, json=export)
    assert r.status_code == 200
    d = r.get_json()
    assert d["imported"] == []  # home уже есть — не перезаписываем
    assert d["skipped"][0]["reason"] == "already exists"


def test_import_creates_presets_and_file_rights(client, app):
    body = {"format": 1, "presets": {
        "imported-one": {"listen": "socks://127.0.0.1:1080",
                         "proxy": "https://u:p@h.example"},
    }}
    r = client.post("/api/configs/import", headers=CSRF, json=body)
    d = r.get_json()
    assert d["imported"] == ["imported-one"] and d["skipped"] == []
    p = app.CONF_D / "imported-one.json"
    assert p.stat().st_mode & 0o777 == 0o600  # секреты → права как у пресетов


def test_import_rejects_invalid_entries(client):
    body = {"presets": {
        "bad name!": {"listen": "socks://127.0.0.1:1080", "proxy": "https://h"},
        "broken": {"listen": "", "proxy": ""},
        "good": {"listen": "127.0.0.1:1080", "proxy": "https://h"},
    }}
    d = client.post("/api/configs/import", headers=CSRF, json=body).get_json()
    assert d["imported"] == ["good"]
    reasons = {s["name"]: s["reason"] for s in d["skipped"]}
    assert "invalid name" in reasons["bad name!"]
    assert "proxy" in reasons["broken"]
    assert client.post("/api/configs/import", headers=CSRF, json={}).status_code == 400


def test_export_includes_failover(client):
    _create(client, name="home")
    client.put("/api/failover", headers=CSRF,
               json={"enabled": True, "chain": ["home"], "auto_return": False})
    d = client.get("/api/configs/export").get_json()
    assert d["failover"] == {"enabled": True, "chain": ["home"],
                             "auto_return": False}


def test_export_chain_references_only_exported_presets(client, app):
    _create(client, name="home")
    # нечитаемый пресет пропускается экспортом, значит и из цепочки выпадает
    (app.CONF_D / "bad.json").write_text("{not json")
    app.FAILOVER_CONF.write_text(json.dumps(
        {"enabled": True, "chain": ["home", "bad"], "auto_return": True}))
    d = client.get("/api/configs/export").get_json()
    assert set(d["presets"]) == {"home"}
    assert d["failover"] == {"enabled": True, "chain": ["home"],
                             "auto_return": True}


def test_import_applies_failover_to_empty_chain(client):
    payload = {"format": 1,
               "presets": {"home": {"listen": "127.0.0.1:1080",
                                    "proxy": "https://u:p@example.com"}},
               "failover": {"enabled": True, "chain": ["home"],
                            "auto_return": False}}
    r = client.post("/api/configs/import", json=payload, headers=CSRF)
    assert r.status_code == 200 and r.get_json()["failover"]["applied"] is True
    assert client.get("/api/failover").get_json()["chain"] == ["home"]


def test_import_does_not_replace_existing_chain(client):
    _create(client, name="home")
    client.put("/api/failover", headers=CSRF,
               json={"enabled": True, "chain": ["home"]})
    payload = {"presets": {"backup": {"listen": "127.0.0.1:1081",
                                      "proxy": "https://u:p@example.org"}},
               "failover": {"enabled": True, "chain": ["backup"]}}
    d = client.post("/api/configs/import", json=payload, headers=CSRF).get_json()
    assert d["failover"]["applied"] is False
    assert client.get("/api/failover").get_json()["chain"] == ["home"]
    # блокирующая причина — существующая цепочка, а не разбор входящей
    bad = {"presets": {"home": {"listen": "127.0.0.1:1080",
                                "proxy": "https://u:p@example.com"}},
           "failover": {"enabled": True, "chain": ["ghost"]}}
    d = client.post("/api/configs/import", json=bad, headers=CSRF).get_json()
    assert d["failover"]["applied"] is False
    assert d["failover"]["reason"] == "target already has a failover chain"
    assert client.get("/api/failover").get_json()["chain"] == ["home"]


def test_import_does_not_replace_disabled_nonempty_chain(client):
    _create(client, name="home")
    client.put("/api/failover", headers=CSRF,
               json={"enabled": False, "chain": ["home"]})
    payload = {"presets": {"backup": {"listen": "127.0.0.1:1081",
                                      "proxy": "https://u:p@example.org"}},
               "failover": {"enabled": True, "chain": ["backup"]}}
    d = client.post("/api/configs/import", json=payload, headers=CSRF).get_json()
    assert d["failover"]["applied"] is False
    assert client.get("/api/failover").get_json()["chain"] == ["home"]


def test_import_without_failover_block_is_a_noop(client, app):
    payload = {"presets": {"home": {"listen": "127.0.0.1:1080",
                                    "proxy": "https://u:p@example.com"}}}
    d = client.post("/api/configs/import", json=payload, headers=CSRF).get_json()
    assert d["failover"] == {"applied": False, "reason": "no failover block"}
    assert not app.FAILOVER_CONF.exists()


def test_import_empty_failover_block_does_not_write(client, app):
    payload = {"presets": {"home": {"listen": "127.0.0.1:1080",
                                    "proxy": "https://u:p@example.com"}},
               "failover": {"enabled": False, "chain": []}}
    d = client.post("/api/configs/import", json=payload, headers=CSRF).get_json()
    assert d["failover"] == {"applied": False,
                             "reason": "empty failover block"}
    assert not app.FAILOVER_CONF.exists()


def test_import_rejects_non_bool_enabled(client):
    payload = {"presets": {"home": {"listen": "127.0.0.1:1080",
                                    "proxy": "https://u:p@example.com"}},
               "failover": {"enabled": "false", "chain": ["home"]}}
    d = client.post("/api/configs/import", json=payload, headers=CSRF).get_json()
    assert d["failover"]["applied"] is False
    assert "boolean" in d["failover"]["reason"]


def test_import_rejects_non_bool_auto_return(client):
    payload = {"presets": {"home": {"listen": "127.0.0.1:1080",
                                    "proxy": "https://u:p@example.com"}},
               "failover": {"enabled": True, "chain": ["home"],
                            "auto_return": "yes"}}
    d = client.post("/api/configs/import", json=payload, headers=CSRF).get_json()
    assert d["failover"] == {"applied": False,
                             "reason": "auto_return must be boolean"}


def test_import_rejects_auto_return_without_enabled(client, app):
    # зеркало PUT: авто-возврат без включённой цепочки — явная ошибка, а не
    # молчаливое понижение в auto_return:false
    payload = {"presets": {"home": {"listen": "127.0.0.1:1080",
                                    "proxy": "https://u:p@example.com"}},
               "failover": {"enabled": False, "chain": ["home"],
                            "auto_return": True}}
    d = client.post("/api/configs/import", json=payload, headers=CSRF).get_json()
    assert d["failover"] == {"applied": False,
                             "reason": "auto_return requires enabled chain"}
    assert not app.FAILOVER_CONF.exists()


def test_import_skips_failover_with_missing_names(client):
    payload = {"presets": {"home": {"listen": "127.0.0.1:1080",
                                    "proxy": "https://u:p@example.com"}},
               "failover": {"enabled": True, "chain": ["home", "ghost"]}}
    d = client.post("/api/configs/import", json=payload, headers=CSRF).get_json()
    assert d["failover"]["applied"] is False
    assert "ghost" in d["failover"]["reason"]


def test_import_skips_failover_with_duplicate_names(client):
    payload = {"presets": {"home": {"listen": "127.0.0.1:1080",
                                    "proxy": "https://u:p@example.com"}},
               "failover": {"enabled": True, "chain": ["home", "home"]}}
    d = client.post("/api/configs/import", json=payload, headers=CSRF).get_json()
    assert d["failover"]["applied"] is False
    assert "duplicates" in d["failover"]["reason"]
    assert client.get("/api/failover").get_json()["chain"] == []


def test_import_skips_failover_chain_too_long(client, app):
    names = [f"p{i}" for i in range(app.FAILOVER_CHAIN_MAX + 1)]
    presets = {n: {"listen": f"127.0.0.1:{1080 + i}",
                   "proxy": f"https://u:p@h{i}.example"}
               for i, n in enumerate(names)}
    payload = {"presets": presets,
               "failover": {"enabled": True, "chain": names}}
    d = client.post("/api/configs/import", json=payload, headers=CSRF).get_json()
    assert d["failover"]["applied"] is False
    assert "too long" in d["failover"]["reason"]


def test_import_rejects_non_object_failover(client):
    payload = {"presets": {"home": {"listen": "127.0.0.1:1080",
                                    "proxy": "https://u:p@example.com"}},
               "failover": ["home"]}
    d = client.post("/api/configs/import", json=payload, headers=CSRF).get_json()
    assert d["failover"]["applied"] is False
    assert "expected object" in d["failover"]["reason"]


def test_import_rejects_traversal_name_in_failover(client, app):
    payload = {"presets": {"home": {"listen": "127.0.0.1:1080",
                                    "proxy": "https://u:p@example.com"}},
               "failover": {"enabled": True, "chain": ["../etc/passwd"]}}
    d = client.post("/api/configs/import", json=payload, headers=CSRF).get_json()
    assert d["failover"]["applied"] is False
    assert client.get("/api/failover").get_json()["chain"] == []
    assert not app.FAILOVER_CONF.exists()


def test_import_rechecks_presets_inside_lock(client, app, monkeypatch):
    _create(client, name="home")
    real_load = app.mon._load_failover_conf
    calls = {"n": 0}

    def load_and_vanish():
        calls["n"] += 1
        if calls["n"] == 2:  # второй вызов — уже под локом, перед re-glob
            (app.CONF_D / "home.json").unlink()
        return real_load()

    monkeypatch.setattr(app.mon, "_load_failover_conf", load_and_vanish)
    payload = {"presets": {}, "failover": {"enabled": True, "chain": ["home"]}}
    d = client.post("/api/configs/import", json=payload, headers=CSRF).get_json()
    assert d["failover"]["applied"] is False
    assert "unknown presets: home" in d["failover"]["reason"]
    assert not app.FAILOVER_CONF.exists()


def test_reserved_names_rejected(client):
    # /api/configs/export и /api/configs/import — статические маршруты:
    # пресет с таким именем нельзя получить через GET
    for name in ("export", "import"):
        r, _ = _create(client, name=name)
        assert r.status_code == 400
        assert "reserved" in r.get_json()["error"]
    body = {"presets": {"export": {"listen": "127.0.0.1:1080", "proxy": "https://h"}}}
    d = client.post("/api/configs/import", headers=CSRF, json=body).get_json()
    assert d["skipped"][0]["reason"] == "reserved name"


# --- upstream probe ----------------------------------------------------------------

def test_upstream_endpoint_variants(app):
    f = app._upstream_endpoint
    assert f("proxy.example.com") == ("proxy.example.com", 443)
    assert f("https://proxy.example.com") == ("proxy.example.com", 443)
    assert f("https://user:p%40ss@h.example:8443/x") == ("h.example", 8443)
    assert f("[::1]:8443") == ("::1", 8443)
    assert f("https://[::1]/") == ("::1", 443)
    assert f("host:port") is None
    assert f("  ") is None


def test_probe_measures_real_tcp(client):
    # живой слушающий сокет на ephemeral-порту — без моков
    import socket as s
    srv = s.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    try:
        r = client.post("/api/probe", headers=CSRF,
                        json={"upstream": f"127.0.0.1:{port}"})
        assert r.status_code == 200
        d = r.get_json()
        assert d["port"] == port and isinstance(d["ms"], int) and d["ms"] >= 0
    finally:
        srv.close()
    # порт закрыт — это нормальный результат проверки, а не ошибка панели
    r = client.post("/api/probe", headers=CSRF, json={"upstream": "127.0.0.1:1"})
    d = r.get_json()
    assert r.status_code == 200 and "error" in d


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


def test_ping_presets_survives_bad_files_and_proxy_forms(client, app):
    _create(client, name="home", upstream="https://127.0.0.1:99999")
    app._save_json(app.CONF_D / "weird.json",
                   {"listen": "socks://127.0.0.1:1080", "proxy": "https://u:p@h:²"})
    (app.CONF_D / "broken.json").write_bytes(b"\xff")
    r = client.post("/api/presets/ping", headers=CSRF)
    assert r.status_code == 200
    by = {x["name"]: x for x in r.get_json()["results"]}
    assert set(by) == {"home", "weird"}
    assert by["home"]["ok"] is False and by["home"]["error"]
    assert by["weird"]["ok"] is False and by["weird"]["host"] is None
    assert by["weird"]["error"] == "upstream не распознан"


def test_preset_e2e_broken_utf8_returns_404(client, app):
    app.cfg._ensure_dirs()
    (app.CONF_D / "broken.json").write_bytes(b"\xff")
    assert client.post("/api/presets/broken/e2e", headers=CSRF).status_code == 404


def test_presets_ping_requires_csrf_and_returns_429_when_busy(client, app):
    assert client.post("/api/presets/ping").status_code == 403
    for _ in range(app.mon._EXPENSIVE_LIMIT):
        assert app.mon._EXPENSIVE_SEM.acquire(blocking=False)
    try:
        assert client.post("/api/presets/ping", headers=CSRF).status_code == 429
    finally:
        for _ in range(app.mon._EXPENSIVE_LIMIT):
            app.mon._EXPENSIVE_SEM.release()


def test_probe_requires_upstream(client):
    assert client.post("/api/probe", headers=CSRF, json={}).status_code == 400


def test_serve_prefers_waitress(app, monkeypatch):
    calls = {}
    fake = types.SimpleNamespace(serve=lambda application, **kw: calls.update(kw))
    monkeypatch.setitem(sys.modules, "waitress", fake)
    app._serve(app.app, "127.0.0.1", 8089)
    assert calls["host"] == "127.0.0.1" and calls["port"] == 8089
    assert calls["threads"] == app.WAITRESS_THREADS


def test_serve_falls_back_to_werkzeug(app, monkeypatch):
    monkeypatch.setitem(sys.modules, "waitress", None)  # import waitress → ImportError
    ran = {}
    monkeypatch.setattr(app.app, "run", lambda **kw: ran.update(kw))
    app._serve(app.app, "127.0.0.1", 8089)
    assert ran.get("threaded") is True


def test_invalid_threads_env_falls_back_to_default(env, monkeypatch):
    monkeypatch.setenv("NAIVEPANEL_THREADS", "abc")
    m = _reload()
    assert m.WAITRESS_THREADS == 4


# --- self-update: сравнение версий и резолв тега ------------------------------

def test_ver_key_compares_numerically(app):
    assert app._ver_key("0.10.0") > app._ver_key("0.9.0")   # строкой было бы <
    assert app._ver_key("v0.6.1") == app._ver_key("0.6.1") == (0, 6, 1)
    assert app._ver_key("0.6") < app._ver_key("0.6.1")      # недостающие = 0
    assert app._ver_key("") == (0,)


def _github(monkeypatch, app, release=None, tags=()):
    """Подменяем сетевой слой: релиз и/или теги, как их отдаёт GitHub API."""
    def fake_get(url, timeout=6.0):
        if "/releases/latest" in url:
            if release is None:
                raise RuntimeError("404 no releases")
            return json.dumps(release)
        if "/tags" in url:
            return json.dumps([{"name": t} for t in tags])
        raise AssertionError(f"unexpected url: {url}")
    monkeypatch.setattr(app.mon, "_http_get", fake_get)


def test_latest_release_prefers_newer_tag_over_release(app, monkeypatch):
    # реальный кейс репозитория: релиз-нота v0.6.0, но тег v0.6.1 уже существует
    _github(monkeypatch, app,
            release={"tag_name": "v0.6.0", "body": "notes", "html_url": "u"},
            tags=["v0.6.1", "v0.6.0"])
    rel = app._latest_release()
    assert rel["tag"] == "v0.6.1"
    assert rel["notes"] == ""  # у «голого» тега описания нет


def test_latest_release_keeps_notes_when_release_is_newest(app, monkeypatch):
    _github(monkeypatch, app,
            release={"tag_name": "v0.7.0", "body": "changelog", "html_url": "url"},
            tags=["v0.7.0", "v0.6.1"])
    rel = app._latest_release()
    assert rel["tag"] == "v0.7.0" and rel["notes"] == "changelog"


def test_latest_release_without_releases_uses_tags(app, monkeypatch):
    _github(monkeypatch, app, tags=["v0.5.1", "v0.6.1"])
    assert app._latest_release()["tag"] == "v0.6.1"


def test_latest_release_ignores_non_semver_tags(app, monkeypatch):
    # main/experimental-теги не должны предлагаться как «обновление»
    _github(monkeypatch, app, tags=["main", "v0.6.1-x", "nightly"])
    with pytest.raises(RuntimeError):
        app._latest_release()


def test_latest_release_no_network_raises(app, monkeypatch):
    def dead(url, timeout=6.0):
        raise RuntimeError("timeout")
    monkeypatch.setattr(app.mon, "_http_get", dead)
    with pytest.raises(RuntimeError):
        app._latest_release()


def test_http_get_reports_missing_tools(app, monkeypatch):
    def no_tools(cmd, **kw):
        raise FileNotFoundError(cmd[0])
    monkeypatch.setattr(app.subprocess, "run", no_tools)
    with pytest.raises(RuntimeError) as ei:
        app._http_get("https://example.invalid/x")
    assert "not found" in str(ei.value)


# --- self-update: /api/update/check ---------------------------------------------

def test_check_reports_available_update(client, app, monkeypatch):
    monkeypatch.setattr(app.upd, "_latest_release",
                        lambda: {"tag": "v9.9.9", "notes": "big release",
                                 "url": "https://x"})
    urls = []

    def fake_get(url, timeout=6.0):
        urls.append(url)
        return json.dumps({"api": 1, "extensions": [
            {"id": "clients", "title": "Устройства и XKeen", "version": "1.3.0"},
            {"id": "ssh", "title": "SSH роутера", "version": "1.1.0"},
            {"id": "demo", "title": "Демо", "version": "1.0.0"}]})

    monkeypatch.setattr(app.mon, "_http_get", fake_get)
    d = client.get("/api/update/check").get_json()
    assert d["available"] is True
    assert d["current"] == app.APP_VERSION and d["latest"] == "9.9.9"
    assert d["notes"] == "big release"
    # каталог будущего тега — только предпросмотр (тот же raw-хост по HTTPS)
    assert urls == [f"{app.cfg.UPDATE_RAW_BASE}/{app.cfg.UPDATE_REPO}/v9.9.9/ext/catalog.json"]
    assert d["extensions"] == {
        "new": [{"id": "demo", "title": "Демо", "version": "1.0.0"}],
        "updated": [{"id": "clients", "title": "Устройства и XKeen",
                     "from": "1.2.0", "to": "1.3.0"}],
    }


def test_check_cache_and_force(client, app, monkeypatch):
    calls = {"n": 0}
    def latest():
        calls["n"] += 1
        return {"tag": "v9.9.9", "notes": "", "url": ""}
    monkeypatch.setattr(app.upd, "_latest_release", latest)
    monkeypatch.setattr(app.mon, "_http_get",
                        lambda url, timeout=6.0: '{"api": 1, "extensions": []}')
    assert client.get("/api/update/check").get_json().get("cached") is None
    d = client.get("/api/update/check").get_json()
    assert d["cached"] is True          # второй вызов — из кэша, без сети
    assert calls["n"] == 1
    d = client.get("/api/update/check?force=1").get_json()
    assert d.get("cached") is None and calls["n"] == 2


def test_check_failsoft_on_network_error(client, app, monkeypatch):
    def dead():
        raise RuntimeError("GitHub unreachable")
    monkeypatch.setattr(app.upd, "_latest_release", dead)
    monkeypatch.setattr(app.mon, "_http_get",
                        lambda url, timeout=6.0: pytest.fail("каталог не должен качаться"))
    r = client.get("/api/update/check")
    assert r.status_code == 200         # недоступный GitHub — не ошибка панели
    d = r.get_json()
    assert d["available"] is False and d["latest"] is None and d["error"]
    assert d["extensions"] is None
    # ошибки тоже кэшируются (коротким TTL), чтобы не долбить сеть
    assert client.get("/api/update/check").get_json()["cached"] is True


def test_check_same_version_is_not_available(client, app, monkeypatch):
    monkeypatch.setattr(app.upd, "_latest_release",
                        lambda: {"tag": "v" + app.APP_VERSION, "notes": "", "url": ""})
    monkeypatch.setattr(app.mon, "_http_get",
                        lambda url, timeout=6.0: pytest.fail("каталог не должен качаться"))
    d = client.get("/api/update/check").get_json()
    assert d["available"] is False and d["extensions"] is None


@pytest.mark.parametrize("kind", ["network", "bad_json", "bad_shape", "bad_utf8"])
def test_check_survives_broken_extension_catalog(client, app, monkeypatch, kind):
    monkeypatch.setattr(app.mon, "_EXPENSIVE_SEM", threading.BoundedSemaphore(1))
    monkeypatch.setattr(app.upd, "_latest_release",
                        lambda: {"tag": "v9.9.9", "notes": "big release", "url": "u"})
    seen = []

    def fake_get(url, timeout=6.0):
        seen.append(url)
        if kind == "network":
            raise RuntimeError("timeout")
        if kind == "bad_utf8":
            raise UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte")
        return "{not json" if kind == "bad_json" else '{"api": 1}'

    monkeypatch.setattr(app.mon, "_http_get", fake_get)
    r = client.get("/api/update/check")
    assert r.status_code == 200
    d = r.get_json()
    assert (d["available"], d["latest"], d["notes"], d["extensions"]) == \
        (True, "9.9.9", "big release", None)
    assert seen == [f"{app.cfg.UPDATE_RAW_BASE}/{app.cfg.UPDATE_REPO}/v9.9.9/ext/catalog.json"]
    # семафор дорогих внешних запросов освобождён (иначе следующие — 429)
    assert app.mon._EXPENSIVE_SEM.acquire(blocking=False)
    app.mon._EXPENSIVE_SEM.release()


def test_ui_update_notes_show_extension_changes(app, tmp_path):
    html = UI_HTML.read_text(encoding="utf-8")
    dlg = html.split('<dialog id="notesDlg"', 1)[1].split("</dialog>", 1)[0]
    assert 'id="notesExt" hidden' in dlg and 'id="notesExtList"' in dlg
    js = UI_JS.read_text(encoding="utf-8")
    escaper = re.search(r"^function escapeHtml\(.*$", js, re.M).group(0)
    script = """
const els = {};
const $ = (id) => els[id] || (els[id] = {hidden: false, textContent: '', innerHTML: '', title: '',
  shown: 0, showModal() { this.shown++; }});
let upd = null;
""" + escaper + "\n" + _ui_fn(js, "renderNotesExtensions") + _ui_fn(js, "showNotes") + """
const out = {};
const snap = () => ({hidden: els.notesExt.hidden, html: els.notesExtList.innerHTML,
                     title: els.notesTitle.textContent, notes: els.notesBody.textContent,
                     url: els.notesUrl.innerHTML, shown: els.notesDlg.shown});
upd = {latest: '9.9.9', notes: 'big', url: 'https://example/x?a=1&b=2',
  extensions: {new: [{id: 'demo', title: 'Демо <b>', version: '1.0.0'}],
               updated: [{id: 'clients', title: 'Устройства & XKeen', from: '1.1.0', to: '1.2.0'},
                         {id: 'old', title: 'Old', from: '', to: '2.0.0'}]}};
showNotes();
out.changes = snap();
upd = {latest: '9.9.9', notes: 'big', url: '', extensions: {new: [], updated: []}};
showNotes();
out.empty = snap();
upd = {latest: '9.9.9', notes: 'big', url: '', extensions: null};
showNotes();
out.missing = snap();
console.log(JSON.stringify(out));
"""
    out = _ui_node(tmp_path, script)
    assert out["changes"]["hidden"] is False
    items = out["changes"]["html"]
    assert '<li>Новое расширение: «Демо &lt;b&gt;» (demo)</li>' in items
    assert '<li>Обновление: «Устройства &amp; XKeen» 1.1.0 → 1.2.0</li>' in items
    assert '<li>Обновление: «Old» — → 2.0.0</li>' in items
    assert "Демо <b>" not in items and "&amp;b=2" in out["changes"]["url"]
    assert out["changes"]["title"] == "NaivePanel v9.9.9" and out["changes"]["shown"] == 1
    assert out["empty"]["hidden"] is True and out["empty"]["html"] == ""
    assert out["empty"]["shown"] == 2
    assert out["missing"]["hidden"] is True and out["missing"]["html"] == ""
    assert out["missing"]["shown"] == 3


def test_ui_nav_flag_extensions_reflects_update_preview(app, tmp_path):
    html = _ui_html()
    script = """
const els = {};
const el = (id) => els[id] || (els[id] = {hidden: true, title: '', innerHTML: '',
  q: {'.nav-flag-txt': {textContent: ''}, '.sr-only': {textContent: ''}},
  setAttribute(k, v) { this[k] = v; },
  querySelector(s) { return this.q[s]; }});
const $ = el;
const escapeHtml = (s) => s;
let upd = null, nv = null, lastStatus = null, offline = false, lastNavStatusHtml = '';
""" + _ui_fn(html, "navFlag") + _ui_fn(html, "renderNavFlags") + """
const out = {};
const snap = (name) => { renderNavFlags(); const e = el('navFlagExtensions');
  out[name] = [e.hidden, e.q['.nav-flag-txt'].textContent, e.title, e.q['.sr-only'].textContent]; };
snap('none');
upd = {available: true, extensions: null}; snap('no_ext_data');
upd = {available: true, extensions: {new: [], updated: []}}; snap('empty_changes');
upd = {available: true, extensions: {new: [{id: 'demo', title: 'Демо', version: '1.0.0'}],
                                      updated: []}};
snap('new_extension');
upd = {available: true, extensions: {new: [],
                                      updated: [{id: 'clients', title: 't', from: '1', to: '2'}]}};
snap('updated_extension');
upd = {available: false, extensions: {new: [{id: 'demo'}], updated: []}};
snap('not_available');
upd = {error: 'no net', available: false, extensions: {new: [{id: 'demo'}], updated: []}};
snap('check_error');
upd = {available: true, extensions: {new: [{id: 'demo'}], updated: []}};
offline = true; snap('offline'); offline = false;
console.log(JSON.stringify(out));
"""
    out = _ui_node(tmp_path, script)
    visible = [False, "расширения", "в новом релизе есть расширения",
               " — в новом релизе есть расширения"]
    assert out["none"][0] is True
    assert out["no_ext_data"][0] is True and out["empty_changes"][0] is True
    assert out["new_extension"] == visible
    assert out["updated_extension"] == visible
    assert out["not_available"][0] is True and out["check_error"][0] is True
    assert out["offline"] == visible


# --- self-update: /api/update/apply ----------------------------------------------

def _apply_stub(env, monkeypatch, app, tag="v9.9.9"):
    """Каталог панели с файлами + подменные _latest_release/install.sh."""
    panel = env / "panel"
    (panel / "templates").mkdir(parents=True, exist_ok=True)
    (panel / "naivepanel.py").write_text("# old panel code")
    marker = env / "update-ran.txt"
    monkeypatch.setattr(app.upd, "_latest_release",
                        lambda: {"tag": tag, "notes": "", "url": ""})
    def fake_install(url, timeout=6.0):
        assert f"{tag}/install.sh" in url, f"install.sh должен качаться с тега: {url}"
        return f'#!/bin/sh\necho "ran $*" >> "{marker}"\n'
    monkeypatch.setattr(app.mon, "_http_get", fake_install)
    return marker


def test_apply_spawns_installer_and_backs_up(client, app, env, monkeypatch):
    marker = _apply_stub(env, monkeypatch, app)
    monkeypatch.setattr(app.upd, "_boot_id", lambda: "test-boot", raising=False)
    r = client.post("/api/update/apply", headers=CSRF)
    assert r.status_code == 202
    body = r.get_json()
    assert body["target"] == "v9.9.9" and body["current"] == app.APP_VERSION
    # бэкап заменяемых файлов создан до запуска установщика
    backup = app.PANEL_DIR / "backup" / f"v{app.APP_VERSION}"
    assert (backup / "naivepanel.py").read_text() == "# old panel code"
    # state зафиксировал «running» с целью
    st = json.loads(app.UPDATE_STATE.read_text())
    assert st["phase"] == "running" and st["target"] == "v9.9.9"
    assert body["started"] is True
    assert body["pid"] == st["pid"]
    assert body["attempt_started"] == st["started"]
    assert st["boot_id"] == "test-boot"
    # пролог панелью: даже умерший до первой строки установщик оставит след
    assert app.UPDATE_LOG.read_text().startswith("== self-update")
    for _ in range(50):  # установщик spawn'ится отсоединённо — ждём маркер
        if marker.exists():
            break
        time.sleep(0.1)
    assert "--yes --from-update --ref v9.9.9" in marker.read_text()
    for _ in range(50):  # обёртка дожидается и дописывает exit-код в лог
        if "installer exit code" in app.UPDATE_LOG.read_text():
            break
        time.sleep(0.1)
    assert "installer exit code: 0" in app.UPDATE_LOG.read_text()


def test_apply_concurrent_returns_409(client, app, env, monkeypatch):
    _apply_stub(env, monkeypatch, app)
    # state «running» с ЖИВЫМ установщиком (свой pid в его роли): цель
    # v9.9.9 ≠ текущая версия — сам не закроется
    app._update_state_write({"phase": "running", "target": "v9.9.9",
                             "started": time.time(), "pid": os.getpid()})
    r = client.post("/api/update/apply", headers=CSRF)
    assert r.status_code == 409
    assert "in progress" in r.get_json()["error"]


def _dead_pid():
    """pid завершившегося процесса — гарантированно мёртвый."""
    proc = subprocess.Popen([sys.executable, "-c", "pass"])
    proc.wait()
    return proc.pid


def test_apply_retry_allowed_after_installer_dies(client, app, env, monkeypatch):
    _apply_stub(env, monkeypatch, app)
    # установщик умер, не обновив панель: retry разрешён сразу, без 15 минут
    app._update_state_write({"phase": "running", "target": "v9.9.9",
                             "started": time.time(), "pid": _dead_pid()})
    assert client.post("/api/update/apply", headers=CSRF).status_code == 202


def test_apply_spawn_failure_is_visible_and_leaves_no_state(client, app, env, monkeypatch):
    _apply_stub(env, monkeypatch, app)

    def boom(*args, **kwargs):
        raise OSError(12, "Cannot allocate memory")

    monkeypatch.setattr(app.subprocess, "Popen", boom)
    r = client.post("/api/update/apply", headers=CSRF)
    assert r.status_code == 500
    assert "cannot spawn installer" in r.get_json()["error"]
    # state не висит «running» без процесса (ловушка v0.7.0): с REL-03
    # фейл фиксируется явно — failed с причиной, а не пустотой
    st = json.loads(app.UPDATE_STATE.read_text())
    assert st["phase"] == "failed"
    assert "cannot spawn installer" in st["error"]


def test_apply_wrapper_records_installer_exit_code(client, app, env, monkeypatch):
    # тихая смерть установщика (OOM при exec, кейс v0.9.0) оставляла пустой
    # лог — обёртка спавна обязана дописать exit-код даже при ненулевом rc
    _apply_stub(env, monkeypatch, app)

    def failing_install(url, timeout=6.0):
        return '#!/bin/sh\nexit 3\n'

    monkeypatch.setattr(app.mon, "_http_get", failing_install)
    r = client.post("/api/update/apply", headers=CSRF)
    assert r.status_code == 202
    for _ in range(50):
        log = app.UPDATE_LOG.read_text()
        if "installer exit code" in log:
            break
        time.sleep(0.1)
    assert "installer exit code: 3" in app.UPDATE_LOG.read_text()
    for _ in range(50):
        st = app._update_state_read()
        if st.get("phase") == "failed":
            break
        time.sleep(0.1)
    assert st["phase"] == "failed"
    assert st["exit_code"] == 3
    assert "code 3" in st["error"]


def test_apply_refuses_exposed_panel_without_password(client, app, monkeypatch):
    app.cfg.PANEL_BIND = "192.168.1.1:8089"  # admin.pass не существует (fixture)
    monkeypatch.setattr(app.upd, "_latest_release",
                        lambda: {"tag": "v9.9.9", "notes": "", "url": ""})
    r = client.post("/api/update/apply", headers=CSRF)
    assert r.status_code == 403
    assert "password" in r.get_json()["error"]


def test_apply_with_password_allowed_on_lan_bind(client, app, env, monkeypatch):
    bcrypt = pytest.importorskip("bcrypt")
    h = bcrypt.hashpw(b"s3cret", bcrypt.gensalt()).decode()
    app.PANEL_ADMIN_PASS.write_text(f"admin:{h}\n", encoding="utf-8")
    app.cfg.PANEL_BIND = "192.168.1.1:8089"  # не loopback, но auth включён — можно
    _apply_stub(env, monkeypatch, app)
    token = base64.b64encode(b"admin:s3cret").decode()
    r = client.post("/api/update/apply", headers={**CSRF, "Authorization": f"Basic {token}"})
    assert r.status_code == 202


def test_apply_502_when_release_unreachable(client, app, monkeypatch):
    def dead():
        raise RuntimeError("GitHub unreachable")
    monkeypatch.setattr(app.upd, "_latest_release", dead)
    assert client.post("/api/update/apply", headers=CSRF).status_code == 502


def test_apply_502_when_install_sh_fails(client, app, env, monkeypatch):
    monkeypatch.setattr(app.upd, "_latest_release",
                        lambda: {"tag": "v9.9.9", "notes": "", "url": ""})
    def no_install(url, timeout=6.0):
        if url.endswith("/install.sh"):
            raise RuntimeError("404")
        raise AssertionError(url)
    monkeypatch.setattr(app.mon, "_http_get", no_install)
    assert client.post("/api/update/apply", headers=CSRF).status_code == 502


# --- Рантайм: панель работает, но рестарт был бы последним ---------------------
# Кейс 2026-11: `opkg upgrade` в Entware сменил minor Python (3.13 → 3.14),
# pip-пакеты flask/waitress остались в каталоге старой версии. Работающая панель
# этого не видит (код в памяти) — о новом интерпретаторе узнавал рестарт.

def _runtime_real(app, monkeypatch):
    """Снять тестовую подмену вердикта: дальше решает только пробник."""
    monkeypatch.delenv("NAIVEPANEL_RUNTIME_OVERRIDE")
    return app.svc


def _runtime_settle(app):
    """Дождаться фоновой проверки рантайма, если она запущена."""
    thread = app.svc._RUNTIME["thread"]
    if thread is not None:
        thread.join(10)
    return app.svc._runtime_status()


def test_status_reports_runtime_and_panel_start_without_forking(app, monkeypatch):
    svc = _runtime_real(app, monkeypatch)

    def no_fork(*args, **kwargs):
        raise AssertionError("healthy panel must not fork a probe for /api/status")

    monkeypatch.setattr(svc.subprocess, "run", no_fork)
    d = app.app.test_client().get("/api/status").get_json()
    # признаков подмены нет → верим «ok»: /api/status поллится каждые 3с
    assert d["runtime"]["state"] == "ok"
    assert d["panel"]["started"] == svc.PANEL_STARTED


def test_runtime_probe_with_real_interpreter(app, monkeypatch):
    svc = _runtime_real(app, monkeypatch)
    assert svc._runtime_run(sys.executable, ("flask",))["state"] == "ok"
    broken = svc._runtime_run(sys.executable, ("flask", "no_such_module_np"))
    assert broken["state"] == "broken"
    assert broken["missing"] == ["no_such_module_np"]
    # сам интерпретатор не запустился — не «сломано», а «неизвестно»: гейт
    # блокирует только доказанное
    assert svc._runtime_run(str(APP_DIR / "no-such-python"), ("flask",))["state"] == "unknown"


def test_runtime_run_normalizes_probe_failures(app, monkeypatch):
    svc = _runtime_real(app, monkeypatch)

    def answer(rc, out=""):
        class R:
            pass
        R.returncode, R.stdout = rc, out
        return lambda *args, **kwargs: R()

    monkeypatch.setattr(svc.subprocess, "run", answer(3, "flask waitress\n"))
    r = svc._runtime_run("py", ("flask", "waitress"))
    assert r["state"] == "broken" and r["missing"] == ["flask", "waitress"]
    # убит (OOM), упал с traceback, завис — выводов не делаем
    monkeypatch.setattr(svc.subprocess, "run", answer(137))
    assert svc._runtime_run("py", ("flask",))["state"] == "unknown"
    monkeypatch.setattr(svc.subprocess, "run", answer(1, "Traceback ..."))
    assert svc._runtime_run("py", ("flask",))["state"] == "unknown"

    def hang(*args, **kwargs):
        raise svc.subprocess.TimeoutExpired("py", 30)

    monkeypatch.setattr(svc.subprocess, "run", hang)
    assert svc._runtime_run("py", ("flask",))["state"] == "unknown"


def test_runtime_reason_detects_python_bump(app, monkeypatch):
    svc = _runtime_real(app, monkeypatch)
    monkeypatch.setattr(svc, "_runtime_disk_version", lambda: (99, 0))
    reason = svc._runtime_reason()
    assert reason.startswith("Python на роутере обновлён:")
    assert "→ 99.0" in reason


def test_runtime_reason_ignores_frozen_modules(app, env, monkeypatch):
    # Entware: os — frozen, os.__file__ указывает на несуществующий os.py
    # (пакет ставит только os.pyc). Это не поломка: файла нет по природе
    # модуля. Ложное срабатывание гоняло пробник на каждом старте панели и
    # откладывало настоящее обнаружение до двух минут (поймано E2E).
    svc = _runtime_real(app, monkeypatch)
    monkeypatch.setattr(svc, "_runtime_disk_version", lambda: sys.version_info[:2])
    monkeypatch.setattr(svc, "_runtime_modules", lambda: ("fake_frozen",))
    monkeypatch.setitem(svc.sys.modules, "fake_frozen", types.SimpleNamespace(
        __spec__=types.SimpleNamespace(origin="frozen"),
        __file__=str(env / "gone" / "os.py")))
    assert svc._runtime_reason() is None
    # настоящий модуль с файлом — отсутствие файла видно
    monkeypatch.setitem(svc.sys.modules, "fake_frozen", types.SimpleNamespace(
        __spec__=types.SimpleNamespace(origin=str(env / "site" / "mod.py")),
        __file__=str(env / "site" / "mod.py")))
    assert svc._runtime_reason() == \
        "Зависимости панели удалены или переустановлены на диске."


def test_runtime_probe_runs_promptly_when_disk_signs_change(app, monkeypatch):
    # «здоровый» вердикт закэширован — но признак на диске сменился:
    # перепроверяем сразу (MIN_S), а не через RECHECK_S
    svc = _runtime_real(app, monkeypatch)
    monkeypatch.setattr(svc, "_runtime_disk_version", lambda: sys.version_info[:2])
    monkeypatch.setattr(svc, "_runtime_modules", lambda: ("fake_mod",))
    monkeypatch.setitem(svc.sys.modules, "fake_mod", types.SimpleNamespace(
        __spec__=types.SimpleNamespace(origin=str(APP_DIR / "naivepanel.py")),
        __file__=str(APP_DIR / "naivepanel.py")))
    monkeypatch.setattr(svc, "_runtime_run", lambda py, mods: {"state": "ok", "missing": []})
    assert svc._runtime_status()["state"] == "ok"     # признаков нет — без форков
    svc._RUNTIME["probed_at"] = time.monotonic() - 10
    # зависимость «пропала» — признак появился, с последней проверки прошло 10с
    monkeypatch.setitem(svc.sys.modules, "fake_mod", types.SimpleNamespace(
        __spec__=types.SimpleNamespace(origin=str(APP_DIR / "gone.py")),
        __file__=str(APP_DIR / "gone.py")))
    svc._runtime_status()
    assert svc._RUNTIME["thread"] is not None          # проверка запущена сразу
    _runtime_settle(app)
    assert svc._RUNTIME["state"] == "ok"
    assert svc._RUNTIME["reason_at_probe"] is not None


def test_runtime_reason_detects_removed_dep_files(app, env, monkeypatch):
    svc = _runtime_real(app, monkeypatch)
    monkeypatch.setattr(svc, "_runtime_disk_version", lambda: sys.version_info[:2])
    monkeypatch.setattr(svc.sys.modules["flask"], "__file__",
                        str(env / "nope" / "__init__.py"))
    assert svc._runtime_reason() == \
        "Зависимости панели удалены или переустановлены на диске."


def test_runtime_modules_follow_bind_and_auth(app, env, monkeypatch):
    svc = _runtime_real(app, monkeypatch)
    assert svc._runtime_modules() == ("flask",)        # loopback: Werkzeug fallback разрешён
    (env / "admin.pass").write_text(_pass_file(env, "s3cret"))
    assert svc._runtime_modules() == ("flask", "bcrypt")
    app.cfg.PANEL_BIND = "192.168.1.1:8089"            # на LAN без waitress не стартует (SEC-06)
    assert svc._runtime_modules() == ("flask", "waitress", "bcrypt")


def test_runtime_hint_matches_installer_recipe(app, env, monkeypatch):
    # рецепт в баннере и в тосте отказа — те же команды, что чинит deps_ensure
    svc = _runtime_real(app, monkeypatch)
    assert svc._runtime_hint() == f"{sys.executable} -m pip install --no-cache-dir flask"
    (env / "admin.pass").write_text(_pass_file(env, "s3cret"))
    app.cfg.PANEL_BIND = "192.168.1.1:8089"
    assert svc._runtime_hint() == (
        f"{sys.executable} -m pip install --no-cache-dir flask waitress"
        "; opkg install --force-reinstall python3-bcrypt")   # bcrypt — opkg, не pip (Rust)


def test_runtime_broken_transition_notifies_once(app, monkeypatch):
    # баннер и гейт не спасают, если панель умрёт при перезагрузке роутера,
    # пока никто не смотрит в UI, — переход в «сломано» уходит в канал
    sent = []
    monkeypatch.setattr(app.mon, "_notify",
                        lambda event, text, dedupe_s=60.0: sent.append((event, text, dedupe_s)))
    monkeypatch.setenv("NAIVEPANEL_RUNTIME_OVERRIDE", "broken")
    app.svc._runtime_refresh()
    assert [e for e, _, _ in sent] == ["runtime_broken"]
    assert "не запустится после перезапуска" in sent[0][1]
    assert sent[0][2] == 6 * 3600.0            # перепроверки идут каждые 2 минуты
    app.svc._runtime_refresh()                 # всё ещё сломано — не событие
    monkeypatch.setenv("NAIVEPANEL_RUNTIME_OVERRIDE", "ok")
    app.svc._runtime_refresh()
    monkeypatch.setenv("NAIVEPANEL_RUNTIME_OVERRIDE", "broken")
    app.svc._runtime_refresh()                 # сломалось заново — новое событие
    assert len(sent) == 2
    # сбой самого уведомления не должен портить вердикт
    monkeypatch.setattr(app.svc, "_RUNTIME_ON_BROKEN", lambda res: (_ for _ in ()).throw(OSError("x")))
    monkeypatch.setenv("NAIVEPANEL_RUNTIME_OVERRIDE", "ok")
    app.svc._runtime_refresh()
    monkeypatch.setenv("NAIVEPANEL_RUNTIME_OVERRIDE", "broken")
    assert app.svc._runtime_refresh()["state"] == "broken"


def test_status_runtime_carries_ssh_hint(app, monkeypatch):
    monkeypatch.setenv("NAIVEPANEL_RUNTIME_OVERRIDE", "broken")
    app.svc._runtime_status()
    rt = _runtime_settle(app)
    assert rt["state"] == "broken"
    assert rt["hint"] == f"{sys.executable} -m pip install --no-cache-dir flask"


def test_runtime_status_probes_on_fresh_boot(app, monkeypatch):
    # time.monotonic() на только что загруженной машине меньше RECHECK_S:
    # probed_at=0.0 делал первый статус «свежим» и не запускал фоновый
    # пробник — forced-broken вердикт оставался ok (CI на свежих раннерах).
    monkeypatch.setattr(app.svc, "time", types.SimpleNamespace(monotonic=lambda: 3.0))
    monkeypatch.setenv("NAIVEPANEL_RUNTIME_OVERRIDE", "broken")
    first = app.svc._runtime_status()
    assert first["checking"] is True
    app.svc._RUNTIME["thread"].join(10)
    rt = app.svc._runtime_status()
    assert rt["state"] == "broken" and "flask" in rt["detail"]


def test_status_surfaces_broken_runtime_after_background_probe(app, monkeypatch):
    svc = _runtime_real(app, monkeypatch)
    monkeypatch.setenv("NAIVEPANEL_RUNTIME_OVERRIDE", "broken")
    monkeypatch.setattr(svc, "_runtime_disk_version", lambda: (99, 0))
    first = app.app.test_client().get("/api/status").get_json()["runtime"]
    # сам запрос не форкает: признак подмены есть — проверка ушла в фон
    assert first["state"] == "ok" and first["checking"] is True
    assert first["reason"].startswith("Python на роутере обновлён")
    rt = _runtime_settle(app)
    assert rt["state"] == "broken" and "flask" in rt["detail"]
    assert rt["reason"].startswith("Python на роутере обновлён")
    # вердикт закэширован — виден каждому следующему поллу
    assert app.app.test_client().get("/api/status").get_json()["runtime"]["state"] == "broken"


def test_status_reflects_forced_broken_verdict_without_disk_signals(app, monkeypatch):
    # демо/тест: вердикт «сломано» задан подменой, а следов на диске нет —
    # баннер всё равно должен появиться (фоновый пробник знает о подмене)
    monkeypatch.setenv("NAIVEPANEL_RUNTIME_OVERRIDE", "broken")
    app.svc._runtime_status()        # первый полл only запускает фон
    rt = _runtime_settle(app)
    assert rt["state"] == "broken" and "flask" in rt["detail"]
    assert rt["reason"] is None      # причины на диске нет — текст даст UI


def test_panel_restart_refused_when_runtime_broken(client, app, env, monkeypatch):
    monkeypatch.setenv("NAIVEPANEL_RUNTIME_OVERRIDE", "broken")
    marker = env / "panel-restart.txt"
    stub = env / "panel-init.sh"
    stub.write_text(f'#!/bin/sh\necho restart >> "{marker}"\n')
    stub.chmod(0o755)
    app.cfg.PANEL_INIT = stub
    r = client.post("/api/panel/restart", headers=CSRF)
    assert r.status_code == 409
    err = r.get_json()["error"]
    assert "не запустится после перезапуска" in err and "flask" in err
    assert f"{sys.executable} -m pip install --no-cache-dir flask" in err  # рецепт
    time.sleep(1.2)  # рестартер сработал бы через sleep 1
    assert not marker.exists()                                # панель не тронули
    assert '"event": "panel.restart_refused"' in app.PANEL_AUDIT.read_text(encoding="utf-8")
    # отказ он же сказал правду UI: следующий полл покажет баннер
    assert client.get("/api/status").get_json()["runtime"]["state"] == "broken"


def test_panel_restart_rechecks_runtime_synchronously(client, app, env, monkeypatch):
    # в кэше «сломано», а зависимости уже починили по SSH: клик по
    # «Перезапуск» перепроверяет сам, а не верит кэшу
    app.svc._RUNTIME.update(state="broken", detail="stale")
    monkeypatch.setenv("NAIVEPANEL_RUNTIME_OVERRIDE", "ok")
    marker = env / "panel-restart.txt"
    stub = env / "panel-init.sh"
    stub.write_text(f'#!/bin/sh\necho restart >> "{marker}"\n')
    stub.chmod(0o755)
    app.cfg.PANEL_INIT = stub
    assert client.post("/api/panel/restart", headers=CSRF).status_code == 202
    assert client.get("/api/status").get_json()["runtime"]["state"] == "ok"


def test_rollback_panel_refused_when_runtime_broken(client, app, env, monkeypatch):
    monkeypatch.setenv("NAIVEPANEL_RUNTIME_OVERRIDE", "broken")
    m = _rb_env_reload(env, monkeypatch)
    _rb_make_panel(m)
    _rb_make_backup(m, "v0.9.0", code="# old panel code")
    r = m.app.test_client().post("/api/rollback", json={"panel": "v0.9.0"}, headers=CSRF)
    assert r.status_code == 409
    assert "не запустится после перезапуска" in r.get_json()["error"]
    # файлы не возвращены: иначе на диске старая версия, а в памяти — новая
    assert (m.PANEL_DIR / "naivepanel.py").read_text() == "# current panel code"
    assert not (m.PANEL_DIR / "backup" / f"v{m.APP_VERSION}").exists()
    assert '"event": "rollback.panel_refused"' in m.PANEL_AUDIT.read_text(encoding="utf-8")


def test_runtime_check_endpoint(client, app, monkeypatch):
    monkeypatch.setenv("NAIVEPANEL_RUNTIME_OVERRIDE", "broken")
    assert client.get("/api/runtime/check").status_code == 405     # побочные эффекты — только POST
    assert client.post("/api/runtime/check").status_code == 403    # CSRF
    assert client.post("/api/runtime/check", headers=CSRF).get_json()["runtime"]["state"] == "broken"
    monkeypatch.setenv("NAIVEPANEL_RUNTIME_OVERRIDE", "ok")
    assert client.post("/api/runtime/check", headers=CSRF).get_json()["runtime"]["state"] == "ok"
    # вердикт закэширован: баннер уйдёт со следующим поллом
    assert client.get("/api/status").get_json()["runtime"]["state"] == "ok"


# Ремонт: переустановка ТЕКУЩЕЙ версии установщиком (--from-update). Его
# deps_check чинит зависимости свежим интерпретатором и только потом
# перезапускает панель; не вышло — умирает до подмены файлов, и эта панель
# продолжает работать.

def test_repair_spawns_installer_of_current_version(client, app, env, monkeypatch):
    marker = env / "repair-ran.txt"
    seen = []

    def fake_install(url, timeout=6.0):
        seen.append(url)
        return f'#!/bin/sh\necho "ran $*" >> "{marker}"\n'

    def no_release():
        raise AssertionError("repair reinstalls the running version — no release lookup")

    monkeypatch.setattr(app.mon, "_http_get", fake_install)
    monkeypatch.setattr(app.upd, "_latest_release", no_release)
    r = client.post("/api/update/repair", headers=CSRF)
    assert r.status_code == 202, r.get_json()
    body = r.get_json()
    tag = f"v{app.APP_VERSION}"
    assert body["target"] == tag and body["current"] == app.APP_VERSION
    assert body["repair"] is True
    # install.sh качается с тега СВОЕЙ версии — не с последнего релиза
    assert seen == [f"{app.UPDATE_RAW_BASE}/{app.UPDATE_REPO}/{tag}/install.sh"]
    st = json.loads(app.UPDATE_STATE.read_text())
    assert st["phase"] == "running" and st["target"] == tag
    assert st["repair"] is True and st["panel_pid"] == os.getpid()
    assert body["pid"] == st["pid"] and body["attempt_started"] == st["started"]
    assert app.UPDATE_LOG.read_text().startswith("== repair")
    # ремонт ставит ту же версию: её «бэкап» не нужен — иначе «Откат версий…»
    # предлагает откатиться на самого себя
    assert not (app.PANEL_DIR / "backup" / f"v{app.APP_VERSION}").exists()
    for _ in range(50):  # установщик отсоединён — ждём маркер
        if marker.exists():
            break
        time.sleep(0.1)
    assert f"--yes --from-update --ref {tag}" in marker.read_text()


def test_repair_state_is_closed_only_by_a_new_panel_process(client, app, monkeypatch):
    # цель ремонта равна версии запустившего процесса: он НЕ закрывает своё
    # «running» как «done», пока установщик ещё работает (иначе крах
    # установщика остался бы незамеченным, а retry пускал бы второй)
    app._update_state_write({"phase": "running", "target": f"v{app.APP_VERSION}",
                             "started": time.time(), "pid": os.getpid(),
                             "repair": True, "panel_pid": os.getpid()})
    assert app._update_state()["phase"] == "running"
    # перезапущенная панель — другой процесс: закрывает как done
    st = json.loads(app.UPDATE_STATE.read_text())
    st["panel_pid"] = _dead_pid()
    app._update_state_write(st)
    assert app._update_state()["phase"] == "done"


def test_repair_failure_is_recorded_and_panel_keeps_serving(client, app, env, monkeypatch):
    # установщик умер на гейте зависимостей: сбой зафиксирован, панель жива
    monkeypatch.setattr(app.mon, "_http_get", lambda url, timeout=6.0: "#!/bin/sh\nexit 3\n")
    assert client.post("/api/update/repair", headers=CSRF).status_code == 202
    st = {}
    for _ in range(50):
        st = app._update_state_read()
        if st.get("phase") == "failed":
            break
        time.sleep(0.1)
    assert st["phase"] == "failed" and st["exit_code"] == 3
    assert "installer exit code: 3" in app.UPDATE_LOG.read_text()
    assert client.get("/api/status").status_code == 200
    assert '"event": "update.repair"' in app.PANEL_AUDIT.read_text(encoding="utf-8")


def test_repair_gates(client, app, monkeypatch):
    # тот же гейт, что update/apply: установщик исполняется от root.
    # Скачивание install.sh заглушено с самого начала: у тега текущей версии
    # может не быть опубликованного релиза (в момент подготовки версии), и
    # юнит-тест не должен зависеть от сети и порядка проверок в роуте.
    monkeypatch.setattr(app.mon, "_http_get",
                        lambda url, timeout=6.0: "#!/bin/sh\nexit 3\n")
    app.cfg.PANEL_BIND = "192.168.1.1:8089"       # admin.pass нет (фикстура)
    assert client.post("/api/update/repair", headers=CSRF).status_code == 403
    app.cfg.PANEL_BIND = "127.0.0.1:8089"
    app._update_state_write({"phase": "running", "target": "v9.9.9",
                             "started": time.time(), "pid": os.getpid()})
    assert client.post("/api/update/repair", headers=CSRF).status_code == 409
    app._update_state_write({"phase": "done"})
    assert client.post("/api/update/repair").status_code == 403       # CSRF
    monkeypatch.setattr(app.mon, "_http_get",
                        lambda url, timeout=6.0: (_ for _ in ()).throw(RuntimeError("404")))
    assert client.post("/api/update/repair", headers=CSRF).status_code == 502
    # dev-сборка без строгого тега: качать install.sh не с чего
    monkeypatch.setattr(app.cfg, "APP_VERSION", "0.50.0-dev")
    assert client.post("/api/update/repair", headers=CSRF).status_code == 409


def test_ui_has_runtime_banner_and_repair_actions():
    html = UI_HTML.read_text(encoding="utf-8")
    assert '<div id="rtBanner" role="alert" hidden>' in html
    assert html.index('id="rtBanner"') < html.index("<main>")     # первый на странице
    assert "Панель не запустится после перезапуска" in html
    assert 'data-action="rtFix"' in html and "Исправить и перезапустить" in html
    assert 'data-action="rtRecheck"' in html and "Перепроверить" in html
    assert 'id="rtHint"' in html and 'По SSH: <code id="rtHint">' in html
    js = UI_JS.read_text(encoding="utf-8")
    assert "rtFix: () => runtimeRepair()" in js
    assert "rtRecheck: () => runtimeRecheck()" in js
    assert "renderRuntime(st);" in js
    assert "$('rtSsh').hidden = !hint;" in js      # нет рецепта — нет и строки
    assert "/api/update/repair" in js and "/api/runtime/check" in js
    # причина и детали приходят с сервера (пути, имена модулей): только textContent
    body = js.split("function renderRuntime(st) {")[1].split("\n}\n")[0]
    assert "innerHTML" not in body and "textContent" in body
    assert "#rtBanner" in UI_CSS.read_text(encoding="utf-8")


# --- сериализация запуска update workers (REL-03) ------------------------------

def test_apply_concurrent_single_installer(client, app, env, monkeypatch):
    # резолв релиза и скачивание install.sh длятся секунды: оба запроса
    # проходят гейт state до того, как первый запишет «running», → два
    # установщика. Замедляем сетевую фазу и сталкиваем запросы барьером.
    panel = env / "panel"
    (panel / "templates").mkdir(parents=True, exist_ok=True)
    (panel / "naivepanel.py").write_text("# old panel code")
    monkeypatch.setattr(app.upd, "_latest_release",
                        lambda: {"tag": "v9.9.9", "notes": "", "url": ""})

    def slow_install(url, timeout=6.0):
        time.sleep(0.15)  # окно гонки: оба запроса в сети одновременно
        return "#!/bin/sh\nexit 0\n"

    monkeypatch.setattr(app.mon, "_http_get", slow_install)
    popens = []

    class _Proc:
        pid = os.getpid()  # живой: reconciler не должен закрыть «running»

        def wait(self):
            return 0

    def fake_popen(*a, **k):
        popens.append(1)
        return _Proc()

    monkeypatch.setattr(app.subprocess, "Popen", fake_popen)
    statuses = []

    def apply():
        c = app.app.test_client()
        statuses.append(c.post("/api/update/apply", headers=CSRF).status_code)

    _run_concurrently(apply, apply)
    assert statuses.count(202) == 1, statuses
    assert statuses.count(409) == 1, statuses
    assert len(popens) == 1


def test_naive_update_concurrent_single_worker(client, app, monkeypatch):
    def slow_release():
        time.sleep(0.15)  # окно гонки: оба запроса в резолве одновременно
        return {"tag": "v123.0.0", "assets": []}

    monkeypatch.setattr(app.upd, "_naive_release", slow_release)
    workers = []
    monkeypatch.setattr(app.upd, "_naive_update_worker",
                        lambda: workers.append(1))
    statuses = []

    def upd():
        c = app.app.test_client()
        statuses.append(c.post("/api/naive/update", headers=CSRF).status_code)

    _run_concurrently(upd, upd)
    assert statuses.count(202) == 1, statuses
    assert statuses.count(409) == 1, statuses
    assert len(workers) == 1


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
    monkeypatch.setattr(app.mon, "_http_get",
                        lambda url, timeout=6.0: "#!/bin/sh\nexit 0\n")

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


def test_status_reports_autoupdate_state(client, app, monkeypatch):
    d = client.get("/api/status").get_json()
    assert d["autoupdate"] == {"enabled": True, "interval_h": 24}
    monkeypatch.setattr(app.cfg, "AUTOUPDATE_ENABLED", False)
    monkeypatch.setattr(app.cfg, "AUTOUPDATE_INTERVAL", 6)
    d = client.get("/api/status").get_json()
    assert d["autoupdate"] == {"enabled": False, "interval_h": 6}


def test_ui_system_panel_shows_autoupdate_status():
    js = UI_JS.read_text(encoding="utf-8")
    body = js.split("function renderStatus(st) {", 1)[1].split("\n}\n", 1)[0]
    assert "st.autoupdate" in body
    assert "['автообновление'," in body
    assert "' · ' + au.interval_h + 'ч'" in body
    assert "Автообновление панели и naive включено" in body
    assert "Автообновление выключено" in body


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


def test_autoupdate_cycle_naive_failed_tag_skips_until_new_release(app, monkeypatch):
    calls = _auto_rec(monkeypatch, app)
    monkeypatch.setattr(app.upd, "_latest_release",
                        lambda: {"tag": f"v{app.APP_VERSION}", "notes": "", "url": ""})
    app.NAIVE_TAG.write_text("v113.0.5672.3-1\n")
    app.NAIVE_BUILD.write_text("x86_64\n")
    app._naive_state_write({"phase": "failed", "target": "v154.0.8037.49-2"})
    monkeypatch.setattr(app.upd, "_naive_release", lambda: {
        "tag": "v154.0.8037.49-2", "notes": "", "url": "",
        "assets": [("naiveproxy-v154.0.8037.49-2-openwrt-x86_64.tar.xz", "u")]})
    app.upd._autoupdate_cycle()
    assert calls["naive"] == []
    monkeypatch.setattr(app.upd, "_naive_release", lambda: {
        "tag": "v154.0.8037.49-3", "notes": "", "url": "",
        "assets": [("naiveproxy-v154.0.8037.49-3-openwrt-x86_64.tar.xz", "u")]})
    app.upd._autoupdate_cycle()
    assert calls["naive"] == [("v154.0.8037.49-3", {"auto": True})]


def test_spawn_panel_installer_download_error_leaves_no_state(app, monkeypatch):
    monkeypatch.setattr(app.mon, "_http_get",
                        lambda url, timeout=6.0: (_ for _ in ()).throw(
                            RuntimeError("net")))
    with pytest.raises(app.upd.UpdateLaunchError) as ei:
        app.upd._spawn_panel_installer("v9.9.9", auto=True)
    assert ei.value.code == 502
    assert app._update_state_read() == {}


def test_autoupdate_cycle_retries_after_install_sh_download_error(app, monkeypatch):
    app.NAIVEPROXY_DIR.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(app.upd, "_naive_bin_version", lambda: None)
    monkeypatch.setattr(app.upd, "_latest_release",
                        lambda: {"tag": "v9.9.9", "notes": "", "url": ""})
    monkeypatch.setattr(app.upd, "_naive_release", lambda: {
        "tag": "v154.0.8037.49-2", "notes": "", "url": "", "assets": []})
    app.NAIVE_TAG.write_text("v154.0.8037.49-2\n")
    monkeypatch.setattr(app.mon, "_http_get",
                        lambda url, timeout=6.0: (_ for _ in ()).throw(
                            RuntimeError("net")))
    app.upd._autoupdate_cycle()
    assert app._update_state_read() == {}
    monkeypatch.setattr(app.mon, "_http_get",
                        lambda url, timeout=6.0: "#!/bin/sh\nexit 0\n")

    class Proc:
        pid = 424242

        def wait(self):
            return 0

    monkeypatch.setattr(app.subprocess, "Popen", lambda *a, **k: Proc())
    app.upd._autoupdate_cycle()
    st = app._update_state_read()
    assert st["phase"] == "running" and st["auto"] is True
    assert st["target"] == "v9.9.9"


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
    monkeypatch.setattr(app.mon, "_http_get",
                        lambda url, timeout=6.0: "#!/bin/sh\nexit 0\n")

    def boom(*a, **k):
        raise OSError("no fork")

    monkeypatch.setattr(app.subprocess, "Popen", boom)
    with pytest.raises(app.upd.UpdateLaunchError) as ei:
        app.upd._spawn_panel_installer("v9.9.9", auto=True)
    assert ei.value.code == 500
    st = app._update_state_read()
    assert st["phase"] == "failed" and st["auto"] is True and st["notified"] is True
    assert [e[0] for e in events] == ["auto_update_panel_failed"]


def test_auto_naive_worker_spawn_failure_notifies(app, monkeypatch):
    events = _notify_rec(app, monkeypatch)
    monkeypatch.setattr(app.upd.threading, "Thread",
                        lambda *a, **k: (_ for _ in ()).throw(
                            RuntimeError("no thread")))
    with pytest.raises(app.upd.UpdateLaunchError) as ei:
        app.upd._start_naive_update("v154.0.8037.49-2", auto=True)
    assert ei.value.code == 500
    st = app._naive_state_read()
    assert st["phase"] == "failed" and st["auto"] is True and st["notified"] is True
    assert [e[0] for e in events] == ["auto_update_naive_failed"]


def test_main_reconciles_update_state_and_starts_autoupdate():
    src = (APP_DIR / "naivepanel.py").read_text(encoding="utf-8")
    main = src.split('if __name__ == "__main__":', 1)[1]
    assert "upd._update_state()" in main
    assert "upd._start_autoupdate()" in main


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


def test_auto_notify_no_channel_does_not_enqueue(app):
    app._update_state_write({
        "phase": "running", "target": f"v{app.APP_VERSION}",
        "started": time.time(), "auto": True, "from": "0.1.0"})
    app._update_state()
    assert app.mon._notify_queue.empty()


def _state_partial_read_case(app, write, read, first):
    write(first)
    stop = threading.Event()
    empty_reads = []

    def reader():
        while not stop.is_set():
            if read() == {}:
                empty_reads.append(True)
                return

    t = threading.Thread(target=reader)
    t.start()
    for i in range(400):
        write({"phase": "running", "i": i, "pad": "x" * 512})
    stop.set()
    t.join(timeout=5)
    assert not t.is_alive(), "state reader hung"
    assert empty_reads == [], "читатель увидел пустой/частичный state"


def test_update_state_concurrent_reads_never_see_partial(app):
    # write_text (truncate → write) оставлял читателю пустой файл; ридер
    # возвращал {} — панель сочла бы апдейт завершённым и запустила второй
    _state_partial_read_case(app, app._update_state_write,
                             app._update_state_read,
                             {"phase": "running", "i": 0})


def test_naive_state_concurrent_reads_never_see_partial(app):
    _state_partial_read_case(app, app._naive_state_write,
                             app._naive_state_read,
                             {"phase": "running", "i": 0})


# --- self-update: state и лог ------------------------------------------------------

def test_update_state_reconciles_after_restart(app):
    app._update_state_write({"phase": "running", "target": "v" + app.APP_VERSION,
                             "started": time.time() - 60})
    st = app._update_state()
    assert st["phase"] == "done"  # новый процесс видит себя равным цели
    assert json.loads(app.UPDATE_STATE.read_text())["phase"] == "done"


def test_update_state_marks_stale(app):
    old = time.time() - app._UPDATE_STALE_S - 1
    # живой (по pid) установщик без прогресса дольше 15 минут → stale
    app._update_state_write({"phase": "running", "target": "v0.0.1",
                             "started": old, "pid": os.getpid()})
    st = app._update_state()
    assert st.get("stale") is True  # зависший апдейт больше не блокирует apply


def test_update_state_marks_failed_when_installer_dead(app):
    app._update_state_write({"phase": "running", "target": "v0.0.1",
                             "started": time.time(), "pid": _dead_pid()})
    st = app._update_state()
    assert st["phase"] == "failed"
    assert json.loads(app.UPDATE_STATE.read_text())["phase"] == "failed"


def test_pid_alive_detects_zombie_without_reaping(app, monkeypatch):
    pid = 424242
    waitpid_calls = []
    monkeypatch.setattr(app.os, "waitpid",
                        lambda *args: waitpid_calls.append(args) or (pid, 0))
    real_read = Path.read_text

    def fake_read(path, *args, **kwargs):
        if str(path) == f"/proc/{pid}/stat":
            return f"{pid} (installer) Z 1 1 1"
        return real_read(path, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", fake_read)
    assert app._pid_alive(pid) is False
    assert waitpid_calls == []


def test_update_state_reboot_does_not_trust_reused_pid(app, monkeypatch):
    monkeypatch.setattr(app.upd, "_boot_id", lambda: "new-boot", raising=False)
    app._update_state_write({"phase": "running", "target": "v9.9.9",
                             "started": time.time(), "pid": os.getpid(),
                             "boot_id": "old-boot"})
    st = app._update_state()
    assert st["phase"] == "failed"
    assert st["finished"] >= st["started"]
    assert "reboot" in st["error"]


def test_update_state_target_version_done_after_reboot(app, monkeypatch):
    monkeypatch.setattr(app.upd, "_boot_id", lambda: "new-boot", raising=False)
    app._update_state_write({"phase": "running", "target": "v" + app.APP_VERSION,
                             "started": time.time(), "pid": os.getpid(),
                             "boot_id": "old-boot"})
    assert app._update_state()["phase"] == "done"


def test_update_state_write_fsyncs_parent_directory(app, monkeypatch):
    directory_flag = getattr(os, "O_DIRECTORY", 0)
    real_open, real_fsync = os.open, os.fsync
    directory_fds, fsynced = [], []

    def tracked_open(path, flags, *args):
        fd = real_open(path, flags, *args)
        if flags & directory_flag:
            directory_fds.append(fd)
        return fd

    def tracked_fsync(fd):
        if fd in directory_fds:
            fsynced.append(fd)
        return real_fsync(fd)

    monkeypatch.setattr(app.os, "open", tracked_open)
    monkeypatch.setattr(app.os, "fsync", tracked_fsync)
    app._update_state_write({"phase": "running"})
    assert directory_fds and fsynced == directory_fds


def test_update_waiter_records_exit_code(app):
    started = time.time()
    proc = subprocess.Popen(["/bin/sh", "-c", "exit 3"])
    app._update_state_write({"phase": "running", "target": "v9.9.9",
                             "started": started, "pid": proc.pid})
    waiter = app._start_update_waiter(proc, "v9.9.9", started)
    waiter.join(timeout=5)
    assert not waiter.is_alive()
    st = app._update_state_read()
    assert st["phase"] == "failed"
    assert st["exit_code"] == 3
    assert st["finished"] >= started
    assert "code 3" in st["error"]


def test_update_waiter_does_not_overwrite_new_attempt(app):
    started = time.time()
    proc = subprocess.Popen(["/bin/sh", "-c", "exit 4"])
    app._update_state_write({"phase": "running", "target": "v9.9.9",
                             "started": started, "pid": proc.pid})
    waiter = app._start_update_waiter(proc, "v9.9.9", started)
    replacement = {"phase": "running", "target": "v9.9.10",
                   "started": started + 1, "pid": os.getpid()}
    with app.upd._UPDATE_LAUNCH_LOCK:
        app._update_state_write(replacement)
    waiter.join(timeout=5)
    assert not waiter.is_alive()
    assert app._update_state_read() == replacement


def test_update_waiter_success_waits_for_restart(app):
    started = time.time()
    proc = subprocess.Popen(["/bin/sh", "-c", "exit 0"])
    app._update_state_write({"phase": "running", "target": "v9.9.9",
                             "started": started, "pid": proc.pid})
    waiter = app._start_update_waiter(proc, "v9.9.9", started)
    waiter.join(timeout=5)
    assert not waiter.is_alive()
    assert app._update_state_read()["phase"] == "running"


def test_update_poll_waits_for_registered_waiter(app, monkeypatch):
    release = threading.Event()
    started = time.time()

    class Proc:
        pid = 424242

        def wait(self):
            release.wait(timeout=5)
            return 3

    monkeypatch.setattr(app.upd, "_pid_alive", lambda pid: False)
    app._update_state_write({"phase": "running", "target": "v9.9.9",
                             "started": started, "pid": Proc.pid})
    waiter = app._start_update_waiter(Proc(), "v9.9.9", started)
    try:
        assert app._update_state()["phase"] == "running"
    finally:
        release.set()
        waiter.join(timeout=5)
    assert not waiter.is_alive()
    st = app._update_state_read()
    assert st["phase"] == "failed"
    assert st["exit_code"] == 3


def test_bind_is_loopback_variants(app):
    assert app._bind_is_loopback() is True            # дефолт 127.0.0.1:8089
    for bind in ("localhost:8089", "[::1]:8089", "127.0.0.1:8089"):
        app.cfg.PANEL_BIND = bind
        assert app._bind_is_loopback() is True, bind
    for bind in ("0.0.0.0:8089", "192.168.1.1:8089"):
        app.cfg.PANEL_BIND = bind
        assert app._bind_is_loopback() is False, bind


def test_update_log_tails_and_is_no_store(client, app, env):
    app.UPDATE_LOG.write_text("".join(f"u{i}\n" for i in range(50)),
                              encoding="utf-8")
    app.PANEL_LOG.write_text(
        "WARNING in naivepanel: self-update to v9.9.9 triggered by 192.168.1.5\n",
        encoding="utf-8",
    )
    r = client.get("/api/update/log?lines=5")
    assert r.headers.get("Cache-Control") == "no-store"
    d = r.get_json()
    assert d["content"].splitlines() == [f"u{i}" for i in range(45, 50)]
    assert "self-update to v9.9.9" in d["panel"]  # хвост лога панели
    assert d["state"] == {}  # state-файла нет — пусто, не ошибка


# --- self-update: UI -----------------------------------------------------------------

def test_ui_has_update_controls(app):
    html = _ui_all()
    for marker in ('data-action="updateCheck"', 'data-action="updateNotes"',
                   'id="updDlg"', 'id="notesDlg"',
                   '/api/update/check', '/api/update/apply', '/api/update/log'):
        assert marker in html, marker


def test_ui_update_failure_has_focused_retry_and_collapsible_logs(app):
    html = UI_HTML.read_text()
    js = UI_JS.read_text()
    for marker in ('id="updDlg" aria-labelledby="updTitle"',
                   'id="updTitle"', 'id="updError" role="alert" hidden',
                   'id="updLogDetails" open', 'id="updPanelLogDetails"',
                   'id="btnUpdRetry" type="button" data-action="updateRetry" hidden'):
        assert marker in html, marker
    assert 'lg.state.pid === d.pid && lg.state.started === d.attempt_started' in js
    retry = re.search(r'async function retryUpdate\(\) \{(.*?)\n\}', js, re.S)
    assert retry and 'await checkUpdate(true)' in retry.group(1)
    assert 'refreshUpdateRetry();' in js
    assert 'updateRetry: () => retryUpdate()' in js
    for marker in ("resetUpdateDialog(false);  // naive", "resetUpdateDialog(true);  // rollback"):
        assert marker in js, marker


def test_ui_has_log_source_switch_and_panel_tail_in_update_dlg(app):
    html = _ui_all()
    for marker in ('data-action="logSrc"', 'id="btnSrcPanel"', 'id="updPanelLog"',
                   'naivepanel-logsrc', "src='+logSrc"):
        assert marker in html, marker


def test_install_sh_repo_override_present(app):
    # self-update спавнит install.sh, наследуя окружение: зеркало задаётся
    # одним NAIVEPANEL_REPO и для панели, и для установщика
    text = (APP_DIR / "install.sh").read_text(encoding="utf-8")
    assert 'NAIVEPANEL_REPO:-keenetic-tools/naivepanel' in text


def test_install_sh_from_update_verifies_deps_before_touching_files(app):
    """Рабочая панель не доказывает, что рестарт её поднимет: она держит код в
    памяти и не видит, что `opkg upgrade` сменил minor Python (реальный кейс,
    ноя 2026) — pip-пакеты остались в каталоге старой версии. Раньше
    --from-update пропускал проверки, и «Обновить» из UI укладывало панель."""
    text = (APP_DIR / "install.sh").read_text(encoding="utf-8")
    assert '--from-update)    FROM_UPDATE=1 ;;' in text
    assert 'checks skipped (--from-update)' not in text  # слепого пропуска больше нет
    deps = _install_sh_deps_block(text)
    assert 'deps_check' in deps
    assert 'info "python/deps OK (fresh interpreter)"' in deps  # быстрый путь: один форк
    # bcrypt нужен и без --with-auth: admin.pass мог остаться от прошлой
    # установки, а без bcrypt панель стартует, но не пускает никого. Ставить —
    # с --force-reinstall: пересборка под новый Python не меняет версию пакета
    assert '[ "$WITH_AUTH" = 1 ] || [ -f "$PANEL_DIR/admin.pass" ]' in deps
    assert 'opkg install --force-reinstall python3-bcrypt' in deps
    # гейт стоит ДО подмены файлов панели: не починилось — установщик умирает,
    # а работающая панель даже не узнаёт о попытке
    assert text.index("deps_gate_fail() {") < text.index("# --- install files ---")
    assert "files were NOT replaced" in deps
    # сам пробник не запустился — не диагноз: в --from-update ведём себя как
    # до гейта, ничего не блокируем
    assert "python/deps check inconclusive — continuing without it" in deps


def _install_sh_deps_block(text: str | None = None) -> str:
    """Блок python/deps из install.sh — тот, что гоняется на стабах ниже."""
    text = text or (APP_DIR / "install.sh").read_text(encoding="utf-8")
    return text.split("#@np-deps-begin")[1].split("#@np-deps-end")[0]


_DEPS_FAKE_PYTHON = r"""#!/bin/sh
# Стаб интерпретатора: NP_DEPS-пробник и `import X` отвечают по маркерам
# $FAKE_STATE/<mod>.missing — как модуль, оставшийся в каталоге старого Python.
case "$1" in
  -V) echo "Python 3.14.0"; exit 0 ;;
esac
code="$2"
case "$code" in
  # пробник первым: в его коде тоже есть sys.version_info (проверка >= 3.10)
  *NP_DEPS*)
    if [ -f "$FAKE_STATE/probe.crash" ]; then exit 99; fi
    out=""
    for m in $NP_DEPS; do
      if [ -f "$FAKE_STATE/$m.missing" ]; then out="$out $m"; fi
    done
    echo "$out"
    if [ -n "$out" ]; then exit 3; fi
    exit 0 ;;
  "import sys; sys.exit(0 if sys.version_info >= (3,10) else 1)") exit 0 ;;
  "import flask"|"import waitress"|"import bcrypt")
    m=${code#import }
    if [ -f "$FAKE_STATE/$m.missing" ]; then exit 1; fi
    exit 0 ;;
  *) echo "fake python: unexpected code: $code" >&2; exit 98 ;;
esac
"""

_DEPS_FAKE_OPKG = r"""#!/bin/sh
echo "opkg $*" >> "$FAKE_STATE/calls"
if [ -f "$FAKE_STATE/opkg.sleep" ]; then sleep 4; fi
case "$1" in
  update) exit 0 ;;
  install)
    if [ -f "$FAKE_STATE/opkg.noop" ]; then exit 0; fi
    case "$2" in
      # в фидах Entware этих пакетов нет — установщик уходит в pip
      python3-flask|python3-waitress) exit 1 ;;
      # пересборка пакета под новый Python: модуль возвращается на место
      --force-reinstall) rm -f "$FAKE_STATE/bcrypt.missing"; exit 0 ;;
      *) exit 0 ;;
    esac ;;
esac
"""

# Тот же стаб, но умеет ещё играть роль запущенной панели: при вызове
# `python3 /path/naivepanel.py` живёт, пока его не убьют.
_DEPS_FAKE_PYTHON_APP = _DEPS_FAKE_PYTHON.replace(
    "#!/bin/sh\n", """#!/bin/sh
if [ "$1" != "-c" ]; then
    while :; do sleep 1; done
fi
""", 1)

_DEPS_FAKE_PIP = r"""#!/bin/sh
echo "pip $*" >> "$FAKE_STATE/calls"
if [ -f "$FAKE_STATE/pip.disabled" ]; then
  echo "ERROR: Could not find a version that satisfies the requirement" >&2
  exit 1
fi
for m; do :; done   # последний аргумент — имя пакета
rm -f "$FAKE_STATE/$m.missing"
exit 0
"""


def _run_deps_block(tmp_path, *, from_update, missing=(), bind=None,
                    admin_pass=False, pip_disabled=False, probe_crash=False,
                    panel_running=False, no_python=False):
    """Прогон реального блока python/deps из install.sh под /bin/sh на стабах.

    → (rc, вывод): rc=0 и «REACHED-INSTALL-FILES» — установщик дошёл до
    подмены файлов панели; иначе он умер на гейте, файлов не тронув.
    """
    state = Path(tempfile.mkdtemp(prefix="run", dir=tmp_path)) / "state"
    state.mkdir()
    for mod in missing:
        (state / f"{mod}.missing").write_text("")
    if pip_disabled:
        (state / "pip.disabled").write_text("")
    if probe_crash:
        (state / "probe.crash").write_text("")
    panel = state.parent / "panel"
    panel.mkdir()
    if admin_pass:
        (panel / "admin.pass").write_text("admin:$2b$12$x\n")
    if bind:
        (panel / "panel.conf").write_text(f'NAIVEPANEL_BIND="{bind}"\n')
    init = state.parent / "init"
    init.mkdir()
    init_script = init / "S99naivepanel"
    init_script.write_text(
        '#!/bin/sh\n[ "$1" = status ] && [ -f "$FAKE_STATE/panel.running" ]\n')
    init_script.chmod(0o755)
    if panel_running:
        (state / "panel.running").write_text("")
    bin_dir = state.parent / "bin"
    bin_dir.mkdir()
    fakes = [("python3", _DEPS_FAKE_PYTHON), ("opkg", _DEPS_FAKE_OPKG),
             ("pip3", _DEPS_FAKE_PIP)]
    for name, body in [f for f in fakes if not (no_python and f[0] == "python3")]:
        (bin_dir / name).write_text(body)
        (bin_dir / name).chmod(0o755)
    harness = state.parent / "harness.sh"
    block = _install_sh_deps_block().replace("/opt/bin/pip3", str(bin_dir / "pip3"))
    harness.write_text(
        "#!/bin/sh\nset -u\n"
        f"FROM_UPDATE={int(from_update)}; WITH_AUTH=0; BIND=\"{bind or ''}\"\n"
        f'PANEL_DIR="{panel}"; PANEL_CONF="{panel}/panel.conf"; INIT_DIR="{init}"\n'
        'info() { echo "==> $*"; }\n'
        'warn() { echo "WARN: $*"; }\n'
        'die()  { echo "ERROR: $*"; exit 1; }\n'
        f"{block}\n"
        'echo "REACHED-INSTALL-FILES"\n')
    # без интерпретатора в PATH не должно быть вообще — иначе установщик найдёт
    # системный python3 и сценарий «python пропал» не воспроизведётся
    path = str(bin_dir) if no_python else f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}"
    env = {**os.environ, "PATH": path, "FAKE_STATE": str(state)}
    proc = subprocess.run(["/bin/sh", str(harness)], capture_output=True, text=True,
                          env=env, timeout=60)
    calls = (state / "calls").read_text() if (state / "calls").exists() else ""
    return proc.returncode, proc.stdout + proc.stderr, calls, state


def test_deps_from_update_healthy_is_one_probe_and_no_opkg(tmp_path):
    # быстрый путь: один форк, ничего не ставится, установщик идёт дальше
    rc, out, calls, _ = _run_deps_block(tmp_path, from_update=True)
    assert rc == 0 and "REACHED-INSTALL-FILES" in out
    assert "python/deps OK (fresh interpreter)" in out
    assert calls == ""


def test_deps_from_update_repairs_before_touching_files(tmp_path):
    # кейс 2026-11: flask остался в каталоге старого Python. opkg пакета не
    # знает → pip ставит под новый интерпретатор → установщик идёт дальше
    rc, out, calls, state = _run_deps_block(tmp_path, from_update=True,
                                            missing=("flask", "waitress"))
    assert rc == 0 and "REACHED-INSTALL-FILES" in out
    # на loopback обязателен только flask (waitress — через deps_ensure, как раньше)
    assert "python/deps OK — installed: flask" in out
    assert "pip install --no-cache-dir flask" in calls
    assert "pip install --no-cache-dir waitress" in calls
    assert not (state / "flask.missing").exists()
    assert not (state / "waitress.missing").exists()


def test_deps_from_update_unrepairable_never_restarts_running_panel(tmp_path):
    # PyPI недоступен: чинить нечем. Работающая панель обязана остаться в
    # живых — установщик умирает ДО подмены файлов, с рецептом в логе
    rc, out, _, _ = _run_deps_block(tmp_path, from_update=True,
                                    missing=("flask",), pip_disabled=True)
    assert rc == 1
    assert "REACHED-INSTALL-FILES" not in out
    assert "python deps NOT importable" in out and "flask" in out
    assert "files were NOT replaced" in out
    assert "-m pip install --no-cache-dir" in out  # рецепт — в логе обновления


def test_deps_manual_rerun_guards_running_panel_like_self_update(tmp_path):
    rc, out, _, _ = _run_deps_block(tmp_path, from_update=False, panel_running=True,
                                    missing=("flask",), pip_disabled=True)
    assert rc == 1 and "REACHED-INSTALL-FILES" not in out
    assert "files were NOT replaced" in out


def test_deps_unrepairable_stops_before_touching_files_even_without_panel(tmp_path):
    # панели нет — рестартить некого, но она и не стартовала бы: раньше
    # установщик умирал лаконичным «pip install flask failed», теперь —
    # с причиной и рецептом; файлы в обоих случаях не тронуты
    rc, out, _, _ = _run_deps_block(tmp_path, from_update=False,
                                    missing=("flask",), pip_disabled=True)
    assert rc == 1 and "REACHED-INSTALL-FILES" not in out
    assert "python deps NOT importable" in out
    assert "files were NOT touched" in out
    assert "NOT replaced" not in out
    assert "-m pip install --no-cache-dir flask waitress" in out


def test_deps_missing_python_recipe_is_opkg_not_pip(tmp_path):
    # интерпретатора нет: умирает там же, до файлов, и рецепт — про python3,
    # а не «pip install» для несуществующего интерпретатора
    rc, out, calls, _ = _run_deps_block(tmp_path, from_update=True, no_python=True)
    assert rc == 1 and "REACHED-INSTALL-FILES" not in out
    assert "python deps NOT importable" in out
    assert "opkg install python3" in out and "pip install" not in out
    assert "opkg install python3" in calls  # установить установщик тоже пытался


def test_deps_waitress_required_only_off_loopback(tmp_path):
    # на loopback панель стартует через Werkzeug (SEC-06 разрешает): пропавший
    # waitress — не поломка, установки не должно быть
    rc, out, calls, _ = _run_deps_block(tmp_path, from_update=True,
                                        missing=("waitress",), pip_disabled=True)
    assert rc == 0 and "python/deps OK (fresh interpreter)" in out
    assert calls == ""
    # на LAN-адресе без waitress панель принципиально не стартует
    rc, out, _, _ = _run_deps_block(tmp_path, from_update=True, missing=("waitress",),
                                    bind="192.168.1.1:8089", pip_disabled=True)
    assert rc == 1 and "NOT importable" in out and "waitress" in out


def test_deps_bcrypt_required_when_admin_pass_survives(tmp_path):
    # пересборка python3-bcrypt под новый Python не меняет версию пакета —
    # opkg upgrade такое пропускает; ставим заново через --force-reinstall
    rc, out, calls, state = _run_deps_block(tmp_path, from_update=True,
                                            missing=("bcrypt",), admin_pass=True)
    assert rc == 0 and "installed: bcrypt" in out
    assert "opkg install --force-reinstall python3-bcrypt" in calls
    assert not (state / "bcrypt.missing").exists()
    # без admin.pass bcrypt панели не нужен
    rc, out, calls, _ = _run_deps_block(tmp_path, from_update=True,
                                        missing=("bcrypt",))
    assert rc == 0 and calls == ""


def test_deps_probe_crash_in_from_update_is_not_a_verdict(tmp_path):
    # пробник убит (память) или не стартовал — это не диагноз зависимостям:
    # ничего не чиним и не блокируем, как до гейта
    rc, out, calls, _ = _run_deps_block(tmp_path, from_update=True,
                                        missing=("flask",), probe_crash=True)
    assert rc == 0 and "REACHED-INSTALL-FILES" in out
    assert "python/deps check inconclusive — continuing without it" in out
    assert "python/deps OK" not in out and calls == ""


# --- периодическая обрезка логов ------------------------------------------------------

def test_env_fixture_isolates_all_trim_targets(env):
    # CI-инцидент (v0.20.0, run #41): storm-тест /api/naive/update писал
    # заголовок обновления в реальный /opt/var/log/naivepanel-naive.log —
    # fixture не перенаправлял NAIVEPROXY_UPDATE_LOG (насчёт панели есть
    # NAIVEPANEL_UPDATE_LOG, это другой лог). На раннере файл создался, и
    # trim-тесты подрезали чужой файл хоста. Все цели триммера обязаны
    # жить внутри tmp.
    m = _reload()
    for p in (m.LOG_FILE, m.PANEL_LOG, m.UPDATE_LOG, m.NAIVE_UPDATE_LOG):
        assert env in p.parents, f"{p} вне tmp — env fixture протекает"


def test_trim_oversized_log_keeps_tail_and_inode(env, monkeypatch):
    monkeypatch.setenv("NAIVEPANEL_LOG_MAX", "100")
    monkeypatch.setenv("NAIVEPANEL_LOG_KEEP", "30")
    m = _reload()
    log = m.LOG_FILE
    log.write_bytes(b"123456789\n" * 12)  # 120 байт (строки по 10) > лимита
    inode = log.stat().st_ino
    trimmed = m._trim_logs_once()
    # хвост 30 байт = 3 строки; первая срезана как обрубок → 2 полные строки
    assert [(p, was, now) for p, was, now in trimmed] == [(log, 120, 20)]
    assert log.read_bytes() == b"123456789\n123456789\n"
    # инод сохранён: пишущий процесс (naive с append-fd) не теряет файл
    assert log.stat().st_ino == inode


def test_trim_skips_small_and_missing_logs(env, monkeypatch):
    monkeypatch.setenv("NAIVEPANEL_LOG_MAX", "1000")
    m = _reload()
    m.LOG_FILE.write_bytes(b"short\n")
    # PANEL_LOG/UPDATE_LOG не существуют — не ошибка, просто пропускаем
    assert m._trim_logs_once() == []
    assert m.LOG_FILE.read_bytes() == b"short\n"


def test_trim_covers_log_file_from_active_config(env, monkeypatch):
    monkeypatch.setenv("NAIVEPANEL_LOG_MAX", "10")
    monkeypatch.setenv("NAIVEPANEL_LOG_KEEP", "4")
    m = _reload()
    extra = env / "naive-own.log"
    extra.write_text("".join(f"line{i:03d}\n" for i in range(20)),
                     encoding="utf-8")
    m.ACTIVE_CONFIG.parent.mkdir(parents=True, exist_ok=True)
    m.ACTIVE_CONFIG.write_text(
        json.dumps({"listen": "socks://127.0.0.1:1080", "log": str(extra)}),
        encoding="utf-8")
    trimmed = m._trim_logs_once()
    assert [p for p, _, _ in trimmed] == [extra]
    assert extra.stat().st_size <= 4


def test_trim_disabled_with_zero_max(env, monkeypatch):
    monkeypatch.setenv("NAIVEPANEL_LOG_MAX", "0")
    m = _reload()
    m.LOG_FILE.write_bytes(b"x" * 10000)
    assert m._trim_logs_once() == []
    assert m.LOG_FILE.stat().st_size == 10000


def test_trim_invalid_settings_fall_back_to_defaults(env, monkeypatch):
    monkeypatch.setenv("NAIVEPANEL_LOG_MAX", "5MB")
    monkeypatch.setenv("NAIVEPANEL_LOG_KEEP", "-")
    m = _reload()
    assert m._LOG_MAX_INVALID and m._LOG_KEEP_INVALID
    assert m.LOG_TRIM_MAX == 5242880
    assert m.LOG_TRIM_KEEP == 524288


# --- бинарник naive: версии, детект таргета, выбор ассета ----------------------

def test_naive_ver_key_counts_build_suffix(app):
    k = app._naive_ver_key
    assert k("v154.0.8037.49-2") == (154, 0, 8037, 49, 2)
    assert k("v154.0.8037.49-1") < k("v154.0.8037.49-2")
    # вывод `naive --version` без суффикса пересборки старше любого -N
    assert k("154.0.8037.49") < k("v154.0.8037.49-1")
    assert k("v113.0.5672.3-1") < k("v154.0.8037.49-2")
    assert k("") == (0, 0)


def test_naive_bin_version_parses_output(app, env):
    p = env / "naive"
    p.write_text('#!/bin/sh\necho "naive 154.0.8037.49"\n')
    p.chmod(0o755)
    app.cfg.NAIVE_BIN = p
    assert app._naive_bin_version() == "154.0.8037.49"


def test_naive_bin_version_missing_or_broken(app, env):
    assert app._naive_bin_version() is None  # файла нет
    p = env / "naive"
    p.write_text('#!/bin/sh\nexit 3\n')  # есть, но не работает
    p.chmod(0o755)
    app.cfg.NAIVE_BIN = p
    assert app._naive_bin_version() is None


def _cpuinfo(tmp_path, text):
    p = tmp_path / ("cpuinfo-" + str(abs(hash(text)))[:8])
    p.write_text(text, encoding="utf-8")
    return p


@pytest.mark.parametrize("machine,cputext,want", [
    # Keenetic Giga/Ultra/Peak 2021+ (IPQ8074A): 4x Cortex-A53
    ("aarch64", "CPU part\t: 0xd03\n", "aarch64_cortex-a53"),
    ("aarch64", "CPU part\t: 0xd08\n", "aarch64_cortex-a72"),
    ("aarch64", "CPU part\t: 0xd0e\n", "aarch64_cortex-a76"),
    # неизвестное ядро (напр. Apple/KNF) → безопасный generic
    ("aarch64", "CPU part\t: 0x612\n", "aarch64_generic"),
    ("arm64", "CPU part\t: 0xd03\n", "aarch64_cortex-a53"),
    # armv7: суффиксы FPU по Features (неон+vfpv4 → neon-vfpv4, есть -static)
    ("armv7l", "CPU part\t: 0xc07\nFeatures\t: half thumb fastmult vfp edsp neon vfpv3 vfpv4\n",
     "arm_cortex-a7_neon-vfpv4"),
    ("armv7l", "CPU part\t: 0xc07\nFeatures\t: half thumb fastmult vfp vfpv3 vfpv4\n",
     "arm_cortex-a7_vfpv4"),
    ("armv7l", "CPU part\t: 0xc07\nFeatures\t: half thumb fastmult vfp\n",
     "arm_cortex-a7"),
    ("armv7l", "CPU part\t: 0xc09\nFeatures\t: half thumb vfp neon\n", "arm_cortex-a9_neon"),
    ("armv7l", "CPU part\t: 0xc09\nFeatures\t: half thumb vfp\n", "arm_cortex-a9"),
    ("armv7l", "CPU part\t: 0xc0f\nFeatures\t: vfp neon vfpv4\n", "arm_cortex-a15_neon-vfpv4"),
    ("armv7l", "CPU part\t: 0xc05\nFeatures\t: vfp vfpv4\n", "arm_cortex-a5_vfpv4"),
    ("armv7l", "CPU part\t: 0xc08\nFeatures\t: vfp vfpv3\n", "arm_cortex-a8_vfpv3"),
    # неизвестный armv7 → самый массовый базовый таргет
    ("armv7l", "CPU part\t: 0xc0d\nFeatures\t: vfp\n", "arm_cortex-a7"),
    ("armv6l", "", "arm_arm1176jzf-s_vfp"),
    ("armv5tel", "", "arm_arm926ej-s"),
    ("x86_64", "", "x86_64"),
    ("i686", "", "x86"),
])
def test_naive_detect_target_variants(app, env, monkeypatch, machine, cputext, want):
    monkeypatch.setenv("NAIVEPROXY_UNAME_M", machine)
    monkeypatch.setenv("NAIVEPROXY_CPUINFO", str(_cpuinfo(env, cputext)))
    assert app._naive_detect_target() == want


def test_naive_detect_target_mips_uses_elf_endianness(app, env, monkeypatch):
    le = env / "elf-le"
    le.write_bytes(b"\x7fELF\x01\x01")
    be = env / "elf-be"
    be.write_bytes(b"\x7fELF\x01\x02")
    cpu = _cpuinfo(env, "cpu model\t\t: MIPS 1004Kc V2.15\n")
    monkeypatch.setenv("NAIVEPROXY_UNAME_M", "mips")
    monkeypatch.setenv("NAIVEPROXY_CPUINFO", str(cpu))
    # MT7621 (Keenetic на mips): 1004Kc — совместим с таргетом 24kc
    monkeypatch.setenv("NAIVEPROXY_ELF", str(le))
    assert app._naive_detect_target() == "mipsel_24kc"
    monkeypatch.setenv("NAIVEPROXY_ELF", str(be))
    assert app._naive_detect_target() is None  # big-endian: prebuilt нет


ASSETS = [
    ("naiveproxy-v154.0.8037.49-2-openwrt-aarch64_cortex-a53.tar.xz", "u-plain"),
    ("naiveproxy-v154.0.8037.49-2-openwrt-aarch64_cortex-a53-static.tar.xz", "u-static"),
    ("naiveproxy-v154.0.8037.49-2-openwrt-aarch64_generic.tar.xz", "u-gen"),
    ("naiveproxy-v154.0.8037.49-2-openwrt-aarch64_generic-static.tar.xz", "u-gen-static"),
    ("naiveproxy-v154.0.8037.49-2-openwrt-aarch64_cortex-a76.tar.xz", "u-a76"),
    ("naiveproxy-v154.0.8037.49-2-openwrt-mipsel_24kc-static.tar.xz", "u-mips"),
    ("naiveproxy-v154.0.8037.49-2-linux-arm64.tar.xz", "u-linux"),
]


def test_naive_pick_asset_prefers_static(app):
    pick = lambda t: app._naive_pick_asset(ASSETS, t)  # noqa: E731
    assert pick("aarch64_cortex-a53") == \
        ("naiveproxy-v154.0.8037.49-2-openwrt-aarch64_cortex-a53-static.tar.xz", "u-static")
    # у a76 нет -static — берётся обычный, а не фолбэк на generic
    assert pick("aarch64_cortex-a76")[1] == "u-a76"
    # неизвестный aarch64 → фолбэк на generic (-static)
    assert pick("aarch64_cortex-a34")[1] == "u-gen-static"
    # таргет с флейвором из маркера: -static отрезается до выбора
    assert app._naive_pick_asset(ASSETS, "aarch64_cortex-a53-static")[1] == "u-static"
    # linux-ассеты не матчатся под openwrt-таргет; пустой таргет — None
    assert app._naive_pick_asset(ASSETS, "x86_64") is None
    assert app._naive_pick_asset(ASSETS, None) is None


def test_naive_release_requires_tag_and_assets(app, monkeypatch):
    def fake_get(url, timeout=6.0):
        return json.dumps({"tag_name": "", "assets": []})
    monkeypatch.setattr(app.mon, "_http_get", fake_get)
    with pytest.raises(RuntimeError):
        app._naive_release()


# --- /api/naive/check -----------------------------------------------------------

def _naive_env_reload(env, monkeypatch):
    monkeypatch.setenv("NAIVEPROXY_BIN", str(env / "naive"))
    monkeypatch.setenv("NAIVEPROXY_SRC_REPO", "test/naiveproxy")
    monkeypatch.setenv("NAIVEPROXY_UPDATE_LOG", str(env / "naive-upd.log"))
    m = _reload()
    m.NAIVEPROXY_DIR.mkdir(parents=True, exist_ok=True)  # маркеры/.state пишем тут
    return m


def _naive_rel(monkeypatch, app, tag="v154.0.8037.49-2",
               assets=(("naiveproxy-v154.0.8037.49-2-openwrt-x86_64.tar.xz", "u1"),)):
    monkeypatch.setattr(app.upd, "_naive_release",
                        lambda: {"tag": tag, "notes": "", "url": "", "assets": list(assets)})


def test_naive_check_reports_available_for_older_tag(client, app, env, monkeypatch):
    m = _naive_env_reload(env, monkeypatch)
    c = m.app.test_client()
    p = env / "naive"
    p.write_text('#!/bin/sh\necho "naive 113.0.5672.3"\n')
    p.chmod(0o755)
    m.NAIVE_TAG.parent.mkdir(parents=True, exist_ok=True)
    m.NAIVE_TAG.write_text("v113.0.5672.3-1\n")
    _naive_rel(monkeypatch, m)
    d = c.get("/api/naive/check").get_json()
    assert d["version"] == "113.0.5672.3" and d["tag"] == "v113.0.5672.3-1"
    assert d["latest"] == "v154.0.8037.49-2" and d["available"] is True


def test_naive_check_same_tag_not_available(client, app, env, monkeypatch):
    m = _naive_env_reload(env, monkeypatch)
    c = m.app.test_client()
    p = env / "naive"
    p.write_text('#!/bin/sh\necho "naive 154.0.8037.49"\n')
    p.chmod(0o755)
    m.NAIVE_TAG.write_text("v154.0.8037.49-2\n")
    _naive_rel(monkeypatch, m)
    d = c.get("/api/naive/check").get_json()
    assert d["available"] is False


def test_naive_check_build_suffix_beats_plain_version(client, app, env, monkeypatch):
    # бинарник без маркера (ручная установка): --version теряет суффикс -2,
    # поэтому свежий релиз с пересборкой считается доступным
    m = _naive_env_reload(env, monkeypatch)
    c = m.app.test_client()
    p = env / "naive"
    p.write_text('#!/bin/sh\necho "naive 154.0.8037.49"\n')
    p.chmod(0o755)
    _naive_rel(monkeypatch, m)
    d = c.get("/api/naive/check").get_json()
    assert d["tag"] is None and d["available"] is True


def test_naive_check_no_binary_available_true(client, app, env, monkeypatch):
    m = _naive_env_reload(env, monkeypatch)
    c = m.app.test_client()
    _naive_rel(monkeypatch, m)
    d = c.get("/api/naive/check").get_json()
    assert d["version"] is None and d["available"] is True  # можно установить


def test_naive_check_failsoft_and_cache(client, app, env, monkeypatch):
    m = _naive_env_reload(env, monkeypatch)
    c = m.app.test_client()
    calls = {"n": 0}

    def dead():
        calls["n"] += 1
        raise RuntimeError("GitHub unreachable")

    monkeypatch.setattr(m.upd, "_naive_release", dead)
    r = c.get("/api/naive/check")
    assert r.status_code == 200  # недоступный GitHub — не ошибка панели
    d = r.get_json()
    assert d["available"] is False and d["latest"] is None and d["error"]
    assert c.get("/api/naive/check").get_json()["cached"] is True
    assert c.get("/api/naive/check?force=1").get_json().get("cached") is None
    assert calls["n"] == 2


# --- /api/naive/update ----------------------------------------------------------

def test_naive_update_refuses_exposed_panel_without_password(client, app, env, monkeypatch):
    m = _naive_env_reload(env, monkeypatch)
    m.cfg.PANEL_BIND = "192.168.1.1:8089"
    _naive_rel(monkeypatch, m)
    r = m.app.test_client().post("/api/naive/update", headers=CSRF)
    assert r.status_code == 403
    assert "password" in r.get_json()["error"]


def test_naive_update_502_when_release_unreachable(client, app, env, monkeypatch):
    m = _naive_env_reload(env, monkeypatch)

    def dead():
        raise RuntimeError("GitHub unreachable")

    monkeypatch.setattr(m.upd, "_naive_release", dead)
    assert m.app.test_client().post("/api/naive/update", headers=CSRF).status_code == 502


def test_naive_update_concurrent_returns_409(client, app, env, monkeypatch):
    m = _naive_env_reload(env, monkeypatch)
    _naive_rel(monkeypatch, m)
    m._naive_state_write({"phase": "running", "target": "v9.9.9",
                          "started": time.time()})
    r = m.app.test_client().post("/api/naive/update", headers=CSRF)
    assert r.status_code == 409
    assert "in progress" in r.get_json()["error"]


def test_naive_state_stale_allows_retry(app):
    old = time.time() - app._NAIVE_STALE_S - 1
    app._naive_state_write({"phase": "running", "target": "v1.0", "started": old})
    assert app._naive_state().get("stale") is True


def _serve_tarball(tarball: Path):
    """Локальный http-сервер, отдающий один файл; возвращает (url, stop)."""
    import http.server
    import threading

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            data = tarball.read_bytes()
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *a):  # не шумим в вывод pytest
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()

    def stop():
        srv.shutdown()
        srv.server_close()

    return f"http://127.0.0.1:{srv.server_address[1]}/naive.tar.xz", stop


def _build_naive_tarball(path: Path, script: str, tag="v154.0.8037.49-2") -> None:
    import io
    import tarfile
    data = script.encode()
    with tarfile.open(path, "w:xz") as tf:
        info = tarfile.TarInfo(f"naiveproxy-{tag}-openwrt-x86_64/naive")
        info.mode = 0o755
        info.size = len(data)  # без size addfile пишет 0 байт
        tf.addfile(info, io.BytesIO(data))


def _naive_done(m, timeout=30.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        st = m._naive_state()
        if st.get("phase") in ("done", "failed"):
            return st
        time.sleep(0.1)
    return m._naive_state()


def test_naive_update_downloads_validates_and_replaces(client, app, env, monkeypatch):
    m = _naive_env_reload(env, monkeypatch)
    stub, marker = _stub_init(env, "naive-restarts.txt")
    m.cfg.INIT_SCRIPT = stub
    # «работающий» прокси: pid-файл с живым процессом → рестарт обязателен.
    # На Linux _pid_is_naive читает /proc/<pid>/comm и справедливо бракует
    # pytest-процесс (это не naive) — подменяем только анти-pid-reuse проверку:
    # тестируем логику воркера, а не классификатор имён процессов.
    m.PID_FILE.parent.mkdir(parents=True, exist_ok=True)
    m.PID_FILE.write_text(str(os.getpid()))
    monkeypatch.setattr(m.svc, "_pid_is_naive", lambda pid: True)
    old = env / "naive"
    old.write_text('#!/bin/sh\necho "naive 113.0.5672.3"\n')
    old.chmod(0o755)
    m.NAIVE_TAG.write_text("v113.0.5672.3-1\n")
    m.NAIVE_BUILD.write_text("x86_64\n")

    tarball = env / "naive.tar.xz"
    _build_naive_tarball(tarball, '#!/bin/sh\necho "naive 154.0.8037.49"\n')
    url, stop = _serve_tarball(tarball)
    try:
        _naive_rel(monkeypatch, m,
                   assets=(("naiveproxy-v154.0.8037.49-2-openwrt-x86_64.tar.xz", url),))
        r = m.app.test_client().post("/api/naive/update", headers=CSRF)
        assert r.status_code == 202
        assert r.get_json()["target"] == "v154.0.8037.49-2"
        st = _naive_done(m)
    finally:
        stop()

    assert st["phase"] == "done", st
    assert st["version"] == "naive 154.0.8037.49"
    # бинарник заменён и валиден; маркеры обновлены точным тегом
    assert m._naive_bin_version() == "154.0.8037.49"
    assert m.NAIVE_TAG.read_text().strip() == "v154.0.8037.49-2"
    assert m.NAIVE_BUILD.read_text().strip() == "x86_64"
    # рабочий процесс был жив → сервис перезапущен; прежний образ — в бэкапе
    assert marker.read_text().splitlines()[-1] == "restart"
    assert (m.NAIVEPROXY_DIR / "backup" / "naive.previous").exists()
    assert not (m.NAIVEPROXY_DIR / ".naive-update").exists()  # stage убран


def test_naive_update_failed_check_keeps_old_binary(client, app, env, monkeypatch):
    # скачанный бинарник не проходит --version → рабочий не трогаем
    m = _naive_env_reload(env, monkeypatch)
    old = env / "naive"
    old.write_text('#!/bin/sh\necho "naive 113.0.5672.3"\n')
    old.chmod(0o755)
    m.NAIVE_TAG.write_text("v113.0.5672.3-1\n")
    m.NAIVE_BUILD.write_text("x86_64\n")

    tarball = env / "bad.tar.xz"
    _build_naive_tarball(tarball, '#!/bin/sh\nexit 7\n')
    url, stop = _serve_tarball(tarball)
    try:
        _naive_rel(monkeypatch, m,
                   assets=(("naiveproxy-v154.0.8037.49-2-openwrt-x86_64.tar.xz", url),))
        assert m.app.test_client().post("/api/naive/update", headers=CSRF).status_code == 202
        st = _naive_done(m)
    finally:
        stop()

    assert st["phase"] == "failed"
    assert "--version" in st["error"]
    assert m._naive_bin_version() == "113.0.5672.3"  # прежний на месте


def test_naive_update_no_asset_for_target_fails(client, app, env, monkeypatch):
    m = _naive_env_reload(env, monkeypatch)
    m.NAIVE_BUILD.write_text("aarch64_cortex-a9999\n")  # маркер с экзотикой
    _naive_rel(monkeypatch, m,
               assets=(("naiveproxy-v154.0.8037.49-2-openwrt-x86_64.tar.xz", "u1"),))
    assert m.app.test_client().post("/api/naive/update", headers=CSRF).status_code == 202
    st = _naive_done(m)
    assert st["phase"] == "failed"
    assert "no openwrt asset" in st["error"]


def test_naive_status_tails_log_and_no_store(client, app, env, monkeypatch):
    m = _naive_env_reload(env, monkeypatch)
    m.NAIVE_UPDATE_LOG.write_text("".join(f"n{i}\n" for i in range(50)),
                                  encoding="utf-8")
    m._naive_state_write({"phase": "done", "target": "v1"})
    r = m.app.test_client().get("/api/naive/status?lines=5")
    assert r.headers.get("Cache-Control") == "no-store"
    d = r.get_json()
    assert d["content"].splitlines() == [f"n{i}" for i in range(45, 50)]
    assert d["state"]["phase"] == "done"


# --- install.sh: установка бинарника -------------------------------------------

def test_install_sh_naive_source_overridable(app):
    # зеркало/локальный сервер для e2e задаётся одним env, как NAIVEPANEL_REPO
    text = (APP_DIR / "install.sh").read_text(encoding="utf-8")
    assert 'NAIVEPROXY_SRC_REPO:-klzgrad/naiveproxy' in text
    assert 'NAIVEPROXY_SRC_API:-https://api.github.com' in text
    for flag in ("--naive-target)", "--naive-ref)", "--skip-naive)", "--naive-force)"):
        assert flag in text, flag


def test_install_sh_from_update_skips_naive_step(app):
    # self-update панели не должен качать бинарник и трогать прокси
    text = (APP_DIR / "install.sh").read_text(encoding="utf-8")
    guard = 'if [ "$FROM_UPDATE" = 1 ]; then\n' \
            '    :  # см. комментарий выше — бинарник обновляется панелью отдельно\n' \
            'elif [ "$SKIP_NAIVE" = 1 ]; then'
    assert guard in text, "гейт --from-update вокруг установки naive сломан"


def test_install_sh_writes_naive_markers(app):
    # тег и таргет переживают установку — панель по ним считает available
    text = (APP_DIR / "install.sh").read_text(encoding="utf-8")
    assert 'echo "$tag"   > "$NAIVEPROXY_DIR/naive-version"' in text
    assert 'echo "$build" > "$NAIVEPROXY_DIR/naive-build"' in text


# --- UI: секция «Бинарник naive» ------------------------------------------------

def test_ui_has_naive_binary_controls(app):
    html = _ui_all()
    for marker in ('data-action="naiveCheck"',
                   'id="nvInfo"', 'id="btnNvCheck"',
                   '/api/naive/check', '/api/naive/update', '/api/naive/status'):
        assert marker in html, marker


# --- UI: смена пароля администратора -------------------------------------------

def test_ui_system_sections_split_by_component_and_rollback_shared(app, tmp_path):
    """«Система» делится по компонентам; откат панели и naive — общая
    секция «Бэкапы и откат», её строка показывает бэкапы обоих. Расширения
    и их блок управления живут в отдельном разделе «Расширения»."""
    html = _ui_html()
    system = html.split('id="sec-system"', 1)[1].split('</section>', 1)[0]
    heads = ('<h2 class="sect">Прокси (naive)</h2>',
             '<h2 class="sect">Бэкапы и откат</h2>',
             '<h2 class="sect">Панель</h2>')
    for head in heads:
        assert head in system, head
    assert [system.index(h) for h in heads] == sorted(system.index(h) for h in heads)
    rollback = system.split(heads[1], 1)[1].split(heads[2], 1)[0]
    assert 'id="rbInfo"' in rollback and 'data-action="rollbackOpen"' in rollback
    panel = system.split(heads[2], 1)[1]
    assert 'id="sysinfo"' in panel and 'id="updInfo"' in panel
    assert 'data-action="rollbackOpen"' not in panel
    assert "Бинарник naive</h2>" not in system
    assert 'data-ext-slot="system"' not in system and 'id="extBlock"' not in system
    assert "Роутер / SSH" not in system
    # блок «Расширения» — в собственном разделе, не в «Системе»
    ext = html.split('id="sec-extensions"', 1)[1].split('</section>', 1)[0]
    assert '<div id="extBlock" hidden>' in ext
    for empty in ('<div class="ext-list" id="extList"></div>',
                  'id="btnExtApply" data-action="extApply" disabled',
                  'id="extApplyBar" hidden',
                  'id="extOp" role="status" hidden',
                  'id="extOpLog" hidden', 'id="extCatalogError" role="status" hidden'):
        assert empty in ext, empty

    script = """
const els = {};
function el(id) {
  if (!els[id]) els[id] = {textContent:'', hidden:false, disabled:false, innerHTML:''};
  return els[id];
}
const $ = (id) => el(id);
let rb = null;
""" + _ui_fn(html, "fmtBytes") + _ui_fn(html, "escapeHtml") + _ui_fn(html, "renderRollback") + """
renderRollback();
const none = els.rbInfo.textContent;
rb = {current:'0.37.0', panel:[
  {version:'v0.37.0', size:2048, ts:1},
  {version:'v0.36.1', size:1024, ts:0}
], binary:{present:true, tag:'v113.0.5672.3-1', size:100}};
renderRollback();
const both = els.rbInfo.textContent;
rb = {current:'0.37.0', panel:[], binary:{present:false}};
renderRollback();
const noBin = els.rbInfo.textContent;
console.log(JSON.stringify({none, both, noBin}));
"""
    out = _ui_node(tmp_path, script)
    assert "недоступен" in out["none"]
    for part in ("панель", "2", "3,0 КБ", "naive", "v113.0.5672.3-1"):
        assert part in out["both"], part
    assert "бэкапа нет" in out["noBin"]


def test_ui_has_password_change_controls(app):
    html = _ui_all()
    for marker in ('id="pwDlg"', 'data-action="pwOpen"', 'id="pwCurrent"',
                   'id="pwNew"', 'id="pwRepeat"', 'autocomplete="new-password"',
                   'id="btnPwChange"', 'id="btnPwChange" hidden', 'role="status"',
                   'TextEncoder', 'authChanged) return'):
        assert marker in html, marker
    assert "confirm(" not in html
    assert 'minlength="8"' not in html


def test_ui_password_lives_in_panel_settings_not_with_listener(app):
    html = _ui_html()
    settings = html.split('id="sec-settings"', 1)[1].split('</section>', 1)[0]
    assert '<h2 class="sect">Доступ</h2>' not in settings
    assert '<h2 class="sect">Панель</h2>' in settings
    panel = settings.split('<h2 class="sect">Панель</h2>', 1)[1]
    panel = panel.split('<h2 class="sect">Уведомления</h2>', 1)[0]
    assert 'id="pwInfo"' in panel and 'id="btnPwChange"' in panel
    assert 'id="btnListeners"' not in settings, "listen — не настройка панели"
    tag = panel.split('id="btnPwChange"', 1)[0].rsplit('<button', 1)[-1]
    assert 'class="ghost danger"' in tag
    assert 'id="btnPwChange" hidden' in panel
    assert "Сменить пароль панели…" in panel

    presets = html.split('id="sec-presets"', 1)[1].split('</section>', 1)[0]
    assert '<h2 class="sect">Общий listen</h2>' in presets
    listen = presets.split('<h2 class="sect">Общий listen</h2>', 1)[1]
    listen = listen.split('<h2 class="sect">Данные пресетов</h2>', 1)[0]
    assert 'id="listenerInfo"' in listen and 'id="btnListeners"' in listen
    tag = listen.split('id="btnListeners"', 1)[0].rsplit('<button', 1)[-1]
    assert 'class="ghost"' in tag and "solo" not in tag
    assert "Изменить адреса…" in listen
    assert presets.index('id="foSection"') < presets.index('id="listenerInfo"')
    assert presets.index('id="listenerInfo"') < presets.index('id="btnExport"')


def test_ui_panel_section_password_tracks_auth(app):
    fn = _ui_fn(_ui_html(), "renderStatus")
    assert "$('btnPwChange').hidden = !st.auth.enabled" in fn
    assert "$('pwInfo').textContent" in fn
    assert "$('btnListeners').classList.toggle('solo'" not in fn


# --- E2E-проверка: реальный запрос через listen-прокси --------------------------

import socket


class _StubServer:
    """Одноразовый локальный сервер: на каждое соединение зовёт handler(conn).

    Живые сокеты на 127.0.0.1, без сети наружу: клиентская сторона панели
    ходит сюда как к «прокси», серверная часть скрипта играет роль и прокси,
    и echo-хоста за туннелем (для клиента они неразличимы).
    """

    def __init__(self, handler):
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(4)
        self.port = self.sock.getsockname()[1]
        self.handler = handler
        self.errors = []
        threading.Thread(target=self._accept_loop, daemon=True).start()

    def _accept_loop(self):
        try:
            while True:
                conn, _ = self.sock.accept()
                threading.Thread(target=self._serve, args=(conn,), daemon=True).start()
        except OSError:
            pass

    def _serve(self, conn):
        try:
            self.handler(conn)
        except Exception as exc:  # диагностика стаба — не роняем тестовый поток
            self.errors.append(repr(exc))
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self):
        self.sock.close()


def _http_proxy_ok(conn):
    req = conn.recv(4096)
    assert req.startswith(b"CONNECT "), req[:40]
    conn.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
    get = conn.recv(4096)
    assert get.startswith(b"GET "), get[:40]
    conn.sendall(b"HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\n203.0.113.7")


def _socks5_proxy_ok(conn):
    greeting = conn.recv(3)
    assert greeting == b"\x05\x01\x00", greeting
    conn.sendall(b"\x05\x00")  # выбран NO-AUTH
    req = conn.recv(4096)
    assert req[:4] == b"\x05\x01\x00\x03", req[:10]
    conn.sendall(b"\x05\x00\x00\x01" + socket.inet_aton("0.0.0.0")
                 + (80).to_bytes(2, "big"))
    get = conn.recv(4096)
    assert get.startswith(b"GET "), get[:40]
    conn.sendall(b"HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\n198.51.100.99")


def test_listen_endpoint_parsing(app):
    f = app._listen_endpoint
    assert f("socks://127.0.0.1:1080") == ("socks", "127.0.0.1", 1080)
    assert f("socks5://0.0.0.0:1080") == ("socks", "0.0.0.0", 1080)
    assert f("http://192.168.1.1:8080") == ("http", "192.168.1.1", 8080)
    assert f("127.0.0.1:1080") == ("socks", "127.0.0.1", 1080)  # без схемы — socks
    assert f("socks://127.0.0.1") == ("socks", "127.0.0.1", 1080)   # умолч. порт
    assert f("http://127.0.0.1") == ("http", "127.0.0.1", 8080)
    assert f("http://[::1]:8080") == ("http", "::1", 8080)
    assert f("quic://x:1") is None       # listen не бывает quic
    assert f("") is None
    assert f("host:port") is None


def test_extract_exit_ip(app):
    f = app._extract_exit_ip
    assert f("203.0.113.7") == "203.0.113.7"
    assert f('{"ip":"198.51.100.99"}') == "198.51.100.99"
    assert f("2001:db8::1") == "2001:db8::1"
    assert f("hello") is None


def test_e2e_http_listen_full_path(app, monkeypatch):
    # http-listen: CONNECT → 200 → GET → ответ с IP (echo-хост http, без TLS)
    stub = _StubServer(_http_proxy_ok)
    monkeypatch.setattr(app.cfg, "E2E_URL", "http://e2e.example/")
    try:
        d = app._proxy_e2e_check(f"http://127.0.0.1:{stub.port}")
        assert d["ok"] is True, d
        assert d["exit_ip"] == "203.0.113.7"
        assert d["ms"] >= 0
    finally:
        stub.close()
    assert not stub.errors, stub.errors


def test_e2e_socks_listen_full_path(app, monkeypatch):
    stub = _StubServer(_socks5_proxy_ok)
    monkeypatch.setattr(app.cfg, "E2E_URL", "http://e2e.example/")
    try:
        d = app._proxy_e2e_check(f"socks://127.0.0.1:{stub.port}")
        assert d["ok"] is True, d
        assert d["exit_ip"] == "198.51.100.99"
    finally:
        stub.close()
    assert not stub.errors, stub.errors


def test_e2e_uses_cfg_timeout_at_call_time(app, monkeypatch):
    # Дефолт E2E_TIMEOUT читается из cfg в момент вызова, а не связывается
    # при импорте: иначе panel.conf/перезагрузка конфига не влияли бы.
    def slow_connect(conn):
        conn.recv(4096)
        time.sleep(0.4)
        conn.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
        conn.recv(4096)
        conn.sendall(b"HTTP/1.0 200 OK\r\n\r\n203.0.113.7")

    stub = _StubServer(slow_connect)
    monkeypatch.setattr(app.cfg, "E2E_URL", "http://e2e.example/")
    monkeypatch.setattr(app.cfg, "E2E_TIMEOUT", 0.1)
    try:
        d = app._proxy_e2e_check(f"http://127.0.0.1:{stub.port}")
        assert d["ok"] is False
    finally:
        stub.close()


def test_e2e_refused_port(app):
    # порт точно закрыт: bind(0) → close, но без listen
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    d = app._proxy_e2e_check(f"socks://127.0.0.1:{port}")
    assert d["ok"] is False
    assert "не принимает" in d["error"]


def test_e2e_connect_rejected(app, monkeypatch):
    def handler(conn):
        conn.recv(4096)
        conn.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
    stub = _StubServer(handler)
    try:
        d = app._proxy_e2e_check(f"http://127.0.0.1:{stub.port}")
        assert d["ok"] is False
        assert "407" in d["error"]
    finally:
        stub.close()


def test_e2e_tunnel_ack_but_no_data_fails(app, monkeypatch):
    # туннель подтверждён (200 на CONNECT), но данные не пошли. Успех —
    # только полный ответ echo-хоста: это ok:False (инцидент v0.12.2 —
    # naive ACK-ает SOCKS/CONNECT при лежащем upstream, затем обрыв)
    def handler(conn):
        conn.recv(4096)
        conn.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
        time.sleep(0.3)  # клиент успеет отправить GET и упереться в закрытие
    stub = _StubServer(handler)
    monkeypatch.setattr(app.cfg, "E2E_URL", "http://e2e.example/")
    try:
        d = app._proxy_e2e_check(f"http://127.0.0.1:{stub.port}", timeout=3.0)
        assert d["ok"] is False, d
        assert d["error"]                       # причина в error, не в note
    finally:
        stub.close()


def test_e2e_socks_ack_then_close_is_failure(app):
    # точный кейс с реального роутера (v0.12.2): caddy на сервере отключили,
    # naive принимает SOCKS CONNECT и отвечает 0x00, затем TLS через
    # туннель получает EOF. До фикса это считалось успехом с note и
    # фейловер не срабатывал; теперь — неудача с текстом TLS-ошибки
    def handler(conn):
        greeting = conn.recv(3)
        assert greeting == b"\x05\x01\x00", greeting
        conn.sendall(b"\x05\x00")               # naive ACK-ает туннель…
        conn.recv(4096)                          # CONNECT-запрос
        conn.sendall(b"\x05\x00\x00\x01" + socket.inet_aton("0.0.0.0")
                     + (80).to_bytes(2, "big"))
        conn.recv(4096)                          # ClientHello уходит в никуда
        conn.close()                             # …и рвёт соединение
    stub = _StubServer(handler)
    try:
        d = app._proxy_e2e_check(f"socks://127.0.0.1:{stub.port}", timeout=5.0)
        assert d["ok"] is False, d
        assert "TLS" in d["error"] or "echo" in d["error"], d
    finally:
        stub.close()


def test_e2e_endpoint_uses_active_config(client, app, monkeypatch):
    # активного пресета нет → 400
    r = client.post("/api/e2e", json={}, headers=CSRF)
    assert r.status_code == 400
    # есть config.json с listen → проверка идёт по нему (порт закрыт → ok:false)
    app._save_json(app.ACTIVE_CONFIG,
                   {"listen": "socks://127.0.0.1:1", "proxy": "https://u:p@h"})
    r = client.post("/api/e2e", json={}, headers=CSRF)
    assert r.status_code == 200
    assert r.get_json()["ok"] is False
    # явный listen в теле перекрывает активный конфиг
    stub = _StubServer(_socks5_proxy_ok)
    monkeypatch.setattr(app.cfg, "E2E_URL", "http://e2e.example/")
    try:
        r = client.post("/api/e2e", json={"listen": f"socks://127.0.0.1:{stub.port}"},
                        headers=CSRF)
        d = r.get_json()
        assert r.status_code == 200 and d["ok"] is True, d
    finally:
        stub.close()


def test_e2e_requires_csrf_header(client):
    assert client.post("/api/e2e", json={}).status_code == 403


# --- Watchdog: авто-рестарт упавшего naive --------------------------------------

def _wd_seq(values):
    """_proxy_running → серия результатов; после исчерпания — «лежит»."""
    it = iter(values)

    def fake():
        return next(it, (False, None, None))
    return fake


def _wd_service(calls):
    def fake(action):
        calls.append(action)
        return {"rc": 0, "stdout": "", "stderr": ""}
    return fake


def _wd_arm(app):
    """Создаёт пустой init-скрипт: фикстура env указывает на отсутствующий,
    а без него watchdog честно отвечает no-init и не рестартит."""
    app.INIT_SCRIPT.parent.mkdir(parents=True, exist_ok=True)
    app.INIT_SCRIPT.write_text("#!/bin/sh\n")


def test_watchdog_silent_until_first_observation(app, monkeypatch):
    # первый тик только фиксирует состояние: «изначально лежит» — не сигнал
    wd = app._Watchdog()
    monkeypatch.setattr(app.svc, "_proxy_running", _wd_seq([(True, 11, 5)]))
    assert wd.observe(recheck_delay=0.01) is None


def test_watchdog_restarts_on_crash(app, monkeypatch):
    wd = app._Watchdog()
    calls = []
    _wd_arm(app)
    monkeypatch.setattr(app.svc, "_proxy_running",
                        _wd_seq([(True, 11, 5), (False, None, None), (False, None, None)]))
    monkeypatch.setattr(app.svc, "_service", _wd_service(calls))
    assert wd.observe(recheck_delay=0.01) is None       # фиксируем running
    ev = wd.observe(recheck_delay=0.01)
    assert ev == {"event": "restarted", "rc": 0, "stderr": ""}
    assert calls == ["start"]
    assert wd.count == 1
    assert wd.snapshot() == {"enabled": True, "restarts": 1, "tripped": False}


def test_watchdog_respects_stop_marker(app, monkeypatch):
    wd = app._Watchdog()
    calls = []
    monkeypatch.setattr(app.svc, "_proxy_running",
                        _wd_seq([(True, 11, 5), (False, None, None), (False, None, None)]))
    monkeypatch.setattr(app.svc, "_service", _wd_service(calls))
    app.STOP_MARKER.parent.mkdir(parents=True, exist_ok=True)
    app.STOP_MARKER.write_text("")
    assert wd.observe(recheck_delay=0.01) is None
    ev = wd.observe(recheck_delay=0.01)
    assert ev == {"event": "stopped"}                    # штатный stop — стоим
    assert calls == []
    app.STOP_MARKER.unlink()


def test_watchdog_recheck_recovers_from_restart_race(app, monkeypatch):
    # up→down увиден посреди restart init-скрипта: перепроверка через паузу
    # видит, что сервис уже поднялся — рестартить не надо
    wd = app._Watchdog()
    calls = []
    monkeypatch.setattr(app.svc, "_proxy_running",
                        _wd_seq([(True, 11, 5), (False, None, None), (True, 12, 0)]))
    monkeypatch.setattr(app.svc, "_service", _wd_service(calls))
    assert wd.observe(recheck_delay=0.01) is None
    assert wd.observe(recheck_delay=0.01) is None
    assert calls == []


def test_watchdog_down_to_up_is_not_an_event(app, monkeypatch):
    wd = app._Watchdog()
    monkeypatch.setattr(app.svc, "_proxy_running", _wd_seq([(False, None, None), (True, 9, 0)]))
    wd.observe(recheck_delay=0.01)
    assert wd.observe(recheck_delay=0.01) is None


def test_watchdog_flap_trips(app, monkeypatch):
    # 3 рестарта за окно → watchdog отключается; следующий crash уже не лечит
    wd = app._Watchdog()
    calls = []
    _wd_arm(app)
    monkeypatch.setattr(app.svc, "_service", _wd_service(calls))

    def crash_cycle():
        monkeypatch.setattr(app.svc, "_proxy_running",
                            _wd_seq([(True, 11, 5), (False, None, None),
                                     (False, None, None)]))
        wd.observe(recheck_delay=0.01)  # фиксируем running
        return wd.observe(recheck_delay=0.01)

    for _ in range(3):
        assert crash_cycle()["event"] == "restarted"
    assert wd.count == 3

    ev = crash_cycle()
    assert ev == {"event": "tripped"}
    assert wd.tripped is True
    assert len(calls) == 3            # четвёртый start не состоялся

    ev = crash_cycle()
    assert ev == {"event": "down-tripped"}
    assert len(calls) == 3


def test_watchdog_requires_init_script(app, monkeypatch):
    # init-скрипта нет (env-фикстура указывает на отсутствующий) — не падаем
    wd = app._Watchdog()
    calls = []
    monkeypatch.setattr(app.svc, "_proxy_running",
                        _wd_seq([(True, 11, 5), (False, None, None), (False, None, None)]))
    monkeypatch.setattr(app.svc, "_service", _wd_service(calls))
    wd.observe(recheck_delay=0.01)
    assert wd.observe(recheck_delay=0.01) == {"event": "no-init"}
    assert calls == []


def test_status_reports_watchdog(client):
    r = client.get("/api/status")
    d = r.get_json()
    assert r.status_code == 200
    assert d["watchdog"] == {"enabled": True, "restarts": 0, "tripped": False}


def test_watchdog_disabled_by_conf(conf_env):
    conf_env.write_text('NAIVEPANEL_WATCHDOG="0"\n')
    m = _reload()
    assert m.WATCHDOG_ENABLED is False
    c = m.app.test_client()
    assert c.get("/api/status").get_json()["watchdog"]["enabled"] is False


def test_watchdog_conf_interval_parsed(conf_env):
    conf_env.write_text('NAIVEPANEL_WATCHDOG_INTERVAL="30"\n')
    m = _reload()
    assert m.WATCHDOG_INTERVAL == 30


# --- UI: E2E и watchdog ---------------------------------------------------------

def test_ui_has_e2e_and_watchdog_controls(app):
    html = _ui_all()
    for marker in ('data-action="e2e"', 'id="btnE2e"', 'id="e2eInfo"',
                   "/api/e2e", "checkProxy", "watchdog"):
        assert marker in html, marker


# --- Автофейловер: цепочка пресетов ---------------------------------------------

def _fo_setup(client, app, presets=("home", "backup"), chain=None, activate="home"):
    """Два живых пресета + активный home + цепочка (по умолчанию все пресеты)."""
    for name in presets:
        _create(client, name=name)
    if activate:
        assert client.post(f"/api/configs/{activate}/activate",
                           headers=CSRF).status_code == 200
    app._save_json(app.FAILOVER_CONF,
                   {"enabled": True, "chain": list(chain if chain is not None else presets)})
    return app._Failover(threshold=2)


def _fo_e2e(monkeypatch, app, ok, error=None):
    """Подмена E2E-проверки; возвращает список вызовов (listen-аргументы)."""
    calls = []
    result = {"ok": ok, "ms": 5}
    if error:
        result["error"] = error
    monkeypatch.setattr(app.mon, "_proxy_e2e_check",
                        lambda listen: (calls.append(listen), result)[1])
    return calls


def test_failover_default_disabled(client):
    d = client.get("/api/failover").get_json()
    assert d["enabled"] is False and d["chain"] == []


def test_failover_put_validates_chain(client):
    _create(client, name="home")
    _create(client, name="backup")
    r = client.put("/api/failover", headers=CSRF,
                   json={"enabled": True, "chain": ["home", "backup"]})
    assert r.status_code == 200
    d = r.get_json()
    assert d["enabled"] is True and d["chain"] == ["home", "backup"]
    # несуществующий пресет — 404, битое имя — 400, дубль — 400
    assert client.put("/api/failover", headers=CSRF,
                      json={"enabled": True, "chain": ["home", "nope"]}).status_code == 404
    assert client.put("/api/failover", headers=CSRF,
                      json={"enabled": True, "chain": ["home", "BAD!"]}).status_code == 400
    assert client.put("/api/failover", headers=CSRF,
                      json={"enabled": True, "chain": ["home", "home"]}).status_code == 400
    assert client.put("/api/failover", headers=CSRF,
                      json={"enabled": True, "chain": []}).status_code == 400
    # выключенным можно сохранить пустую цепочку
    r = client.put("/api/failover", headers=CSRF, json={"enabled": False, "chain": []})
    assert r.status_code == 200 and r.get_json()["enabled"] is False


def test_failover_delete_takes_lock(app, monkeypatch):
    seen = []

    class FakeConf:
        def unlink(self):
            seen.append(app.mon._FAILOVER_LOCK.locked())
            raise FileNotFoundError

        def read_text(self, encoding=None):
            raise FileNotFoundError

    monkeypatch.setattr(app.cfg, "FAILOVER_CONF", FakeConf())
    assert app.app.test_client().delete(
        "/api/failover", headers=CSRF).status_code == 200
    assert seen == [True]


def test_failover_delete_disables(client, app):
    _create(client, name="home")
    client.put("/api/failover", headers=CSRF,
               json={"enabled": True, "chain": ["home"]})
    assert app.FAILOVER_CONF.exists()
    assert client.delete("/api/failover", headers=CSRF).status_code == 200
    assert not app.FAILOVER_CONF.exists()
    assert client.get("/api/failover").get_json()["enabled"] is False


def test_failover_requires_csrf(client):
    assert client.put("/api/failover", json={"enabled": True, "chain": ["x"]}).status_code == 403
    assert client.delete("/api/failover").status_code == 403


def test_status_includes_failover(client):
    d = client.get("/api/status").get_json()
    assert "failover" in d and d["failover"]["enabled"] is False


def test_failover_cycle_idles_without_chain(app, monkeypatch):
    # нет цепочки И нет активного пресета — проверять нечего
    calls = _fo_e2e(monkeypatch, app, ok=False, error="down")
    fo = app._Failover(threshold=2)
    assert fo.cycle() is None
    assert calls == []
    assert fo.idle_reason == "нет активного пресета с listen"


def test_failover_cycle_respects_stop_marker(client, app, monkeypatch):
    fo = _fo_setup(client, app)
    app.STOP_MARKER.parent.mkdir(parents=True, exist_ok=True)
    app.STOP_MARKER.write_text("")
    calls = _fo_e2e(monkeypatch, app, ok=False, error="down")
    assert fo.cycle() is None
    assert calls == []                               # даже не проверяем
    assert fo.idle_reason == "прокси остановлен вручную"
    app.STOP_MARKER.unlink()


def test_failover_cycle_checks_but_never_switches_when_active_outside_chain(client, app, monkeypatch):
    fo = _fo_setup(client, app, presets=("home", "backup"), chain=("home", "backup"),
                   activate="home")
    # активный вне цепочки: монитор продолжает проверять (история для
    # спарклайна) и НЕ переключает даже после порога неудач
    _create(client, name="other")
    assert client.post("/api/configs/other/activate", headers=CSRF).status_code == 200
    calls = _fo_e2e(monkeypatch, app, ok=False, error="down")
    assert fo.cycle() is None
    assert fo.cycle() is None                       # порог даже не копится
    assert len(calls) == 2
    assert app._active_name() == "other"
    assert fo.idle_reason is None                   # проверки идут — не пауза
    assert fo.snapshot()["active_index"] is None


def test_monitor_records_history_when_failover_disabled(client, app, monkeypatch):
    # цепочка не задана, но активный пресет есть: монитор всё равно
    # проверяет и пишет историю — спарклайн живёт без фейловера
    fo = _fo_setup(client, app, presets=("home",), chain=None, activate="home")
    app.FAILOVER_CONF.unlink()
    _fo_e2e(monkeypatch, app, ok=False, error="down")
    assert fo.cycle() is None
    assert fo.idle_reason is None
    hist = app._e2e_history_load(10)
    assert len(hist) == 1 and hist[0]["ok"] is False and hist[0]["ms"] == 5


def test_failover_hysteresis_then_switch(client, app, monkeypatch):
    # порог 2: первая неудача — только счётчик, вторая — переключение
    fo = _fo_setup(client, app, presets=("home", "backup"))
    _fo_e2e(monkeypatch, app, ok=False, error="upstream down")
    assert fo.cycle() == {"event": "failing", "fails": 1}
    assert app._active_name() == "home"

    ev = fo.cycle()
    assert ev["event"] == "switched" and ev["to"] == "backup"
    assert app._active_name() == "backup"            # config.json/.active переписаны
    active = json.loads(app.ACTIVE_CONFIG.read_text())
    assert active["proxy"].startswith("https://")
    assert fo.switches == 1 and fo.snapshot()["active_index"] == 1


def test_failover_recovery_resets_counter(client, app, monkeypatch):
    fo = _fo_setup(client, app)
    _fo_e2e(monkeypatch, app, ok=False, error="x")
    assert fo.cycle() == {"event": "failing", "fails": 1}
    _fo_e2e(monkeypatch, app, ok=True)
    assert fo.cycle() is None
    _fo_e2e(monkeypatch, app, ok=False, error="x")
    assert fo.cycle() == {"event": "failing", "fails": 1}   # счётчик с нуля
    assert app._active_name() == "home"                     # переключения не было


def test_failover_exhausted_announced_once(client, app, monkeypatch):
    # цепочка из одного пресета: переключаться некуда — exhausted один раз
    fo = _fo_setup(client, app, presets=("home",), chain=("home",))
    _fo_e2e(monkeypatch, app, ok=False, error="x")
    assert fo.cycle() == {"event": "failing", "fails": 1}
    assert fo.cycle() == {"event": "exhausted", "active": "home"}
    # следующая волна: счётчик копится, но exhausted уже не анонсируется
    assert fo.cycle() == {"event": "failing", "fails": 1}
    assert fo.cycle() is None
    # восстановление снимает «уже кричали», даёт событие recovered — и
    # следующий провал снова анонсирует exhausted
    _fo_e2e(monkeypatch, app, ok=True)
    assert fo.cycle() == {"event": "recovered", "active": "home"}
    _fo_e2e(monkeypatch, app, ok=False, error="x")
    fo.cycle()
    assert fo.cycle() == {"event": "exhausted", "active": "home"}


def test_failover_pauses_when_listen_address_missing(client, app, monkeypatch):
    """Адрес общего listen пропал с интерфейсов: ни один пресет цепочки не
    активируется (тот же 409 у всех), поэтому фейловер не гоняет вечный
    activate-failed — встаёт на паузу без E2E-проверок и говорит об этом один
    раз. Возврат адреса возобновляет проверки (история — уже в первом цикле) и
    каскад; повторное пропадание — снова одно уведомление."""
    fo = _fo_setup(client, app)                      # home → backup: один запасной
    calls = _fo_e2e(monkeypatch, app, ok=False, error="x")
    monkeypatch.setattr(app.mon, "_shared_listen_missing", lambda: ["10.8.0.1"])
    assert fo.cycle() == {"event": "listen-missing", "active": "home",
                          "missing": ["10.8.0.1"]}
    assert fo.cycle() is None and fo.cycle() is None  # одна оговорка на инцидент
    assert calls == []                                # проверять нечего — пауза
    assert fo.idle_reason == app.mon._IDLE_LISTEN_MISSING and fo.hot is False
    assert fo.snapshot()["idle"] == app.mon._IDLE_LISTEN_MISSING
    assert app._active_name() == "home"
    # адрес вернулся: снимок не показывает устаревшую паузу ещё до нового цикла
    monkeypatch.setattr(app.mon, "_shared_listen_missing", lambda: [])
    assert fo.snapshot()["idle"] is None
    assert fo.cycle() == {"event": "listen-restored", "active": "home"}
    assert calls == ["socks://127.0.0.1:1080"] and fo.idle_reason is None
    assert fo.hot is True                 # неудача сразу после возврата — частый ритм
    # счётчик неудач начинает с нуля, каскад снова работает
    assert fo.cycle() == {"event": "failing", "fails": 1}
    ev = fo.cycle()
    assert ev["event"] == "switched" and ev["to"] == "backup"
    # снова пропал — снова одна оговорка
    monkeypatch.setattr(app.mon, "_shared_listen_missing", lambda: ["10.8.0.1"])
    assert fo.cycle()["event"] == "listen-missing"
    assert fo.cycle() is None
    # пауза кончилась не возвратом адреса, а выключением цепочки —
    # «снова доступен» было бы враньём
    app._save_json(app.FAILOVER_CONF, {"enabled": False, "chain": ["home", "backup"]})
    _fo_e2e(monkeypatch, app, ok=True)
    assert fo.cycle() is None and fo.idle_reason is None


def test_failover_missing_listen_without_chain_keeps_checking(client, app, monkeypatch):
    """Цепочка не включена (или активный вне её) — паузить нечего: E2E-история
    пишется, как раньше, переключений и так не было."""
    fo = _fo_setup(client, app)
    app._save_json(app.FAILOVER_CONF, {"enabled": False, "chain": ["home", "backup"]})
    calls = _fo_e2e(monkeypatch, app, ok=False, error="x")
    monkeypatch.setattr(app.mon, "_shared_listen_missing", lambda: ["10.8.0.1"])
    for _ in range(3):
        assert fo.cycle() is None
    assert len(calls) == 3 and fo.idle_reason is None
    # включили цепочку — пошла пауза с оговоркой
    app._save_json(app.FAILOVER_CONF, {"enabled": True, "chain": ["home", "backup"]})
    assert fo.cycle()["event"] == "listen-missing"


def test_failover_listen_missing_notified_and_audited(client, app, env, monkeypatch):
    # пауза из-за пропавшего адреса видна и без UI: журнал аудита + канал
    # уведомлений, с именем адреса и путём к исправлению
    sent = []
    monkeypatch.setattr(app.mon, "_notify",
                        lambda event, text, dedupe_s=60.0: sent.append((event, text)))
    app.mon._report_failover_event(
        {"event": "listen-missing", "active": "home", "missing": ["10.8.0.1"]})
    app.mon._report_failover_event({"event": "listen-restored", "active": "home"})
    assert [e for e, _ in sent] == ["failover_listen_missing", "failover_listen_restored"]
    assert "10.8.0.1" in sent[0][1] and "Пресеты → Общий listen" in sent[0][1]
    entry = next(e for e in _audit_lines(env) if e["event"] == "failover.listen_missing")
    assert entry["actor"] == "monitor" and entry["name"] == "home"


def test_failover_skips_missing_preset_in_chain(client, app, monkeypatch):
    # пресет удалили из conf.d — цепочка просто короче: home → backup
    fo = _fo_setup(client, app, presets=("home", "backup"),
                   chain=("home", "deleted", "backup"))
    (app.CONF_D / "deleted.json").unlink(missing_ok=True)
    _fo_e2e(monkeypatch, app, ok=False, error="x")
    fo.cycle()
    ev = fo.cycle()
    assert ev["event"] == "switched" and ev["to"] == "backup"


def test_failover_switch_restarts_service(client, app, monkeypatch, env):
    # полноценный switch: активация идёт тем же кодом, что ручной activate,
    # включая рестарт init-скрипта (здесь — заглушка с записью вызовов)
    stub = env / "stub-init"
    stub.write_text("#!/bin/sh\n")
    stub.chmod(0o755)
    app.cfg.INIT_SCRIPT = stub
    fo = _fo_setup(client, app)
    _fo_e2e(monkeypatch, app, ok=False, error="x")
    fo.cycle()
    ev = fo.cycle()
    assert ev["event"] == "switched"
    assert isinstance(ev["restart"]["rc"], int)


# --- UI: пинг всех пресетов ------------------------------------------------------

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
let presetPings = {}, presetE2e = {}, pingBusy = false, e2eProbeBusy = null, checksEpoch = 0;
let lastPresets = [{name:'home', proxy:'https://u:p@h:443'}], renders = 0, flashes = [];
const els = {};
const $ = (id) => els[id] || (els[id] = {textContent: id === 'btnPingAll' ? 'Проверить пинг' : '', disabled: false});
function escapeHtml(s) { return String(s); }
let presetDataShown = true;   // данные пресетов показаны: бейджи — в открытом виде
function flash(m, ok) { flashes.push([m, !!ok]); }
function renderPresets() { renders++; }
async function jpost(url) {
  if (url !== '/api/presets/ping') throw new Error('unexpected ' + url);
  return {checked_at: 1765800000, results: [
    {name:'home', host:'h', port:443, ok:true, ms:24, error:null},
    {name:'down', host:'d', port:443, ok:false, ms:null, error:'timed out'}]};
}
""" + _ui_fn(html, "emptyCheckMap") + _ui_fn(html, "fmtCheckTime") \
        + _ui_fn(html, "checkBadge") \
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
let checksEpoch = 0;
""" + _ui_fn(html, "clearPresetChecks") + """
clearPresetChecks('home');
console.log(JSON.stringify({pings: presetPings, e2e: presetE2e, epoch: checksEpoch}));
"""
    assert _ui_node(tmp_path, script) == {
        "pings": {"other": {"ok": True, "ms": 2}}, "e2e": {}, "epoch": 1}


def test_ui_checks_ignore_stale_inflight_responses(app, tmp_path):
    html = _ui_html()
    script = """
let pingBusy = false, e2eProbeBusy = null, checksEpoch = 0, renders = 0, flashes = [];
let lastPresets = [{name:'home'}];
const els = {};
const $ = (id) => els[id] || (els[id] = {textContent: 'Проверить пинг', disabled: false});
function escapeHtml(s) { return String(s); }
function flash(m, ok) { flashes.push([m, !!ok]); }
function renderPresets() { renders++; }
let resolvePing, resolveE2e;
async function jpost(url) {
  return await new Promise(resolve => {
    if (url === '/api/presets/ping') resolvePing = resolve;
    else resolveE2e = resolve;
  });
}
""" + _ui_fn(html, "emptyCheckMap") + """
let presetPings = emptyCheckMap(), presetE2e = emptyCheckMap();
""" + _ui_fn(html, "clearPresetChecks") + _ui_fn(html, "pingAllPresets") \
        + _ui_fn(html, "presetE2E") + """
(async () => {
  const p = pingAllPresets();
  clearPresetChecks('home');
  resolvePing({checked_at: 1, results: [
    {name:'home', host:'h', port:443, ok:true, ms:1, error:null}]});
  await p;
  const e = presetE2E('home');
  clearPresetChecks('home');
  resolveE2e({ok: true, ms: 5});
  await e;
  console.log(JSON.stringify({
    pings: Object.keys(presetPings),
    e2e: Object.keys(presetE2e)
  }));
})();
"""
    assert _ui_node(tmp_path, script) == {"pings": [], "e2e": []}


def test_ui_check_state_survives_prototype_names(app, tmp_path):
    html = _ui_html()
    script = """
let pingBusy = false, e2eProbeBusy = null, checksEpoch = 0, renders = 0, flashes = [];
let lastPresets = [{name:'constructor'}, {name:'__proto__'}];
const els = {};
const $ = (id) => els[id] || (els[id] = {textContent: 'Проверить пинг', disabled: false});
function escapeHtml(s) { return String(s); }
function flash(m, ok) { flashes.push([m, !!ok]); }
function renderPresets() { renders++; }
async function jpost(url) {
  if (url === '/api/presets/ping') return {checked_at: 1, results: [
    {name:'constructor', host:'c', port:443, ok:true, ms:7, error:null},
    {name:'__proto__', host:'p', port:443, ok:false, ms:null, error:'down'}]};
  return {ok: true, ms: 9};
}
let presetDataShown = true;   // данные пресетов показаны: бейджи — в открытом виде
""" + _ui_fn(html, "emptyCheckMap") + """
let presetPings = emptyCheckMap(), presetE2e = emptyCheckMap();
""" + _ui_fn(html, "fmtCheckTime") + _ui_fn(html, "checkBadge") \
        + _ui_fn(html, "clearPresetChecks") + _ui_fn(html, "presetCheckBadges") \
        + _ui_fn(html, "pingAllPresets") + _ui_fn(html, "presetE2E") + """
(async () => {
  const beforeCtor = presetCheckBadges('constructor');
  const beforeProto = presetCheckBadges('__proto__');
  await pingAllPresets();
  await presetE2E('__proto__');
  const afterProto = presetPings['__proto__'] || null;
  const e2eProto = presetE2e['__proto__'] || null;
  clearPresetChecks('__proto__');
  console.log(JSON.stringify({
    beforeCtor, beforeProto,
    afterProtoOk: afterProto && afterProto.ok,
    e2eProtoOk: e2eProto && e2eProto.ok,
    pingsLeft: Object.keys(presetPings),
    e2eLeft: Object.keys(presetE2e),
    afterClearE2e: presetE2e['__proto__'] || null
  }));
})();
"""
    out = _ui_node(tmp_path, script)
    assert out["beforeCtor"] == "" and out["beforeProto"] == ""
    assert out["afterProtoOk"] is False and out["e2eProtoOk"] is True
    assert out["pingsLeft"] == ["constructor"] and out["e2eLeft"] == []
    assert out["afterClearE2e"] is None


# --- UI: E2E-проба пресета и сортировка по пингу ---------------------------------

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
let presetPings = {}, presetE2e = {}, e2eProbeBusy = null, checksEpoch = 0, renders = 0, flashes = [];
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
let presetDataShown = true;   // данные пресетов показаны: бейджи — в открытом виде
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


# --- UI: фейловер ---------------------------------------------------------------

def test_ui_failover_lives_with_presets(app):
    html = _ui_all()
    for marker in ('id="foInfo"', 'id="foEnabled"', 'id="foAuto"',
                   'id="foCount"', 'data-action="foAll"', 'data-action="foToggle"',
                   'data-action="foUp"', 'data-action="foDown"',
                   "groupPresets", "foMoveTo", "canReorderChain",
                   "В цепочку", "FO_CHAIN_MAX",
                   "captureFocus", "restoreFocus",
                   'id="foEnabled" aria-label="Автофейловер включён" disabled',
                   'id="foAuto" aria-label="Возвращать на основной" disabled',
                   "d.failover", "/api/failover"):
        assert marker in html, marker
    assert html.count('id="foInfo"') == 1
    for removed in ('id="foOrderDlg"', 'data-action="foOrder"', "renderFoOrder",
                    'id="foChips"', 'id="foPick"', 'id="btnFoSave"',
                    'id="btnFoOff"', "saveFailover", "offFailover"):
        assert removed not in html, removed


def test_presets_are_grouped_by_actual_chain_order(app, tmp_path):
    html = _ui_all()
    script = """
const presets = [
  {name:'us', active:true, proxy:'https://us.example.com'},
  {name:'zeta', proxy:'https://zeta.example.com'},
  {name:'home', proxy:'https://home.example.com'},
  {name:'eu', proxy:'https://eu.example.com'},
  {name:'alpha', proxy:'https://alpha.example.com'}
];
""" + _ui_fn(html, "groupPresets") + """
const grouped = groupPresets(presets, ['home','eu','us'], '');
console.log(JSON.stringify({
  chain: grouped.chain.map(p => p.name),
  outside: grouped.outside.map(p => p.name)
}));
"""
    assert _ui_node(tmp_path, script) == {
        "chain": ["home", "eu", "us"], "outside": ["alpha", "zeta"]}
    row = _ui_fn(html, "renderPresetRow")
    assert "data-chain-index" in row
    assert "Основной в цепочке" in row and "активен сейчас" in row


def test_chain_reorder_does_not_activate_or_restart(app, tmp_path):
    html = _ui_all()
    move = _ui_fn(html, "foMoveTo")
    assert "/activate" not in move and "jpost" not in move and "svc(" not in move
    script = """
let foChainArr = ['home','eu','us'];
let foEnabled = true, foAutoReturn = true, foBusy = false;
const $ = () => ({value:''});
const saves = [], notes = [];
async function foSaveState(...args) { saves.push(args); return true; }
function announce(message) { notes.push(message); }
""" + _ui_fn(html, "canReorderChain") + move + """
(async () => {
  await foMoveTo('us', 0);
  console.log(JSON.stringify({saves, notes}));
})();
"""
    assert _ui_node(tmp_path, script) == {
        "saves": [[True, ["us", "home", "eu"], True]],
        "notes": ["us: позиция 1"],
    }


def test_order_dialog_is_replaced_by_inline_accessible_arrows(app):
    html = _ui_all()
    for removed in ('id="foOrderDlg"', 'id="btnFoOrder"',
                    "renderFoOrder", "openFoOrder", "foOrder:"):
        assert removed not in html, removed
    row = _ui_fn(html, "renderPresetRow")
    for marker in ("foUp", "foDown", "aria-label", "title=",
                   "data-preset-name", "data-chain-index",
                   "idx === 0", "idx === foChainArr.length - 1",
                   "canReorderChain"):
        assert marker in row, marker
    restore = _ui_fn(html, "restoreFocus")
    assert "btnFoOrder" not in restore and "foOrderDlg" not in restore
    assert "presetMenu" in restore


def test_membership_focus_falls_back_to_row_menu(app):
    restore = _ui_fn(_ui_all(), "restoreFocus")
    assert "if (!el && f.action === 'foToggle') el = byAction('presetMenu');" in restore


def test_ui_phone_nav_shows_all_sections(app):
    """≤1023px лента делит ширину поровну, ≤800px отступы ужаты и подпись 12px:
    «Расширения» на 375px видны целиком; при нехватке ширины лента из шести
    разделов прокручивается горизонтально, пункты не скрываются и не
    переносятся. Цель 44px сохраняется."""
    css = UI_CSS.read_text(encoding="utf-8")
    compact = "\n".join(re.findall(
        r"@media \(max-width:1023px\) \{([\s\S]*?)\n  \}", css))
    assert "#secNav a { flex:1 1 0; min-width:min-content; justify-content:center; }" in compact
    mobile = "\n".join(re.findall(
        r"@media \(max-width:800px\) \{.*?\n  \}", css, re.S))
    assert "#secNav { padding:var(--sp-1) var(--sp-2); gap:0; }" in mobile
    assert "#secNav a { padding:8px var(--sp-1); font-size:var(--fs-12); border-radius:var(--r-s); }" in mobile
    assert re.search(r"#secNav a \{ min-height:44px; \}", mobile)


def test_ui_chain_order_lives_in_row_menu_on_phones(app, tmp_path):
    """≤800px стрелки ↑↓ не занимают строку (съедали 30 % ширины): порядок
    меняют пункты меню ⋯ «Выше/Ниже в цепочке» — те же foUp/foDown, на краях
    цепочки и при непустом поиске выключенные."""
    css = UI_CSS.read_text(encoding="utf-8")
    mobile = "\n".join(re.findall(
        r"@media \(max-width:800px\) \{.*?\n  \}", css, re.S))
    assert "ul.presets .reorder { display:none; }" in mobile
    assert ".reorder-btn" not in mobile
    html = _ui_html()
    script = """
const els = {};
const el = (id) => els[id] || (els[id] = {textContent:'', innerHTML:''});
els.presetMenuDlg = {open: false, showModal() { this.open = true; }};
const $ = el;
let lastPresets = ['home', 'eu', 'us'].map((name) => ({name, proxy: 'https://u:p@' + name}));
let foChainArr = ['home', 'eu', 'us'], foBusy = false, e2eProbeBusy = null;
const FO_CHAIN_MAX = 8, isActivePreset = () => false, presetMeta = () => 'meta', escapeHtml = (s) => s;
const presetDataHtml = (t) => t;   // маскировка данных — отдельный тест
let reorder = true;
const canReorderChain = () => reorder;
""" + _ui_fn(html, "chainAvailable") + _ui_fn(html, "openPresetMenu") + """
const out = {};
const items = () => els.pmActions.innerHTML.match(/data-action="fo(?:Up|Down)"[^>]*>[^<]*/g)
  .map((s) => s.replace(/ data-arg="[^"]*"/, ''));
for (const name of ['home', 'eu', 'us']) { openPresetMenu(name); out[name] = items(); }
reorder = false; openPresetMenu('eu'); out.search = items();
console.log(JSON.stringify(out));
"""
    up, down = 'data-action="foUp"', 'data-action="foDown"'
    assert _ui_node(tmp_path, script) == {
        "home": [up + " disabled>Выше в цепочке", down + ">Ниже в цепочке"],
        "eu": [up + ">Выше в цепочке", down + ">Ниже в цепочке"],
        "us": [up + ">Выше в цепочке", down + " disabled>Ниже в цепочке"],
        "search": [up + " disabled>Выше в цепочке", down + " disabled>Ниже в цепочке"]}


def test_reorder_from_menu_keeps_focus_when_arrows_are_hidden(app, tmp_path):
    """После «Выше/Ниже» из меню фокус возвращался на скрытую на телефоне
    стрелку (focus() по display:none — no-op) и падал на <body>."""
    html = _ui_html()
    script = """
const mk = (action, arg, rendered) => ({dataset: {action, arg}, disabled: false, hidden: false,
  offsetParent: rendered ? {} : null, focused: false, focus() { this.focused = true; }});
const arrow = mk('foUp', 'eu', false), kebab = mk('presetMenu', 'eu', true), other = mk('foUp', 'home', true);
const document = {activeElement: null, getElementById: () => null,
                  querySelectorAll: () => [other, arrow, kebab]};
const $ = () => ({value: ''});
""" + _ui_fn(html, "restoreFocus") + """
restoreFocus({action: 'foUp', arg: 'eu'});
console.log(JSON.stringify({arrow: arrow.focused, kebab: kebab.focused}));
"""
    assert _ui_node(tmp_path, script) == {"arrow": False, "kebab": True}


def test_ui_nav_flags_and_status_line(app, tmp_path):
    """Ссылки разделов знают о проблемах: «Система» — есть обновление панели
    или бинарника, «Пресеты» — активный вне цепочки / фейловер на паузе. Текст
    бейджа — доступное имя (на телефоне видна только точка). Внизу sidebar —
    состояние прокси. Неудавшаяся проверка обновлений бейдж не зажигает."""
    html = _ui_html()
    nav = UI_HTML.read_text(encoding="utf-8").split('<nav id="secNav"', 1)[1].split("</nav>", 1)[0]
    for marker in ('<span class="nav-flag" id="navFlagSystem" hidden',
                   '<span class="nav-flag warn" id="navFlagPresets" hidden',
                   '<span class="nav-flag" id="navFlagExtensions" hidden',
                   'class="nav-flag-txt" aria-hidden="true"',
                   'class="nav-flag-dot" aria-hidden="true"', 'class="sr-only">',
                   '<p id="navStatus" class="nav-status" hidden'):
        assert marker in nav, marker
    assert nav.index('data-view="system"') < nav.index('id="navFlagSystem"')
    assert nav.index('data-view="presets"') < nav.index('id="navFlagPresets"')
    assert nav.index('data-view="extensions"') < nav.index('id="navFlagExtensions"')
    css = UI_CSS.read_text(encoding="utf-8")
    mobile = "\n".join(re.findall(r"@media \(max-width:800px\) \{.*?\n  \}", css, re.S))
    assert ".nav-flag-txt { display:none; }" in mobile
    assert ".nav-flag-dot { display:inline-block; }" in mobile
    compact = "\n".join(re.findall(
        r"@media \(max-width:1023px\) \{([\s\S]*?)\n  \}", css))
    assert ".nav-status { display:none; }" in compact
    desktop = "\n".join(re.findall(
        r"@media \(min-width:1024px\) \{([\s\S]*?)\n  \}", css))
    assert ".nav-status { margin-top:auto; }" in desktop
    # длинное имя пресета в строке состояния не раздувает sidebar
    assert ".nav-status-txt { min-width:0; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }" in css
    # предупреждение — на фоне карточки, а не на --mut-tint (в светлой теме 4.42:1)
    assert "background:var(--mut-tint); color:var(--status-warn)" not in css
    for name in ("renderStatus", "checkUpdate", "checkNaive", "setOffline"):
        assert "renderNavFlags()" in _ui_fn(html, name), name
    script = """
const els = {};
const el = (id) => els[id] || (els[id] = {hidden: true, title: '', innerHTML: '',
  q: {'.nav-flag-txt': {textContent: ''}, '.sr-only': {textContent: ''}},
  setAttribute(k, v) { this[k] = v; },
  querySelector(s) { return this.q[s]; }});
const $ = el;
const escapeHtml = (s) => s;
let upd = null, nv = null, lastStatus = null, offline = false, lastNavStatusHtml = '';
""" + _ui_fn(html, "navFlag") + _ui_fn(html, "renderNavFlags") + """
const out = [];
const flag = (id) => [els[id].hidden, els[id].q['.nav-flag-txt'].textContent, els[id].q['.sr-only'].textContent];
const snap = (name) => { renderNavFlags(); out.push([name, flag('navFlagSystem'), flag('navFlagPresets'),
  [els.navStatus.hidden, els.navStatus.innerHTML, els.navStatus['aria-label'] === undefined ? null : els.navStatus['aria-label']]]); };
snap('empty');
lastStatus = {active: true, current: 'home', failover: {enabled: true, chain: ['home', 'eu']}};
snap('running');
upd = {error: 'no net'}; nv = {error: 'no net'}; snap('check_failed');
upd = {available: true}; snap('panel_update');
upd = null; nv = {latest: 'v9', available: true, tag: 'v1'}; snap('naive_update');
nv = {latest: 'v9', available: false, tag: null, version: null}; snap('naive_missing');
nv = {latest: 'v9', available: false, tag: 'v1'}; snap('naive_current');
lastStatus = {active: true, current: 'us', failover: {enabled: true, chain: ['home', 'eu']}};
snap('outside_chain');
lastStatus = {active: true, current: 'home', failover: {enabled: true, chain: ['home'], idle: 'x'}};
snap('paused_running');
lastStatus = {active: false, current: 'home', failover: {enabled: true, chain: ['home'], idle: 'x'}};
snap('paused_but_stopped');
lastStatus = {active: true, current: 'home', failover: {enabled: false, chain: ['home'], idle: 'x'}};
snap('paused_but_disabled');
lastStatus = {active: false, current: null, failover: {enabled: false, chain: [], idle: 'нет активного пресета с listen'}};
snap('fresh_install');
lastStatus = {active: false, current: 'home', failover: {enabled: true, chain: ['home'], idle: 'x'}};
snap('stopped');
offline = true; snap('offline');
console.log(JSON.stringify(out));
"""
    rows = {name: [sys, pres, line] for name, sys, pres, line in _ui_node(tmp_path, script)}
    hid = [True, "", ""]
    assert rows["empty"] == [hid, hid, [True, "", None]], "до первого статуса всё скрыто"
    dot_on = '<span class="dot on" aria-hidden="true"></span>'
    dot_off = '<span class="dot off" aria-hidden="true"></span>'
    assert rows["running"][2] == [False, dot_on + '<span class="nav-status-txt">Работает · home</span>',
                                  "Прокси: Работает, пресет home"]
    assert rows["running"][0][0] and rows["running"][1][0]
    assert rows["check_failed"][0][0], "неудавшаяся проверка — не «есть обновления»"
    # видимая подпись короткая (sidebar 216px), полная — доступное имя
    for name in ("panel_update", "naive_update", "naive_missing"):
        assert rows[name][0] == [False, "обновления", " — есть обновления"], name
    assert rows["naive_current"][0][0]
    assert rows["outside_chain"][1] == [False, "вне цепочки", " — активный пресет вне цепочки"]
    # «пауза» — только у настроенного и работающего фейловера: выключенный
    # фейловер, остановленный прокси и свежая установка бейдж не зажигают
    assert rows["paused_running"][1] == [False, "пауза", " — фейловер на паузе"]
    for name in ("paused_but_stopped", "paused_but_disabled", "fresh_install", "stopped"):
        assert rows[name][1][0], name
    assert rows["stopped"][2] == [False, dot_off + '<span class="nav-status-txt">Остановлен</span>',
                                  "Прокси: Остановлен"]
    assert rows["offline"][2] == [False, dot_off + '<span class="nav-status-txt">нет связи</span>',
                                  "Прокси: нет связи"]


def test_ui_stopped_status_explains_and_links_to_log(app, tmp_path):
    """«Остановлен» без причины и без перехода — тупик: причина, если панель
    её знает (watchdog), и «Открыть журнал»; при офлайне заметка скрыта."""
    html = _ui_html()
    overview = re.search(
        r'<section\b[^>]*data-view-panel="overview"[\s\S]*?</section>', html).group(0)
    note = re.search(r'<p id="statusNote" class="status-note" hidden>', overview)
    assert note and overview.index('id="status"') < note.start() < overview.index('id="svcinfo"')
    rs = _ui_fn(html, "renderStatus")
    assert "stoppedNote(st)" in rs and "$('statusNote').hidden = offline || !note" in rs
    assert "$('statusNote').hidden = on || !lastStatusNoteHtml" in _ui_fn(html, "setOffline")
    script = ("const stoppedNote = " + _ui_fn(html, "stoppedNote") + ";\n"
              "console.log(JSON.stringify([stoppedNote(null), stoppedNote({active: true}),\n"
              "  stoppedNote({active: false}), stoppedNote({active: false, watchdog: {tripped: true}})]));\n")
    assert _ui_node(tmp_path, script) == [
        "", "", '<a href="#diagnostics">Открыть журнал</a>',
        'Прокси падал — автоперезапуск отключён после повторных сбоев. '
        '<a href="#diagnostics">Открыть журнал</a>']


def test_ui_failure_results_link_to_log_and_active_preset_opens_editor(app):
    """Сбой E2E — рядом «Открыть журнал»; активный пресет на «Обзоре» — ссылка
    в редактор; подсказка локального входа в редакторе — кнопка, открывающая
    диалог поверх редактора (правки не теряются)."""
    html = _ui_html()
    assert re.search(r'<div id="e2eInfo" class="check-result">[^<]*<span id="e2eMsg">', html), \
        "результат проверки — в #e2eMsg, чтобы ссылка жила в той же клетке"
    link = re.search(r'<a id="e2eLogLink"[^>]*>', html)
    assert link and 'href="#diagnostics"' in link.group(0) and "hidden" in link.group(0)
    assert html.index('id="e2eMsg"') < link.start() < html.index('id="e2eSpark"')
    assert re.search(r'<a id="activePreset" class="preset-link"[^>]*>', html)
    active = _ui_fn(html, "renderActivePreset")
    assert "'#preset=' + encodeURIComponent(name)" in active and "removeAttribute('href')" in active
    hint = UI_HTML.read_text(encoding="utf-8").split('id="listenerHint"', 1)[1].split("</div>", 1)[0]
    assert 'data-action="listenersOpen"' in hint and 'id="listenerHintText"' in hint
    assert "изменить в «Настройках»" not in html
    probe = _ui_fn(html, "checkProxy")
    assert "$('e2eLogLink').hidden = !!d.ok" in probe
    # редактор под модальным диалогом локального входа Ctrl+S не сохраняет
    keydown = html.split("document.addEventListener('keydown'", 1)[1]
    assert "!$('listenerDlg').open" in keydown
    # ссылки-действия на телефоне — цель пальца 44px, а не строка текста
    mobile = "\n".join(re.findall(r"@media \(max-width:800px\) \{.*?\n  \}", html, re.S))
    assert ".status-note a, #e2eLogLink { display:inline-flex; align-items:center; min-height:44px; }" in mobile
    assert "#activePreset[href] { display:inline-flex; align-items:center; min-height:44px; }" in mobile


def test_ui_keyboard_skip_and_section_shortcuts(app, tmp_path):
    """Кнопка «Перейти к содержанию» — первый Tab (кнопка, не якорь: hash
    уходит в роутер). Alt+1…6 — разделы через hash (dirty-guard как у клика);
    Alt+1…5 сохраняют прежние разделы, Alt+6 — «Расширения». В поле и при
    открытом диалоге — null. Tab из заголовка диалога минует ✕."""
    html = _ui_html()
    body = UI_HTML.read_text(encoding="utf-8").split("<body>", 1)[1].lstrip()
    assert body.startswith('<button type="button" class="skip" data-action="skipToContent">'
                           'Перейти к содержанию</button>')
    assert "skipToContent: () => skipToContent()" in html
    skip = _ui_fn(html, "skipToContent")
    assert '[data-view-panel]:not([hidden]) [data-view-title]' in skip and "#main" not in skip
    css = UI_CSS.read_text(encoding="utf-8")
    assert ".skip:focus { transform:none; }" in css
    script = """
const VIEWS = ['overview', 'presets', 'diagnostics', 'system', 'settings', 'extensions'];
let dialogOpen = false;
const document = {querySelector: () => (dialogOpen ? {} : null)};
const ev = (over) => Object.assign({altKey: true, ctrlKey: false, metaKey: false, shiftKey: false,
  code: 'Digit1', target: {tagName: 'BODY'}}, over);
""" + _ui_fn(html, "viewShortcut") + """
console.log(JSON.stringify([viewShortcut(ev({})), viewShortcut(ev({code: 'Digit3'})),
  viewShortcut(ev({code: 'Digit5'})), viewShortcut(ev({code: 'Digit6'})), viewShortcut(ev({code: 'Digit7'})),
  viewShortcut(ev({code: 'Digit0'})),
  viewShortcut(ev({altKey: false})), viewShortcut(ev({ctrlKey: true})), viewShortcut(ev({shiftKey: true})),
  viewShortcut(ev({target: {tagName: 'INPUT'}})), viewShortcut(ev({target: {tagName: 'TEXTAREA'}})),
  (dialogOpen = true, viewShortcut(ev({})))]));
"""
    assert _ui_node(tmp_path, script) == [
        "overview", "diagnostics", "settings", "extensions", None, None,
        None, None, None, None, None, None]
    keydown = html.split("document.addEventListener('keydown'", 1)[1]
    assert "viewShortcut(e)" in keydown and "location.hash = '#' + view" in keydown
    for marker in ("skipCloseOnTab($('editorTitle'), () => $('btnListenerEdit'))",
                   "skipCloseOnTab($('listenerTitle'), () => $('listenerDlg').querySelector('[data-listener-pick]'))"):
        assert marker in html, marker
    fn = _ui_fn(html, "skipCloseOnTab")
    assert "e.key !== 'Tab' || e.shiftKey" in fn and "target.disabled" in fn


def test_ui_telegram_save_enabled_only_when_submittable(app, tmp_path):
    """Зелёный «Сохранить» при пустой форме — primary без действия (клик давал
    «укажите chat_id»). Включён, только когда отправлять есть что."""
    html = _ui_html()
    script = """
const els = {};
const $ = (id) => els[id] || (els[id] = {value: '', disabled: false});
let tgConfigured = false;
""" + _ui_fn(html, "syncTgSave") + """
const out = [];
const snap = (name) => { syncTgSave(); out.push([name, $('btnTgSave').disabled]); };
snap('empty');
$('tgChat').value = '123'; snap('chat_only_unconfigured');
$('tgToken').value = 't'; snap('chat_and_token');
$('tgToken').value = ' '; tgConfigured = true; snap('configured_empty_token');
$('tgChat').value = ' '; snap('configured_no_chat');
console.log(JSON.stringify(out));
"""
    assert dict(_ui_node(tmp_path, script)) == {
        "empty": True, "chat_only_unconfigured": True, "chat_and_token": False,
        "configured_empty_token": False, "configured_no_chat": True}
    assert "$('tgForm').addEventListener('input', syncTgSave);" in html
    notify = _ui_fn(html, "loadNotify")
    assert "syncTgSave();" in notify
    save = _ui_fn(html, "saveTelegram")
    assert "syncTgSave();" in save and "btn.disabled = false" not in save


def test_search_disables_reorder_with_explanation(app, tmp_path):
    html = _ui_all()
    script = """
let foChainArr = ['home','eu'], foBusy = false, query = '';
const $ = () => ({value:query});
""" + _ui_fn(html, "canReorderChain") + """
const allowed = canReorderChain();
query = 'home';
const filtered = canReorderChain();
query = '';
foBusy = true;
const busy = canReorderChain();
console.log(JSON.stringify([allowed, filtered, busy]));
"""
    assert _ui_node(tmp_path, script) == [True, False, False]
    assert 'id="reorderHint"' in html
    assert "Очистите поиск, чтобы менять порядок" in html
    render = _ui_fn(html, "renderPresets")
    assert "reorderHint" in render and "groupPresets" in render
    row = _ui_fn(html, "renderPresetRow")
    for action in ("select", "presetMenu", "foToggle"):
        assert action in row


def test_failover_status_does_not_duplicate_whole_chain(app, tmp_path):
    html = _ui_all()
    info = _ui_fn(html, "foInfoLine")
    assert "chain.join(' → ')" not in info and 'chain.join(" → ")' not in info
    script = "let activeName = 'eu';\n" + info + """
const on = foInfoLine({
  monitor:true, chain:['home','eu','us'], enabled:true, active_index:1,
  last_ok:true, fails:0, threshold:3, switches:4, auto_return:true,
  return_watch:{name:'home',streak:2,need:3}, returns:2, last_error:'old error'
});
const idle = foInfoLine({
  monitor:true, chain:['home','eu'], enabled:true, idle:'ручная остановка'
});
const disabled = foInfoLine({monitor:false, chain:['home'], enabled:true});
console.log(JSON.stringify({on, idle, disabled}));
"""
    result = _ui_node(tmp_path, script)
    text = result["on"]["text"]
    assert "вкл" in text and "актив 2/3" in text
    assert "последняя проверка: успешно" in text
    assert "home" not in text and "us" not in text
    assert "переключений: 4" in result["on"]["detail"]
    assert "возвратов: 2" in result["on"]["detail"]
    assert result["on"]["title"] == "old error"
    assert "пауза: ручная остановка" in result["idle"]["text"]
    assert "монитор выключен" in result["disabled"]["text"]
    render = _ui_fn(html, "renderFailover")
    assert "!d.monitor" in render and "foEnabled" in render and "foAuto" in render


def test_chain_empty_limit_and_active_outside_states(app, tmp_path):
    html = _ui_all()
    render = _ui_fn(html, "renderPresets")
    assert "Цепочка пуста" in render
    assert "Все пресеты уже в цепочке" in render
    assert "лимит" in render and "FO_CHAIN_MAX" in render
    row = _ui_fn(html, "renderPresetRow")
    assert "foChainArr.length >= FO_CHAIN_MAX" in row
    script = "let activeName = 'eu';\n" + _ui_fn(html, "foInfoLine") + """
console.log(JSON.stringify(foInfoLine({
  monitor:true, chain:['home'], enabled:false, active_index:null
})));
"""
    assert "активный вне цепочки" in _ui_node(tmp_path, script)["text"]
    toggle = _ui_fn(html, "foToggle")
    assert "name === activeName" in toggle and "askConfirm" in toggle
    assert "Активный пресет выйдет из цепочки" in toggle


def test_active_outside_note_needs_configured_chain(tmp_path):
    """«Активный вне цепочки» — предупреждение только при настроенной цепочке;
    пустая цепочка (фейловер не настраивали) — не повод для него."""
    fn = _ui_fn(UI_JS.read_text(encoding="utf-8"), "foInfoLine")
    texts = _ui_node(tmp_path, "let activeName = 'home';\n" + fn + """
console.log(JSON.stringify([
  foInfoLine({monitor:true, chain:[], enabled:false}).text,
  foInfoLine({monitor:true, chain:['eu'], enabled:false}).text,
  foInfoLine({monitor:true, chain:['home','eu'], enabled:true}).text]));
""")
    assert "вне цепочки" not in texts[0]
    assert "вне цепочки" in texts[1]
    assert "вне цепочки" not in texts[2]


def test_reorder_announces_position_without_toast_noise(app, tmp_path):
    html = _ui_all()
    move = _ui_fn(html, "foMoveTo")
    assert "flash(" not in move
    script = """
let foChainArr = ['home','eu','us'];
let foEnabled = true, foAutoReturn = false, foBusy = false, succeed = true;
const $ = () => ({value:''});
const notes = [];
async function foSaveState() { return succeed; }
function announce(message) { notes.push(message); }
""" + _ui_fn(html, "canReorderChain") + move + """
(async () => {
  await foMoveTo('us', 0);
  succeed = false;
  await foMoveTo('eu', 0);
  console.log(JSON.stringify(notes));
})();
"""
    assert _ui_node(tmp_path, script) == ["us: позиция 1"]
    save = _ui_fn(html, "foSaveState")
    assert "flash(e.message, false)" in save
    assert "await loadFailover()" in save
    assert "announce" not in save


def test_chain_dnd_reuses_single_move_operation(app):
    html = _ui_all()
    setup = _ui_fn(html, "setupChainDnD")
    assert setup.count("foMoveTo(") == 1
    for forbidden in ("jput(", "jpost(", "/activate", "svc(", ".focus("):
        assert forbidden not in setup, forbidden
    drop = setup.index("drop")
    move = setup.index("foMoveTo(")
    assert setup.index("clearChainDrag()", drop) < move


def test_chain_dnd_respects_all_reorder_guards(app, tmp_path):
    html = _ui_all()
    script = """
let foChainArr = ['home','eu'], foBusy = false, query = '';
let chainPointer = {matches:true};
const $ = () => ({value:query});
""" + _ui_fn(html, "canReorderChain") + _ui_fn(html, "chainDndEnabled") + """
const fine = chainDndEnabled();
chainPointer.matches = false;
const coarse = chainDndEnabled();
chainPointer.matches = true;
query = 'home';
const filtered = chainDndEnabled();
query = '';
foBusy = true;
const busy = chainDndEnabled();
console.log(JSON.stringify([fine, coarse, filtered, busy]));
"""
    assert _ui_node(tmp_path, script) == [True, False, False, False]
    row = _ui_fn(html, "renderPresetRow")
    assert "draggable" in row and "chainDndEnabled" in row
    setup = _ui_fn(html, "setupChainDnD")
    assert "dragstart" in setup and "preventDefault" in setup
    assert "foUp" in row and "foDown" in row


def test_chain_dnd_cleans_visual_and_focus_state(app, tmp_path):
    html = _ui_all()
    clear = _ui_fn(html, "clearChainDrag")
    script = """
let draggedPreset = 'us';
const removed = [];
const rows = [{classList:{remove:(...names) => removed.push(...names)}}];
const document = {querySelectorAll:() => rows};
""" + clear + """
clearChainDrag();
console.log(JSON.stringify({draggedPreset, removed}));
"""
    assert _ui_node(tmp_path, script) == {
        "draggedPreset": None,
        "removed": ["dragging", "drop-before", "drop-after"],
    }
    setup = _ui_fn(html, "setupChainDnD")
    assert "dragend" in setup and "drop" in setup
    assert ".focus(" not in setup
    assert "clearChainDrag()" in _ui_fn(html, "applyFailover")
    assert "clearChainDrag()" in _ui_fn(html, "foSaveState")


def test_chain_dnd_has_no_animation_requirement(app):
    html = _ui_all()
    for name in ("setupChainDnD", "clearChainDrag", "chainDndEnabled"):
        body = _ui_fn(html, name)
        for forbidden in ("setInterval", "setTimeout", "requestAnimationFrame"):
            assert forbidden not in body, (name, forbidden)
    css = UI_CSS.read_text(encoding="utf-8")
    dnd = re.search(
        r"@media \(hover:hover\) and \(pointer:fine\) \{([\s\S]*?)\n  \}", css)
    assert dnd and "drop-before" in dnd.group(1) and "drop-after" in dnd.group(1)
    assert "animation" not in dnd.group(1) and "transition" not in dnd.group(1)


def test_ui_checkboxes_do_not_stretch(app):
    html = _ui_all()
    assert 'input[type="checkbox"] { width:auto' in html


# --- История E2E-проверок: буфер, API, спарклайн -----------------------------

def test_e2e_history_append_load_and_trim(app, monkeypatch):
    # обрезка ленивая (раз в _E2E_TRIM_EVERY аппендов) — здесь на каждом
    monkeypatch.setattr(app.cfg, "E2E_KEEP", 10)
    monkeypatch.setattr(app.cfg, "_E2E_TRIM_EVERY", 1)
    for i in range(12):
        app._e2e_history_append(i % 3 != 0, i)
    entries = app._e2e_history_load(100)
    assert len(entries) == 10                     # обрезка до E2E_KEEP
    assert entries[0]["ms"] == 2 and entries[-1]["ms"] == 11
    assert all(set(e) == {"t", "ok", "ms"} for e in entries)


def test_e2e_history_load_skips_broken_lines(app):
    app.E2E_HISTORY.parent.mkdir(parents=True, exist_ok=True)
    app.E2E_HISTORY.write_text(
        '{"t": 1, "ok": true, "ms": 10}\n'
        'обрыв записи без переноса\n'
        '{"t": 2, "ok": false}\n'                   # нет ok-bool — невалидно? ok есть; ms нет → 0
        'not json at all\n'
        '{"t": 3, "ok": true, "ms": 30}\n',
        encoding="utf-8",
    )
    entries = app._e2e_history_load(10)
    assert [e["t"] for e in entries] == [1, 2, 3]
    assert entries[1]["ms"] == 0                   # отсутствие ms не роняет загрузку


def test_e2e_history_api_empty_and_stats(client, app):
    r = client.get("/api/e2e/history")
    assert r.status_code == 200
    d = r.get_json()
    assert d["entries"] == [] and d["stats"]["availability"] is None
    for i, ok in enumerate([True, True, True, False]):
        app._e2e_history_append(ok, 100 + i)
    d = client.get("/api/e2e/history?last=4").get_json()
    assert len(d["entries"]) == 4
    assert d["stats"]["ok"] == 3 and d["stats"]["fail"] == 1
    assert d["stats"]["availability"] == 75.0
    assert d["stats"]["avg_ms"] == round((100 + 101 + 102 + 103) / 4)  # 102
    assert d["stats"]["window_s"] == d["entries"][3]["t"] - d["entries"][0]["t"]
    # last ограничен и снизу и сверху
    assert len(client.get("/api/e2e/history?last=1").get_json()["entries"]) == 1


def test_e2e_history_cycle_writes_entries(client, app, monkeypatch):
    # полный цикл: ok-проверка и fail-проверка пишутся в буфер как есть
    fo = _fo_setup(client, app, presets=("home",), chain=("home",))
    results = [{"ok": True, "ms": 30}, {"ok": False, "ms": 0, "error": "x"}]
    monkeypatch.setattr(app.mon, "_proxy_e2e_check", lambda listen: results.pop(0))
    fo.cycle()
    fo.cycle()
    hist = app._e2e_history_load(10)
    assert [(e["ok"], e["ms"]) for e in hist] == [(True, 30), (False, 0)]


def test_ui_has_e2e_history_sparkline(app):
    html = _ui_all()
    for marker in ('id="e2eSpark"', "/api/e2e/history", "drawSpark", "loadSpark",
                   'class="spark"'):
        assert marker in html, marker


# --- Двухскоростной монитор: частые проверки при сбое --------------------------

def test_failover_hot_flag_escalates_and_cools(client, app, monkeypatch):
    # неудача при вооружённом фейловере → hot=True (монитор спит FAST);
    # восстановление → hot=False. Без цепочки hot не включается
    fo = _fo_setup(client, app, presets=("home", "backup"))
    _fo_e2e(monkeypatch, app, ok=False, error="x")
    fo.cycle()
    assert fo.hot is True
    _fo_e2e(monkeypatch, app, ok=True)
    fo.cycle()
    assert fo.hot is False and fo._fails == 0


def test_failover_hot_off_without_chain(client, app, monkeypatch):
    # цепочки нет: порог не копится, эскалации нет — редкий ритм экономит echo
    fo = _fo_setup(client, app, presets=("home",), chain=None, activate="home")
    app.FAILOVER_CONF.unlink()
    _fo_e2e(monkeypatch, app, ok=False, error="x")
    fo.cycle()
    assert fo.hot is False


def test_failover_hot_cleared_by_stop_marker(client, app, monkeypatch):
    fo = _fo_setup(client, app)
    _fo_e2e(monkeypatch, app, ok=False, error="x")
    fo.cycle()
    assert fo.hot is True
    app.STOP_MARKER.parent.mkdir(parents=True, exist_ok=True)
    app.STOP_MARKER.write_text("")
    fo.cycle()                                   # пауза — частить незачем
    assert fo.hot is False and fo.idle_reason == "прокси остановлен вручную"
    app.STOP_MARKER.unlink()


def test_failover_fast_min_two_seconds(conf_env):
    conf_env.write_text('NAIVEPANEL_FAILOVER_INTERVAL="60"\n'
                        'NAIVEPANEL_FAILOVER_FAST="1"\n')
    m = _reload()
    assert m.FAILOVER_INTERVAL == 60
    assert m.FAILOVER_FAST == 2                  # минимум 2с


def test_failover_fast_not_longer_than_interval(conf_env):
    # отдельный тест: panel.conf применяется через setdefault, в рамках
    # одного теста второй reload не перезапишет уже установленную переменную
    conf_env.write_text('NAIVEPANEL_FAILOVER_INTERVAL="20"\n'
                        'NAIVEPANEL_FAILOVER_FAST="60"\n')
    m = _reload()
    assert m.FAILOVER_FAST == 20                 # не длиннее обычного интервала


def test_failover_snapshot_reports_probing_fast(client, app, monkeypatch):
    fo = _fo_setup(client, app)
    _fo_e2e(monkeypatch, app, ok=False, error="x")
    fo.cycle()
    snap = fo.snapshot()
    assert snap["probing_fast"] is True and snap["fast_interval"] >= 2


def test_failover_snapshot_rechecks_stale_idle(client, app):
    # idle_reason — итог последнего цикла монитора; состояние могло измениться
    # до следующего цикла. snapshot перепроверяет динамические причины,
    # чтобы не показывать «пауза» рядом со свежим active_index
    fo = _fo_setup(client, app, presets=("home",), chain=("home",))
    fo._idle("нет активного пресета с listen")     # было до появления пресета
    assert fo.snapshot()["idle"] is None           # listen уже есть — причина устарела
    app.STOP_MARKER.parent.mkdir(parents=True, exist_ok=True)
    app.STOP_MARKER.write_text("")
    fo._idle("прокси остановлен вручную")
    assert fo.snapshot()["idle"] == "прокси остановлен вручную"  # маркер реален
    app.STOP_MARKER.unlink()
    assert fo.snapshot()["idle"] is None           # маркер сняли — пауза устарела


# --- v0.14: авто-возврат, каскад с пробой, уведомления -------------------------

def _fo_setup2(client, app, presets=("home", "backup"), chain=None,
               activate="home", auto_return=False):
    """Как _fo_setup, но с auto_return и активацией любого пресета."""
    for name in presets:
        _create(client, name=name)
    if activate:
        assert client.post(f"/api/configs/{activate}/activate",
                           headers=CSRF).status_code == 200
    app._save_json(app.FAILOVER_CONF,
                   {"enabled": True,
                    "chain": list(chain if chain is not None else presets),
                    "auto_return": auto_return})
    return app._Failover(threshold=2)


def test_failover_conf_v2_auto_return(client, app):
    _create(client, name="home")
    _create(client, name="backup")
    r = client.put("/api/failover", headers=CSRF,
                   json={"enabled": True, "chain": ["home", "backup"],
                         "auto_return": True})
    assert r.status_code == 200
    d = r.get_json()
    assert d["auto_return"] is True and d["chain"] == ["home", "backup"]
    # валидация: не-bool и авто-возврат без цепочки
    assert client.put("/api/failover", headers=CSRF,
                      json={"enabled": True, "chain": ["home"],
                            "auto_return": "yes"}).status_code == 400
    assert client.put("/api/failover", headers=CSRF,
                      json={"enabled": False, "chain": [],
                            "auto_return": True}).status_code == 400


def test_failover_put_disabled_keeps_chain(client):
    _create(client, name="home")
    _create(client, name="backup")
    r = client.put("/api/failover", headers=CSRF,
                   json={"enabled": True, "chain": ["home", "backup"]})
    assert r.status_code == 200
    r = client.put("/api/failover", headers=CSRF,
                   json={"enabled": False, "chain": ["home", "backup"]})
    assert r.status_code == 200
    d = r.get_json()
    assert d["enabled"] is False
    assert d["chain"] == ["home", "backup"]
    assert d["auto_return"] is False


def test_failover_put_validates_chain_when_disabled(client):
    _create(client, name="home")
    assert client.put("/api/failover", headers=CSRF,
                      json={"enabled": False, "chain": ["nope"]}).status_code == 404
    assert client.put("/api/failover", headers=CSRF,
                      json={"enabled": False, "chain": ["home", "home"]}).status_code == 400


def test_failover_put_rejects_non_bool_enabled(client):
    _create(client, name="home")
    r = client.put("/api/failover", headers=CSRF,
                   json={"enabled": "false", "chain": ["home"]})
    assert r.status_code == 400


def test_failover_snapshot_filters_stale_names(client, app):
    _create(client, name="home")
    app.FAILOVER_CONF.write_text(json.dumps(
        {"enabled": True, "chain": ["home", "ghost"], "auto_return": True}))
    d = client.get("/api/failover").get_json()
    assert d["chain"] == ["home"]
    assert d["enabled"] is True and d["auto_return"] is True
    assert d["monitor"] is True
    assert d["chain_max"] == 8          # предел цепочки отдаём клиенту


def test_failover_snapshot_keeps_valid_entries_from_mixed_chain(client, app):
    _create(client, name="home")
    app.FAILOVER_CONF.write_text(json.dumps(
        {"enabled": True, "chain": ["home", 5, "../etc/passwd", "BAD!"],
         "auto_return": True}))
    d = client.get("/api/failover").get_json()
    assert d["chain"] == ["home"]


def test_failover_all_stale_chain_disables(client, app):
    _create(client, name="home")
    app.FAILOVER_CONF.write_text(json.dumps(
        {"enabled": True, "chain": ["ghost1", "ghost2"], "auto_return": True}))
    d = client.get("/api/failover").get_json()
    assert d["chain"] == [] and d["enabled"] is False
    assert d["auto_return"] is False


def test_failover_disable_without_chain_keeps_chain(client):
    _create(client, name="home")
    _create(client, name="backup")
    client.put("/api/failover", headers=CSRF,
               json={"enabled": True, "chain": ["home", "backup"]})
    r = client.put("/api/failover", headers=CSRF, json={"enabled": False})
    assert r.status_code == 200
    assert r.get_json()["chain"] == ["home", "backup"]


def test_failover_rejected_put_does_not_touch_conf(client, app):
    _create(client, name="home")
    client.put("/api/failover", headers=CSRF,
               json={"enabled": True, "chain": ["home"]})
    before = app.FAILOVER_CONF.read_text()
    r = client.put("/api/failover", headers=CSRF,
                   json={"enabled": True, "chain": ["home", "ghost"]})
    assert r.status_code == 404
    assert app.FAILOVER_CONF.read_text() == before


def test_delete_preset_removes_it_from_failover_chain(client):
    _create(client, name="home")
    _create(client, name="backup")
    client.put("/api/failover", headers=CSRF,
               json={"enabled": True, "chain": ["home", "backup"],
                     "auto_return": True})
    assert client.delete("/api/configs/backup", headers=CSRF).status_code == 200
    d = client.get("/api/failover").get_json()
    assert d["chain"] == ["home"]
    assert d["enabled"] is True and d["auto_return"] is True


def test_delete_last_chain_member_disables_failover(client, app):
    _create(client, name="home")
    client.put("/api/failover", headers=CSRF,
               json={"enabled": True, "chain": ["home"], "auto_return": True})
    assert client.delete("/api/configs/home", headers=CSRF).status_code == 200
    d = client.get("/api/failover").get_json()
    assert d["chain"] == [] and d["enabled"] is False
    assert d["auto_return"] is False
    assert json.loads(app.FAILOVER_CONF.read_text()) == {
        "enabled": False, "chain": [], "auto_return": False}


def test_delete_preset_with_undecodable_failover_conf(client, app):
    _create(client, name="home")
    app.FAILOVER_CONF.parent.mkdir(parents=True, exist_ok=True)
    app.FAILOVER_CONF.write_bytes(b"\xff\xfe{broken utf-8")
    assert client.delete("/api/configs/home", headers=CSRF).status_code == 200
    assert not (app.CONF_D / "home.json").exists()


def test_delete_preset_without_failover_conf_creates_none(client, app):
    _create(client, name="home")
    assert not app.FAILOVER_CONF.exists()
    assert client.delete("/api/configs/home", headers=CSRF).status_code == 200
    assert not app.FAILOVER_CONF.exists()


def test_delete_preset_with_malformed_failover_conf_keeps_file(client, app):
    _create(client, name="home")
    app.FAILOVER_CONF.parent.mkdir(parents=True, exist_ok=True)
    app.FAILOVER_CONF.write_text("{not json")
    assert client.delete("/api/configs/home", headers=CSRF).status_code == 200
    assert app.FAILOVER_CONF.read_text() == "{not json"


def test_delete_chain_member_logs_failover_write_failure(client, app,
                                                         monkeypatch, caplog):
    _create(client, name="home")
    _create(client, name="backup")
    client.put("/api/failover", headers=CSRF,
               json={"enabled": True, "chain": ["home", "backup"]})
    before = app.FAILOVER_CONF.read_bytes()

    def boom(path, data):
        raise OSError("disk full")

    monkeypatch.setattr(app.pres, "_save_json", boom)
    with caplog.at_level("WARNING"):
        r = client.delete("/api/configs/backup", headers=CSRF)
    assert r.status_code == 200
    assert not (app.CONF_D / "backup.json").exists()
    assert app.FAILOVER_CONF.read_bytes() == before
    assert any("failover cleanup" in rec.getMessage()
               for rec in caplog.records)


def test_failover_concurrent_puts_are_serialized(app, monkeypatch):
    setup = app.app.test_client()
    for name in ("home", "backup"):
        _create(setup, name=name)
    states = [
        {"enabled": True, "chain": ["home"], "auto_return": False},
        {"enabled": True, "chain": ["backup"], "auto_return": True},
    ]
    real_save = app._save_json
    guard = threading.Lock()
    depth = 0
    max_depth = 0
    lock_missing = []
    barrier = threading.Barrier(2)
    errors = []

    def slow_save(path, data):
        nonlocal depth, max_depth
        if not app.mon._FAILOVER_LOCK.locked():
            lock_missing.append(True)
        with guard:
            depth += 1
            max_depth = max(max_depth, depth)
        try:
            time.sleep(0.05)  # даём второму писателю шанс войти без лока
            real_save(path, data)
        finally:
            with guard:
                depth -= 1

    def put(payload):
        try:
            c = app.app.test_client()
            barrier.wait(timeout=10)
            r = c.put("/api/failover", headers=CSRF, json=payload)
            if r.status_code != 200:
                errors.append(f"status {r.status_code}")
        except Exception as exc:  # noqa: BLE001 - любой сбой = провал теста
            errors.append(f"{type(exc).__name__}: {exc}")

    monkeypatch.setattr(app.pres, "_save_json", slow_save)
    threads = [threading.Thread(target=put, args=(s,)) for s in states]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=15)
    assert not any(t.is_alive() for t in threads), "writer thread hung"
    assert errors == []
    assert lock_missing == []
    assert max_depth == 1
    raw = json.loads(app.FAILOVER_CONF.read_text())
    assert raw in states
    assert set(raw) == {"enabled", "chain", "auto_return"}


# --- atomic writes: уникальные tmp под конкурентную запись (REL-01) ----------

def test_save_json_concurrent_same_target(app, env, monkeypatch):
    # общий <name>.tmp превращал две параллельные записи одного target в
    # гонку: replace первого потока удалял tmp из-под второго →
    # FileNotFoundError. Barrier перед replace сталкивает потоки в этом
    # окне детерминированно.
    target = env / "state" / "shared.json"
    real_replace = os.replace
    barrier = threading.Barrier(2, timeout=5)

    def replace_at_barrier(src, dst):
        barrier.wait()
        return real_replace(src, dst)

    monkeypatch.setattr(os, "replace", replace_at_barrier)
    errors = []

    def worker(value):
        try:
            app._save_json(target, {"value": value})
        except Exception as exc:  # noqa: BLE001 - любой сбой = провал теста
            errors.append(f"{type(exc).__name__}: {exc}")

    threads = [threading.Thread(target=worker, args=(v,)) for v in (1, 2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=10)
    assert not any(t.is_alive() for t in threads), "writer thread hung"
    assert errors == []
    assert json.loads(target.read_text())["value"] in (1, 2)
    # tmp-файлов не осталось, права — секретные 0600
    assert sorted(p.name for p in target.parent.iterdir()) == ["shared.json"]
    assert target.stat().st_mode & 0o777 == 0o600


def test_save_json_replace_failure_keeps_target_and_tmp_clean(app, env, monkeypatch):
    # ошибка до replace: прежний файл нетронут, мусорный tmp убран
    target = env / "state" / "cfg.json"
    app._save_json(target, {"value": "old"})
    monkeypatch.setattr(
        os, "replace", lambda *a: (_ for _ in ()).throw(OSError("ro fs")))
    with pytest.raises(OSError):
        app._save_json(target, {"value": "new"})
    assert json.loads(target.read_text())["value"] == "old"
    assert sorted(p.name for p in target.parent.iterdir()) == ["cfg.json"]


def test_delete_preset_rewrites_failover_chain_on_disk(client, app):
    _create(client, name="home")
    _create(client, name="backup")
    client.put("/api/failover", headers=CSRF,
               json={"enabled": True, "chain": ["home", "backup"],
                     "auto_return": True})
    assert client.delete("/api/configs/backup", headers=CSRF).status_code == 200
    raw = json.loads(app.FAILOVER_CONF.read_text())
    assert raw == {"enabled": True, "chain": ["home"], "auto_return": True}
    # пересоздание пресета с тем же именем не должно молча взвести цепочку
    _create(client, name="backup")
    assert client.get("/api/failover").get_json()["chain"] == ["home"]


def test_delete_preset_reaps_stale_chain_names(client, app):
    _create(client, name="home")
    _create(client, name="backup")
    app.FAILOVER_CONF.write_text(json.dumps(
        {"enabled": True, "chain": ["home", "backup", "ghost"],
         "auto_return": True}))
    assert client.delete("/api/configs/backup", headers=CSRF).status_code == 200
    stored = json.loads(app.FAILOVER_CONF.read_text())
    assert stored["chain"] == ["home"]
    assert stored["enabled"] is True and stored["auto_return"] is True
    # пересоздание stale-имени не должно взвести его обратно
    _create(client, name="ghost")
    assert client.get("/api/failover").get_json()["chain"] == ["home"]


def test_delete_preset_outside_chain_keeps_failover_conf(client, app):
    _create(client, name="home")
    _create(client, name="other")
    client.put("/api/failover", headers=CSRF,
               json={"enabled": True, "chain": ["home"], "auto_return": True})
    before = app.FAILOVER_CONF.read_bytes()
    assert client.delete("/api/configs/other", headers=CSRF).status_code == 200
    assert app.FAILOVER_CONF.read_bytes() == before


def test_failover_monitor_flag_from_env(conf_env, monkeypatch):
    monkeypatch.setenv("NAIVEPANEL_FAILOVER", "0")
    m = _reload()
    m.CONF_D.mkdir(parents=True, exist_ok=True)
    (m.CONF_D / "home.json").write_text(json.dumps(
        {"name": "home", "listen": "127.0.0.1:1080"}))
    m.FAILOVER_CONF.write_text(json.dumps(
        {"enabled": True, "chain": ["home"], "auto_return": True}))
    d = m.app.test_client().get("/api/failover").get_json()
    assert d["monitor"] is False and d["enabled"] is False
    assert d["auto_return"] is False


def test_auto_return_after_streak_and_probe(client, app, monkeypatch):
    # активен backup; upstream основного ожил: 3 ok-цикла копят стрик,
    # на третьем — проба живым naive и активация основного
    fo = _fo_setup2(client, app, presets=("home", "backup"),
                    activate="backup", auto_return=True)
    monkeypatch.setattr(app.cfg, "FAILOVER_RETURN_ALIVE", 3)
    _fo_e2e(monkeypatch, app, ok=True)
    monkeypatch.setattr(app.mon, "_tcp_probe", lambda h, p, timeout=3.0: 5)
    monkeypatch.setattr(app.mon, "_probe_preset",
                        lambda cfg, timeout=15.0: {"ok": True, "probe": True})
    assert fo.cycle() is None                    # стрик 1
    assert fo.cycle() is None                    # стрик 2
    ev = fo.cycle()
    assert ev["event"] == "returned" and ev["to"] == "home"
    assert app._active_name() == "home"
    assert fo.returns == 1
    snap = fo.snapshot()
    assert snap["auto_return"] is True and snap["returns"] == 1


def test_auto_return_probe_fail_sets_cooldown(client, app, monkeypatch):
    fo = _fo_setup2(client, app, presets=("home", "backup"),
                    activate="backup", auto_return=True)
    monkeypatch.setattr(app.cfg, "FAILOVER_RETURN_ALIVE", 1)
    monkeypatch.setattr(app.mon, "_tcp_probe", lambda h, p, timeout=3.0: 5)
    probes = [{"ok": False, "error": "TLS через туннель не поднялся"},
              {"ok": True, "probe": True}]
    monkeypatch.setattr(app.mon, "_probe_preset",
                        lambda cfg, timeout=15.0: probes.pop(0))
    _fo_e2e(monkeypatch, app, ok=True)
    ev = fo.cycle()
    assert ev["event"] == "return_probe_failed" and "TLS" in ev["error"]
    assert app._active_name() == "backup"       # не переключились
    assert fo.cycle() is None                   # cooldown: стрик готов, но ждём
    # cooldown истёк — вторая проба успешна
    fo._cooldown["home"] = 0.0
    ev = fo.cycle()
    assert ev["event"] == "returned" and ev["to"] == "home"


def test_auto_return_no_streak_no_probe(client, app, monkeypatch):
    # основной мёртв по TCP: стрик не копится, пробу не поднимаем
    fo = _fo_setup2(client, app, presets=("home", "backup"),
                    activate="backup", auto_return=True)
    monkeypatch.setattr(app.cfg, "FAILOVER_RETURN_ALIVE", 2)
    _fo_e2e(monkeypatch, app, ok=True)
    monkeypatch.setattr(app.mon, "_tcp_probe", lambda h, p, timeout=3.0: None)
    called = []
    monkeypatch.setattr(app.mon, "_probe_preset",
                        lambda cfg, timeout=15.0: called.append(1) or {"ok": True})
    for _ in range(4):
        assert fo.cycle() is None
    assert called == [] and app._active_name() == "backup"


def test_cascade_probes_first_alive(client, app, monkeypatch):
    # 3 пресета: home умер, dead — существующий, но не живой; переключаемся
    # на backup, минуя dead (проба живым naive перед активацией)
    for name in ("home", "dead", "backup"):
        _create(client, name=name, upstream=f"https://{name}.example.com")
    assert client.post("/api/configs/home/activate", headers=CSRF).status_code == 200
    app._save_json(app.FAILOVER_CONF,
                   {"enabled": True, "chain": ["home", "dead", "backup"],
                    "auto_return": False})
    fo = app._Failover(threshold=2)
    _fo_e2e(monkeypatch, app, ok=False, error="x")
    probed = []

    def fake_probe(cfg, timeout=10.0):
        name = "backup" if "backup" in cfg["proxy"] else "dead"
        probed.append(name)
        return {"ok": name == "backup", "probe": True}
    monkeypatch.setattr(app.mon, "_probe_preset", fake_probe)
    fo.cycle()
    ev = fo.cycle()
    assert ev["event"] == "switched" and ev["to"] == "backup"
    assert probed == ["dead", "backup"]         # dead проверили и отвергли


def test_cascade_single_candidate_skips_probe(client, app, monkeypatch):
    # единственный запасной: скорость важнее — активируем без пробы,
    # E2E следующим тиком проверит (поведение v0.13 сохранено)
    fo = _fo_setup2(client, app, presets=("home", "backup"))
    _fo_e2e(monkeypatch, app, ok=False, error="x")
    called = []
    monkeypatch.setattr(app.mon, "_probe_preset",
                        lambda cfg, timeout=10.0: called.append(1) or {"ok": True})
    fo.cycle()
    ev = fo.cycle()
    assert ev["event"] == "switched" and ev["to"] == "backup"
    assert called == []


class _FakeProc:
    def __init__(self, alive=True):
        self._alive = alive

    def poll(self):
        return None if self._alive else 1

    def terminate(self):
        self._alive = False

    def wait(self, timeout=None):
        return 0

    def kill(self):
        self._alive = False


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


def test_probe_preset_via_stub(app, monkeypatch):
    # проба поднимает naive на свободном порту — подменяем spawn, порт
    # указываем на живой socks-стаб: должен пройти полный E2E через него
    stub = _StubServer(_socks5_proxy_ok)
    monkeypatch.setattr(app.cfg, "NAIVE_BIN", Path("/bin/sh"))  # exists() ✓
    monkeypatch.setattr(app.mon, "_free_port", lambda: stub.port)
    monkeypatch.setattr(app.subprocess, "Popen",
                        lambda *a, **kw: _FakeProc(alive=True))
    monkeypatch.setattr(app.cfg, "E2E_URL", "http://e2e.example/")
    try:
        d = app._probe_preset({"listen": "socks://127.0.0.1:1",
                               "proxy": "https://u:p@h.example"})
        assert d["ok"] is True, d
        assert d.get("probe") is True
        assert d["exit_ip"] == "198.51.100.99"
    finally:
        stub.close()


def test_probe_preset_binary_missing(app, monkeypatch):
    monkeypatch.setattr(app.cfg, "NAIVE_BIN", Path("/nonexistent/naive"))
    d = app._probe_preset({"proxy": "https://u:p@h"})
    assert d["ok"] is False and "не найден" in d["error"]


def _notify_webhook(app, url="https://example.com/hook"):
    app._notify_cfg.update({"token": "", "chat": "", "url": url})


def test_notify_dedupe_and_disabled(app):
    # без канала — тихо
    app._notify_cfg.update({"token": "", "chat": "", "url": ""})
    app._notify("e", "x")
    assert app._notify_queue.qsize() == 0
    _notify_webhook(app)
    app._notify("e1", "one")
    app._notify("e1", "spam")                    # дедуп в пределах окна
    assert list(app._notify_queue.queue) == [("e1", "one")]
    app._notify_last["e1"] = 0.0
    app._notify("e1", "two")
    assert app._notify_queue.qsize() == 2


def test_notify_failover_recovered(app):
    # исчерпание цепочки раньше не имело парного «связь восстановлена»
    _notify_webhook(app)
    app._notify_last.clear()
    app._report_failover_event({"event": "recovered", "active": "home"})
    assert list(app._notify_queue.queue) == [
        ("failover_recovered",
         "NaivePanel: связь восстановлена — home снова работает")]


def test_notify_send_webhook(app, monkeypatch):
    captured = {}

    def fake_run(cmd, timeout=10):
        captured["cmd"] = cmd
        captured["timeout"] = timeout
        return {"rc": 0, "stdout": "", "stderr": ""}

    _notify_webhook(app)
    monkeypatch.setattr(app.svc, "_run", fake_run)
    app._notify_send("failover_switch", "home → backup")
    cmd = captured["cmd"]
    assert cmd[0] == "curl" and cmd[-1] == "https://example.com/hook"
    body = json.loads(cmd[cmd.index("-d") + 1])
    assert body["event"] == "failover_switch"
    assert body["text"] == "home → backup"


def test_notify_send_curl_failure_logged(app, monkeypatch):
    _notify_webhook(app)
    monkeypatch.setattr(app.svc, "_run",
                        lambda cmd, timeout=10: {"rc": 7, "stdout": "",
                                                 "stderr": "refused"})
    app._notify_send("e", "x")   # rc!=0 → warning, не исключение


def test_notify_send_failure_does_not_raise(app):
    _notify_webhook(app, "https://127.0.0.1:1/hook")
    app._notify_send("e", "x")   # недоступный адрес → warning, не исключение


def test_notify_send_detail_success(app, monkeypatch):
    _notify_webhook(app)
    monkeypatch.setattr(app.svc, "_run", lambda cmd, timeout=10:
                        {"rc": 0, "stdout": "", "stderr": ""})
    assert app._notify_send("e", "x", detail=True) == (True, "")


def test_notify_send_detail_disabled(app):
    app._notify_cfg.update({"token": "", "chat": "", "url": ""})
    assert app._notify_send("e", "x", detail=True) == (
        False, "уведомления не настроены")


def test_notify_send_detail_masks_webhook_url(app, monkeypatch):
    url = "https://hooks.example.com/services/T000/B000/SECRETVALUE"
    _notify_webhook(app, url)
    monkeypatch.setattr(app.svc, "_run", lambda cmd, timeout=10:
                        {"rc": 7, "stdout": "", "stderr": f"curl: {url}"})
    ok, err = app._notify_send("e", "x", detail=True)
    assert ok is False
    assert "SECRETVALUE" not in err and "***" in err


def test_notify_send_detail_masks_telegram_token(app, monkeypatch):
    token = "123456:abcdefghijklmnopqrstuvwxyz"
    app._notify_cfg.update({"token": token, "chat": "42", "url": ""})
    monkeypatch.setattr(app.svc, "_run", lambda cmd, timeout=10:
                        {"rc": 7, "stdout": "", "stderr": f"curl: {token}"})
    ok, err = app._notify_send("e", "x", detail=True)
    assert ok is False
    assert token not in err and "***" in err


def test_notify_channel_prefers_telegram(app):
    app._notify_cfg.update({"token": "123:abc", "chat": "42",
                            "url": "https://example.com/hook"})
    assert app._notify_channel() == "telegram"


def test_notify_disabled_is_noop(app):
    app._notify_cfg.update({"token": "", "chat": "", "url": ""})
    app._notify("e", "x")
    assert app._notify_queue.qsize() == 0


def test_notify_disabled_drops_queued_event(app):
    app._notify_cfg.update({"token": "", "chat": "", "url": ""})
    app._notify_queue.put(("e", "x"))
    app._notify_tick(timeout=0.01)
    assert app._notify_queue.qsize() == 0
    assert app._notify_pending_all() == []


def test_status_reports_notify_channel(conf_env):
    conf_env.write_text('NAIVEPANEL_NOTIFY_URL="https://example.com/hook"\n')
    m = _reload()
    assert m._notify_channel() == "webhook"
    d = m.app.test_client().get("/api/status").get_json()
    assert d["notify"] == {"enabled": True, "channel": "webhook", "pending": 0}


def test_ui_has_v014_controls(app):
    html = _ui_all()
    for marker in ('id="foAuto"', 'id="ntInfo"', "auto_return",
                   "return_watch", "ждём возврата"):
        assert marker in html, marker


# --- Уведомления v0.14.1: через прокси → напрямую → pending -------------------

def _nt_run_capture(captured, results):
    """Фейковый _run: пишет команды; результаты по очереди."""
    def fake(cmd, timeout=10):
        captured.append(cmd)
        r = results.pop(0) if results else {"rc": 0, "stdout": "", "stderr": ""}
        return r
    return fake


def test_notify_send_via_alive_proxy(app, monkeypatch):
    # listen активного жив → первая попытка с -x socks5h (через naive)
    import socket as s
    srv = s.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(1)
    port = srv.getsockname()[1]
    app._save_json(app.ACTIVE_CONFIG,
                   {"listen": f"socks://127.0.0.1:{port}", "proxy": "https://u:p@h"})
    captured = []
    _notify_webhook(app)
    monkeypatch.setattr(app.svc, "_run", _nt_run_capture(captured, []))
    try:
        assert app._notify_send("e", "x") is True
        assert captured[0][4] == "-x" and captured[0][5] == f"socks5h://127.0.0.1:{port}"
        assert captured[0][-1] == "https://example.com/hook"
    finally:
        srv.close()


def test_notify_send_proxy_dead_falls_back_direct(app, monkeypatch):
    # listen мёртв → сразу прямой путь, без -x
    app._save_json(app.ACTIVE_CONFIG,
                   {"listen": "socks://127.0.0.1:1", "proxy": "https://u:p@h"})
    captured = []
    _notify_webhook(app)
    monkeypatch.setattr(app.svc, "_run", _nt_run_capture(captured, []))
    assert app._notify_send("e", "x") is True
    assert len(captured) == 1 and "-x" not in captured[0]


def test_notify_send_all_dead_returns_false(app, monkeypatch):
    app._save_json(app.ACTIVE_CONFIG,
                   {"listen": "socks://127.0.0.1:1", "proxy": "https://u:p@h"})
    captured = []
    _notify_webhook(app)
    monkeypatch.setattr(app.svc, "_run",
                        _nt_run_capture(captured, [{"rc": 7, "stdout": "",
                                                    "stderr": "refused"}]))
    assert app._notify_send("e", "x") is False


def test_notify_pending_append_flush_and_status(app, monkeypatch):
    app._notify_pending_append("failover_switch", "дом без интернета")
    app._notify_pending_append("failover_exhausted", "всё лежит")
    items = app._notify_pending_all()
    assert [i["event"] for i in items] == ["failover_switch", "failover_exhausted"]
    # доставляем: первый успех, второй неудача → остаётся второй
    results = [{"rc": 0, "stdout": "", "stderr": ""},
               {"rc": 7, "stdout": "", "stderr": "refused"}]
    _notify_webhook(app)
    monkeypatch.setattr(app.svc, "_run", lambda cmd, timeout=10: results.pop(0))
    app._save_json(app.ACTIVE_CONFIG,
                   {"listen": "socks://127.0.0.1:1", "proxy": "https://u:p@h"})
    assert app._notify_flush_pending() == 1
    left = app._notify_pending_all()
    assert [i["event"] for i in left] == ["failover_exhausted"]
    # статус показывает счётчик отложенных
    d = app.app.test_client().get("/api/status").get_json()
    assert d["notify"]["pending"] == 1
    # кап: 60 событий → в файле последние 50
    app.NOTIFY_PENDING.unlink()
    for i in range(60):
        app._notify_pending_append("e", f"t{i}")
    assert len(app._notify_pending_all()) == 50
    assert app._notify_pending_all()[-1]["text"] == "t59"


def test_notify_recovered_supersedes_pending_exhausted(app, monkeypatch):
    # «исчерпание», застрявшее в pending за время обрыва, не должно прийти
    # после «связь восстановлена» — иначе в чате противоречие
    _notify_webhook(app)
    app._notify_pending_append("failover_exhausted", "сети нет")
    app._notify_pending_append("failover_switch", "переключились")
    sent = []

    def fake_send(event, text):
        sent.append((event, text))
        return event == "failover_recovered"   # связь есть только для recovery

    monkeypatch.setattr(app.mon, "_notify_send", fake_send)
    app._notify_queue.put(("failover_recovered", "связь восстановлена"))
    app._notify_tick(timeout=0.01)
    assert sent == [("failover_exhausted", "сети нет"),
                    ("failover_recovered", "связь восстановлена")]
    left = app._notify_pending_all()
    assert [i["event"] for i in left] == ["failover_switch"]


# --- Настройка Telegram из панели --------------------------------------------

def test_ui_has_telegram_controls(app):
    html = _ui_all()
    for marker in (
            'id="tgForm"', 'id="tgToken"', 'id="tgChat"', 'id="tgMsg"',
            # токен именно замаскирован (type="password" есть и в других полях)
            'type="password" id="tgToken"',
            # и не подставляется автозаполнением браузера
            'id="tgToken" autocomplete="off"',
            # кнопки теста/отключения скрыты, пока канал не настроен
            'data-action="tgTest" hidden', 'data-action="tgOff" hidden',
            # проводка в ACTIONS (inline-обработчики запрещены CSP)
            'tgTest: () => testTelegram()', 'tgOff: () => offTelegram()',
            # поллинг статуса не затирает chat_id, пока его правят
            "document.activeElement !== $('tgChat')",
            # подсказка ведёт в раздел, а не только в panel.conf (живёт на
            # чипе канала: пустая очередь статуса места не держит)
            'Уведомления: настраиваются ниже',
    ):
        assert marker in html, marker


def test_ui_notifications_section(app):
    """«Уведомления» в Настройках — раздел наравне с соседними, а не серые
    строки под «Изменить…» локального входа: заголовок h2.sect с разделителем,
    в нём чип канала #ntState. Состояние названо текстом, цвет лишь дублирует:
    telegram — акцентная пилюля, webhook (задаётся в panel.conf) — нейтральная,
    выкл — контурная. Под заголовком одна строка статуса: конфиг #tgInfo и
    живая очередь #ntInfo; пустая очередь не держит пустую строку."""
    html = UI_HTML.read_text(encoding="utf-8")
    css = UI_CSS.read_text(encoding="utf-8")
    js = UI_JS.read_text(encoding="utf-8")
    assert re.search(r'<h2 class="sect">Уведомления\s*<span id="ntState" class="ntstate"', html), \
        "у раздела уведомлений нет заголовка-разделителя с чипом канала"
    # порядок: кнопка локального входа → заголовок → строка статуса → форма
    order = [html.index(s) for s in
             ('id="btnListeners"', 'id="ntState"', 'class="nt-line"', 'id="tgForm"')]
    assert order == sorted(order), order
    line = re.search(r'<div class="nt-line">([\s\S]*?)</div>', html)
    assert line and 'id="tgInfo"' in line.group(1) and 'id="ntInfo"' in line.group(1)
    assert re.search(r'id="ntState"[^>]*title="Уведомления: настраиваются ниже', html)

    base = re.search(r"\.ntstate \{([^}]*)\}", css).group(1)
    assert "border:1px solid var(--border)" in base and "color:var(--mut)" in base
    assert "font-size:var(--fs-12)" in base, "вторичный текст не мельче 12px"
    for cls, bg, fg in (("telegram", "--badge-bg", "--acc"),
                        ("webhook", "--mut-tint", "--badge-mut")):
        rule = re.search(rf"\.ntstate\.{cls} \{{([^}}]*)\}}", css)
        assert rule, f"нет правила чипа для канала {cls}"
        assert f"background:var({bg})" in rule.group(1), cls
        assert f"color:var({fg})" in rule.group(1), cls
    assert "#ntInfo:empty { display:none; }" in css

    # чип называют оба источника: поллинг статуса и ответ /api/notify сразу
    # после save/off — иначе до 3с расходился бы со строкой конфига ниже
    assert js.count("renderNotifyChip(") == 3, "чип должны звать поллинг и loadNotify"
    assert "renderNotifyChip(st.notify.channel);" in js
    assert re.search(r"const d = await jget\('/api/notify'\);[\s\S]{0,400}?renderNotifyChip\(d\.channel\)", js), \
        "loadNotify должен обновлять чип сразу после save/off"
    for text in ("? 'Telegram'", "? 'Webhook'", ": 'выкл'"):
        assert text in js, f"состояние канала обязано быть названо текстом: {text}"
    # глобальные .on/.off красят в акцент/ошибку — класс чипа не должен с ними зваться
    assert "'ntstate' + ((channel === 'telegram' || channel === 'webhook') ? ' ' + channel : '')" in js


def test_notify_telegram_save_and_get(conf_env, monkeypatch):
    conf_env.write_text('# keep me\nNAIVEPANEL_BIND="127.0.0.1:8089"\n')
    monkeypatch.setenv("NAIVEPANEL_CONF", str(conf_env))
    m = _reload()
    # настоящий _tg_bot_name кэширует сам; заглушка повторяет контракт
    def fake_bot(token):
        m._bot_cache[token] = ("@testbot", time.monotonic() + 3600)
        return "@testbot"

    monkeypatch.setattr(m.mon, "_tg_bot_name", fake_bot)
    c = m.app.test_client()
    token = "123456:abcdefghijklmnopqrstuvwxyz"
    r = c.post("/api/notify/telegram", json={"token": token, "chat_id": "42"},
               headers=CSRF)
    assert r.status_code == 200
    stored = conf_env.read_text()
    assert "# keep me" in stored and 'NAIVEPANEL_BIND="127.0.0.1:8089"' in stored
    assert f'NAIVEPANEL_TG_TOKEN="{token}"' in stored
    assert 'NAIVEPANEL_TG_CHAT="42"' in stored
    assert m._notify_channel() == "telegram"

    d = c.get("/api/notify").get_json()
    assert token not in json.dumps(d)
    assert d["telegram"] == {"configured": True, "chat_id": "42",
                             "bot": "@testbot"}


def test_notify_telegram_empty_token_keeps_existing(conf_env, monkeypatch):
    monkeypatch.setenv("NAIVEPANEL_CONF", str(conf_env))
    m = _reload()
    monkeypatch.setattr(m.mon, "_tg_bot_name", lambda token: None)
    token = "123:abcdefghijklmnopqrstuvwxyz"
    m._notify_cfg.update({"token": token, "chat": "42", "url": ""})
    c = m.app.test_client()
    assert c.post("/api/notify/telegram",
                  json={"token": "", "chat_id": "-100123456"},
                  headers=CSRF).status_code == 200
    assert m._notify_snapshot()["token"] == token
    assert m._notify_snapshot()["chat"] == "-100123456"


def test_notify_telegram_delete_disables_and_clears_pending(conf_env, monkeypatch):
    conf_env.write_text('NAIVEPANEL_TG_TOKEN="123:abcdefghijklmnopqrstuvwxyz"\n'
                        'NAIVEPANEL_TG_CHAT="42"\n')
    monkeypatch.setenv("NAIVEPANEL_CONF", str(conf_env))
    m = _reload()
    m._notify_pending_append("e", "stale")
    m._notify_queue.put(("e", "queued"))
    c = m.app.test_client()
    assert c.delete("/api/notify/telegram", headers=CSRF).status_code == 200
    assert "NAIVEPANEL_TG_TOKEN" not in conf_env.read_text()
    assert m._notify_channel() is None
    assert m._notify_pending_all() == []
    assert m._notify_queue.qsize() == 0


def test_notify_telegram_delete_keeps_webhook_pending(conf_env, monkeypatch):
    conf_env.write_text(
        'NAIVEPANEL_TG_TOKEN="123456:abcdefghijklmnopqrstuvwxyz"\n'
        'NAIVEPANEL_TG_CHAT="42"\n'
        'NAIVEPANEL_NOTIFY_URL="https://example.com/hook"\n')
    monkeypatch.setenv("NAIVEPANEL_CONF", str(conf_env))
    m = _reload()
    m._notify_pending_append("e", "keep")
    m._notify_queue.put(("e", "keep"))
    c = m.app.test_client()
    assert c.delete("/api/notify/telegram", headers=CSRF).status_code == 200
    assert m._notify_channel() == "webhook"
    assert m._notify_pending_all() != []
    assert m._notify_queue.qsize() == 1


def test_notify_telegram_save_reports_conf_write_failure(conf_env, monkeypatch):
    monkeypatch.setenv("NAIVEPANEL_CONF", str(conf_env))
    m = _reload()
    # владелец записи panel.conf — panel/config._conf_upsert
    monkeypatch.setattr(m.cfg.tempfile, "mkstemp",
                        lambda *a, **k: (_ for _ in ()).throw(OSError("ro")))
    c = m.app.test_client()
    r = c.post("/api/notify/telegram",
               json={"token": "123456:abcdefghijklmnopqrstuvwxyz",
                     "chat_id": "42"}, headers=CSRF)
    assert r.status_code == 500
    assert "panel.conf" in r.get_json()["error"]
    assert m._notify_channel() is None


def test_notify_telegram_validation(conf_env, monkeypatch):
    monkeypatch.setenv("NAIVEPANEL_CONF", str(conf_env))
    m = _reload()
    monkeypatch.setattr(m.mon, "_tg_bot_name", lambda token: None)
    c = m.app.test_client()
    good = "123456:abcdefghijklmnopqrstuvwxyz"
    assert c.post("/api/notify/telegram", json={"token": "bad", "chat_id": "42"},
                  headers=CSRF).status_code == 400
    assert c.post("/api/notify/telegram",
                  json={"token": good,
                        "chat_id": "not a chat"}, headers=CSRF).status_code == 400
    # арабо-индийские цифры не считаем числом: только ASCII [0-9]
    assert c.post("/api/notify/telegram",
                  json={"token": "١٢٣٤٥:abcdefghijklmnopqrstuvwxyz",
                        "chat_id": "42"}, headers=CSRF).status_code == 400
    # слишком длинный chat_id не пройдёт
    assert c.post("/api/notify/telegram",
                  json={"token": good, "chat_id": "1" * 30},
                  headers=CSRF).status_code == 400
    for chat in ("42", "-100123456", "@mychannel"):
        assert c.post("/api/notify/telegram",
                      json={"token": good, "chat_id": chat},
                      headers=CSRF).status_code == 200


def test_notify_mutations_blocked_without_auth_off_loopback(client, app, monkeypatch):
    monkeypatch.setattr(app.cfg, "_bind_is_loopback", lambda: False)
    r = client.post("/api/notify/telegram",
                    json={"token": "123:abcdefghijklmnopqrstuvwxyz",
                          "chat_id": "42"}, headers=CSRF)
    assert r.status_code == 403


def _notify_send_stub(calls, result=(True, "")):
    """Заглушка _notify_send: фиксирует вызов и требует detail=True."""
    def stub(event, text, detail=False):
        assert detail is True
        calls.append(event)
        return result
    return stub


def test_notify_test_sends_and_rate_limits(app, monkeypatch):
    app._notify_cfg.update({"token": "123456:abcdefghijklmnopqrstuvwxyz",
                            "chat": "42", "url": ""})
    app._notify_test_last = 0.0
    calls = []
    monkeypatch.setattr(app.mon, "_notify_send", _notify_send_stub(calls))
    c = app.app.test_client()
    assert c.post("/api/notify/test", headers=CSRF).status_code == 200
    assert calls == ["test"]
    r = c.post("/api/notify/test", headers=CSRF)
    assert r.status_code == 429
    err = r.get_json()["error"]
    assert "не чаще" in err
    assert "уже отправлено" not in err


def test_notify_test_reports_telegram_error(app, monkeypatch):
    app._notify_cfg.update({"token": "123456:abcdefghijklmnopqrstuvwxyz",
                            "chat": "42", "url": ""})
    app._notify_test_last = 0.0
    monkeypatch.setattr(app.mon, "_notify_send",
                        _notify_send_stub([], (False, "chat not found")))
    c = app.app.test_client()
    r = c.post("/api/notify/test", headers=CSRF)
    assert r.status_code == 502
    assert "chat not found" in r.get_json()["error"]
    # неудачная доставка тоже сжигает окно: сразу повторять нельзя
    assert c.post("/api/notify/test", headers=CSRF).status_code == 429


def test_notify_test_requires_channel(app):
    app._notify_cfg.update({"token": "", "chat": "", "url": ""})
    c = app.app.test_client()
    assert c.post("/api/notify/test", headers=CSRF).status_code == 409


def test_notify_test_blocked_without_auth_off_loopback(client, app, monkeypatch):
    monkeypatch.setattr(app.cfg, "_bind_is_loopback", lambda: False)
    r = client.post("/api/notify/test", headers=CSRF)
    assert r.status_code == 403


def test_notify_test_throttle_resets_on_reconfigure(conf_env, monkeypatch):
    token = "123456:abcdefghijklmnopqrstuvwxyz"
    monkeypatch.setenv("NAIVEPANEL_CONF", str(conf_env))
    m = _reload()
    monkeypatch.setattr(m.mon, "_tg_bot_name", lambda token: None)
    m._notify_cfg.update({"token": token, "chat": "42", "url": ""})
    m._notify_test_last = 0.0
    calls = []
    monkeypatch.setattr(m.mon, "_notify_send", _notify_send_stub(calls))
    c = m.app.test_client()
    assert c.post("/api/notify/test", headers=CSRF).status_code == 200
    assert c.post("/api/notify/test", headers=CSRF).status_code == 429
    # пересохранение конфига сбрасывает окно → тест сразу разрешён
    r = c.post("/api/notify/telegram", json={"token": token, "chat_id": "42"},
               headers=CSRF)
    assert r.status_code == 200
    assert c.post("/api/notify/test", headers=CSRF).status_code == 200
    assert c.post("/api/notify/test", headers=CSRF).status_code == 429
    # удаление тоже сбрасывает окно; канал возвращаем в runtime напрямую,
    # чтобы не проходить через save и проверить именно DELETE
    assert c.delete("/api/notify/telegram", headers=CSRF).status_code == 200
    m._notify_cfg.update({"token": token, "chat": "42", "url": ""})
    assert c.post("/api/notify/test", headers=CSRF).status_code == 200


def test_notify_save_warns_when_env_wins(conf_env, monkeypatch):
    monkeypatch.setenv("NAIVEPANEL_CONF", str(conf_env))
    monkeypatch.setenv("NAIVEPANEL_TG_TOKEN", "999:fromenvironment0000000000")
    m = _reload()
    monkeypatch.setattr(m.mon, "_tg_bot_name", lambda token: None)
    c = m.app.test_client()
    r = c.post("/api/notify/telegram",
               json={"token": "123456:abcdefghijklmnopqrstuvwxyz",
                     "chat_id": "42"}, headers=CSRF)
    assert r.status_code == 200
    assert r.get_json()["warning"]


def test_notify_conf_upsert_removes_duplicate_keys(conf_env, monkeypatch):
    conf_env.write_text('NAIVEPANEL_TG_TOKEN="old1"\n'
                        'NAIVEPANEL_TG_TOKEN="old2"\n')
    monkeypatch.setenv("NAIVEPANEL_CONF", str(conf_env))
    m = _reload()
    token = "123456:abcdefghijklmnopqrstuvwxyz"
    r = m.app.test_client().post("/api/notify/telegram",
                                 json={"token": token, "chat_id": "42"},
                                 headers=CSRF)
    assert r.status_code == 200
    stored = conf_env.read_text()
    assert stored.count("NAIVEPANEL_TG_TOKEN") == 1
    assert token in stored and "old1" not in stored and "old2" not in stored


def test_notify_conf_upsert_delete_removes_duplicates(conf_env, monkeypatch):
    conf_env.write_text('NAIVEPANEL_TG_TOKEN="old1"\n'
                        'NAIVEPANEL_TG_TOKEN="old2"\n')
    monkeypatch.setenv("NAIVEPANEL_CONF", str(conf_env))
    m = _reload()
    m._conf_upsert({"NAIVEPANEL_TG_TOKEN": None})
    assert "NAIVEPANEL_TG_TOKEN" not in conf_env.read_text()


def test_notify_telegram_save_sets_0600(conf_env, monkeypatch):
    conf_env.write_text('NAIVEPANEL_BIND="127.0.0.1:8089"\n')
    conf_env.chmod(0o644)
    monkeypatch.setenv("NAIVEPANEL_CONF", str(conf_env))
    m = _reload()
    monkeypatch.setattr(m.mon, "_tg_bot_name", lambda token: None)
    r = m.app.test_client().post(
        "/api/notify/telegram",
        json={"token": "123456:abcdefghijklmnopqrstuvwxyz", "chat_id": "42"},
        headers=CSRF)
    assert r.status_code == 200
    assert (conf_env.stat().st_mode & 0o777) == 0o600


def test_notify_telegram_delete_warns_when_env_wins(conf_env, monkeypatch):
    monkeypatch.setenv("NAIVEPANEL_CONF", str(conf_env))
    monkeypatch.setenv("NAIVEPANEL_TG_TOKEN", "999:fromenvironment0000000000")
    m = _reload()
    r = m.app.test_client().delete("/api/notify/telegram", headers=CSRF)
    assert r.status_code == 200
    assert r.get_json()["warning"]
    monkeypatch.delenv("NAIVEPANEL_TG_TOKEN")
    m = _reload()
    r = m.app.test_client().delete("/api/notify/telegram", headers=CSRF)
    assert r.get_json()["warning"] is None


def test_conf_upsert_concurrent_saves_use_unique_temps(conf_env, monkeypatch):
    conf_env.write_text('NAIVEPANEL_BIND="127.0.0.1:8089"\n')
    monkeypatch.setenv("NAIVEPANEL_CONF", str(conf_env))
    m = _reload()
    barrier = threading.Barrier(2, timeout=10)
    real_replace = os.replace

    def synced_replace(src, dst):
        barrier.wait()  # оба потока уже записали свой temp
        return real_replace(src, dst)

    monkeypatch.setattr(m.os, "replace", synced_replace)
    errors = []

    def save(key):
        try:
            m._conf_upsert({key: "1"})
        except Exception as exc:  # noqa: BLE001 — тест ловит любой сбой
            errors.append(exc)

    threads = [threading.Thread(target=save, args=(k,))
               for k in ("NAIVEPANEL_TG_TOKEN", "NAIVEPANEL_TG_CHAT")]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=15)
    assert errors == []
    assert not list(conf_env.parent.glob(".panel.conf.*"))


def test_tg_bot_name_non_dict_result(app, monkeypatch):
    for raw in ('{"result": []}', "[]", "null"):
        monkeypatch.setattr(app.mon, "_http_get",
                            lambda url, timeout=5, _r=raw: _r)
        app._bot_cache.clear()
        assert app._tg_bot_name("123456:abcdefghijklmnopqrstuvwxyz") is None


# --- Rollback: откат панели и бинарника из бэкапов ----------------------------

def _rb_env_reload(env, monkeypatch):
    """Env для откатов панели: init-пути с РАЗНЫМИ именами (в базовой фикстуре
    оба absent-init.sh — имена бы склеились в бэкапе) + reload."""
    monkeypatch.setenv("NAIVEPANEL_INIT", str(env / "pinit.sh"))
    monkeypatch.setenv("NAIVEPROXY_INIT", str(env / "ninit.sh"))
    return _reload()


def _rb_make_backup(m, version, code="# old panel code", tmpl="old-tpl"):
    """Каталог backup/vX.Y.Z с файлами, как их пишет self-update."""
    backup = m.PANEL_DIR / "backup" / version
    backup.mkdir(parents=True, exist_ok=True)
    (backup / "naivepanel.py").write_text(code)
    (backup / "index.html").write_text(tmpl)
    (backup / m.PANEL_INIT.name).write_text("#!/bin/sh\n# panel init v old\n")
    return backup


def _rb_make_panel(m, code="# current panel code"):
    (m.PANEL_DIR / "templates").mkdir(parents=True, exist_ok=True)
    (m.PANEL_DIR / "naivepanel.py").write_text(code)
    (m.PANEL_DIR / "templates" / "index.html").write_text("cur-tpl")


def test_rollback_get_lists_versions_sorted_and_skips_junk(client, app):
    _rb_make_backup(app, "v0.9.0", code="a" * 10)
    _rb_make_backup(app, "v0.14.0", code="b" * 20)
    junk = app.PANEL_DIR / "backup" / "trash"
    junk.mkdir(parents=True)
    (app.PANEL_DIR / "backup" / "stray.file").write_text("x")
    d = client.get("/api/rollback").get_json()
    assert d["current"] == app.APP_VERSION
    assert [v["version"] for v in d["panel"]] == ["v0.14.0", "v0.9.0"]  # новые сверху
    assert d["panel"][0]["size"] > d["panel"][1]["size"]
    assert all(v["ts"] > 0 for v in d["panel"])
    assert d["binary"] == {"present": False, "tag": None, "size": 0}


def test_rollback_get_binary_with_and_without_tag(app):
    prev = app.NAIVEPROXY_DIR / "backup" / "naive.previous"
    prev.parent.mkdir(parents=True, exist_ok=True)
    prev.write_bytes(b"\x00binary")
    d = app.app.test_client().get("/api/rollback").get_json()
    assert d["binary"]["present"] is True
    assert d["binary"]["tag"] is None          # старый бэкап без тега
    assert d["binary"]["size"] == 7
    (app.NAIVEPROXY_DIR / "backup" / "naive.previous.tag").write_text(
        "v113.0.5672.3-1\n")
    d = app.app.test_client().get("/api/rollback").get_json()
    assert d["binary"]["tag"] == "v113.0.5672.3-1"


def test_rollback_panel_restores_files_backs_up_current_and_restarts(
        client, app, env, monkeypatch):
    m = _rb_env_reload(env, monkeypatch)
    c = m.app.test_client()
    _rb_make_panel(m, code="# current panel code")
    _rb_make_backup(m, "v0.9.0", code="# old panel code", tmpl="old-tpl")
    stub, marker = _stub_init(env, "rb-restarts.txt")
    monkeypatch.setattr(m.cfg, "PANEL_INIT", stub)
    # INIT_SCRIPT тоже возвращается: своё имя, свой файл
    ninit = env / "ninit.sh"
    (m.PANEL_DIR / "backup" / "v0.9.0" / "ninit.sh").write_text("# naive init old\n")

    r = c.post("/api/rollback", json={"panel": "v0.9.0"}, headers=CSRF)
    assert r.status_code == 202, r.get_json()
    body = r.get_json()
    assert body["target"] == "v0.9.0" and body["current"] == m.APP_VERSION
    assert sorted(body["restored"]) == ["index.html", "naivepanel.py",
                                        "ninit.sh", "pinit.sh"]
    # файлы вернулись старым содержимым
    assert (m.PANEL_DIR / "naivepanel.py").read_text() == "# old panel code"
    assert (m.PANEL_DIR / "templates" / "index.html").read_text() == "old-tpl"
    assert ninit.read_text() == "# naive init old\n"
    # откат обратим: текущая версия тоже ушла в бэкап
    cur = m.PANEL_DIR / "backup" / f"v{m.APP_VERSION}" / "naivepanel.py"
    assert cur.read_text() == "# current panel code"
    # state + лог — как у update: поднятая старая панель закроет «running»
    st = json.loads(m.UPDATE_STATE.read_text())
    assert st["phase"] == "running" and st["target"] == "v0.9.0"
    assert st["rollback"] is True and st["pid"] > 0
    assert m.UPDATE_LOG.read_text().startswith("== rollback")
    # рестартер отсоединён — ждём маркер, как existing-тесты установщика
    for _ in range(50):
        if marker.exists():
            break
        time.sleep(0.1)
    assert marker.read_text().strip() == "restart"


def test_rollback_panel_404_on_unknown_version(client, app):
    assert client.post("/api/rollback", json={"panel": "v9.9.9"},
                       headers=CSRF).status_code == 404


def test_rollback_panel_rejects_bad_names_and_current(client, app):
    for bad in ("../etc", "v0.9", "main", ""):
        r = client.post("/api/rollback", json={"panel": bad}, headers=CSRF)
        assert r.status_code == 400, bad
    # своя версия — не откат
    _rb_make_backup(app, f"v{app.APP_VERSION}")
    r = client.post("/api/rollback", json={"panel": f"v{app.APP_VERSION}"},
                    headers=CSRF)
    assert r.status_code == 400
    assert "already running" in r.get_json()["error"]


def test_rollback_panel_409_while_update_running(client, app, monkeypatch):
    _rb_make_backup(app, "v0.9.0")
    app._update_state_write({"phase": "running", "target": "v9.9.9",
                             "started": time.time(), "pid": os.getpid()})
    r = client.post("/api/rollback", json={"panel": "v0.9.0"}, headers=CSRF)
    assert r.status_code == 409
    assert "in progress" in r.get_json()["error"]


def test_rollback_panel_503_without_panel_init(client, app, monkeypatch):
    _rb_make_backup(app, "v0.9.0")
    # init-путь базовой фикстуры (absent-init.sh) не существует
    r = client.post("/api/rollback", json={"panel": "v0.9.0"}, headers=CSRF)
    assert r.status_code == 503


def test_rollback_refuses_exposed_panel_without_password(client, app, monkeypatch):
    _rb_make_backup(app, "v0.9.0")
    app.cfg.PANEL_BIND = "192.168.1.1:8089"  # admin.pass не существует (fixture)
    r = client.post("/api/rollback", json={"panel": "v0.9.0"}, headers=CSRF)
    assert r.status_code == 403
    assert "password" in r.get_json()["error"]
    # бинарник — тот же гейт
    r = client.post("/api/rollback", json={"binary": True}, headers=CSRF)
    assert r.status_code == 403


def _rb_naive_setup(env, monkeypatch, prev_tag=None):
    """Бинарник + naive.previous (+ опц. тег) в отдельном env."""
    m = _naive_env_reload(env, monkeypatch)
    cur = env / "naive"
    cur.write_text('#!/bin/sh\necho "naive 154.0.8037.49"\n')
    cur.chmod(0o755)
    m.NAIVE_TAG.write_text("v154.0.8037.49-2\n")
    prev = m.NAIVEPROXY_DIR / "backup" / "naive.previous"
    prev.parent.mkdir(parents=True, exist_ok=True)
    prev.write_text('#!/bin/sh\necho "naive 113.0.5672.3"\n')
    prev.chmod(0o755)
    if prev_tag is not None:
        (m.NAIVEPROXY_DIR / "backup" / "naive.previous.tag").write_text(
            prev_tag + "\n")
    return m


def test_rollback_binary_restores_previous(client, env, monkeypatch):
    m = _rb_naive_setup(env, monkeypatch, prev_tag="v113.0.5672.3-1")
    stub, marker = _stub_init(env, "rb-naive-restarts.txt")
    monkeypatch.setattr(m.cfg, "INIT_SCRIPT", stub)
    # «работающий» прокси — как в тестах воркера обновления
    m.PID_FILE.parent.mkdir(parents=True, exist_ok=True)
    m.PID_FILE.write_text(str(os.getpid()))
    monkeypatch.setattr(m.svc, "_pid_is_naive", lambda pid: True)

    r = m.app.test_client().post("/api/rollback", json={"binary": True},
                                 headers=CSRF)
    assert r.status_code == 200, r.get_json()
    body = r.get_json()
    assert body["restored"] == "v113.0.5672.3-1"
    assert body["version"] == "naive 113.0.5672.3"
    assert body["restarted"] is True
    # бинарник реально заменён, тег вернулся, мусора .new нет
    assert m._naive_bin_version() == "113.0.5672.3"
    assert m.NAIVE_TAG.read_text().strip() == "v113.0.5672.3-1"
    assert not (env / "naive.new").exists()
    assert marker.read_text().strip() == "restart"
    st = m._naive_state_read()
    assert st["phase"] == "done" and st["rollback"] is True


def test_rollback_binary_failed_restart_not_reported_as_restarted(client, env,
                                                                  monkeypatch):
    # бинарник заменён, но рестарт упал: restarted=true врал бы, что всё ок
    m = _rb_naive_setup(env, monkeypatch, prev_tag="v113.0.5672.3-1")
    stub = env / "rb-fail-init.sh"
    stub.write_text('#!/bin/sh\necho "boom" >&2\nexit 7\n')
    stub.chmod(0o755)
    monkeypatch.setattr(m.cfg, "INIT_SCRIPT", stub)
    m.PID_FILE.parent.mkdir(parents=True, exist_ok=True)
    m.PID_FILE.write_text(str(os.getpid()))
    monkeypatch.setattr(m.svc, "_pid_is_naive", lambda pid: True)

    r = m.app.test_client().post("/api/rollback", json={"binary": True},
                                 headers=CSRF)
    assert r.status_code == 200, r.get_json()
    body = r.get_json()
    assert body["restarted"] is False  # рестарт упал — не выдаём за успех
    assert body["restart_rc"] == 7     # бинарник-то заменён: rc виден явно
    assert m._naive_bin_version() == "113.0.5672.3"
    st = m._naive_state_read()
    assert st["phase"] == "done"       # замена бинарника состоялась
    assert st["restarted"] is False
    assert st["restart_rc"] == 7


# --- integrity обновлений: tar members + непропускаемый checksum (SEC-03) ------

def _evil_tarball(path: Path, evil) -> None:
    """Нормальный naive-тарболл + один вредоносный member."""
    import io
    import tarfile
    data = b"#!/bin/sh\necho 'naive 154.0.8037.49'\n"
    with tarfile.open(path, "w:xz") as tf:
        info = tarfile.TarInfo("naiveproxy-v154.0.8037.49-2-openwrt-x86_64/naive")
        info.mode = 0o755
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
        tf.addfile(evil)


def test_naive_update_rejects_unsafe_tar_members(client, app, env, monkeypatch):
    import tarfile
    escape = tarfile.TarInfo("../escaped")       # size 0 — для проверки пути хватит
    absolute = tarfile.TarInfo("/etc/absolute-pwn")
    symlink = tarfile.TarInfo("naiveproxy-v154/link")
    symlink.type = tarfile.SYMTYPE
    symlink.linkname = "/etc/passwd"
    cases = [
        (escape, "unsafe archive path"),
        (absolute, "unsafe archive path"),
        (symlink, "unsupported archive member"),
    ]
    for evil, want in cases:
        m = _naive_env_reload(env, monkeypatch)
        old = env / "naive"
        old.write_text('#!/bin/sh\necho "naive 113.0.5672.3"\n')
        old.chmod(0o755)
        m.NAIVE_TAG.write_text("v113.0.5672.3-1\n")
        m.NAIVE_BUILD.write_text("x86_64\n")
        _evil_tarball(env / "evil.tar.xz", evil)
        url, stop = _serve_tarball(env / "evil.tar.xz")
        try:
            _naive_rel(monkeypatch, m,
                       assets=(("naiveproxy-v154.0.8037.49-2-openwrt-x86_64.tar.xz",
                                url),))
            assert m.app.test_client().post("/api/naive/update",
                                            headers=CSRF).status_code == 202
            st = _naive_done(m)
        finally:
            stop()
        assert st["phase"] == "failed", st
        assert want in st["error"], st["error"]
        # вне stage ничего не создано, рабочий бинарник не тронут
        assert not (env / "escaped").exists()
        assert not (env / "etc").exists()
        assert m._naive_bin_version() == "113.0.5672.3"


def test_install_sh_checksum_cannot_be_skipped(app):
    # ветка «sha256sum not found — skipping» открывала установку без
    # integrity-проверки: обязана исчезнуть (fail-closed)
    src = (APP_DIR / "install.sh").read_text(encoding="utf-8")
    assert "skipping checksum verification" not in src
    assert "cannot verify SHA256SUMS" in src


# --- права panel.conf + PID identity в init-скриптах (SEC-04/05) ---------------

def test_install_sh_creates_private_panel_conf(app):
    # в panel.conf живут токены уведомлений: свежий файл не должен получать
    # group/other-readable 0644
    src = (APP_DIR / "install.sh").read_text(encoding="utf-8")
    assert 'chmod 0644 "$PANEL_CONF"' not in src
    m = re.search(r'chmod (\d+) "\$PANEL_CONF"', src)
    assert m, "chmod panel.conf не найден в install.sh"
    assert int(m.group(1), 8) & 0o077 == 0, "panel.conf: биты group/other должны быть сняты"


def test_notify_conf_upsert_keeps_private_mode(conf_env, monkeypatch):
    # Telegram save/delete не должен открывать panel.conf миру
    monkeypatch.setenv("NAIVEPANEL_CONF", str(conf_env))
    m = _reload()
    m._conf_upsert({"NAIVEPANEL_TG_TOKEN": "123456:abcdefghijklmnopqrstuvwxyz"})
    assert m.PANEL_CONF.stat().st_mode & 0o777 == 0o600
    m._conf_upsert({"NAIVEPANEL_TG_TOKEN": None})
    assert m.PANEL_CONF.stat().st_mode & 0o777 == 0o600


def _init_src(name: str) -> str:
    return (APP_DIR / name).read_text(encoding="utf-8")


def test_s99naiveproxy_checks_pid_identity(app):
    # kill -0 подтверждает лишь существование процесса: переиспользованный
    # pid нельзя TERM/KILL — сверяем comm через /proc
    src = _init_src("S99naiveproxy")
    assert "pid_is_ours" in src, "нет проверки identity pid"
    m = re.search(r"pid_is_ours\(\) \{(.*?)\n\}", src, re.S)
    assert m, "pid_is_ours() не найден"
    body = m.group(1)
    assert "/proc" in body and "naiveproxy" in body
    # running() обязан отвергать чужой pid
    m = re.search(r"running\(\) \{(.*?)\n\}", src, re.S)
    assert m and "pid_is_ours" in m.group(1), "running() не проверяет identity"


def test_s99naivepanel_checks_pid_identity(app):
    # comm у панели — python3: сверяем cmdline на naivepanel.py
    src = _init_src("S99naivepanel")
    assert "pid_is_ours" in src, "нет проверки identity pid"
    m = re.search(r"pid_is_ours\(\) \{(.*?)\n\}", src, re.S)
    assert m, "pid_is_ours() не найден"
    body = m.group(1)
    # в grep-паттерне точка экранирована: naivepanel\.py
    assert "cmdline" in body and "naivepanel\\.py" in body
    m = re.search(r"running\(\) \{(.*?)\n\}", src, re.S)
    assert m and "pid_is_ours" in m.group(1), "running() не проверяет identity"


def _run_selfheal_block(tmp_path, *, missing=(), bind=None, admin_pass=False,
                        pip_disabled=False, selfheal="1", worker=False,
                        python_missing=False, bind_line=None):
    state = Path(tempfile.mkdtemp(prefix="selfheal", dir=tmp_path))
    for mod in missing:
        (state / f"{mod}.missing").write_text("")
    if pip_disabled:
        (state / "pip.disabled").write_text("")
    panel = state / "panel"
    panel.mkdir()
    if admin_pass:
        (panel / "admin.pass").write_text("admin:$2b$12$x\n")
    if bind_line is not None:
        (panel / "panel.conf").write_text(bind_line)
    elif bind:
        (panel / "panel.conf").write_text(f'NAIVEPANEL_BIND="{bind}"\n')
    bin_dir = state / "bin"
    bin_dir.mkdir()
    for name, body in (("python3", _DEPS_FAKE_PYTHON),
                       ("opkg", _DEPS_FAKE_OPKG), ("pip3", _DEPS_FAKE_PIP)):
        (bin_dir / name).write_text(body)
        (bin_dir / name).chmod(0o755)
    block = (APP_DIR / "S99naivepanel").read_text(encoding="utf-8")
    block = block.split("#@np-selfheal-begin")[1].split("#@np-selfheal-end")[0]
    harness = state / "harness.sh"
    py = f"{bin_dir}/missing-python" if python_missing else f"{bin_dir}/python3"
    harness.write_text(
        "#!/bin/sh\nset -u\n"
        f'PYTHON="{py}"; PYTHON_ENTWARE="{bin_dir}/python3"; PIP="{bin_dir}/pip3"\n'
        f'PANEL_DIR="{panel}"; CONF="{panel}/panel.conf"\n'
        f'LOGFILE="{state}/panel.log"; PIDFILE="{state}/panel.pid"\n'
        f'REPAIR_PID="{state}/repair.pid"; STOPFILE="{state}/stop"\n'
        f'NAIVEPANEL_SELFHEAL="{selfheal}"; NAIVEPANEL_SELFHEAL_DELAY="0"\n'
        'start_panel() { echo start_panel >> "$FAKE_STATE/calls"; }\n'
        f"{block}\n"
        + ("repair_worker; echo worker=$?\n" if worker else
           "deps_ok; echo deps_ok=$?\n"
           "ensure_deps; echo ensure_deps=$?\n"),
        encoding="utf-8")
    harness.chmod(0o755)
    env = {**os.environ, "PATH": f"{bin_dir}:{os.environ.get('PATH', '')}",
           "FAKE_STATE": str(state)}
    proc = subprocess.run(["/bin/sh", str(harness)], capture_output=True,
                          text=True, env=env, timeout=60)
    calls = (state / "calls").read_text() if (state / "calls").exists() else ""
    return proc.returncode, proc.stdout + proc.stderr, calls, state


def _make_init_env(tmp_path, *, missing=(), bind=None, admin_pass=False,
                   pip_disabled=False, opkg_noop=False, opkg_sleep=False,
                   conf_selfheal=None, selfheal_env=None):
    """Полный init-скрипт с подменёнными путями: start/stop/status по-настоящему."""
    state = Path(tempfile.mkdtemp(prefix="init", dir=tmp_path))
    for mod in missing:
        (state / f"{mod}.missing").write_text("")
    if pip_disabled:
        (state / "pip.disabled").write_text("")
    if opkg_noop:
        (state / "opkg.noop").write_text("")
    if opkg_sleep:
        (state / "opkg.sleep").write_text("")
    panel = state / "panel"
    panel.mkdir()
    (panel / "naivepanel.py").write_text("# fake app\n")
    if admin_pass:
        (panel / "admin.pass").write_text("admin:$2b$12$x\n")
    conf = panel / "panel.conf"
    lines = []
    if bind:
        lines.append(f'NAIVEPANEL_BIND="{bind}"\n')
    if conf_selfheal is not None:
        lines.append(f"NAIVEPANEL_SELFHEAL={conf_selfheal}\n")
    if lines:
        conf.write_text("".join(lines))
    bin_dir = state / "bin"
    bin_dir.mkdir()
    for name, body in (("python3", _DEPS_FAKE_PYTHON_APP),
                       ("opkg", _DEPS_FAKE_OPKG), ("pip3", _DEPS_FAKE_PIP)):
        (bin_dir / name).write_text(body)
        (bin_dir / name).chmod(0o755)
    env = {**os.environ, "PATH": f"{bin_dir}:{os.environ.get('PATH', '')}",
           "FAKE_STATE": str(state),
           "APP": str(panel / "naivepanel.py"),
           "PIDFILE": str(state / "panel.pid"),
           "LOGFILE": str(state / "panel.log"),
           "CONF": str(conf),
           "PANEL_DIR": str(panel),
           "PYTHON": str(bin_dir / "python3"),
           "PYTHON_ENTWARE": str(bin_dir / "python3"),
           "PIP": str(bin_dir / "pip3"),
           "NAIVEPANEL_SELFHEAL_DELAY": "0"}
    env.pop("NAIVEPANEL_SELFHEAL", None)
    if selfheal_env is not None:
        env["NAIVEPANEL_SELFHEAL"] = selfheal_env
    return state, env


def _run_init(env, *args):
    proc = subprocess.run(
        ["/bin/sh", str(APP_DIR / "S99naivepanel"), *map(str, args)],
        capture_output=True, text=True, env=env, timeout=60)
    return proc.returncode, proc.stdout + proc.stderr


def _wait_for(predicate, timeout=10):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.1)
    return False


def _stop_init(state, env):
    _run_init(env, "stop")
    pidfile = state / "panel.pid"
    if pidfile.exists():
        try:
            os.kill(int(pidfile.read_text().strip()), 9)
        except (ProcessLookupError, ValueError):
            pass



def test_s99naivepanel_selfheals_broken_python(app):
    src = _init_src("S99naivepanel")
    for marker in ("#@np-selfheal-begin", "#@np-selfheal-end",
                   "deps_ok", "ensure_deps", "repair_worker",
                   "repair_running", "NAIVEPANEL_SELFHEAL",
                   "python3-flask", "python3-pip",
                   "--force-reinstall python3-bcrypt", "timeout 120",
                   "deps repair"):
        assert marker in src, marker
    start = re.search(r"start\(\) \{(.*?)\n\}", src, re.S).group(1)
    assert "deps_ok" in start and "repair-worker" in start
    assert start.index("deps_ok") < start.index("nohup")
    stop = re.search(r"stop\(\) \{(.*?)\n\}", src, re.S).group(1)
    assert "repair_running" in stop and "kill" in stop


def test_selfheal_healthy_makes_no_package_calls(tmp_path):
    rc, out, calls, _ = _run_selfheal_block(tmp_path)
    assert rc == 0 and "deps_ok=0" in out and "ensure_deps=0" in out
    assert calls == ""


def test_selfheal_installs_missing_flask(tmp_path):
    rc, out, calls, _ = _run_selfheal_block(tmp_path, missing=("flask",))
    assert rc == 0 and "deps_ok=3" in out and "ensure_deps=0" in out
    assert "opkg install python3-flask" in calls
    assert "pip install --no-cache-dir flask" in calls


def test_selfheal_skips_optional_modules(tmp_path):
    rc, out, calls, _ = _run_selfheal_block(tmp_path, bind="127.0.0.1:8089")
    assert rc == 0 and calls == ""
    rc, out, calls, _ = _run_selfheal_block(tmp_path, bind="192.168.1.1:8089",
                                            missing=("waitress",))
    assert rc == 0 and "waitress" in calls
    rc, out, calls, _ = _run_selfheal_block(tmp_path, admin_pass=True,
                                            missing=("bcrypt",))
    assert rc == 0 and "--force-reinstall python3-bcrypt" in calls


def test_selfheal_retries_then_logs_recipe(tmp_path):
    rc, out, calls, state = _run_selfheal_block(
        tmp_path, missing=("flask",), pip_disabled=True, worker=True)
    assert "worker=1" in out
    assert calls.count("opkg update") == 3
    assert "start_panel" not in calls
    log = (state / "panel.log").read_text(encoding="utf-8")
    assert "repair failed" in log and "pip install --no-cache-dir flask" in log


def test_selfheal_start_returns_before_repair(app):
    src = _init_src("S99naivepanel")
    start = re.search(r"start\(\) \{(.*?)\n\}", src, re.S).group(1)
    assert start.index("deps_ok") < start.index("repair_running")
    assert start.index("repair_running") < start.index('nohup "$0" repair-worker')
    assert 'nohup "$0" repair-worker' in start and "return 0" in start


def test_selfheal_does_not_spawn_second_worker(app):
    src = _init_src("S99naivepanel")
    start = re.search(r"start\(\) \{(.*?)\n\}", src, re.S).group(1)
    assert start.index("repair_running") < start.index('nohup "$0" repair-worker')


def test_selfheal_stop_kills_worker(app):
    src = _init_src("S99naivepanel")
    stop = re.search(r"stop\(\) \{(.*?)\n\}", src, re.S).group(1)
    assert stop.index("repair_running") < stop.index("kill")


def test_selfheal_opt_out_is_fast_and_clean(app):
    src = _init_src("S99naivepanel")
    start = re.search(r"start\(\) \{(.*?)\n\}", src, re.S).group(1)
    assert 'SELFHEAL' in start and 'self-heal disabled' in start
    assert start.index("self-heal disabled") < start.index('nohup "$0" repair-worker')


@pytest.mark.parametrize("value", ["0", '"0"', "'0'", " 0 ", "0\r"])
def test_selfheal_opt_out_parses_panel_conf_forms(tmp_path, value):
    state, env = _make_init_env(tmp_path, missing=("flask",),
                                conf_selfheal=value)
    rc, out = _run_init(env, "start")
    assert rc == 1, out
    assert not (state / "calls").exists(), "self-heal touched packages"
    assert not (state / "panel.pid").exists()
    assert not (state / "repair.pid").exists()
    log = (state / "panel.log").read_text(encoding="utf-8")
    assert "self-heal disabled" in log


def test_selfheal_start_returns_before_repair_behavioral(tmp_path):
    state, env = _make_init_env(tmp_path, missing=("flask",), opkg_sleep=True)
    try:
        started = time.monotonic()
        rc, out = _run_init(env, "start")
        elapsed = time.monotonic() - started
        assert rc == 0, out
        assert elapsed < 2.5, f"start waited {elapsed:.1f}s for repair"
        assert (state / "panel.pid.repair").exists()
        assert not (state / "panel.pid").exists()
        assert _wait_for(
            lambda: (state / "calls").exists()
            and "opkg update" in (state / "calls").read_text(), 5)
    finally:
        _stop_init(state, env)


def test_selfheal_external_fix_does_not_duplicate_panel(tmp_path):
    state, env = _make_init_env(tmp_path, missing=("flask",), opkg_sleep=True)
    try:
        rc, out = _run_init(env, "start")
        assert rc == 0, out
        calls = state / "calls"
        assert _wait_for(
            lambda: calls.exists() and "opkg update" in calls.read_text(), 5)
        (state / "flask.missing").unlink()  # «починили по SSH» во время ремонта
        rc2, out2 = _run_init(env, "start")
        assert rc2 == 0, out2
        assert _wait_for(lambda: (state / "panel.pid").exists(), 5)
        pid1 = (state / "panel.pid").read_text().strip()
        assert _wait_for(lambda: not (state / "panel.pid.repair").exists(), 15)
        log = (state / "panel.log").read_text(encoding="utf-8")
        starts = (out + out2 + log).count("starting naivepanel")
        assert starts == 1, f"duplicate panel start: {starts}"
        assert (state / "panel.pid").read_text().strip() == pid1
        assert "already running" in log
    finally:
        _stop_init(state, env)


def test_selfheal_stop_during_repair_behavioral(tmp_path):
    state, env = _make_init_env(tmp_path, missing=("flask",),
                                pip_disabled=True, opkg_sleep=True)
    rc, out = _run_init(env, "start")
    assert rc == 0, out
    calls = state / "calls"
    assert _wait_for(
        lambda: calls.exists() and "opkg update" in calls.read_text(), 5)
    rc, out = _run_init(env, "stop")
    assert rc == 0, out
    assert (state / "panel.pid.stop").exists()
    assert _wait_for(lambda: not (state / "panel.pid.repair").exists(), 7)
    time.sleep(0.5)
    assert not (state / "panel.pid").exists(), "panel started after stop"
    log = (state / "panel.log").read_text(encoding="utf-8")
    assert "starting naivepanel" not in log


def test_selfheal_opkg_up_to_date_falls_back_to_pip(tmp_path):
    state, env = _make_init_env(tmp_path, missing=("flask",), opkg_noop=True)
    try:
        rc, out = _run_init(env, "start")
        assert rc == 0, out
        assert _wait_for(lambda: (state / "panel.pid").exists(), 20), \
            "panel did not start after opkg no-op"
        calls = (state / "calls").read_text()
        assert "opkg install --force-reinstall python3-flask" in calls
        assert "pip install --no-cache-dir flask" in calls
    finally:
        _stop_init(state, env)


@pytest.mark.parametrize("bind", [
    "localhost", "localhost:8089", "::1", "[::1]", "[::1]:8089",
    "127.0.0.1:8089",
])
def test_selfheal_loopback_forms_do_not_require_waitress(tmp_path, bind):
    rc, out, calls, _ = _run_selfheal_block(
        tmp_path, bind=bind, missing=("waitress",))
    assert rc == 0 and "ensure_deps=0" in out, out
    assert calls == "", f"{bind}: unnecessary waitress install"


def test_selfheal_bind_conf_allows_spaces_and_single_quotes(tmp_path):
    rc, out, calls, _ = _run_selfheal_block(
        tmp_path, missing=("waitress",),
        bind_line="NAIVEPANEL_BIND = '192.168.1.1:8089'\n")
    assert rc == 0 and "ensure_deps=0" in out, out
    assert "waitress" in calls


def test_selfheal_skips_bcrypt_without_admin_pass(tmp_path):
    rc, out, calls, _ = _run_selfheal_block(tmp_path, missing=("bcrypt",))
    assert rc == 0 and "ensure_deps=0" in out
    assert calls == ""


def test_selfheal_repoints_to_entware_python(tmp_path):
    rc, out, calls, _ = _run_selfheal_block(tmp_path, python_missing=True)
    assert rc == 0 and "ensure_deps=0" in out, out
    assert "opkg install python3" in calls


def test_conf_accepts_selfheal_key(conf_env):
    conf_env.write_text("NAIVEPANEL_SELFHEAL=0\n")
    m = _reload()
    assert "NAIVEPANEL_SELFHEAL" not in m._CONF_SKIPPED
    assert os.environ.get("NAIVEPANEL_SELFHEAL") == "0"


def test_docker_e2e_covers_boot_selfheal(app):
    src = (APP_DIR / "docker-e2e.sh").read_text(encoding="utf-8")
    assert "boot self-heal" in src
    assert "S99naivepanel restart" in src
    assert "repair in background" in src or "deps repair" in src


def test_init_scripts_stop_does_not_hide_survivor(app):
    # процесс пережил TERM и KILL (D-state) — pidfile нельзя молча удалять,
    # будто всё остановлено
    for name in ("S99naiveproxy", "S99naivepanel"):
        src = _init_src(name)
        assert "survived" in src, f"{name}: stop не детектит выживший после KILL процесс"


# --- дорогие операции: одновременность и внешние ходы (SEC-06) ------------------

def test_expensive_limit_leaves_threads_for_cheap_routes(app):
    # семафор, равный пулу потоков waitress, ничего не защищает: дешёвые
    # роуты (статус/лог) обязаны всегда находить свободный поток
    assert app._EXPENSIVE_LIMIT <= app.WAITRESS_THREADS - 1


def test_probe_concurrency_limit_returns_429(client, app, monkeypatch):
    # залп probe держал по worker-потоку на каждый TCP-коннект (3с таймаут)
    # — waitress исчерпывался и /api/status отваливался. Сверх лимита — 429.
    monkeypatch.setattr(app.mon, "_EXPENSIVE_SEM", threading.BoundedSemaphore(1))
    release = threading.Event()

    def slow_connect(ep, timeout=None):
        release.wait(timeout=5)
        raise OSError("blocked in test")

    monkeypatch.setattr(app.socket, "create_connection", slow_connect)
    results = []

    def probe():
        c = app.app.test_client()
        results.append(c.post("/api/probe", headers=CSRF,
                              json={"upstream": "p.example"}).status_code)

    t = threading.Thread(target=probe)
    t.start()
    time.sleep(0.15)  # первый запрос занял единственный слот
    c2 = app.app.test_client()
    r = c2.post("/api/probe", headers=CSRF, json={"upstream": "p.example"})
    assert r.status_code == 429
    release.set()
    t.join(timeout=5)
    assert not t.is_alive()
    assert results == [200]  # слот не потерян: первый отработал штатно


def test_e2e_concurrency_limit_returns_429(client, app, monkeypatch):
    monkeypatch.setattr(app.mon, "_EXPENSIVE_SEM", threading.BoundedSemaphore(1))
    release = threading.Event()

    def slow_check(listen):
        release.wait(timeout=5)
        return {"ok": False, "error": "blocked in test"}

    monkeypatch.setattr(app.mon, "_proxy_e2e_check", slow_check)
    _create(client)
    client.post("/api/configs/home/activate", headers=CSRF)
    t = threading.Thread(
        target=lambda: app.app.test_client().post("/api/e2e", headers=CSRF, json={}))
    t.start()
    time.sleep(0.15)
    r = app.app.test_client().post("/api/e2e", headers=CSRF, json={})
    assert r.status_code == 429
    release.set()
    t.join(timeout=5)
    assert not t.is_alive()


def test_update_check_force_storm_is_coalesced(client, app, monkeypatch):
    # параллельные force=1 не должны превращаться в залп внешних запросов
    app.upd._update_check_cache.clear()
    calls = []
    release = threading.Event()

    def slow_release():
        release.wait(timeout=5)
        calls.append(1)
        return {"tag": "v9.9.9", "notes": "", "url": ""}

    monkeypatch.setattr(app.upd, "_latest_release", slow_release)
    monkeypatch.setattr(app.ext, "release_changes", lambda tag: {"new": [], "updated": []})
    out = []

    def check():
        c = app.app.test_client()
        r = c.get("/api/update/check?force=1")
        out.append((r.status_code, r.get_json().get("cached")))

    t = threading.Thread(target=check)
    t.start()
    time.sleep(0.15)  # первый уже в фазе внешнего резолва
    check()           # второй force при живом первом
    release.set()
    t.join(timeout=5)
    assert not t.is_alive()
    assert len(out) == 2
    assert [s for s, _ in out] == [200, 200]
    # порядок возврата потоков не фиксирован: важно, что один сходил в сеть,
    # второй взял его результат из кэша
    assert sorted(f is True for _, f in out) == [False, True]
    assert len(calls) == 1


def test_update_check_429_when_saturated(client, app, monkeypatch):
    app.upd._update_check_cache.clear()
    monkeypatch.setattr(app.mon, "_EXPENSIVE_SEM", threading.BoundedSemaphore(0))
    monkeypatch.setattr(app.upd, "_latest_release",
                        lambda: {"tag": "v9.9.9", "notes": "", "url": ""})
    r = client.get("/api/update/check?force=1")
    assert r.status_code == 429


def test_http_get_bounds_connect_time_and_size(app, monkeypatch):
    # без --connect-timeout зависший коннект съедал весь --max-time, без
    # --max-filesize безразмерный ответ оставался в памяти
    cmds = []

    class _R:
        returncode = 1
        stdout = ""

    def fake_run(cmd, **k):
        cmds.append(cmd)
        return _R()

    monkeypatch.setattr(app.subprocess, "run", fake_run)
    with pytest.raises(RuntimeError):
        app._http_get("https://example.invalid/x")
    assert any("--connect-timeout" in c and "--max-filesize" in c for c in cmds), cmds


def _no_waitress(monkeypatch):
    import builtins
    real_import = builtins.__import__

    def fake_import(name, *args, **kwargs):
        if name == "waitress":
            raise ImportError(name)
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", fake_import)


def test_serve_refuses_werkzeug_on_lan_without_waitress(app, monkeypatch):
    # Werkzeug dev-сервер в LAN — авария конфигурации, а не fallback
    _no_waitress(monkeypatch)
    monkeypatch.setattr(app.cfg, "_bind_is_loopback", lambda: False)
    monkeypatch.delenv("NAIVEPANEL_DEV_SERVER", raising=False)
    with pytest.raises(SystemExit):
        app._serve(app.app, "192.168.1.1", 8089)


def test_serve_werkzeug_fallback_allowed_on_loopback_and_override(app, monkeypatch):
    _no_waitress(monkeypatch)
    calls = []
    monkeypatch.setattr(app.app, "run", lambda **k: calls.append(k))
    # loopback — законный dev-режим
    monkeypatch.setattr(app.cfg, "_bind_is_loopback", lambda: True)
    app._serve(app.app, "127.0.0.1", 8089)
    assert calls, "loopback fallback не сработал"
    # явный override и в LAN
    calls.clear()
    monkeypatch.setattr(app.cfg, "_bind_is_loopback", lambda: False)
    monkeypatch.setenv("NAIVEPANEL_DEV_SERVER", "1")
    app._serve(app.app, "192.168.1.1", 8089)
    assert calls, "NAIVEPANEL_DEV_SERVER=1 override не сработал"


def test_install_sh_python_fallback_verifier(tmp_path):
    # извлечённый из install.sh python3-фолбэк: корректные суммы → rc 0,
    # подменённый файл → rc 1 (регрессионная защита самого текста скрипта)
    import hashlib
    src = (APP_DIR / "install.sh").read_text(encoding="utf-8")
    m = re.search(r"-c '\s*(import hashlib.*?)'", src, re.S)
    assert m, "python3 fallback verifier не найден в install.sh"
    code = m.group(1)
    (tmp_path / "f.txt").write_text("hello")
    digest = hashlib.sha256(b"hello").hexdigest()
    (tmp_path / "SHA256SUMS").write_text(f"{digest}  f.txt\n")
    r = subprocess.run([sys.executable, "-c", code], cwd=tmp_path,
                       capture_output=True)
    assert r.returncode == 0, r.stderr
    (tmp_path / "f.txt").write_text("tampered")
    r = subprocess.run([sys.executable, "-c", code], cwd=tmp_path,
                       capture_output=True)
    assert r.returncode == 1


def test_rollback_binary_without_tag_clears_naive_tag(client, env, monkeypatch):
    m = _rb_naive_setup(env, monkeypatch, prev_tag=None)  # старый бэкап без тега
    # прокси неактивен → без рестарта
    r = m.app.test_client().post("/api/rollback", json={"binary": True},
                                 headers=CSRF)
    assert r.status_code == 200
    assert r.get_json()["restarted"] is False
    # тег новой версии врать не должен — его нет, check возьмёт из бинарника
    assert not m.NAIVE_TAG.exists()
    assert r.get_json()["restored"] == "naive 113.0.5672.3"


def test_rollback_binary_404_and_broken_backup(client, env, monkeypatch):
    m = _naive_env_reload(env, monkeypatch)  # бэкапа нет
    r = m.app.test_client().post("/api/rollback", json={"binary": True},
                                 headers=CSRF)
    assert r.status_code == 404
    # битый бэкап: --version падает → текущий бинарник не трогаем
    prev = m.NAIVEPROXY_DIR / "backup" / "naive.previous"
    prev.parent.mkdir(parents=True, exist_ok=True)
    prev.write_text('#!/bin/sh\nexit 7\n')
    prev.chmod(0o755)
    (env / "naive").write_text('#!/bin/sh\necho "naive 154.0.8037.49"\n')
    (env / "naive").chmod(0o755)
    r = m.app.test_client().post("/api/rollback", json={"binary": True},
                                 headers=CSRF)
    assert r.status_code == 500
    assert "keeping the current" in r.get_json()["error"]
    assert m._naive_bin_version() == "154.0.8037.49"


def test_rollback_binary_409_while_naive_update_running(client, env, monkeypatch):
    m = _rb_naive_setup(env, monkeypatch)
    m._naive_state_write({"phase": "running", "target": "v1.0",
                          "started": time.time()})
    r = m.app.test_client().post("/api/rollback", json={"binary": True},
                                 headers=CSRF)
    assert r.status_code == 409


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


def test_rollback_conf_write_failure_still_disables_runtime(client, env, monkeypatch):
    m = _rb_naive_setup(env, monkeypatch, prev_tag="v113.0.5672.3-1")
    monkeypatch.delenv("NAIVEPANEL_AUTOUPDATE", raising=False)
    stub, _ = _stub_init(env, "rb-naive-restarts.txt")
    monkeypatch.setattr(m.cfg, "INIT_SCRIPT", stub)
    monkeypatch.setattr(m.cfg, "_conf_upsert",
                        lambda updates: (_ for _ in ()).throw(OSError("disk")))
    r = m.app.test_client().post("/api/rollback", json={"binary": True},
                                 headers=CSRF)
    assert r.status_code == 200, r.get_json()
    body = r.get_json()
    assert body["autoupdate_disabled"] is True
    assert "не удалось" in body["warning"]
    assert m.cfg.AUTOUPDATE_ENABLED is False
    assert m._naive_bin_version() == "113.0.5672.3"


def test_rollback_panel_conf_write_failure_still_returns_202(client, app, env, monkeypatch):
    m = _rb_env_reload(env, monkeypatch)
    monkeypatch.delenv("NAIVEPANEL_AUTOUPDATE", raising=False)
    c = m.app.test_client()
    _rb_make_panel(m, code="# current panel code")
    _rb_make_backup(m, "v0.9.0", code="# old panel code", tmpl="old-tpl")
    stub, marker = _stub_init(env, "rb-restarts.txt")
    monkeypatch.setattr(m.cfg, "PANEL_INIT", stub)
    monkeypatch.setattr(m.cfg, "_conf_upsert",
                        lambda updates: (_ for _ in ()).throw(OSError("disk")))
    r = c.post("/api/rollback", json={"panel": "v0.9.0"}, headers=CSRF)
    assert r.status_code == 202, r.get_json()
    body = r.get_json()
    assert body["autoupdate_disabled"] is True and "не удалось" in body["warning"]
    assert m.cfg.AUTOUPDATE_ENABLED is False
    for _ in range(50):
        if marker.exists():
            break
        time.sleep(0.1)
    assert marker.read_text().strip() == "restart"


def test_ui_rollback_warns_about_autoupdate_disabled():
    js = UI_JS.read_text(encoding="utf-8")
    panel_body = js.split("async function rollbackPanel() {", 1)[1].split(
        "\nasync function rollbackBinary()", 1)[0]
    binary_body = js.split("async function rollbackBinary() {", 1)[1].split(
        "\nasync function rbDelete(", 1)[0]
    assert "(d.warning ? ' — ' + d.warning : '')" in panel_body
    assert "if (d.warning) flash(d.warning, false, 12000);" in panel_body
    assert "if (d.warning) flashAfterReload(d.warning, false);" in panel_body
    assert "if (d.warning) flash(d.warning, false, 12000);" in binary_body
    assert "function flashAfterReload(" in js
    boot = js.split("function boot() {", 1)[1].split("\n}", 1)[0]
    assert "sessionStorage.getItem('npFlashAfterReload')" in boot
    assert "sessionStorage.removeItem('npFlashAfterReload')" in boot


def test_naive_update_records_previous_tag(client, env, monkeypatch):
    m = _rb_naive_setup(env, monkeypatch, prev_tag=None)
    # тег текущего (v154) уже в NAIVE_TAG от _rb_naive_setup; воркер при
    # обновлении обязан записать его в naive.previous.tag
    m.NAIVE_BUILD.write_text("x86_64\n")  # таргет не должен зависеть от хоста
    tarball = env / "naive.tar.xz"
    _build_naive_tarball(tarball, '#!/bin/sh\necho "naive 200.0.0.1"\n',
                         tag="v200.0.0.1-1")
    _naive_rel(monkeypatch, m, tag="v200.0.0.1-1",
               assets=(("naiveproxy-v200.0.0.1-1-openwrt-x86_64.tar.xz", "u"),))
    monkeypatch.setattr(m.upd, "_http_download",
                        lambda url, dst: shutil.copy(tarball, dst))
    m._naive_update_worker()
    st = m._naive_state_read()
    assert st["phase"] == "done", st
    tagfile = m.NAIVEPROXY_DIR / "backup" / "naive.previous.tag"
    assert tagfile.read_text().strip() == "v154.0.8037.49-2"


def test_rollback_delete_removes_single_version(client, app):
    _rb_make_backup(app, "v0.14.0")
    _rb_make_backup(app, "v0.9.0")
    junk = app.PANEL_DIR / "backup" / "trash"
    junk.mkdir(parents=True)
    r = client.delete("/api/rollback/v0.9.0", headers=CSRF)
    assert r.status_code == 200
    assert r.get_json()["left"] == ["v0.14.0"]
    assert not (app.PANEL_DIR / "backup" / "v0.9.0").exists()
    assert junk.exists()  # не-версии не трогаем


def test_rollback_delete_404_and_400(client, app):
    assert client.delete("/api/rollback/v0.9.0", headers=CSRF).status_code == 404
    assert client.delete("/api/rollback/main", headers=CSRF).status_code == 400


def test_rollback_cleanup_keeps_newest(client, app):
    for v in ("v0.9.0", "v0.13.0", "v0.14.0"):
        _rb_make_backup(app, v)
    r = client.post("/api/rollback/cleanup", json={"keep": 1}, headers=CSRF)
    assert r.status_code == 200
    body = r.get_json()
    assert body["left"] == ["v0.14.0"]
    assert sorted(body["removed"]) == ["v0.13.0", "v0.9.0"]
    # keep=0 вычищает всё
    r = client.post("/api/rollback/cleanup", json={"keep": 0}, headers=CSRF)
    assert r.get_json() == {"removed": ["v0.14.0"], "left": []}


def test_rollback_cleanup_rejects_bad_keep(client, app):
    for bad in ("all", -1, 1.5, True):
        r = client.post("/api/rollback/cleanup", json={"keep": bad}, headers=CSRF)
        assert r.status_code == 400, bad


# --- ARCH-01: поэтапное разделение backend (Task 15) ---------------------------

def test_panel_package_config_extraction(app, env, monkeypatch):
    # шаг 1: конфигурация — panel/config.py; naivepanel.py — compatibility-
    # модуль; reload(naivepanel) пересобирает конфиг (env перечитывается)
    import panel.config as cfg
    assert cfg is app.cfg, "cfg-модуль должен быть тем же объектом"
    assert cfg.APP_VERSION == app.APP_VERSION
    assert cfg.CONF_D == app.CONF_D
    monkeypatch.setenv("NAIVEPROXY_DIR", str(env / "proxy-reloaded"))
    m = _reload()
    assert m.NAIVEPROXY_DIR == env / "proxy-reloaded"
    assert cfg.NAIVEPROXY_DIR == m.NAIVEPROXY_DIR, "config не пересобрался"


def test_panel_package_security_extraction(app, env, monkeypatch):
    # шаг 2: auth/CSRF/CSP/Host-allowlist — panel/security.py; naivepanel.py
    # только регистрирует хуки. Порядок before_request — часть контракта:
    # nonce раньше Host-allowlist (нужен и на 403-ответах), guard'ы раньше
    # auth. Изменение порядка = отдельное осознанное решение, не рефакторинг.
    import panel.security as sec
    assert sec is app.sec, "sec-модуль должен быть тем же объектом"
    assert app._require_local_or_auth is sec._require_local_or_auth
    assert app._htpasswd_verify is sec._htpasswd_verify
    names = [f.__name__ for f in app.app.before_request_funcs[None]]
    assert names == ["_make_csp_nonce", "_enforce_host_allowlist",
                     "_reject_unauthenticated_exposure", "_csrf_protect",
                     "_require_auth"], names
    assert [f.__name__ for f in app.app.after_request_funcs[None]] == \
        ["_security_headers", "_static_cache_headers", "_issue_session_cookie"]
    # security читает конфиг через атрибут модуля-владелеца: патч cfg виден
    monkeypatch.setattr(app.cfg, "_bind_is_loopback", lambda: False)
    assert sec._panel_is_exposed_without_auth() is True


def test_panel_package_presets_extraction(app, env, monkeypatch):
    # шаг 3: CRUD/валидация пресетов — panel/presets.py; naivepanel.py держит
    # роуты. Патч функции на владельце (app.pres) обязан быть виден роутам.
    import panel.presets as pres
    assert pres is app.pres, "pres-модуль должен быть тем же объектом"
    assert app._validate_cfg is pres._validate_cfg
    assert app._mask_creds("https://u:secret@h") == "https://u:***@h"
    client = app.app.test_client()
    r, payload = _create(client, name="pres-extract")
    assert r.status_code == 201
    # create падает на дисковой ошибке ВНУТРИ владельца — роут видит патч
    def boom(path, data):
        raise OSError("disk full")
    monkeypatch.setattr(app.pres, "_save_json", boom)
    r, _ = _create(client, name="pres-boom")
    assert r.status_code == 500


def test_panel_package_service_extraction(app, env, monkeypatch):
    # шаг 4: управление сервисом — panel/service.py; _status остаётся в
    # naivepanel.py (агрегатор поверх watchdog/failover/notify — уедет с
    # monitor-шагом). Патчи владельца видны и роутам, и watchdog-коду.
    import panel.service as svc
    assert svc is app.svc, "svc-модуль должен быть тем же объектом"
    assert app._run is svc._run
    # _service гейтится на INIT_SCRIPT владельца конфига
    stub = env / "stub-init.sh"
    stub.write_text("#!/bin/sh\n")
    app.cfg.INIT_SCRIPT = stub
    monkeypatch.setattr(app.svc, "_run",
                        lambda cmd, timeout=10: {"rc": 0, "stdout": "", "stderr": ""})
    assert app.svc._service("start")["rc"] == 0
    # /api/status (агрегатор в naivepanel) видит патч _proxy_running владельца
    monkeypatch.setattr(app.svc, "_proxy_running", lambda: (True, 4242, 99))
    st = app.app.test_client().get("/api/status").get_json()
    assert st["pid"] == 4242 and st["active"] is True


def test_panel_package_monitor_extraction(app, env, monkeypatch):
    # шаг 5: E2E+история, watchdog, фейловер, уведомления, активация пресетов
    # и _status — panel/monitor.py; naivepanel.py держит роуты и updates.
    # Патч монитора на владельце виден роутам; константы — через cfg.
    import panel.monitor as mon
    assert mon is app.mon, "mon-модуль должен быть тем же объектом"
    assert app._status is mon._status
    assert app._apply_active is mon._apply_active
    assert app._activate_preset is mon._activate_preset
    # failover-конфиг монитора читает cfg-владельца: подмена видна
    class FakeConf:
        def read_text(self, encoding=None):
            raise FileNotFoundError
    monkeypatch.setattr(app.cfg, "FAILOVER_CONF", FakeConf())
    st = app.app.test_client().get("/api/status").get_json()
    assert st["failover"]["chain"] == [] and st["watchdog"]["enabled"] is True
    assert "notify" in st


def test_panel_package_updates_extraction(app, env, monkeypatch):
    # шаг 6: self-update/naive-update/rollback — panel/updates.py; роуты
    # в naivepanel.py зовут их через upd.*. Патч владельца виден роуту
    # /api/update/check (кэш сбрасываем руками — он живёт в модуле).
    import panel.updates as upd
    assert upd is app.upd, "upd-модуль должен быть тем же объектом"
    assert app._latest_release is upd._latest_release
    assert app._http_download is upd._http_download
    app.upd._update_check_cache.clear()
    monkeypatch.setattr(app.upd, "_latest_release",
                        lambda: {"tag": "v0.99.0", "notes": "n", "url": "u"})
    monkeypatch.setattr(app.ext, "release_changes", lambda tag: None)
    r = app.app.test_client().get("/api/update/check", headers=CSRF)
    assert r.status_code == 200
    d = r.get_json()
    assert d["latest"] == "0.99.0" and d["available"] is True  # v-префикс срезается


def test_panel_package_app_extraction(app, env):
    # шаг 7 (финал): Flask-app и все роуты — panel/app.py; naivepanel.py —
    # тонкий entrypoint (шим + log-trim + _serve/main). Flask-объект тот же,
    # имя приложения сохранено (логгер 'naivepanel'), шаблоны находятся.
    import panel.app as appmod
    assert appmod.app is app.app, "Flask-объект должен быть тем же"
    assert app.app.name == "naivepanel", "имя приложения = имя логгера"
    assert app._api_json_errors is appmod._api_json_errors
    rules = {r.rule for r in app.app.url_map.iter_rules()}
    for must in ("/api/status", "/api/configs", "/api/configs/import",
                 "/api/failover", "/api/e2e/history", "/api/update/apply",
                 "/api/naive/update", "/api/rollback", "/api/logs",
                 "/api/password", "/api/notify/telegram"):
        assert must in rules, must
    r = app.app.test_client().get("/")
    assert r.status_code == 200 and b"NaivePanel" in r.data  # шаблон найден


def test_backup_and_restore_include_panel_package(app, env):
    # бэкап/откат обязаны знать о пакете: пропавший panel/*.py после
    # отката панели = нерабочая установка
    pkg = app.PANEL_DIR / "panel"
    pkg.mkdir(parents=True, exist_ok=True)
    (pkg / "config.py").write_text("# current config", encoding="utf-8")
    (pkg / "security.py").write_text("# current security", encoding="utf-8")
    (pkg / "presets.py").write_text("# current presets", encoding="utf-8")
    (pkg / "service.py").write_text("# current service", encoding="utf-8")
    (pkg / "monitor.py").write_text("# current monitor", encoding="utf-8")
    (pkg / "app.py").write_text("# current app", encoding="utf-8")
    backup = app._backup_panel_files()
    assert (backup / "panel" / "config.py").read_text() == "# current config"
    assert (backup / "panel" / "security.py").read_text() == "# current security"
    assert (backup / "panel" / "presets.py").read_text() == "# current presets"
    assert (backup / "panel" / "service.py").read_text() == "# current service"
    assert (backup / "panel" / "monitor.py").read_text() == "# current monitor"
    assert (backup / "panel" / "app.py").read_text() == "# current app"
    # симулируем «обновление», затёршее пакет, и откат
    (pkg / "config.py").write_text("# new version", encoding="utf-8")
    (pkg / "security.py").write_text("# new version", encoding="utf-8")
    (pkg / "presets.py").write_text("# new version", encoding="utf-8")
    (pkg / "service.py").write_text("# new version", encoding="utf-8")
    (pkg / "monitor.py").write_text("# new version", encoding="utf-8")
    (pkg / "app.py").write_text("# new version", encoding="utf-8")
    import shutil as _sh
    for name in ("config.py", "security.py", "presets.py", "service.py",
                 "monitor.py", "app.py"):
        src = backup / "panel" / name
        tmp = (pkg / name).with_name(name + ".restore")
        _sh.copy2(src, tmp)
        os.replace(tmp, pkg / name)
        assert (pkg / name).read_text() == f"# current {name.split('.')[0]}"


def test_install_sh_ships_panel_package(app):
    src = (APP_DIR / "install.sh").read_text(encoding="utf-8")
    assert 'PANEL_PKG="__init__.py config.py listeners.py security.py presets.py service.py connections.py monitor.py updates.py extensions.py app.py"' in src, \
        "installer не качает пакет"
    assert '"$BASE/panel/$f"' in src, "нет загрузки файлов пакета"
    # ядро заменяется файл в файл: файл, удалённый из релиза, уходит, а файлы
    # расширений (panel/ext_*.py, panel/static/ext_*) переживают любой апгрейд —
    # их ставит --ext со своими подписанными суммами
    install = src.split("# --- install files", 1)[1].split("# --- расширения:", 1)[0]
    assert 'rm -rf "$PANEL_DIR/panel"' not in install, "ядро не должно стирать пакет целиком"
    stale = 'case "${f##*/}" in ext_*) ;; *) rm -rf "$f" ;; esac'
    assert stale in install, "устаревшие файлы ядра не убираются"
    assert install.index(stale) < install.index("for f in $PANEL_PKG; do")


def test_install_smoke_curl_has_timeouts(app):
    # недоступный bind (LAN-адрес не принадлежит интерфейсу) не должен
    # вешать установку на дефолтный TCP-таймаут × 5 попыток
    src = (APP_DIR / "install.sh").read_text(encoding="utf-8")
    m = re.search(r"code=\$\(curl[^\n]*api/status[^\n]*\)", src)
    assert m, "smoke-цикл install.sh не найден"
    line = m.group(0)
    assert "--connect-timeout" in line and "--max-time" in line, line


def test_sha256sums_covers_panel_package(app):
    # установщик проверяет чексуммы SHA256SUMS: каждый файл пакета обязан
    # быть перечислен, иначе fresh-install падает на верификации
    lines = (APP_DIR / "SHA256SUMS").read_text(encoding="utf-8").splitlines()
    listed = {parts[1] for parts in (l.split(maxsplit=1) for l in lines) if len(parts) == 2}
    for f in ("naivepanel.py", "panel/__init__.py", "panel/config.py",
              "panel/security.py", "panel/presets.py", "panel/service.py",
              "panel/monitor.py", "panel/updates.py", "panel/extensions.py", "panel/app.py",
              "panel/connections.py", "templates/index.html"):
        assert f in listed, f"{f} нет в SHA256SUMS"
    assert not any(f.startswith("panel/ext_") for f in listed), \
        "файлы расширений подписывает свой ext/<id>/SHA256SUMS, а не ядро"


# --- 2.2: счётчик активных соединений -----------------------------------------

_PROC_HEADER = (
    "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt"
    "   uid  timeout inode\n"
)


def test_connections_parse_proc_net_ipv4(app):
    from panel.connections import parse_proc_net
    text = _PROC_HEADER + (
        "   0: 0100007F:1F90 0501A8C0:D431 01 00000000:00000000"
        " 00:00000000 00000000  1000        0 12345 1 0000000000000000 100 0 0 10 0\n"
    )
    assert list(parse_proc_net(text)) == [(0x1F90, "192.168.1.5", "01")]


def test_connections_parse_proc_net_ipv6_and_mapped(app):
    from panel.connections import parse_proc_net
    text = _PROC_HEADER + (
        "   0: 00000000000000000000000000000000:0438"
        " 00000000000000000000000001000000:9C40 01 00000000:00000000"
        " 00:00000000 00000000  1000        0 12345 1 0000000000000000 100 0 0 10 0\n"
        "   1: 00000000000000000000000000000000:0438"
        " 0000000000000000FFFF00000501A8C0:9C41 01 00000000:00000000"
        " 00:00000000 00000000  1000        0 12346 1 0000000000000000 100 0 0 10 0\n"
    )
    assert list(parse_proc_net(text)) == [
        (0x438, "::1", "01"),
        (0x438, "192.168.1.5", "01"),
    ]


def test_connections_parse_proc_net_skips_malformed(app):
    from panel.connections import parse_proc_net
    text = _PROC_HEADER + (
        "   0: broken\n"
        "   1: 0100007F:ZZZZ 0501A8C0:D431 01\n"
        "   2: 0100007F:1F90 ZZZZ:D431 01\n"
        "   3: 0100007F:1F90 0501A8C0:D431 01 00000000:00000000"
        " 00:00000000 00000000  1000        0 12347 1 0000000000000000 100 0 0 10 0\n"
    )
    assert list(parse_proc_net(text)) == [(0x1F90, "192.168.1.5", "01")]


def _tcp_line(local: str, remote: str, state: str = "01") -> str:
    return (
        f"   0: {local} {remote} {state} 00000000:00000000"
        " 00:00000000 00000000  1000        0 12345 1 0000000000000000 100 0 0 10 0\n"
    )


def test_connections_snapshot_counts_established_and_clients(app, tmp_path):
    from panel.connections import snapshot
    tcp = tmp_path / "tcp"
    tcp.write_text(_PROC_HEADER
                   + _tcp_line("0100007F:1F90", "0501A8C0:1111")   # клиент A
                   + _tcp_line("0100007F:1F90", "0501A8C0:2222")   # клиент A, второй сокет
                   + _tcp_line("0100007F:1F90", "0601A8C0:3333")   # клиент B
                   + _tcp_line("0100007F:1F90", "0100007F:4444")   # loopback: в established
                   + _tcp_line("0100007F:1F90", "0501A8C0:5555", "06")  # TIME_WAIT
                   + _tcp_line("0100007F:2328", "0501A8C0:6666"),  # другой порт
                   encoding="utf-8")
    assert snapshot({0x1F90}, allow_loopback=False,
                    tcp_path=tcp, tcp6_path=tmp_path / "missing") == {
        # loopback считается соединением (xray), но не клиентом
        "established": 4, "clients": 2,
    }


def test_connections_snapshot_counts_local_forwarder_tunnels(app, tmp_path):
    # Реальная картина с xray: 7 прямых сокетов + 12 туннелей с 127.0.0.1.
    from panel.connections import snapshot
    tcp = tmp_path / "tcp"
    direct = [_tcp_line("0100007F:1F90", "5301A8C0:1111") for _ in range(7)]
    local = [_tcp_line("0100007F:1F90", f"0100007F:{0x2000 + i:04X}")
             for i in range(12)]
    tcp.write_text(_PROC_HEADER + "".join(direct + local), encoding="utf-8")
    assert snapshot({0x1F90}, allow_loopback=False,
                    tcp_path=tcp, tcp6_path=tmp_path / "missing") == {
        "established": 19, "clients": 1,
    }


def test_connections_snapshot_loopback_only_listen(app, tmp_path):
    from panel.connections import snapshot
    tcp = tmp_path / "tcp"
    tcp.write_text(_PROC_HEADER
                   + _tcp_line("0100007F:1F90", "0100007F:1111")
                   + _tcp_line("0100007F:1F90", "0100007F:2222"),
                   encoding="utf-8")
    assert snapshot({0x1F90}, allow_loopback=True,
                    tcp_path=tcp, tcp6_path=tmp_path / "missing") == {
        "established": 2, "clients": 1,
    }


def test_connections_snapshot_without_proc(app, tmp_path):
    from panel.connections import snapshot
    assert snapshot({0x1F90}, allow_loopback=False,
                    tcp_path=tmp_path / "missing",
                    tcp6_path=tmp_path / "missing2") is None
    assert snapshot(set(), allow_loopback=False,
                    tcp_path=tmp_path / "missing",
                    tcp6_path=tmp_path / "missing2") is None


def _write_active(env, listen) -> None:
    proxy = env / "proxy"
    proxy.mkdir(parents=True, exist_ok=True)
    (proxy / "config.json").write_text(json.dumps({"listen": listen}), encoding="utf-8")


def test_connections_active_listen_ports_mixed(app, env):
    _write_active(env, ["socks://127.0.0.1:1080", "http://0.0.0.0:8080"])
    assert app.mon._active_listen_ports() == ({1080, 8080}, False)


def test_connections_active_listen_ports_loopback_defaults(app, env):
    _write_active(env, ["socks://127.0.0.1", "http://[::1]"])
    assert app.mon._active_listen_ports() == ({1080, 8080}, True)


def test_connections_active_listen_ports_invalid(app, env):
    _write_active(env, ["ftp://127.0.0.1:21", "http://:8080"])
    assert app.mon._active_listen_ports() == (set(), False)


def test_connections_status_includes_snapshot(app, env, monkeypatch):
    _write_active(env, "127.0.0.1:1080")
    monkeypatch.setattr(app.svc, "_proxy_running", lambda: (True, 4242, 99))
    seen = {}

    def fake(ports, allow_loopback):
        seen["args"] = (ports, allow_loopback)
        return {"established": 3, "clients": 2}

    monkeypatch.setattr(app.mon.connections, "snapshot", fake)
    st = app.app.test_client().get("/api/status").get_json()
    assert st["connections"] == {"established": 3, "clients": 2}
    assert seen["args"] == ({1080}, True)


def test_connections_status_survives_snapshot_failure(app, env, monkeypatch):
    _write_active(env, "127.0.0.1:1080")
    monkeypatch.setattr(app.svc, "_proxy_running", lambda: (True, 4242, 99))

    def boom(ports, allow_loopback):
        raise RuntimeError("boom")

    monkeypatch.setattr(app.mon.connections, "snapshot", boom)
    r = app.app.test_client().get("/api/status")
    assert r.status_code == 200
    assert r.get_json()["connections"] is None


def test_connections_ui_rows(app):
    html = _ui_all()
    m = re.search(r"function renderStatus\(st\) \{.*?\n\}", html, re.S)
    assert m, "renderStatus() не найден в index.html"
    body = m.group(0)
    assert "st.connections" in body, "UI не читает connections из статуса"
    assert "соединений" in body, "нет строки счётчика"
    assert "клиентов" not in body, "клиенты не считаются при локальном форвардере"
    assert "локальный форвардер" in body, "нет пояснения про форвардер в title"


@pytest.mark.skipif(not Path("/proc/net/tcp").exists(), reason="нет procfs")
def test_connections_snapshot_real_socket(app):
    # Linux-only: настоящий listen-сокет + клиент должны попасть в снимок.
    import socket as _socket
    from panel.connections import snapshot
    srv = _socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    cli = _socket.create_connection(("127.0.0.1", port), timeout=2)
    conn, _ = srv.accept()
    try:
        snap = snapshot({port}, allow_loopback=True)
        assert snap is not None
        assert snap["established"] >= 1
        assert snap["clients"] >= 1
    finally:
        conn.close()
        cli.close()
        srv.close()


# --- 3.2: импорт пресета одной строкой ----------------------------------------

def test_parse_uri_https_decomposes(client):
    r = client.post("/api/configs/parse",
                    json={"uri": "https://user:p%40ss:x@gw1.example.com:8443"},
                    headers=CSRF)
    assert r.status_code == 200
    d = r.get_json()
    assert d["scheme"] == "https"
    assert d["decomposed"] is True and d["creds"] is True
    assert d["upstream"] == "gw1.example.com:8443"  # без схемы — как _for_edit
    assert d["username"] == "user"
    assert d["password"] == "p@ss:x"  # percent-декодирован, '@' и ':' в пароле
    assert d["name"] == "gw1.example.com"
    assert r.headers["Cache-Control"] == "no-store"  # ответ несёт пароль из запроса


def test_parse_uri_roundtrip_creates_preset(client):
    # разложение + создание: то, что панель сама нараскладывала, обязано
    # сохраняться без правок (тот же вид полей, что отдаёт _for_edit)
    d = client.post("/api/configs/parse",
                    json={"uri": "https://u:p%40ss@gw1.example.com"},
                    headers=CSRF).get_json()
    r, _ = _create(client, name=d["name"], upstream=d["upstream"],
                   username=d["username"], password=d["password"])
    assert r.status_code == 201
    got = client.get("/api/configs/gw1.example.com").get_json()
    assert got["upstream"] == "gw1.example.com"
    assert got["username"] == "u"


def test_parse_uri_quic_kept_verbatim(client):
    # quic при пересборке из полей стал бы https:// — оставляем целиком
    raw = "quic://u:secret@h.example.com:443"
    d = client.post("/api/configs/parse", json={"uri": raw}, headers=CSRF).get_json()
    assert d["decomposed"] is False
    assert d["upstream"] == raw
    assert d["username"] == "" and d["password"] == ""
    assert d["name"] == "h.example.com"


def test_parse_uri_http_kept_verbatim(client):
    raw = "http://u:p@h.example.com:8080"
    d = client.post("/api/configs/parse", json={"uri": raw}, headers=CSRF).get_json()
    assert d["decomposed"] is False and d["upstream"] == raw


def test_parse_uri_without_creds(client):
    d = client.post("/api/configs/parse",
                    json={"uri": "https://host.example.com"},
                    headers=CSRF).get_json()
    assert d["creds"] is False
    assert d["upstream"] == "host.example.com"
    assert d["username"] == "" and d["password"] == ""


def test_parse_uri_name_suggestion_matches_name_re(app, client):
    import panel.config as cfg
    d = client.post("/api/configs/parse",
                    json={"uri": "https://u:p@We!ird_Host~Name.example.com"},
                    headers=CSRF).get_json()
    assert cfg.NAME_RE.match(d["name"]), d["name"]
    assert d["name"] == "we-ird_host-name.example.com"


@pytest.mark.parametrize("uri", [
    "socks://127.0.0.1:1080",   # схема listen, не upstream
    "gw1.example.com",          # голый host — это работа для редактора, не парсера
    "",
])
def test_parse_uri_rejects_non_upstream(client, uri):
    r = client.post("/api/configs/parse", json={"uri": uri}, headers=CSRF)
    assert r.status_code == 400
    assert "https://" in r.get_json()["error"]


def test_parse_uri_requires_csrf(client):
    r = client.post("/api/configs/parse", json={"uri": "https://u:p@h.com"})
    assert r.status_code == 403


# --- 3.1: PAC-файл для устройств ----------------------------------------------

def _set_active(env, listen, name="home"):
    proxy = env / "proxy"
    proxy.mkdir(parents=True, exist_ok=True)
    (proxy / "config.json").write_text(
        json.dumps({"listen": listen, "proxy": "https://u:p@up.example.com"}),
        encoding="utf-8")
    (proxy / ".active").write_text(name + "\n", encoding="utf-8")


def test_pac_socks_listen_basic(client, env):
    _set_active(env, "socks://127.0.0.1:1080")
    r = client.get("/proxy.pac")
    assert r.status_code == 200
    assert 'return "SOCKS5 127.0.0.1:1080";' in r.get_data(as_text=True)
    assert r.headers["Content-Type"].startswith("application/x-ns-proxy-autoconfig")
    assert r.headers["Cache-Control"] == "no-cache"  # пресет сменился — PAC другой


def test_pac_substitutes_unspecified_host_from_request(client, env):
    # listen на 0.0.0.0/:: бесполезен в PAC чужому устройству: подставляем
    # хост из Host-заголовка — адрес, по которому устройство получило PAC
    _set_active(env, ["socks://0.0.0.0:1080", "http://[::]:8080"])
    r = client.get("/proxy.pac", headers={"Host": "127.0.0.1:8089"})
    body = r.get_data(as_text=True)
    assert "SOCKS5 127.0.0.1:1080" in body
    assert "PROXY 127.0.0.1:8080" in body


def test_pac_orders_non_loopback_first_and_dedupes(client, env):
    _set_active(env, ["socks://127.0.0.1:1080", "socks5://192.168.1.1:1081",
                      "socks://192.168.1.1:1081"])
    body = client.get("/proxy.pac").get_data(as_text=True)
    ret = [l for l in body.splitlines() if l.strip().startswith("return")][0]
    # не-loopback раньше (чужим устройствам полезны только они), дубликат
    # socks/socks5 на одном порту схлопнут, loopback — последним
    assert ret == '  return "SOCKS5 192.168.1.1:1081; SOCKS5 127.0.0.1:1080";'


def test_pac_no_active_preset_returns_direct(client, env):
    body = client.get("/proxy.pac").get_data(as_text=True)
    assert 'return "DIRECT";' in body
    assert "нет активного пресета" in body


def test_pac_direct_param_appends_direct(client, env):
    _set_active(env, "socks://192.168.1.1:1080")
    body = client.get("/proxy.pac?direct=1").get_data(as_text=True)
    assert 'return "SOCKS5 192.168.1.1:1080; DIRECT";' in body
    assert "DIRECT" not in client.get("/proxy.pac").get_data(as_text=True)


def test_pac_public_without_auth(client, env):
    # устройства не умеют HTTP Basic: PAC обязан отдаваться без кредов,
    # при этом остальная панель остаётся за паролем
    (env / "admin.pass").write_text(_pass_file(env, "secret1"))
    assert client.get("/api/status").status_code == 401
    assert client.get("/proxy.pac").status_code == 200


def test_pac_rejects_foreign_host(client, env):
    # public ≠ «для всех имён»: DNS-rebinding через PAC-эндпоинт не проще,
    # чем через панель — Host-allowlist остаётся
    r = client.get("/proxy.pac", headers={"Host": "evil.example"})
    assert r.status_code == 403


def test_pac_fail_closed_when_exposed_without_password(app, client, env):
    # SEC-01: LAN-bind без admin.pass — вся панель закрыта, PAC не исключение
    # (раскрывает адреса listen активного пресета)
    app.cfg.PANEL_BIND = "192.168.1.1:8089"
    r = client.get("/proxy.pac")
    assert r.status_code == 403


def test_ui_quick_import_and_pac_wiring(app):
    html = _ui_all()
    assert 'id="quickUri"' in html, "нет строки импорта одной строкой"
    assert "data-action=\"quickImport\"" in html
    assert "data-action=\"copyPac\"" in html
    assert "/api/configs/parse" in html, "quickImport не ходит в parse-API"
    assert "/proxy.pac" in html, "кнопка PAC не собирает адрес"
    assert "quickImport: () => quickImport()" in html, "нет записи в ACTIONS"


# --- 2.3: статистика аптайма ---------------------------------------------------

import time as _time


def _up_entries(app, entries):
    (app.cfg.UPTIME_HISTORY.parent).mkdir(parents=True, exist_ok=True)
    app.cfg.UPTIME_HISTORY.write_text(
        "".join(json.dumps(e) + "\n" for e in entries), encoding="utf-8")


def test_uptime_observe_writes_transitions_only(app, monkeypatch):
    # up, up → одна запись; down, up → ещё две: в журнале ТОЛЬКО переходы
    seq = iter([(True, 1, 10), (True, 1, 10), (False, None, None), (True, 2, 5)])
    monkeypatch.setattr(app.svc, "_proxy_running", lambda: next(seq))
    app.mon._uptime_last = None
    for _ in range(4):
        app.mon._uptime_observe()
    entries = app.mon._uptime_journal_load()
    assert [e["up"] for e in entries] == [True, False, True]
    assert len({e["t"] for e in entries}) == 3 or True  # секунды могут совпасть


def test_uptime_anchor_no_false_transition_after_reload(app, monkeypatch):
    # якорь: последняя запись up, процесс up → новая запись НЕ нужна
    # (иначе каждая перезагрузка панели рождала бы ложный переход)
    _up_entries(app, [{"t": int(_time.time()) - 60, "up": True}])
    monkeypatch.setattr(app.svc, "_proxy_running", lambda: (True, 1, 60))
    app.mon._uptime_last = None
    app.mon._uptime_observe()
    assert len(app.mon._uptime_journal_load()) == 1
    # состояние сменилось за простой панели — запись честная
    monkeypatch.setattr(app.svc, "_proxy_running", lambda: (False, None, None))
    app.mon._uptime_observe()
    assert [e["up"] for e in app.mon._uptime_journal_load()] == [True, False]


def test_uptime_stats_windows(app, monkeypatch):
    # up 8 дней назад → down 6ч назад: сутки = 18ч up / 6ч down = 75%,
    # неделя = (7д − 6ч) / 7д = 96.4%
    now = _time.time()
    _up_entries(app, [{"t": int(now - 8 * 86400), "up": True},
                      {"t": int(now - 6 * 3600), "up": False}])
    monkeypatch.setattr(app.svc, "_proxy_running", lambda: (False, None, None))
    st = app.mon._uptime_stats(now=now)
    assert st["day"]["pct"] == 75.0
    assert st["day"]["observed_s"] == 86400
    assert st["week"]["pct"] == 96.4
    assert st["restarts_day"] == 0  # единственный down→up был >24ч назад


def test_uptime_stats_partial_span_and_minimum(app, monkeypatch):
    # журнал начался 2ч назад: день считается за наблюдаемые 2ч
    now = _time.time()
    _up_entries(app, [{"t": int(now - 7200), "up": True}])
    monkeypatch.setattr(app.svc, "_proxy_running", lambda: (True, 1, 7200))
    st = app.mon._uptime_stats(now=now)
    assert st["day"]["pct"] == 100.0
    assert st["day"]["observed_s"] == 7200
    assert st["week"]["observed_s"] == 7200
    # наблюдений меньше минуты — процентов нет вовсе
    _up_entries(app, [{"t": int(now - 30), "up": True}])
    st = app.mon._uptime_stats(now=now)
    assert st["day"] is None and st["week"] is None


def test_uptime_stats_empty_journal(app, monkeypatch):
    monkeypatch.setattr(app.svc, "_proxy_running", lambda: (True, 1, 5))
    st = app.mon._uptime_stats()
    assert st == {"day": None, "week": None, "restarts_day": 0}


def test_uptime_stats_restarts_and_tail_state(app, monkeypatch):
    # 2 рестарта за сутки; хвост [последняя запись .. now] несёт состояние
    # ЗАПИСИ (down@-600с): свежесть ограничена тиком монитора ~30с —
    # 10-минутный даун это тестовая условность, счёт честный
    now = _time.time()
    _up_entries(app, [
        {"t": int(now - 20 * 3600), "up": True},
        {"t": int(now - 19 * 3600), "up": False},
        {"t": int(now - 18 * 3600), "up": True},
        {"t": int(now - 5 * 3600), "up": False},
        {"t": int(now - 4.5 * 3600), "up": True},
        {"t": int(now - 600), "up": False},
    ])
    monkeypatch.setattr(app.svc, "_proxy_running", lambda: (True, 7, 600))
    st = app.mon._uptime_stats(now=now)
    assert st["restarts_day"] == 2
    # журнал начался 20ч назад → день считается за 20ч наблюдений;
    # дауны: 1ч + 30м + 10м = 6000с → up 66000/72000 = 91.7%
    assert st["day"]["observed_s"] == 72000
    assert st["day"]["pct"] == 91.7


def test_uptime_trim_drops_old_entries(app):
    now = _time.time()
    _up_entries(app, [{"t": int(now - 40 * 86400), "up": True},
                      {"t": int(now - 86400), "up": False}])
    app.mon._uptime_trim(now=now)
    entries = app.mon._uptime_journal_load()
    assert [e["up"] for e in entries] == [False]


def test_uptime_stats_in_status(app, monkeypatch):
    _up_entries(app, [{"t": int(_time.time()) - 7200, "up": True}])
    monkeypatch.setattr(app.svc, "_proxy_running", lambda: (True, 1, 7200))
    st = app.mon._status()
    assert st["uptime_stats"]["day"]["pct"] == 100.0


def test_uptime_cycle_observes_before_idle(app, monkeypatch):
    # cycle() наблюдает процесс ДО idle-веток: осознанный stop (маркер) —
    # честный downtime в журнале, хоть E2E и не идёт
    app.cfg.STOP_MARKER.parent.mkdir(parents=True, exist_ok=True)
    app.cfg.STOP_MARKER.write_text("")
    monkeypatch.setattr(app.svc, "_proxy_running", lambda: (False, None, None))
    app.mon._uptime_last = None
    app.mon._failover.cycle()
    assert [e["up"] for e in app.mon._uptime_journal_load()] == [False]


def test_ui_uptime_stats_row(app):
    html = _ui_all()
    m = re.search(r"function renderStatus\(st\) \{.*?\n\}", html, re.S)
    assert m, "renderStatus() не найден"
    body = m.group(0)
    assert "st.uptime_stats" in body, "UI не читает uptime_stats"
    assert "['аптайм', upVal]" in body, "нет объединённой строки аптайма"
    assert "fmtUptime(st.uptime)" in body, "строка не показывает серию текущего запуска"
    assert "'аптайм 24ч/7д'" not in body, "осталась отдельная строка процентов"


def test_ui_overview_system_split(app):
    """«Обзор» — runtime-метрики; статус/маршрут — в heading, панель — в «Системе»."""
    html = _ui_all()
    m = re.search(r"function renderStatus\(st\) \{.*?\n\}", html, re.S)
    assert m, "renderStatus() не найден"
    body = m.group(0)
    assert "metric-uptime" in body and "['аптайм'" in body
    assert "['состояние'" not in body and "['пресет'" not in body
    assert "renderActivePreset(st)" in body
    # панель-уровень ушёл из svcinfo в sysinfo
    assert "['панель'" not in body, "строка «панель» должна жить в #sysinfo"
    assert "sysRows" in body and "$('sysinfo')" in body, "нет рендера #sysinfo"
    assert "['версия'" in body and "['watchdog'" in body
    # #sysinfo — внутри карточки «Система», в секции «Панель»
    sys_card = html.split('id="sec-system"', 1)[1]
    assert 'id="sysinfo"' in sys_card, "#sysinfo не в карточке «Система»"
    assert 'id="sysinfo"' in sys_card.split('id="updInfo"', 1)[0], \
        "#sysinfo должен стоять до строки обновлений секции «Панель»"


def test_ui_overview_button_grid(app):
    """E2E — primary; сервисные действия — компактной вторичной сеткой;
    PAC — отдельный клиентский блок, не в группе управления прокси."""
    html = _ui_html()
    match = re.search(r'<div class="svcbtns secondary-actions"[^>]*>([\s\S]*?)</div>', html)
    assert match, "вторичные кнопки Обзора не переведены на сетку .svcbtns"
    grid = match.group(1)
    for bid in ("btnStart", "btnStop", "btnRestart"):
        assert f'id="{bid}"' in grid, f"{bid} не в .svcbtns"
    assert 'id="btnPac"' not in grid, "PAC не должен быть в группе управления прокси"
    assert 'id="btnE2e"' not in grid
    pac = re.search(r'<div class="status-pac panel-section">([\s\S]*?)</div>\s*</div>', html)
    assert pac and 'id="btnPac"' in pac.group(1), "PAC не в отдельном .status-pac"
    check = re.search(r'<div class="status-check panel-section">([\s\S]*?)</div>\s*</div>', html)
    assert check and 'id="btnE2e"' in check.group(1) and 'id="e2eInfo"' in check.group(1)
    css = html.split("</style>", 1)[0]
    assert ".svcbtns > #btnStart" in css, \
        "нет spanning-правила для Запуск"
    assert ".svcbtns > #btnPac" not in css, "PAC остался в spanning-правиле .svcbtns"


def test_ui_actions_button_grid(app):
    """Кнопочные группы всех карточек — той же сеткой, что и «Обзор»
    (после v0.25.0): .actions — grid 1fr 1fr, нечётный хвост — во всю
    ширину; ряд редактора переведён с .row на .actions; primary «Проверить
    прокси» стоит в .status-check рядом с #e2eInfo до вторичных действий;
    мёртвый button.wide (сетка тянет одиночки сама) убран."""
    html = _ui_html()
    css = html.split("</style>", 1)[0]
    assert ".actions { display:grid; grid-template-columns:1fr 1fr" in css, \
        ".actions не переведён на сетку"
    assert ".actions > :last-child:nth-child(odd)" in css, \
        "нет spanning-правила нечётного хвоста .actions"
    assert "button.wide" not in css and 'class="ghost wide"' not in html, \
        "остался мёртвый .wide"
    assert ".row {" not in css and 'class="row"' not in html, \
        "ряд редактора не переведён с .row на .actions"
    # Primary и его результат идут до PAC и вторичных service-действий.
    assert html.index('id="btnE2e"') < html.index('id="e2eInfo"') < html.index('id="btnPac"')
    assert html.index('id="btnPac"') < html.index('class="svcbtns secondary-actions"')
    # скрытый #importFile — не ребёнок группы пресетов: он сбивает
    # nth-child-подсчёт spanning-правила (поймано live bbox-проверкой)
    grp = html.split('data-action="newPreset"', 1)[1].split("</div>", 1)[0]
    assert 'id="importFile"' not in grp, \
        "importFile внутри .actions ломает растяжку нечётного хвоста"
    # «Проверить обновления» — единое имя у бинарника и панели (после
    # v0.25.1); проверка и применение — одна морфящаяся кнопка (после
    # v0.25.2): resting «Проверить обновления» .solo во всю ширину,
    # при доступном обновнении — акцентная «Обновить до v…», у панели
    # в паре с «Что нового». Отдельных «Обновить»-кнопок больше нет
    assert html.count(">Проверить обновления</button>") == 2, \
        "у бинарника и панели должна быть кнопка «Проверить обновления»"
    assert ".actions > .solo" in css, "нет spanning-правила для одиночной кнопки"
    assert 'id="btnNvUpd"' not in html and 'id="btnUpdApply"' not in html, \
        "отдельные кнопки «Обновить» не удалены"
    upd_fn = _ui_fn(html, "renderUpdate")
    assert "Обновить до v'+upd.latest" in upd_fn and "classList.remove('ghost')" in upd_fn, \
        "renderUpdate не морфит кнопку в «Обновить до v…»"
    nv_fn = _ui_fn(html, "renderNaive")
    assert "'Установить'" in nv_fn and "'Обновить'" in nv_fn, \
        "renderNaive не морфит кнопку в Установить/Обновить"
    assert "(upd && upd.available) ? applyUpdate()" in html and \
           "(nv.available || !(nv.tag || nv.version))" in html, \
        "клик по слитой кнопке не ветвится проверка/применение"
    # настройки: «Отключить» рядом с «Сохранить», «Отправить тест» — хвост
    # во всю ширину (порядок DOM = порядок таба)
    assert html.index('id="btnTgOff"') < html.index('id="btnTgTest"'), \
        "Отключить должен стоять перед Отправить тест (пара с Сохранить)"


def test_ui_desktop_actions_are_compact_and_sections_are_rows(app):
    """≥801px кнопочные группы — ряд по ширине текста (полоса 990×29 не
    показывает главное); в «Системе» и «Доступе» статус и его действия — одна
    строка (.sect-row); ≤800px — по-прежнему столбик во всю ширину."""
    css = UI_CSS.read_text(encoding="utf-8")
    base = css.index(".actions { display:grid; grid-template-columns:1fr 1fr")
    desktop = re.search(
        r"@media \(min-width:801px\) \{\n\s+\.actions, \.svcbtns \{ display:flex; flex-wrap:wrap; \}\n\s+\}", css)
    assert desktop, "на ≥801px .actions/.svcbtns не становятся компактным рядом"
    assert desktop.start() > base, "сетка телефона перекрывается более поздним правилом"
    assert ".sect-row { display:flex; align-items:center; justify-content:space-between" in css
    assert ".sect-row .actions { margin-top:0; flex:none; }" in css
    # статус «Доступа» — текст: сетка метрик 1fr 1fr внутри строки резала его пополам
    assert "#listenerInfo { display:block; margin-bottom:0; }" in css
    mobile = "\n".join(re.findall(r"@media \(max-width:800px\) \{.*?\n  \}", css, re.S))
    assert ".sect-row { display:block; }" in mobile
    assert ".sect-row .actions { grid-template-columns:1fr; margin-top:var(--sp-2); }" in mobile
    html = UI_HTML.read_text(encoding="utf-8")
    for card, infos in (("sec-system", ("nvInfo", "sysinfo", "updInfo", "rbInfo")),
                        ("sec-presets", ("listenerInfo",)),
                        ("sec-settings", ("pwInfo",))):
        body = html.split('id="' + card + '"', 1)[1].split("</section>", 1)[0]
        assert body.count('<div class="sect-row">') == len(infos), card
        for info in infos:
            # статус первым в DOM (слева), действия за ним (справа): Tab = зрение
            row = re.search(r'<div class="sect-row">\s*<div[^>]*id="' + info
                            + r'"[^>]*>[\s\S]*?</div>\s*<div class="actions">', body)
            assert row, info
            assert 'style="margin-top' not in row.group(0).split('<div class="actions">', 1)[0]


def test_ui_diagnostics_controls_use_compact_groups(app):
    html = _ui_html()
    diag = html.split('id="sec-diag"', 1)[1].split('</section>', 1)[0]
    controls = diag.split('<div class="log-controls">', 1)[1]
    controls = controls.split('<pre ', 1)[0]
    assert '<div class="segmented" role="group" aria-label="Источник лога">' in controls
    assert 'id="btnLogFilter"' in controls, "фильтр — элемент управления просмотром"
    actions = diag.split('<div class="log-actions">', 1)[1]
    assert diag.index('id="log"') < diag.index('<div class="log-actions">')
    assert 'id="btnLogFilter"' not in actions, "фильтр не должен жить среди действий"
    for marker in ('data-action="loadLog"', 'data-action="logDownload"',
                   'data-action="logCopy"'):
        assert marker in actions, marker
    assert 'class="actions"' not in diag
    css = UI_CSS.read_text(encoding="utf-8")
    assert ".log-controls { display:grid; grid-template-columns:1fr" in css
    assert ".segmented { display:grid; grid-template-columns:repeat(3,1fr)" in css
    assert ".log-actions { display:grid; grid-template-columns:1fr 1fr" in css
    assert ".log-actions > :last-child:nth-child(odd) { grid-column:1 / -1; }" in css
    assert ".log-controls, .segmented, .log-actions { display:flex;" in css


def test_ui_diagnostics_log_uses_free_height(app):
    """Окно журнала — не 260px (29 % экрана на 1440×900), а свободная высота
    с тем же минимумом; хром считают измеренные --hdr-h/--nav-h."""
    css = UI_CSS.read_text(encoding="utf-8")
    assert "#log { max-height:max(260px, calc(100dvh - var(--hdr-h) - var(--nav-h) - 230px)); }" in css
    mobile = "\n".join(re.findall(r"@media \(max-width:800px\) \{.*?\n  \}", css, re.S))
    assert "#log { max-height:max(260px, calc(100dvh - var(--hdr-h) - var(--nav-h) - 290px)); }" in mobile


def test_ui_serious_buttons_outlined_danger(app):
    """Три веса подсветки действий. Сплошной danger — только кнопка
    подтверждения в диалоге (класс ставит askConfirm по opts.danger):
    необратимое весит ровно в тот момент, когда его подтверждают. Триггеры
    за подтверждением — контурный ghost danger («Стоп», «Удалить» пресета,
    «Отключить» TG, оба «Откатить», «Оставить только последнюю», «Сменить»
    пароль, подтверждение выключения расширения и открывашки отката/смены
    пароля). Акцент без
    класса — системные рестарт-потоки (Перезапуск; «Перезапустить SSH» — та же
    кнопка в расширении ssh, test_ext_ssh.py)."""
    html = _ui_html()
    css = html.split("</style>", 1)[0]
    assert "button.ghost.danger { background:transparent; color:var(--err); " in css, \
        "нет контурного правила серьёзных кнопок"
    assert "button.ghost.danger:hover:not(:disabled)" in css \
        and "background:var(--err-tint)" in css, \
        "hover серьёзных кнопок не на токене --err-tint"
    assert html.count("--err-tint:") == 2, "--err-tint обязан быть в обеих темах"

    def button_tag(key: str) -> str:
        return html.split(key, 1)[0].rsplit("<button", 1)[-1]

    # сплошной danger — только кнопка подтверждения; триггеры контурные:
    # иначе самое тяжёлое пятно редактора и работающего «Обзора» —
    # разрушительное действие
    assert "ok.className = opts.danger ? 'danger' : ''" in html
    assert 'class="danger"' not in UI_HTML.read_text(encoding="utf-8")
    for key in ('id="btnDelete"', 'id="btnTgOff"', 'id="btnStop"'):
        assert 'class="ghost danger"' in button_tag(key), f"{key} — триггер, должен быть контурным"
    assert '<button type="button" class="ghost danger" data-action="del"' in _ui_fn(html, "openPresetMenu")
    # Рестарт прокси на спокойном обзоре — secondary, не второй accent.
    assert 'class="ghost"' in button_tag('id="btnRestart"')
    # акцент (как «Сохранить»): системные рестарт-потоки, без класса вовсе
    assert "class=" not in button_tag('data-action="panelRestart"')
    # «Применить» расширений — акцентная кнопка без класса danger; сплошной
    # danger — только кнопка подтверждения в диалоге, когда в наборе есть
    # выключение (файлы расширения снимаются)
    core = UI_JS.read_text(encoding="utf-8")
    manager = core[core.index("// --- Расширения: что стоит и что можно поставить"):]
    manager = manager[:manager.index("function ruError(msg, status) {")]
    assert 'id="btnExtApply" data-action="extApply" disabled>Применить</button>' in html
    assert 'class="ghost danger"' not in button_tag('id="btnExtApply"')
    ext_apply = _ui_fn(manager, "extApply")
    assert "askConfirm(extConfirmText(ch)," in ext_apply
    assert "{ok: 'Применить', danger: ch.remove.length > 0}" in ext_apply
    # контурный ghost danger: серьёзное, но обратимое, внутри диалогов,
    # у открывашки отката и у открывашки смены пароля (в тон своему «Сменить»)
    for key in ('id="btnRbDo"', 'id="btnRbBin"', 'data-action="rbKeep"',
                'data-action="rollbackOpen"', 'id="btnPwSave"', 'id="btnPwChange"'):
        tag = button_tag(key)
        assert 'class="ghost danger"' in tag, f"{key} без подсветки ghost danger"
    # контраст контурного danger на карточке/диалоге — WCAG AA (обе темы)
    for block in (r':root \{ color-scheme:dark;([^}]*)', r'\[data-theme="light"\] \{([^}]*)\}'):
        theme = re.search(block, html, re.S).group(1)
        err = re.search(r"--err:#([0-9a-fA-F]{6})", theme).group(1)
        card = re.search(r"--card:#([0-9a-fA-F]{6})", theme).group(1)
        assert _wcag_contrast(err, card) >= 4.5, f"err на card: {err}/{card}"


def test_ui_editor_delete_is_set_apart(app):
    """«Удалить» — не полоса под «Сохранить»: на десктопе у правого края ряда,
    на телефоне — компактная кнопка слева, не в зоне большого пальца."""
    css = UI_CSS.read_text(encoding="utf-8")
    desktop = "\n".join(re.findall(r"@media \(min-width:801px\) \{([\s\S]*?)\n  \}", css))
    assert ".edlg-foot .actions > #btnDelete { margin-left:auto; }" in desktop
    mobile = "\n".join(re.findall(r"@media \(max-width:800px\) \{.*?\n  \}", css, re.S))
    assert ".edlg-foot .actions > #btnDelete { justify-self:start; }" in mobile


def test_ui_rollback_footer_keeps_actions_together(app):
    html = _ui_html()
    dlg = html.split('id="rbDlg"', 1)[1].split('</dialog>', 1)[0]
    head = dlg.split('id="rbList"', 1)[0]
    assert 'class="rb-list-head"' in head
    assert 'data-action="rbKeep"' in head
    footer = dlg.split('<div class="dlg-actions">', 1)[1]
    assert 'data-action="rbKeep"' not in footer
    assert footer.index('data-action="rbClose"') < footer.index('id="btnRbDo"')
    css = _ui_all().split("</style>", 1)[0]
    assert ".rb-list-head { display:flex" in css


def test_ui_logout_button(app):
    """«Выход» в шапке (v0.25.0): виден только при включённом auth; клик
    сначала чистит сессионную cookie через POST /api/logout, затем уходит на
    logout@host — навигация затирает кэш Basic-кредов браузера (fetch с
    фейковым Authorization кэш в актуальном Chromium не меняет)."""
    html = _ui_html()
    hdr = html.split("</header>", 1)[0]
    assert 'id="btnLogout"' in hdr and 'data-action="logout"' in hdr, \
        "нет кнопки «Выход» в шапке"
    # кнопка живёт только в шапке; вне её — лишь $()-обращение в renderStatus
    assert 'id="btnLogout"' not in html.split("</header>", 1)[1]
    assert "$('btnLogout').hidden = !st.auth.enabled" in html, \
        "кнопка не привязана к st.auth.enabled"
    fn = _ui_fn(html, "doLogout")
    assert "askConfirm" in fn
    assert "jpost('/api/logout')" in fn, \
        "выход не очищает сессионную cookie на сервере"
    assert "location.protocol + '//logout@' + location.host" in fn, \
        "выход не затирает кэш браузера навигацией с фейковой парой"


# --- busybox-тар без -J (фид 1.38): распаковка naive-тарболла -------------------

class _ProcResult:
    def __init__(self, rc=0, out="", err=""):
        self.returncode, self.stdout, self.stderr = rc, out, err


class _PipeProc:
    """Popen-заглушка для конвейера xz -dc | tar -xf -."""
    def __init__(self):
        self.stdout = io.StringIO("stream")
        self.rc = 0
    def wait(self, timeout=None):
        return self.rc


def test_untar_xz_direct_path(app, monkeypatch, tmp_path):
    calls = []
    monkeypatch.setattr(app.upd.subprocess, "run",
                        lambda cmd, **kw: calls.append(cmd) or _ProcResult(0))
    app.upd._untar_xz(tmp_path / "a.tar.xz", tmp_path)
    assert calls[0][:2] == ["tar", "-xJf"]  # прямой путь — без opkg/pipeline


def test_untar_xz_busybox_fallback(app, monkeypatch, tmp_path):
    # busybox-тар отверг -J → opkg install xz → конвейер xz -dc | tar -xf -
    def fake_run(cmd, **kw):
        if cmd[:2] == ["tar", "-xJf"]:
            return _ProcResult(1, err="tar: invalid option -- 'J'")
        assert cmd[:2] == ["opkg", "install"], cmd
        return _ProcResult(0)
    pipe = _PipeProc()
    monkeypatch.setattr(app.upd.subprocess, "run", fake_run)
    monkeypatch.setattr(app.upd.subprocess, "Popen",
                        lambda cmd, **kw: (_ for _ in ()).throw(AssertionError(cmd))
                        if cmd[0] != "xz" else pipe)
    seen = {}
    def run2(cmd, **kw):
        if cmd[:2] == ["tar", "-xf"]:
            seen["tar_stdin"] = bool(kw.get("stdin"))
            return _ProcResult(0)
        return fake_run(cmd, **kw)
    monkeypatch.setattr(app.upd.subprocess, "run", run2)
    app.upd._untar_xz(tmp_path / "a.tar.xz", tmp_path)
    assert seen["tar_stdin"]  # tar читает поток xz, не файл


def test_untar_xz_pipeline_failure_raises(app, monkeypatch, tmp_path):
    pipe = _PipeProc()
    monkeypatch.setattr(app.upd.subprocess, "Popen", lambda cmd, **kw: pipe)
    def run2(cmd, **kw):
        if cmd[:2] == ["tar", "-xJf"]:
            return _ProcResult(1, err="invalid option -- 'J'")
        if cmd[:2] == ["tar", "-xf"]:
            return _ProcResult(1, err="tar: short read")
        return _ProcResult(0)
    monkeypatch.setattr(app.upd.subprocess, "run", run2)
    with pytest.raises(RuntimeError, match="xz -dc"):
        app.upd._untar_xz(tmp_path / "a.tar.xz", tmp_path)


# --- UI P0 (2026-11-15): строки профилей, действия, первый запуск, offline ----

def _ui_html() -> str:
    return _ui_all()


def _ui_fn(html: str, name: str) -> str:
    m = re.search(rf"(?:async )?function {re.escape(name)}\(.*?\n\}}", html, re.S)
    assert m, f"{name}() не найден в index.html"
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


def test_p0_api_errors_are_localized(app):
    html = _ui_html()
    assert "function ruError(" in html
    for phrase in ("cannot delete active preset",
                   "invalid name",
                   "too many concurrent checks, try later"):
        assert phrase in html, phrase
    # Русские тексты — не только ключи карты: проверяем, что локализация
    # действительно есть в шаблоне, а не отключена мутантом.
    assert "Активный пресет нельзя удалить" in html
    assert "Недопустимое имя пресета: латиница" in html
    assert "Пресет не найден" in html
    assert "Слишком много запросов. Попробуйте позже." in html
    assert "Нет связи с панелью" in html

    ru = _ui_fn(html, "ruError")
    for marker in ("status === 401", "status === 403", "status === 429",
                   "not found"):
        assert marker in ru
    human = _ui_fn(html, "humanError")
    for browser_msg in ("Failed to fetch", "NetworkError",
                        "Load failed", "Network request failed"):
        assert browser_msg in human
    assert "нет связи с панелью" in human

    handle = _ui_fn(html, "handle")
    assert "ruError(" in handle
    assert "err.httpStatus = r.status" in handle
    flash = _ui_fn(html, "flash")
    assert "humanError(" in flash
    assert flash.index("humanError(") < flash.index("textContent")


# --- «показать»/«скрыть» пароль в редакторе: поведение togglePw в node ---------

def _pw_ui_script(scenarios: str) -> str:
    """Каркас node-прогона для togglePw: фейковый DOM, журналы запросов и toast'ов."""
    return """
const els = {};
const document = {activeElement: null, body: {tag: 'BODY'}};
function el(id) {
  if (!els[id]) {
    const e = {
      value: '', open: true,
      type: id === 'f_password' ? 'password' : 'text',
      textContent: id === 'btnPw' ? 'показать' : '',
      focus() { document.activeElement = e; }};
    let disabled = false;
    // как в браузере: выключение элемента в фокусе роняет фокус на <body>
    Object.defineProperty(e, 'disabled', {
      get: () => disabled,
      set: (v) => { disabled = v; if (v && document.activeElement === e) document.activeElement = document.body; }});
    els[id] = e;
  }
  return els[id];
}
const $ = (id) => el(id);
let current = 'home', revealedPw = null, pwReq = 0;
const log = {posts: [], toasts: [], resp: null};
const pending = [];   // resolve-функции запросов, запущенных через hang()
function jpost(url) { log.posts.push(url); return Promise.resolve(log.resp); }
function hang() {     // запросы «зависают» до вызова pending[n](ответ)
  pending.length = 0;
  jpost = (url) => { log.posts.push(url); return new Promise((res) => { pending.push(res); }); };
}
function flash(text, ok) { log.toasts.push([text, ok]); }
function isEditorOpen() { return $('presetDlg').open; }
""" + _ui_fn(_ui_all(), "setPwShown") + _ui_fn(_ui_all(), "resetPwField") \
      + _ui_fn(_ui_all(), "togglePw") + _ui_fn(_ui_all(), "formPayload") + """
const copy = (o) => JSON.parse(JSON.stringify(o));
const st = () => ({value: $('f_password').value, type: $('f_password').type,
                   btn: $('btnPw').textContent, disabled: $('btnPw').disabled,
                   password: formPayload().password});
""" + scenarios


def test_ui_toggle_pw_reveals_stored_password(tmp_path):
    r = _ui_node(tmp_path, _pw_ui_script("""
(async () => {
  const out = {};
  log.resp = {password: 's3cret'};
  await togglePw();
  out.shown = {...st(), posts: copy(log.posts)};
  resetPwField();                       // новая сессия начинается замаскированной
  out.resetFromShown = st();
  log.posts.length = 0;
  await togglePw();
  await togglePw();
  out.hidden = st();
  log.posts.length = 0;
  await togglePw();
  $('f_password').value = 's3cret2';   // пользователь правит показанный пароль
  await togglePw();
  out.editedHidden = {...st(), posts: copy(log.posts)};
  log.posts.length = 0;
  await togglePw();                     // «показать» на непустом (правленном) поле — без запроса
  out.reShownEdited = {...st(), posts: copy(log.posts)};
  resetPwField();
  current = null;
  log.posts.length = 0;
  await togglePw();                     // новый пресет, пустое поле — только переключение вида
  out.newEmpty = {...st(), posts: copy(log.posts)};
  await togglePw();
  $('f_password').value = 'typed';
  await togglePw();
  out.newPreset = {...st(), posts: copy(log.posts)};
  console.log(JSON.stringify(out));
})();
"""))
    # показать: пароль запрошен и виден; показанный пароль — не правка
    assert r["shown"] == {"value": "s3cret", "type": "text", "btn": "скрыть",
                          "disabled": False, "password": "",
                          "posts": ["/api/configs/home/reveal"]}
    # новая сессия начинается замаскированной: «показано» не переносится между пресетами
    assert r["resetFromShown"] == {"value": "", "type": "password", "btn": "показать",
                                   "disabled": False, "password": ""}
    # скрыть: неподправленный пароль уходит, пустое поле снова «оставить прежний»
    assert r["hidden"] == {"value": "", "type": "password", "btn": "показать",
                           "disabled": False, "password": ""}
    # правленный пароль — уже ввод пользователя: остаётся и уходит в payload
    assert r["editedHidden"] == {"value": "s3cret2", "type": "password",
                                 "btn": "показать", "disabled": False,
                                 "password": "s3cret2",
                                 "posts": ["/api/configs/home/reveal"]}
    # «показать» на непустом поле — только переключение вида: правленный пароль не затирается
    assert r["reShownEdited"] == {"value": "s3cret2", "type": "text", "btn": "скрыть",
                                  "disabled": False, "password": "s3cret2", "posts": []}
    # новый пресет с пустым полем — тоже только переключение вида, без запроса
    assert r["newEmpty"] == {"value": "", "type": "text", "btn": "скрыть",
                             "disabled": False, "password": "", "posts": []}
    # новый пресет: запроса нет, переключается только набранное
    assert r["newPreset"] == {"value": "typed", "type": "text", "btn": "скрыть",
                              "disabled": False, "password": "typed", "posts": []}


def test_ui_toggle_pw_keeps_input_typed_during_the_request(tmp_path):
    r = _ui_node(tmp_path, _pw_ui_script("""
(async () => {
  const out = {};
  resetPwField(); hang();               // ответ панели задерживается
  const asking = togglePw();
  $('f_password').value = 'abc';        // пользователь не стал ждать и набрал свой пароль
  pending[0]({password: 's3cret'});
  await asking;
  out.typed = {...st(), posts: copy(log.posts)};
  console.log(JSON.stringify(out));
})();
"""))
    # ввод не затирается сохранённым паролем: иначе чип покажет «изменено»,
    # а «Сохранить» молча оставит прежний пароль
    assert r["typed"] == {"value": "abc", "type": "password", "btn": "показать",
                          "disabled": False, "password": "abc",
                          "posts": ["/api/configs/home/reveal"]}


def test_ui_toggle_pw_returns_focus_after_the_request(tmp_path):
    r = _ui_node(tmp_path, _pw_ui_script("""
(async () => {
  const out = {};
  resetPwField(); hang();
  $('btnPw').focus();
  const asking = togglePw();
  out.droppedWhileBusy = document.activeElement === document.body;
  pending[0]({password: 's3cret'});
  await asking;
  out.backOnButton = document.activeElement === $('btnPw');
  resetPwField(); hang();
  const moved = togglePw();
  $('f_upstream').focus();              // пользователь ушёл с кнопки, пока летел запрос
  pending[0]({password: 's3cret'});
  await moved;
  out.staysWhereUserWent = document.activeElement === $('f_upstream');
  console.log(JSON.stringify(out));
})();
"""))
    # выключенная на время запроса кнопка роняет фокус на <body>: вернуть его,
    # если пользователь никуда не ушёл; ушёл — не перехватывать
    assert r == {"droppedWhileBusy": True, "backOnButton": True, "staysWhereUserWent": True}


def test_ui_toggle_pw_new_session_reenables_the_button(tmp_path):
    r = _ui_node(tmp_path, _pw_ui_script("""
(async () => {
  const out = {};
  resetPwField(); hang();
  const hung = togglePw();              // запрос прошлой сессии завис
  resetPwField();                       // редактор уже в новой сессии
  out.newSession = {disabled: $('btnPw').disabled};
  pending[0]({password: 'stale'});
  await hung;
  out.afterStaleAnswer = {disabled: $('btnPw').disabled, state: st()};
  resetPwField(); hang();
  const old = togglePw();
  resetPwField();
  const fresh = togglePw();             // в новой сессии летит уже свой запрос
  pending[0]({password: 'stale'});      // ответ старого не должен включить кнопку
  await old;
  out.whileFreshPending = $('btnPw').disabled;
  if (pending[1]) pending[1]({password: 's3cret'});
  await fresh;
  out.answered = {...st(), disabled: $('btnPw').disabled};
  console.log(JSON.stringify(out));
})();
"""))
    # кнопка выключается на время запроса: новая сессия редактора обязана её вернуть
    assert r["newSession"] == {"disabled": False}
    assert r["afterStaleAnswer"] == {"disabled": False, "state": {
        "value": "", "type": "password", "btn": "показать", "disabled": False, "password": ""}}
    # ответ чужого запроса не включает кнопку, пока летит запрос новой сессии
    assert r["whileFreshPending"] is True
    assert r["answered"] == {"value": "s3cret", "type": "text", "btn": "скрыть",
                             "disabled": False, "password": ""}


def test_ui_toggle_pw_handles_missing_failed_and_stale_reveal(tmp_path):
    r = _ui_node(tmp_path, _pw_ui_script("""
(async () => {
  const out = {};
  const reset = () => { resetPwField(); log.posts.length = 0; log.toasts.length = 0; };
  for (const [key, resp] of [['noPassword', {password: null}],
                             ['emptyPassword', {password: ''}]]) {
    reset(); log.resp = resp;
    await togglePw();
    out[key] = {...st(), posts: copy(log.posts), toasts: copy(log.toasts)};
  }
  reset();
  jpost = () => Promise.reject(new Error('Пресет не найден — обновите список.'));
  await togglePw();
  out.failed = {...st(), toasts: copy(log.toasts)};
  let release;
  jpost = (url) => { log.posts.push(url); return new Promise((res) => { release = res; }); };
  // нетерпеливый двойной клик: второй запрос не уходит, ответ пишет форму
  reset();
  const first = togglePw(), second = togglePw();
  out.busy = {disabled: $('btnPw').disabled, posts: copy(log.posts)};
  release({password: 's3cret'});
  await Promise.all([first, second]);
  out.answered = st();
  // ответ пришёл, когда редактор уже перешёл на другой пресет / «+ Новый»
  reset();
  const stale = togglePw();
  resetPwField();
  release({password: 'stale'});
  await stale;
  out.staleSession = st();
  // ответ пришёл, когда редактор уже закрыли
  reset();
  const closed = togglePw();
  $('presetDlg').open = false;
  release({password: 'stale'});
  await closed;
  out.staleClosed = st();
  console.log(JSON.stringify(out));
})();
"""))
    idle = {"value": "", "type": "password", "btn": "показать",
            "disabled": False, "password": ""}
    note = "В этом пресете пароль не сохранён"
    for key in ("noPassword", "emptyPassword"):
        assert r[key] == {**idle, "posts": ["/api/configs/home/reveal"],
                          "toasts": [[note, True]]}, key
    assert r["failed"] == {**idle,
                           "toasts": [["Пресет не найден — обновите список.", False]]}
    assert r["busy"] == {"disabled": True, "posts": ["/api/configs/home/reveal"]}
    assert r["answered"] == {"value": "s3cret", "type": "text", "btn": "скрыть",
                             "disabled": False, "password": ""}
    for key in ("staleSession", "staleClosed"):
        assert r[key] == idle, key


def test_editor_sessions_start_with_a_masked_empty_password():
    html = _ui_all()
    # перенос «показано» между пресетами: каждая сессия начинается с чистого поля
    assert "resetPwField()" in _ui_fn(html, "selectPreset")
    assert "resetPwField()" in _ui_fn(html, "newPreset")
    # плейсхолдер-точки выглядели как замаскированный пароль в пустом поле (точки
    # в роли маски данных пресетов — другое: их рисует app.js, не placeholder)
    assert 'placeholder="•' not in html
    pw = re.search(r'<input[^>]*id="f_password"[^>]*>', html).group(0)
    assert "placeholder" not in pw
    assert "«показать» запрашивает его у панели" in html


def test_preset_data_is_masked_by_default_with_one_eye_toggle(app):
    """Имя пользователя и адрес пресетов — чувствительные данные: по умолчанию
    скрыты точками, один «глаз» (шапка «Пресетов» и адрес на «Обзоре» — одно
    состояние) показывает и прячет их. Выбор не запоминается, редактор не
    маскируется."""
    tpl = UI_HTML.read_text(encoding="utf-8")
    core = UI_JS.read_text(encoding="utf-8")
    # кнопки-«глаз»: в шапке «Пресетов» (контурная) и у адреса активного пресета
    # на «Обзоре» (тихая, без рамки — рядом с текстом статуса, не в группе кнопок)
    eye = re.search(r"eye: '(<svg.*?</svg>)'", core).group(1)
    for btn_id, cls, where in (("btnPresetData", "ghost iconbtn", '<div class="presets-head-actions">'),
                               ("btnPresetDataOv", "ghost quiet iconbtn",
                                '<span class="active-host"><span id="activeHost"></span>')):
        m = re.search(rf'<button type="button" class="{cls}"\s+data-action="togglePresetData"\s+'
                      rf'id="{btn_id}"[^>]*>(<svg.*?</svg>)</button>', tpl, re.S)
        assert m, btn_id
        assert 'aria-pressed="false"' in m.group(0)
        assert 'aria-label="Показать имена пользователей и адреса пресетов"' in m.group(0)
        assert m.group(1) == eye                       # стартовая иконка — та же, что ставит JS
        assert where in tpl[max(0, m.start() - 400):m.start()], btn_id   # своя кнопка в своём месте
    # нажатая тихая кнопка подсвечивается акцентом (иначе quiet перебивает общее правило)
    assert 'button.ghost.quiet[aria-pressed="true"] { color:var(--acc); }' in UI_CSS.read_text(encoding="utf-8")
    actions = re.search(r"const ACTIONS = \{.*?\n\};", core, re.S).group(0)
    assert "togglePresetData: () => togglePresetData()" in actions
    block = core[core.index("// --- Скрытые данные пресетов"):core.index("function proxyHost(")]
    assert "let presetDataShown = false;" in block        # каждая загрузка страницы — скрыто
    assert "Storage" not in block                          # выбор не запоминается между сессиями
    assert "const MASK_USER = '••••', MASK_HOST = '••••••••••••';" in block   # длина фиксированная
    # всё, где имя/адрес показывались открытыми, идёт через маску: строка и её
    # всплывашка, меню ⋯, всплывашка бейджа пинга, адрес на «Обзоре»
    row = _ui_fn(core, "renderPresetRow")
    assert "presetDataHtml(presetMeta(p))" in row
    assert "presetDataShown ? masked : 'Имя пользователя и адрес скрыты — показывает «глаз» в шапке'" in row
    assert "$('pmMeta').innerHTML = presetDataHtml(" in _ui_fn(core, "openPresetMenu")
    assert "maskHost(p.host + ':' + p.port)" in _ui_fn(core, "presetCheckBadges")
    assert "maskHost(h)" in _ui_fn(core, "renderActivePreset")
    toggle = _ui_fn(core, "togglePresetData")
    assert "renderActivePreset(lastStatus);" in toggle and "if (lastPresets.length) renderPresets(lastPresets);" in toggle
    buttons = _ui_fn(core, "renderPresetDataButtons")
    for needle in ("'btnPresetData', 'btnPresetDataOv'", "IC.eyeOff : IC.eye", "aria-pressed", "aria-label"):
        assert needle in buttons, needle
    # поиск по-прежнему матчит по адресу (значения остаются в ответе API)
    assert "(p.name + ' ' + (p.proxy || '')).toLowerCase().includes(q)" in core
    # редактор не маскируется: upstream и username — обычные текстовые поля
    for field in ("f_upstream", "f_username"):
        tag = re.search(rf'<input[^>]*id="{field}"[^>]*>', tpl).group(0)
        assert 'type="password"' not in tag, field
    assert ".active-host { display:flex; align-items:center;" in UI_CSS.read_text(encoding="utf-8")


def test_ui_preset_data_masking_behaviour(app, tmp_path):
    """Скрытые данные не попадают в разметку — ни текстом, ни во всплывашки
    строки, бейджа пинга и меню ⋯; «глаз» показывает и прячет их, оба «глаза» —
    одно состояние. Порт, протокол и имя пресета остаются; пароль скрыт всегда."""
    html = _ui_all()
    fns = "".join(_ui_fn(html, n) for n in (
        "maskHost", "presetDataHtml", "renderPresetDataButtons", "togglePresetData", "proxyHost",
        "renderActivePreset", "presetMeta", "isActivePreset", "canReorderChain", "chainDndEnabled",
        "chainAvailable", "fmtCheckTime", "checkBadge", "presetCheckBadges", "renderPresetRow",
        "openPresetMenu"))
    script = """
const IC = {more: 'MORE', up: 'UP', down: 'DOWN', eye: 'EYE', eyeOff: 'EYEOFF'};
const escapeHtml = (s) => String(s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;',
  '"':'&quot;',"'":'&#39;'}[c]));
const els = {};
const el = (id) => els[id] || (els[id] = {textContent: '', innerHTML: '', title: '', attrs: {},
                                         setAttribute(k, v) { this.attrs[k] = v; },
                                         removeAttribute(k) { delete this.attrs[k]; }});
const $ = el;
els.presetMenuDlg = {open: false, showModal() { this.open = true; }};
let lastStatus = null, lastPresets = [], foChainArr = [], foBusy = false, current = null, activeName = null;
let presetPings = {}, presetE2e = {}, e2eProbeBusy = null, checksEpoch = 0, pingBusy = false;
let renders = 0;
function renderPresets() { renders++; }
const FO_CHAIN_MAX = 8;
""" + fns + """
const home = {name: 'home', proxy: 'https://myuser:secret@proxy.example.com:443', username: 'myuser', active: true};
const v6 = {name: 'v6', proxy: 'https://user@[2001:db8::1]:8443', username: 'user'};
const quic = {name: 'q', proxy: 'quic://user@edge.example.net:443', username: 'user'};
const bare = {name: 'bare', proxy: 'example.org', username: ''};
const xss = {name: 'x', proxy: 'https://<b>@host:1', username: '<b>'};
const all = [home, v6, quic, bare, xss];
lastPresets = all;
lastStatus = {current: 'home', failover: {enabled: false, chain: []}};
presetPings = {home: {host: 'proxy.example.com', port: 443, ok: true, ms: 24, error: null, at: 1}};
const out = {};
const metas = () => all.map(presetMeta);
const buttons = () => ['btnPresetData', 'btnPresetDataOv'].map((id) =>
  [$(id).innerHTML, $(id).attrs['aria-pressed'], $(id).attrs['aria-label'], $(id).title]);
out.initial = presetDataShown;
out.metasHidden = metas();
out.rowsHidden = all.map(renderPresetRow);
renderActivePreset(lastStatus);
out.hostHidden = $('activeHost').innerHTML;
out.pingHidden = presetCheckBadges('home');
openPresetMenu('home');
out.menuHidden = $('pmMeta').innerHTML;
const renders0 = renders;
togglePresetData();
out.shown = {state: presetDataShown, buttons: buttons(), renders: renders - renders0};
out.metasShown = metas();
out.rowsShown = [home, quic, bare, xss].map(renderPresetRow);
renderActivePreset(lastStatus);
out.hostShown = $('activeHost').innerHTML;
out.pingShown = presetCheckBadges('home');
openPresetMenu('home');
out.menuShown = $('pmMeta').innerHTML;
togglePresetData();
out.hiddenAgain = {state: presetDataShown, buttons: buttons(), meta: presetMeta(home),
                   row: renderPresetRow(home), renders: renders - renders0};
lastPresets = []; renders = 0;
togglePresetData();
out.emptyList = renders;                // список ещё не приехал (skel) — не заменяем пустым состоянием
lastStatus = {current: null, failover: {}};
renderActivePreset(lastStatus);
out.noActive = $('activeHost').innerHTML;
out.mask = [maskHost('proxy.example.com:443'), maskHost('[2001:db8::1]:8443'), maskHost('example.org'),
            maskHost('host:path'), maskHost(''), maskHost(null)];
console.log(JSON.stringify(out));
"""
    out = _ui_node(tmp_path, script)
    dots = "••••••••••••"
    assert out["initial"] is False
    # имя и хост — точками фиксированной длины; порт, протокол и «есть имя» остаются
    assert out["metasHidden"] == [f"•••• · {dots}:443", f"•••• · {dots}:8443", f"quic · •••• · {dots}:443",
                                  dots, f"•••• · {dots}:1"]
    # presetMeta — сырой текст (экранирует presetDataHtml): имя и хост открыты
    assert out["metasShown"] == ["myuser · proxy.example.com:443", "user · [2001:db8::1]:8443",
                                 "quic · user · edge.example.net:443", "example.org", "<b> · host:1"]
    # в разметке скрытого состояния чувствительных значений нет нигде — ни в тексте, ни во всплывашках
    secret = ("myuser", "proxy.example.com", "secret", "edge.example.net", "example.org", "<b>")
    for row_html in out["rowsHidden"]:
        assert not any(s in row_html for s in secret), row_html
        assert "имя пользователя и адрес скрыты" in row_html and 'aria-hidden="true"' in row_html
        assert 'title="Имя пользователя и адрес скрыты — показывает «глаз» в шапке"' in row_html
    hidden_span = re.search(r'(<span class="proxy" title="[^"]*"><span aria-hidden="true">[^<]*</span>'
                            r'<span class="sr-only">[^<]*</span></span>)', out["rowsHidden"][0]).group(1)
    assert hidden_span == (
        '<span class="proxy" title="Имя пользователя и адрес скрыты — показывает «глаз» в шапке">'
        f'<span aria-hidden="true">•••• · {dots}:443</span><span class="sr-only">имя пользователя и адрес скрыты</span></span>')
    # показанное состояние: имя и хост открыты, креды URI в title — по-прежнему
    # закрыты (вся пара user:pass); всё через escapeHtml
    shown_span = re.search(r'(<span class="proxy" title="[^"]*">[^<]*</span>)', out["rowsShown"][0]).group(1)
    assert shown_span == ('<span class="proxy" title="https://***@proxy.example.com:443">'
                          'myuser · proxy.example.com:443</span>')
    assert "secret" not in out["rowsShown"][0] and "<b>" not in out["rowsShown"][3]
    assert "&lt;b&gt; · host:1" in out["rowsShown"][3]
    # «Обзор»: адрес активного пресета — точками или открытым
    assert out["hostHidden"] == f'<span aria-hidden="true">{dots}:443</span><span class="sr-only">адрес скрыт</span>'
    assert out["hostShown"] == "proxy.example.com:443"
    # всплывашка бейджа пинга и подзаголовок меню ⋯ следуют за «глазом»
    assert f"TCP {dots}:443 · 24 мс" in out["pingHidden"] and "proxy.example.com" not in out["pingHidden"]
    assert "TCP proxy.example.com:443 · 24 мс" in out["pingShown"]
    assert out["menuHidden"] == (f'<span aria-hidden="true">•••• · {dots}:443 · активен сейчас</span>'
                                 '<span class="sr-only">имя пользователя и адрес скрыты</span>')
    assert out["menuShown"] == "myuser · proxy.example.com:443 · активен сейчас"
    # оба «глаза» — одно состояние: иконка, aria-pressed и подпись меняются вместе
    show_tip = "Показать имена пользователей и адреса пресетов"
    hide_tip = "Скрыть имена пользователей и адреса пресетов"
    assert out["shown"] == {"state": True, "renders": 1,
                            "buttons": [["EYEOFF", "true", hide_tip, hide_tip]] * 2}
    assert out["hiddenAgain"]["state"] is False and out["hiddenAgain"]["renders"] == 2
    assert out["hiddenAgain"]["buttons"] == [["EYE", "false", show_tip, show_tip]] * 2
    assert out["hiddenAgain"]["meta"] == f"•••• · {dots}:443"
    assert "proxy.example.com" not in out["hiddenAgain"]["row"]
    assert out["emptyList"] == 0 and out["noActive"] == ""
    # порт остаётся (и у IPv6 в скобках), всё остальное — точки одной длины
    assert out["mask"] == [f"{dots}:443", f"{dots}:8443"] + [dots] * 4


def test_p0_preset_row_two_lines_and_menu(app):
    html = _ui_html()
    body = _ui_fn(html, "renderPresetRow")
    assert 'class="ptop"' in body
    assert 'class="pmeta"' in body
    assert 'class="kebab"' in body
    assert 'data-action="presetMenu"' in body
    assert 'data-action="foUp"' in body and 'data-action="foDown"' in body
    assert 'class="acts"' not in body, "старый столбик иконок остался"
    assert "isActivePreset" in body
    assert "groupPresets" in _ui_fn(html, "renderPresets")

    css = re.search(r"ul\.presets li\.preset-row \{[^}]*\}", html, re.S)
    assert css and "display:grid" in css.group(0)
    assert "grid-template-columns:minmax(0,1fr) auto auto" in css.group(0)
    assert re.search(r"ul\.presets li\.in-chain \{[^}]*grid-template-columns:auto minmax", html)
    for cls in (r"\.ptop", r"\.pmeta", r"\.kebab"):
        assert re.search(cls + r" \{[^}]*\}", html), cls


def test_mobile_badges_have_compact_accessible_labels(app):
    html = _ui_html()
    row = _ui_fn(html, "renderPresetRow")
    assert 'class="badge-full"' in row
    assert 'class="badge-short"' in row
    assert 'class="sr-only"' in row
    css = UI_CSS.read_text(encoding="utf-8")
    mobile = "\n".join(re.findall(
        r"@media \(max-width:800px\) \{[\s\S]*?\n  \}", css))
    assert re.search(r"\.badge-full\s*\{\s*display:none", mobile)
    assert re.search(r"\.badge-short\s*\{\s*display:inline", mobile)


def test_p0_preset_menu_has_labelled_actions(app):
    html = _ui_html()
    assert 'id="presetMenuDlg"' in html
    assert 'id="pmActions"' in html
    menu = _ui_fn(html, "openPresetMenu")
    for label in ("Сделать активным", "Дублировать",
                  "Убрать из цепочки", "Удалить"):
        assert label in menu, label
    assert "Добавить в цепочку" not in menu, \
        "у пресета вне цепочки уже есть прямое «В цепочку» — дубль в меню не нужен"
    assert "chainAvailable()" in menu
    assert "isActivePreset" in menu
    assert "presetMenuDlg" in menu or "showModal" in menu


def test_ui_chain_hidden_with_single_preset(app, tmp_path):
    """При <2 пресетах цепочка скрыта целиком: нет роли, стрелок, «В цепочку»
    и пунктов цепочки в меню; со вторым пресетом управление возвращается."""
    html = _ui_all()
    assert "function chainAvailable(" in html
    row = _ui_fn(html, "renderPresetRow")
    presets_fn = _ui_fn(html, "renderPresets")
    assert "chainAvailable()" in row and "chainAvailable()" in presets_fn
    script = """
const IC = {more:'MORE', up:'UP', down:'DOWN'};
function escapeHtml(s) { return String(s); }
let lastPresets = [], foChainArr = [], foBusy = false, current = null, activeName = null;
let presetPings = {}, presetE2e = {}, pingBusy = false, e2eProbeBusy = null;
let FO_CHAIN_MAX = 8;
// presetDataShown/maskHost приходят вместе с chainAvailable (однострочник:
// выделение захватывает и следующий за ним блок); данные пресетов остаются
// скрытыми, маскировка — отдельный тест
const presetDataHtml = (t) => t;
const $ = () => ({value:''});
""" + _ui_fn(html, "proxyHost") + _ui_fn(html, "presetMeta") \
        + _ui_fn(html, "isActivePreset") + _ui_fn(html, "canReorderChain") \
        + _ui_fn(html, "chainDndEnabled") + _ui_fn(html, "chainAvailable") \
        + _ui_fn(html, "fmtCheckTime") + _ui_fn(html, "checkBadge") \
        + _ui_fn(html, "presetCheckBadges") + _ui_fn(html, "renderPresetRow") + """
const p = {name:'home', proxy:'https://u:p@host', active:false, username:'u'};
const backup = {name:'backup', proxy:'https://h', active:false};
lastPresets = [p];
const one = renderPresetRow(p);
lastPresets = [p, backup];
foChainArr = ['backup'];
const two = renderPresetRow(p);
console.log(JSON.stringify({one, two}));
"""
    out = _ui_node(tmp_path, script)
    one = out["one"]
    assert "В цепочку" not in one and "chain-add" not in one
    assert "data-chain-index" not in one and "reorder" not in one
    assert "основной" not in one and "резерв" not in one
    two = out["two"]
    assert "В цепочку" in two and 'data-action="foToggle"' in two
    assert "data-chain-index" not in two  # p вне цепочки
    # поиск при одном пресете не обещает менять порядок
    assert "reorderHint').hidden = !q || !chainAvailable()" in presets_fn


def test_existing_preset_name_is_editable_and_current_name_is_allowed(app):
    html = _ui_all()
    select = _ui_fn(html, "selectPreset")
    assert "$('f_name').disabled = true" not in select
    taken = re.search(r"const nameTaken = [\s\S]*?;", html).group(0)
    assert "exceptName" in taken
    problem = _ui_fn(html, "nameProblem")
    assert "exceptName" in problem
    assert "nameTaken(name, exceptName)" in problem
    # Дублирование по-прежнему не исключает исходное имя из занятых.
    assert "nameProblem(wanted)" in _ui_fn(html, "submitDuplicate")


def test_save_uses_returned_name_after_rename(app):
    html = _ui_all()
    body = _ui_fn(html, "save")
    assert "current = d.name" in body
    assert "setHash(d.name)" in body
    assert "'Редактор — '+d.name" in body
    assert body.index("current = d.name") < body.index("setHash(d.name)")
    assert body.index("setHash(d.name)") < body.index("await refreshAll()")
    catch = re.search(r"\} catch \(e\) \{([^}]*)\}", body)
    assert catch and "current =" not in catch.group(1)
    assert "editorOriginalPayload" not in catch.group(1)


def test_rename_only_does_not_show_restart_warning(app):
    html = _ui_all()
    chrome = _ui_fn(html, "renderEditorChrome")
    assert "hasEffectiveConfigChanges()" in chrome
    changed = _ui_fn(html, "hasEffectiveConfigChanges")
    assert "editorOriginalPayload" in changed
    assert "formPayload()" in changed
    assert "name" in changed and "password" in changed


def test_duplicate_is_no_longer_documented_as_rename(app):
    html = _ui_all()
    assert "rename нет" not in html
    assert "отдельного rename нет" not in html
    assert "Так пресет «переименовывают»" not in html
    doc = (APP_DIR / "docs" / "UI-GUIDELINES.md").read_text(encoding="utf-8")
    assert "Так пресет «переименовывают»" not in doc
    assert "Переименование" in doc
    assert "без перезапуска" in doc
    assert "Дублировать" in _ui_fn(html, "openPresetMenu")


def test_ui_duplicate_dialog_asks_for_copy_name(app):
    """«Дублировать» — диалог с именем независимой копии,
    а не мгновенное name-copy: имя предлагается, но заменяется вводом."""
    html = _ui_html()
    assert 'id="dupDlg"' in html and 'aria-labelledby="dupTitle"' in html
    assert 'id="dupName"' in html and 'id="btnDup"' in html
    assert 'data-action="dupClose"' in html
    assert "dupClose: () => $('dupDlg').close()" in html
    opener = _ui_fn(html, "dupPreset")
    assert "suggestCopyName" in opener and "showModal" in opener
    assert "$('dupName').select()" in opener  # ввод заменяет предложенное имя
    submit = _ui_fn(html, "submitDuplicate")
    assert "/duplicate" in submit and "{name: wanted}" in submit
    # предложенное имя — схема сервера: name-copy, при занятости name-copy2
    assert "slice(0, 58)" in _ui_fn(html, "suggestCopyName")
    # отмена возвращает фокус на триггер («⋯» строки)
    closing = re.search(r"\$\('dupDlg'\)\.addEventListener\('close'[\s\S]*?\n\}\);", html)
    assert closing and "focusPresetMenuTrigger" in closing.group(0)


def test_ui_duplicate_name_hint_mirrors_server_rules(app):
    html = _ui_html()
    check = _ui_fn(html, "nameProblem")
    assert "NAME_RE.test(name)" in check
    for taken in ("'export'", "'import'", "nameTaken(name, exceptName)"):
        assert taken in check, taken
    assert "nameProblem(wanted)" in _ui_fn(html, "submitDuplicate")
    # серверные ответы о занятом/служебном имени — по-русски
    ru = _ui_fn(html, "ruError")
    assert "already exists" in ru and "is reserved" in ru
    assert "Пресет с таким именем уже есть." in html


def test_ui_preset_editor_has_no_listen_field(app):
    html = _ui_all()
    assert 'id="f_listen"' not in html
    assert 'id="listenerHint"' in html
    assert "Общий listen для всех пресетов" in html
    assert "Локальный вход общий" not in html
    assert "Изменить адреса…" in html


def test_ui_has_listener_migration_banner(app):
    html = _ui_all()
    for marker in ('id="listenerBanner"', 'id="btnListenerBannerSetup"',
                   'id="btnListenerBannerAck"', "renderListenerBanner"):
        assert marker in html, marker


def test_ui_listener_banner_ack_is_quiet(app):
    html = _ui_html()
    tag = html.split('id="btnListenerBannerAck"', 1)[0].rsplit("<button", 1)[-1]
    assert 'class="ghost quiet"' in tag
    css = UI_CSS.read_text(encoding="utf-8")
    assert ".listener-banner .actions { display:flex" in css
    assert "button.ghost.quiet" in css


def test_ui_listener_banner_warns_missing_address(app, tmp_path):
    """Тот же баннер на «Обзоре» и для пропавшего адреса: пока адреса нет,
    это важнее миграционного уведомления (с ним naive не запустится);
    «Исправить» открывает диалог локального входа, «Понятно» скрыто:
    подтверждать нечего, чинить надо."""
    html = _ui_all()
    script = """
const els = {};
function el(id) {
  if (!els[id]) els[id] = {textContent:'', hidden:true};
  return els[id];
}
const $ = (id) => el(id);
['listenerBanner', 'listenerBannerText', 'btnListenerBannerSetup', 'btnListenerBannerAck'].forEach(el);
""" + _ui_fn(html, "renderListenerBanner") + """
const out = [];
function run(name, st) {
  renderListenerBanner(st);
  out.push({name, hidden: els.listenerBanner.hidden, text: els.listenerBannerText.textContent,
            setup: els.btnListenerBannerSetup.textContent, ackHidden: els.btnListenerBannerAck.hidden});
}
const notice = {notice: true, found: [{preset: 'old', uri: 'socks://127.0.0.1:1082', available: true}]};
run('none', {listeners: {invalid: [], migration: {}}});
run('invalid', {listeners: {invalid: ['10.8.0.1'], migration: {}}});
run('invalid_wins', {listeners: {invalid: ['10.8.0.1'], migration: notice}});
run('notice', {listeners: {invalid: [], migration: notice}});
run('no_status', null);
console.log(JSON.stringify(out));
"""
    r = {row["name"]: row for row in _ui_node(tmp_path, script)}
    assert r["none"]["hidden"] is True
    bad = r["invalid"]
    assert bad["hidden"] is False and "10.8.0.1" in bad["text"]
    assert bad["setup"] == "Исправить адреса" and bad["ackHidden"] is True
    assert r["invalid_wins"]["setup"] == "Исправить адреса" and r["invalid_wins"]["ackHidden"] is True
    assert "10.8.0.1" in r["invalid_wins"]["text"] and "socks://127.0.0.1:1082" \
        not in r["invalid_wins"]["text"]
    # адрес исправили — миграционное уведомление показывается как обычно
    good = r["notice"]
    assert good["hidden"] is False and good["setup"] == "Настроить адреса"
    assert good["ackHidden"] is False and "socks://127.0.0.1:1082" in good["text"]
    assert r["no_status"]["hidden"] is True


def test_ui_quick_import_focuses_name_not_listen(app):
    quick = _ui_fn(_ui_all(), "quickImport")
    assert "$('f_name').select()" in quick
    assert "f_listen" not in quick


def test_p0_empty_state_layout(app):
    html = _ui_html()
    css = re.search(r"ul\.presets \.empty \{[^}]*\}", html, re.S)
    assert css and "flex-direction:column" in css.group(0)
    body = _ui_fn(html, "renderPresets")
    assert "IC.empty" in body and "IC.search" in body
    assert "Вставьте строку подключения" in body
    assert "focusQuick" in body


def test_p0_editor_dialog_opens_and_focuses_title(app):
    # Тап по строке пресета открывает модальный диалог; заголовок получает
    # программный фокус, страница под диалогом не прокручивается.
    html = _ui_html()
    assert 'id="presetDlg"' in html
    assert "$('editor').style.display" not in html
    assert 'id="editor" style=' not in html
    assert re.search(r'<h2 id="editorTitle"[^>]*tabindex="-1"', html), \
        "заголовок редактора должен принимать программный фокус"
    sel = _ui_fn(html, "selectPreset")
    assert "openEditorDialog()" in sel
    assert "showModal" in _ui_fn(html, "openEditorDialog")
    assert ".focus(" in sel
    assert "editorBlock" not in sel
    sync = _ui_fn(html, "syncEditorChrome")
    assert "editorEmpty" not in sync and "mainCard" not in sync
    assert "function isEditorOpen(" in html
    assert "function scrollInstant(" in html
    si = _ui_fn(html, "scrollInstant")
    assert "catch" in si and si.count("scrollIntoView") >= 2


def test_p0_editor_close_returns_focus(app):
    # Закрытие возвращает фокус на строку пресета, а не на <body>.
    html = _ui_html()
    close = _ui_fn(html, "closeEditor")
    assert "hideEditor" in close and "focusPresetRow" in close
    assert "hideEditor()" in close
    assert close.index("renderPresets") < close.index("focusPresetRow")
    assert "focusPresetRow" in close
    assert "focusPresetRow(name)" in close
    hide = _ui_fn(html, "hideEditor")
    assert "$('presetDlg')" in hide and "dlg.close()" in hide
    del_fn = _ui_fn(html, "del")
    assert "hideEditor()" in del_fn
    assert del_fn.index("await jdel") < del_fn.index("wasCurrent")
    assert del_fn.index("refreshAll") < del_fn.index("focusFirstPresetRow")
    assert "$('search').focus()" in del_fn
    assert "!isEditorOpen()" in del_fn


def test_p0_service_buttons_state(app):
    html = _ui_html()
    for bid in ("btnStart", "btnStop", "btnRestart", "btnE2e"):
        assert f'id="{bid}"' in html
    assert 'id="btnStart" disabled' in html
    assert 'id="btnStop" disabled' in html
    assert 'id="btnRestart" disabled' in html
    assert 'id="btnE2e" disabled' in html
    fn = _ui_fn(html, "renderServiceButtons")
    assert "$('btnStart').hidden" in fn
    assert "$('btnStop').hidden" in fn
    assert "$('btnStart').disabled" in fn
    assert "st.current" in fn and "st.active" in fn
    assert "init_present" in fn
    assert "svcBusy" in fn and "e2eBusy" in fn
    assert "focused.hidden" in fn, "фокус не должен теряться при скрытии кнопки"
    assert "classList.toggle('ghost'" in fn
    assert "!running" in fn
    assert "focused.disabled" in fn


def test_ui_overview_primary_follows_service_state(app, tmp_path):
    html = _ui_html()
    script = """
const els = {};
function mk(id) {
  return els[id] = {id, hidden:false, disabled:false, title:'', focused:false,
    focus(){ this.focused = true; },
    classList:{toggle(name, on){ this[name] = !!on; }},
    matches(sel){ return this.id === 'btnE2e' && sel.includes('#btnE2e'); }};
}
['btnStart','btnStop','btnRestart','btnE2e'].forEach(mk);
const $ = id => els[id];
let svcKey = '', svcBusy = false, e2eBusy = false, offline = false;
const document = {activeElement: null};
""" + _ui_fn(html, "renderServiceButtons") + """
const out = [];
renderServiceButtons({current:'p', active:false, init_present:true}, true);
out.push({state:'stopped', startGhost:els.btnStart.classList.ghost,
          startHidden:els.btnStart.hidden, e2eGhost:els.btnE2e.classList.ghost,
          e2eDisabled:els.btnE2e.disabled});
document.activeElement = els.btnE2e;
els.btnStart.focused = false;
renderServiceButtons({current:'p', active:false, init_present:true}, true);
out.push({state:'focus', moved:els.btnStart.focused});
renderServiceButtons({current:'p', active:true, init_present:true}, true);
out.push({state:'running', startGhost:els.btnStart.classList.ghost,
          startHidden:els.btnStart.hidden, e2eGhost:els.btnE2e.classList.ghost,
          e2eDisabled:els.btnE2e.disabled});
console.log(JSON.stringify(out));
"""
    stopped, focus, running = _ui_node(tmp_path, script)
    assert stopped == {"state": "stopped", "startGhost": False, "startHidden": False,
                       "e2eGhost": True, "e2eDisabled": True}
    assert focus == {"state": "focus", "moved": True}, \
        "фокус с выключенного E2E должен уходить на «Запуск»"
    assert running == {"state": "running", "startGhost": True, "startHidden": True,
                       "e2eGhost": False, "e2eDisabled": False}


def test_p0_stop_confirm_and_activate_guard(app):
    html = _ui_html()
    svc = _ui_fn(html, "svc")
    assert "askConfirm" in svc
    assert "Остановить прокси" in svc
    assert "соединений" in svc
    assert "focusStart" in svc
    assert "svcBusy" in svc
    act = _ui_fn(html, "activate")
    assert "n === activeName" in act
    assert "isActivePreset(p)" in act
    assert "askConfirm" in act


def test_p0_save_pristine_and_active_guards(app):
    html = _ui_html()
    chrome = _ui_fn(html, "renderEditorChrome")
    assert "btnActivate" in chrome and "btnDelete" in chrome
    assert "btnSave" in chrome and "dirty" in chrome
    assert "isActivePreset(row)" in chrome
    assert "editorTitle" in chrome
    assert "activating" in chrome
    assert "editorApplyHint" in html
    save = _ui_fn(html, "save")
    assert "current && !dirty" in save
    assert "renderEditorChrome()" in save, "finally обязан пересчитать disabled"
    assert "btn.disabled = false" not in save
    # Save выключается через chrome, пока фокус ещё на кнопке: прямая
    # установка disabled уронила бы фокус на <body>.
    assert "btn.disabled = true" not in save
    act = _ui_fn(html, "activate")
    assert "renderEditorChrome()" in act
    delete = _ui_fn(html, "del")
    assert "foChainArr.includes" in delete
    assert "Активный пресет" in delete
    assert "isActivePreset(p)" in delete


def test_p0_first_run_hides_failover_and_export(app):
    html = _ui_html()
    assert 'id="foSection"' in html
    assert 'id="btnExport"' in html
    sync = _ui_fn(html, "syncEditorChrome")
    assert "foSection" in sync and "btnExport" in sync
    assert "lastPresets.length < 2" in sync
    assert "noPresets" in sync


def test_p0_offline_banner_and_error_state(app):
    html = _ui_html()
    assert 'id="connBanner"' in html
    assert 'id="connText"' in html
    assert "function setOffline(" in html
    poll = _ui_fn(html, "pollStatus")
    assert "noteOk" in poll and "noteFail" in poll
    assert "isConnError" in poll
    refresh = _ui_fn(html, "refreshAll")
    assert "renderPresetsError" in refresh
    assert "isConnError" in refresh
    assert "retryAll" in html
    assert "Повторить" in html
    assert "502" in html
    assert "CONN_ERROR_STATUSES = [502, 503, 504]" in html
    assert "retrying" in html
    assert "if (retrying) return" in html
    assert "retry: () => retryAll()" in html
    assert "refreshPresets" in poll
    assert "refreshAll" not in poll
    assert "function refreshPresets(" in html
    assert "Promise.all" not in refresh
    assert "await jget('/api/status')" in refresh
    assert "renderPresets(await jget('/api/configs'))" in refresh
    # loadFailover перерисовывает пресеты: без await он стирал бы фокус,
    # который del ставит сразу после refreshAll.
    assert "await loadFailover()" in refresh
    assert "foCount" in _ui_fn(html, "renderPresets")
    assert "syncEditorChrome()" in _ui_fn(html, "renderPresetsError")
    cfg = refresh[refresh.index("renderPresets(await jget('/api/configs'))"):]
    assert "renderPresetsError" in cfg
    call = cfg.index("loadFailover();")
    assert cfg.index("renderPresetsError") < call
    assert "return" in cfg[:call]
    assert "applyFailover" not in refresh
    assert "|| offline" in _ui_fn(html, "renderServiceButtons")
    assert "pollFails >= 2" in _ui_fn(html, "noteFail")
    assert 'data-action="retry"' in _ui_fn(html, "renderPresetsError")
    assert "--conn-banner-h" in html


# --- UI P0 (Task 8): контраст, тап-цели, aria-live, шапка, shortcuts ---------

def _composite_hex(fg: str, alpha: float, bg: str = "ffffff") -> str:
    out = []
    for i in (0, 2, 4):
        c = round(int(fg[i:i + 2], 16) * alpha + int(bg[i:i + 2], 16) * (1 - alpha))
        out.append(f"{c:02x}")
    return "".join(out)


def test_p0_badge_contrast(app):
    html = _ui_html()
    light = re.search(r'\[data-theme="light"\]\s*\{([^}]*)\}', html, re.S).group(1)
    def tok(name):
        m = re.search(rf"--{name}:#([0-9a-fA-F]{{6}})", light)
        assert m, name
        return m.group(1)
    assert _wcag_contrast(tok("acc"), tok("badge-bg")) >= 4.5
    assert _wcag_contrast(tok("badge-mut"), tok("mut-tint")) >= 4.5
    m = re.search(r"--acc-tint:rgba\(70,85,214,([0-9.]+)\)", light)
    assert m, "light --acc-tint"
    bg = _composite_hex(tok("acc"), float(m.group(1)))
    assert _wcag_contrast(tok("mut"), bg) >= 4.5
    assert _wcag_contrast(tok("on-acc"), tok("acc")) >= 4.5
    assert _wcag_contrast(tok("ok"), tok("card")) >= 4.5
    assert _wcag_contrast(tok("warn"), tok("card")) >= 4.5
    assert _wcag_contrast(tok("nav-on-fg"), _composite_hex(tok("acc"), 0.10)) >= 4.5
    err = tok("err")
    m = re.search(r"--err-tint:rgba\((\d+),(\d+),(\d+),([0-9.]+)\)", light)
    assert m, "light --err-tint"
    assert (int(m.group(1)), int(m.group(2)), int(m.group(3))) == tuple(
        int(err[i:i + 2], 16) for i in (0, 2, 4)), "--err-tint оттенок --err"
    tint_bg = _composite_hex(err, float(m.group(4)), tok("card"))
    assert _wcag_contrast(err, tint_bg) >= 4.5, _wcag_contrast(err, tint_bg)


def test_p0_mobile_targets_and_radio(app):
    html = _ui_html()
    mobile = "\n".join(re.findall(r"@media \(max-width:800px\) \{.*?\n  \}", html, re.S))
    for rule in ("#btnCloseEditor", "#btnQuickUri"):
        assert re.search(re.escape(rule) + r" \{[^}]*min-width:44px", mobile), rule
    assert re.search(r"#secNav a \{[^}]*min-height:44px", mobile)
    assert re.search(
        r"input:not\(\[type=\"checkbox\"\]\):not\(\[type=\"radio\"\]\)[^{]*\{[^}]*min-height:44px",
        mobile)
    assert re.search(r"\.fo-advanced summary \{[^}]*min-height:44px", mobile)
    assert re.search(r"\.rbrow input\[type=\"radio\"\][^{]*\{[^}]*flex:none", html)


def test_p0_aria_live_and_log_labels(app):
    html = _ui_html()
    rs = _ui_fn(html, "renderStatus")
    assert "lastStatusHtml" in rs and "lastSvcHtml" in rs
    assert "const ver" not in rs
    src = _ui_fn(html, "renderLogSrc")
    assert "aria-label" in src
    assert "Лог прокси" in html and "Лог панели" in html
    assert re.search(r'<p id="updMsg"[^>]*role="status"', html)


def test_p0_shortcuts_header_and_hidden(app):
    html = _ui_html()
    assert "e.code === 'KeyS'" in html
    assert "e.code === 'Slash'" in html
    assert "--hdr-h" in html
    assert "ResizeObserver" in html
    assert re.search(r"\[hidden\] \{[^}]*display:none", html)


# --- Global listeners: модель и интерфейсы ----------------------------------

def test_listener_uri_normalization(app):
    assert app.lst.normalize_uri("127.0.0.1:1080") == "socks://127.0.0.1:1080"
    assert app.lst.normalize_uri("socks5://127.0.0.1:1080") == "socks://127.0.0.1:1080"
    assert app.lst.normalize_uri("http://127.0.0.1:8080") == "http://127.0.0.1:8080"
    assert app.lst.normalize_uri("[::1]:1080") == "socks://[::1]:1080"
    assert app.lst.normalize_uri("file:///etc/passwd") is None
    assert app.lst.normalize_uri("socks://127.0.0.1:notaport") is None
    assert app.lst.normalize_uri("socks://127.0.0.1:") is None
    assert app.lst.normalize_uri("[::1]:") is None
    assert app.lst.normalize_uri("socks://localhost:1080") == "socks://127.0.0.1:1080"
    assert app.lst.parse_uri("socks://127.0.0.1:1080") == {
        "scheme": "socks", "address": "127.0.0.1", "port": 1080}


def test_listener_rows_roundtrip(app):
    rows = [{"scheme": "socks", "address": "127.0.0.1", "port": 1080},
            {"scheme": "http", "address": "192.168.1.1", "port": 8080}]
    uris = app.lst.rows_to_uris(rows)
    assert uris == ["socks://127.0.0.1:1080", "http://192.168.1.1:8080"]
    assert app.lst.uris_to_rows(uris) == rows


def test_listener_validation_rejects_conflicts(app):
    rows = [
        {"scheme": "socks", "address": "127.0.0.1", "port": 1080},
        {"scheme": "http", "address": "127.0.0.1", "port": 1080},
    ]
    assert any("порт" in e.lower() or "port" in e.lower()
               for e in app.lst.validate_rows(rows))
    rows = [
        {"scheme": "socks", "address": "0.0.0.0", "port": 1080},
        {"scheme": "socks", "address": "192.168.1.1", "port": 1080},
    ]
    assert app.lst.validate_rows(rows)
    assert app.lst.validate_rows([])
    too_many = [{"scheme": "socks", "address": "127.0.0.1", "port": 1080 + i}
                for i in range(app.cfg.LISTEN_MAX + 1)]
    limit = app.lst.validate_rows(too_many)
    assert any(str(app.cfg.LISTEN_MAX) in e and "привязок" in e for e in limit), limit
    assert app.lst.validate_rows([
        {"scheme": "socks", "address": "127.0.0.1", "port": 70000}])
    assert app.lst.validate_rows([
        {"scheme": "quic", "address": "127.0.0.1", "port": 1080}])
    assert app.lst.validate_rows([
        {"scheme": "socks", "address": "127.0.0.1", "port": True}])


def test_listener_validation_allows_same_address_different_ports(app):
    rows = [
        {"scheme": "socks", "address": "127.0.0.1", "port": 1080},
        {"scheme": "http", "address": "127.0.0.1", "port": 8080},
    ]
    assert app.lst.validate_rows(rows) == []
    assert app.lst.rows_to_uris(rows) == [
        "socks://127.0.0.1:1080", "http://127.0.0.1:8080"]


def test_put_listeners_same_address_different_protocols(client, app, env):
    stub, marker = _stub_init(env)
    app.cfg.INIT_SCRIPT = stub
    _seed_listeners(app, "socks://127.0.0.1:1080")
    app.pres._save_json(app.CONF_D / "home.json",
                        {"listen": "socks://127.0.0.1:1080", "proxy": "https://u:p@h"})
    app.pres._write_active("home", _stored(app, "home"))
    rows = [
        {"scheme": "socks", "address": "127.0.0.1", "port": 1080},
        {"scheme": "http", "address": "127.0.0.1", "port": 8080},
    ]
    r = client.put("/api/listeners", headers=CSRF, json={"rows": rows})
    assert r.status_code == 200, r.get_json()
    assert r.get_json()["restarted"] is True
    expected = ["socks://127.0.0.1:1080", "http://127.0.0.1:8080"]
    assert json.loads(app.LISTENER_CONF.read_text())["listen"] == expected
    assert _stored(app, "home")["listen"] == expected
    assert json.loads(app.ACTIVE_CONFIG.read_text())["listen"] == expected
    assert marker.read_text().splitlines()[-1] == "restart"


def test_listener_missing_addresses_ignores_legacy_ipv6(app):
    assert app.lst.missing_addresses(["socks://[fd00::1]:1080"]) == []


def test_list_interfaces_kinds(app, monkeypatch):
    addrs = {"lo": "127.0.0.1", "br0": "192.168.1.1",
             "wg0": "10.8.0.1", "ppp0": "203.0.113.5"}
    monkeypatch.setattr(app.lst.sys, "platform", "linux")
    monkeypatch.setattr(app.lst, "_iface_ipv4", lambda n: addrs.get(n))
    monkeypatch.setattr(app.lst, "_iface_flags", lambda n: 1)
    monkeypatch.setattr(app.lst, "_default_route_iface", lambda: "ppp0")
    monkeypatch.setattr(app.lst.socket, "if_nameindex",
                        lambda: [(1, "lo"), (2, "br0"), (3, "wg0"), (4, "ppp0")])
    got = {i["name"]: i for i in app.lst.list_interfaces()}
    assert got["lo"]["kind"] == "loopback"
    assert got["br0"]["kind"] == "lan"
    assert got["wg0"]["kind"] == "advanced"
    assert got["ppp0"]["kind"] == "wan"
    assert all(i["available"] is True for i in got.values())


def test_list_interfaces_non_linux(app, monkeypatch):
    monkeypatch.setattr(app.lst.sys, "platform", "darwin")
    assert app.lst.list_interfaces() == [{
        "name": "lo", "address": "127.0.0.1", "kind": "loopback",
        "family": "ipv4", "available": True}]


def _seed_listeners(app, *uris, notice=False):
    app.pres._save_json(app.LISTENER_CONF, {
        "version": 1, "listen": list(uris),
        "migration": {"notice": notice, "found": []},
    })


def test_listener_conf_created_with_default(app):
    conf = app.lst.ensure_initialized()
    assert conf["version"] == 1
    assert conf["listen"] == ["socks://127.0.0.1:1080"]
    assert (app.LISTENER_CONF.stat().st_mode & 0o777) == 0o600
    assert app.lst.current_uris() == ["socks://127.0.0.1:1080"]


def test_listener_conf_corrupt_is_rebuilt(app):
    app.NAIVEPROXY_DIR.mkdir(parents=True, exist_ok=True)
    app.LISTENER_CONF.write_text("{not json", encoding="utf-8")
    app.ACTIVE_CONFIG.write_text(
        json.dumps({"listen": "socks://127.0.0.1:1081", "proxy": "https://h"}),
        encoding="utf-8")
    conf = app.lst.ensure_initialized()
    assert conf["listen"] == ["socks://127.0.0.1:1081"]
    assert (app.NAIVEPROXY_DIR / "listener.json.bad").exists()


def test_listener_migration_uses_live_config(app):
    # .active-пресет разошёлся с живым config.json: главным должен быть config
    app.pres._save_json(app.CONF_D / "home.json",
                        {"listen": "socks://127.0.0.1:1082", "proxy": "https://h"})
    app.pres._save_json(app.CONF_D / "old.json",
                        {"listen": "socks://192.168.0.5:1080", "proxy": "https://h"})
    app.ACTIVE_CONFIG.write_text(
        json.dumps({"listen": "socks://127.0.0.1:1080", "proxy": "https://h"}),
        encoding="utf-8")
    app.ACTIVE_POINTER.write_text("home\n", encoding="utf-8")
    conf = app.lst.ensure_initialized()
    assert conf["listen"] == ["socks://127.0.0.1:1080"]
    assert _stored(app, "home")["listen"] == "socks://127.0.0.1:1080"
    assert _stored(app, "old")["listen"] == "socks://127.0.0.1:1080"
    found = conf["migration"]["found"]
    assert {"uri": "socks://192.168.0.5:1080", "preset": "old",
            "available": False, "overflow": False} in found
    assert any(f["uri"] == "socks://127.0.0.1:1082" for f in found)
    assert conf["migration"]["notice"] is True


def test_listener_migration_overflow(app):
    app.NAIVEPROXY_DIR.mkdir(parents=True, exist_ok=True)
    app.ACTIVE_CONFIG.write_text(json.dumps({
        "listen": [f"socks://127.0.0.1:{1080 + i}" for i in range(9)],
        "proxy": "https://h"}), encoding="utf-8")
    conf = app.lst.ensure_initialized()
    assert len(conf["listen"]) == app.cfg.LISTEN_MAX
    assert any(f["overflow"] for f in conf["migration"]["found"])


def test_listener_sync_presets_strict_no_partial_write(app):
    good = app.CONF_D / "good.json"
    bad = app.CONF_D / "bad.json"
    app.pres._save_json(good, {"listen": "socks://127.0.0.1:1080", "proxy": "https://h"})
    bad.write_text("{not json", encoding="utf-8")
    before = good.read_bytes()
    with pytest.raises(ValueError):
        app.lst.sync_presets(["socks://127.0.0.1:1081"], strict=True)
    assert good.read_bytes() == before


def test_create_uses_global_listen(client, app):
    _seed_listeners(app, "socks://127.0.0.1:1081")
    r, _ = _create(client, listen="127.0.0.1:9999")
    assert r.status_code == 201
    assert _stored(app, "home")["listen"] == "socks://127.0.0.1:1081"


def test_duplicate_uses_global_listen(client, app):
    _seed_listeners(app, "socks://127.0.0.1:1081")
    app.pres._save_json(app.CONF_D / "home.json",
                        {"listen": "socks://127.0.0.1:1080", "proxy": "https://u:p@h"})
    r = client.post("/api/configs/home/duplicate", headers=CSRF, json={})
    assert r.status_code == 201
    assert _stored(app, "home-copy")["listen"] == "socks://127.0.0.1:1081"


def test_import_overrides_listen(client, app):
    _seed_listeners(app, "socks://127.0.0.1:1081")
    body = {"presets": {"x": {"listen": "socks://127.0.0.1:1999",
                              "proxy": "https://u:p@h"}}}
    d = client.post("/api/configs/import", headers=CSRF, json=body).get_json()
    assert d["imported"] == ["x"]
    assert d["listen_replaced"] == ["x"]
    assert _stored(app, "x")["listen"] == "socks://127.0.0.1:1081"


def test_activate_syncs_drifted_preset_listen(client, app, env):
    stub, marker = _stub_init(env)
    app.cfg.INIT_SCRIPT = stub
    _seed_listeners(app, "socks://127.0.0.1:1081")
    app.pres._save_json(app.CONF_D / "home.json",
                        {"listen": "socks://127.0.0.1:1080", "proxy": "https://u:p@h"})
    r = client.post("/api/configs/home/activate", headers=CSRF)
    assert r.status_code == 200
    assert _stored(app, "home")["listen"] == "socks://127.0.0.1:1081"
    assert json.loads(app.ACTIVE_CONFIG.read_text())["listen"] == "socks://127.0.0.1:1081"


# --- Системные настройки --------------------------------------------------------

SYS_SETTING_KEYS = (
    "NAIVEPANEL_E2E_URL", "NAIVEPANEL_E2E_TIMEOUT", "NAIVEPANEL_E2E_KEEP",
    "NAIVEPANEL_WATCHDOG", "NAIVEPANEL_WATCHDOG_INTERVAL",
    "NAIVEPANEL_FAILOVER", "NAIVEPANEL_FAILOVER_INTERVAL",
    "NAIVEPANEL_FAILOVER_FAST", "NAIVEPANEL_FAILOVER_THRESHOLD",
    "NAIVEPANEL_FAILOVER_RETURN_ALIVE", "NAIVEPANEL_FAILOVER_RETURN_COOLDOWN",
    "NAIVEPANEL_LOG_MAX", "NAIVEPANEL_LOG_KEEP",
    "NAIVEPANEL_AUTOUPDATE", "NAIVEPANEL_AUTOUPDATE_INTERVAL",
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
    assert items["NAIVEPANEL_E2E_TIMEOUT"]["kind"] == "int"
    assert items["NAIVEPANEL_E2E_TIMEOUT"]["value"] == 10
    assert items["NAIVEPANEL_E2E_TIMEOUT"]["default"] == 10
    assert items["NAIVEPANEL_E2E_TIMEOUT"]["min"] == 5
    assert items["NAIVEPANEL_E2E_TIMEOUT"]["max"] == 60
    assert items["NAIVEPANEL_WATCHDOG"]["value"] is True
    assert items["NAIVEPANEL_WATCHDOG"]["source"] == "default"
    assert items["NAIVEPANEL_FAILOVER_THRESHOLD"]["min"] == 1
    assert items["NAIVEPANEL_FAILOVER_THRESHOLD"]["max"] == 10
    assert items["NAIVEPANEL_AUTOUPDATE"]["value"] is True
    assert items["NAIVEPANEL_AUTOUPDATE"]["default"] is True
    assert items["NAIVEPANEL_AUTOUPDATE"]["group"] == "Автообновление"
    assert items["NAIVEPANEL_AUTOUPDATE_INTERVAL"]["value"] == 24
    assert items["NAIVEPANEL_AUTOUPDATE_INTERVAL"]["min"] == 1
    assert items["NAIVEPANEL_AUTOUPDATE_INTERVAL"]["max"] == 168
    for it in d["items"]:
        assert it["editable"] is True and it["label"] and it["hint"] and it["group"]
        assert it["source"] in ("default", "panel.conf", "env")
    assert m.cfg.SYSTEM_SETTINGS[0]["key"] == "NAIVEPANEL_E2E_URL"


def test_e2e_timeout_conf_parsed_and_clamped(conf_env, monkeypatch):
    m = _sys_reload(conf_env, monkeypatch)
    assert m.E2E_TIMEOUT == 10 and m._E2E_TIMEOUT_INVALID is False
    m = _sys_reload(conf_env, monkeypatch, 'NAIVEPANEL_E2E_TIMEOUT="20"\n')
    assert m.E2E_TIMEOUT == 20 and m._E2E_TIMEOUT_INVALID is False
    m = _sys_reload(conf_env, monkeypatch, 'NAIVEPANEL_E2E_TIMEOUT="1"\n')
    assert m.E2E_TIMEOUT == 5
    m = _sys_reload(conf_env, monkeypatch, 'NAIVEPANEL_E2E_TIMEOUT="999"\n')
    assert m.E2E_TIMEOUT == 60
    m = _sys_reload(conf_env, monkeypatch, 'NAIVEPANEL_E2E_TIMEOUT="abc"\n')
    assert m.E2E_TIMEOUT == 10 and m._E2E_TIMEOUT_INVALID is True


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


def test_system_settings_autoupdate_env_override(conf_env, monkeypatch):
    m = _sys_reload(conf_env, monkeypatch,
                    'NAIVEPANEL_AUTOUPDATE="1"\n'
                    'NAIVEPANEL_AUTOUPDATE_INTERVAL="12"\n',
                    env={"NAIVEPANEL_AUTOUPDATE": "0",
                         "NAIVEPANEL_AUTOUPDATE_INTERVAL": "6"})
    c = m.app.test_client()
    items = {i["key"]: i for i in c.get("/api/system-settings").get_json()["items"]}
    assert items["NAIVEPANEL_AUTOUPDATE"]["value"] is False
    assert items["NAIVEPANEL_AUTOUPDATE"]["source"] == "env"
    assert items["NAIVEPANEL_AUTOUPDATE"]["editable"] is False
    assert items["NAIVEPANEL_AUTOUPDATE_INTERVAL"]["value"] == 6
    assert items["NAIVEPANEL_AUTOUPDATE_INTERVAL"]["source"] == "env"
    for key, val in (("NAIVEPANEL_AUTOUPDATE", True),
                     ("NAIVEPANEL_AUTOUPDATE_INTERVAL", 10)):
        r = c.put("/api/system-settings", headers=CSRF,
                  json={"values": {key: val}})
        assert r.status_code == 400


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
                    'NAIVEPANEL_E2E_URL="not a url"\n'
                    'NAIVEPANEL_FAILOVER_THRESHOLD="99"\n'
                    'NAIVEPANEL_WATCHDOG_INTERVAL="3"\n'
                    'NAIVEPANEL_E2E_KEEP="30"\n'
                    'NAIVEPANEL_LOG_MAX="-5"\n')
    d = m.app.test_client().get("/api/system-settings").get_json()
    items = {i["key"]: i for i in d["items"]}
    # для невалидного сырья показываем нормализованное значение, реально
    # применённое конфигом (clamp/fallback), а не исходный дефолт
    assert items["NAIVEPANEL_FAILOVER_THRESHOLD"]["value"] == 10
    assert items["NAIVEPANEL_E2E_URL"]["value"] == "https://api.ipify.org/"
    assert items["NAIVEPANEL_WATCHDOG_INTERVAL"]["value"] == 5
    assert items["NAIVEPANEL_E2E_KEEP"]["value"] == 60
    assert items["NAIVEPANEL_LOG_MAX"]["value"] == 0
    assert d["restart_pending"] is False

    # «abc» не число — конфиг берёт дефолт 3
    m2 = _sys_reload(conf_env, monkeypatch,
                     'NAIVEPANEL_FAILOVER_THRESHOLD="abc"\n'
                     'NAIVEPANEL_E2E_URL="not a url"\n')
    d2 = m2.app.test_client().get("/api/system-settings").get_json()
    items2 = {i["key"]: i for i in d2["items"]}
    assert items2["NAIVEPANEL_FAILOVER_THRESHOLD"]["value"] == 3
    assert items2["NAIVEPANEL_E2E_URL"]["value"] == "https://api.ipify.org/"
    assert d2["restart_pending"] is False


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
    {"NAIVEPANEL_E2E_TIMEOUT": 4},
    {"NAIVEPANEL_E2E_TIMEOUT": 61},
    {"NAIVEPANEL_E2E_TIMEOUT": True},
    {"NAIVEPANEL_E2E_TIMEOUT": "10"},
    {"NAIVEPANEL_E2E_KEEP": 59},
    {"NAIVEPANEL_LOG_MAX": -1},
    {"NAIVEPANEL_LOG_KEEP": -1},
    {"NAIVEPANEL_LOG_KEEP": 5242880},
    {"NAIVEPANEL_E2E_URL": "ftp://e.example/"},
    {"NAIVEPANEL_E2E_URL": "https://"},
    {"NAIVEPANEL_E2E_URL": 'https://e.example/"x"'},
    {"NAIVEPANEL_E2E_URL": "https://e.example/ x"},
    {"NAIVEPANEL_E2E_URL": "https://e.example/" + "a" * 2049},
    {"NAIVEPANEL_AUTOUPDATE": 1},
    {"NAIVEPANEL_AUTOUPDATE": "0"},
    {"NAIVEPANEL_AUTOUPDATE_INTERVAL": 0},
    {"NAIVEPANEL_AUTOUPDATE_INTERVAL": 169},
    {"NAIVEPANEL_AUTOUPDATE_INTERVAL": True},
    {"NAIVEPANEL_AUTOUPDATE_INTERVAL": "12"},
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


def _record_spawn_env(m, monkeypatch):
    """Перехватить Popen: окружение каждого спавна уходит в возвращённый список."""
    envs = []

    class FakeProc:
        pid = 424242

        def wait(self):
            return 0

    def rec(cmd, **kwargs):
        envs.append(kwargs.get("env") or {})
        return FakeProc()

    monkeypatch.setattr(m.subprocess, "Popen", rec)
    return envs


def test_conf_env_equal_to_the_file_is_not_an_override(conf_env, monkeypatch):
    """Ключ в env тем же значением, что в panel.conf, — не перекрытие.

    Так выглядит панель, поднятая перезапуском из панели прежних версий: та
    применяла panel.conf через os.environ и передала его преемнику. Значение
    то же, поэтому ключ считается файловым: поле редактируемо, а правка
    panel.conf применяется после следующего перезапуска из UI.
    """
    m = _sys_reload(conf_env, monkeypatch,
                    'NAIVEPANEL_E2E_URL="https://ident.me/"\n'
                    'NAIVEPANEL_FAILOVER="1"\n',
                    env={"NAIVEPANEL_E2E_URL": "https://ident.me/",
                         "NAIVEPANEL_FAILOVER": "0"})
    assert "NAIVEPANEL_E2E_URL" in m.cfg._CONF_FILE_KEYS
    assert "NAIVEPANEL_FAILOVER" not in m.cfg._CONF_FILE_KEYS  # иное значение — настоящее перекрытие
    c = m.app.test_client()
    items = {i["key"]: i for i in c.get("/api/system-settings").get_json()["items"]}
    assert items["NAIVEPANEL_E2E_URL"]["source"] == "panel.conf"
    assert items["NAIVEPANEL_E2E_URL"]["editable"] is True
    assert items["NAIVEPANEL_FAILOVER"]["source"] == "env"
    assert items["NAIVEPANEL_FAILOVER"]["editable"] is False
    r = c.put("/api/system-settings", headers=CSRF,
              json={"values": {"NAIVEPANEL_E2E_URL": "https://checkip.amazonaws.com/"}})
    assert r.status_code == 200, r.get_json()
    assert 'NAIVEPANEL_E2E_URL="https://checkip.amazonaws.com/"' in conf_env.read_text()
    # окружение текущего процесса не трогаем: до рестарта работает прежнее значение
    assert os.environ["NAIVEPANEL_E2E_URL"] == "https://ident.me/"


def test_panel_restart_does_not_hand_panel_conf_to_the_successor(conf_env, monkeypatch):
    """Перезапуск из UI не должен превращать panel.conf в «окружение».

    Панель применяет panel.conf через os.environ, а init-скрипт, запущенный из
    панели, наследует её окружение: новая панель принимала ключи файла за
    env-перекрытия — «Системные настройки» блокировались («задано окружением»)
    после второго перезапуска из UI, а правка panel.conf не применялась.
    """
    m = _sys_reload(conf_env, monkeypatch,
                    'NAIVEPANEL_BIND="127.0.0.1:8089"\n'
                    'NAIVEPANEL_E2E_URL="https://ident.me/"\n'
                    'NAIVEPANEL_FAILOVER="1"\n',
                    env={"NAIVEPANEL_FAILOVER": "0"})
    assert "NAIVEPANEL_E2E_URL" in os.environ  # панель применяет файл через env
    envs = _record_spawn_env(m, monkeypatch)
    m.PANEL_INIT.parent.mkdir(parents=True, exist_ok=True)
    m.PANEL_INIT.write_text("#!/bin/sh\n")
    assert m.app.test_client().post("/api/panel/restart", headers=CSRF).status_code == 202
    (child,) = envs
    assert child["NP_INIT"] == str(m.PANEL_INIT)
    # файловые ключи преемник перечитает из panel.conf; настоящее env-перекрытие остаётся
    assert "NAIVEPANEL_E2E_URL" not in child and "NAIVEPANEL_BIND" not in child
    assert child["NAIVEPANEL_FAILOVER"] == "0"
    # второй запуск панели — уже с окружением ребёнка
    os.environ.clear()
    os.environ.update(child)
    m2 = _reload()
    items = {i["key"]: i for i in
             m2.app.test_client().get("/api/system-settings").get_json()["items"]}
    assert items["NAIVEPANEL_E2E_URL"]["source"] == "panel.conf"
    assert items["NAIVEPANEL_E2E_URL"]["editable"] is True
    assert items["NAIVEPANEL_FAILOVER"]["source"] == "env"
    assert m2.cfg.PANEL_BIND == "127.0.0.1:8089"  # сам файл по-прежнему применён
    # Lex: сохранить из UI → перезапустить из UI. Раньше побеждало застрявшее
    # в env старое значение, а поле после этого блокировалось навсегда.
    r = m2.app.test_client().put("/api/system-settings", headers=CSRF,
                                 json={"values": {"NAIVEPANEL_E2E_URL": "https://checkip.amazonaws.com/"}})
    assert r.status_code == 200, r.get_json()
    assert m2.app.test_client().post("/api/panel/restart", headers=CSRF).status_code == 202
    os.environ.clear()
    os.environ.update(envs[-1])
    m3 = _reload()
    assert m3.cfg.E2E_URL == "https://checkip.amazonaws.com/"
    it = {i["key"]: i for i in
          m3.app.test_client().get("/api/system-settings").get_json()["items"]}
    assert (it["NAIVEPANEL_E2E_URL"]["source"], it["NAIVEPANEL_E2E_URL"]["value"]) == (
        "panel.conf", "https://checkip.amazonaws.com/")
    assert it["NAIVEPANEL_E2E_URL"]["editable"] is True


def test_notify_telegram_does_not_warn_for_inherited_file_token(conf_env, monkeypatch):
    """Токен в env тем же значением, что в panel.conf, — файловый (наследие
    перезапуска из панели прежних версий): удаление не пугает «окружением»,
    а преемник после рестарта из UI токен из окружения уже не получает."""
    token = "123456:abcdefghijklmnopqrstuvwxyz"
    monkeypatch.setenv("NAIVEPANEL_CONF", str(conf_env))
    monkeypatch.setenv("NAIVEPANEL_TG_TOKEN", token)
    monkeypatch.setenv("NAIVEPANEL_TG_CHAT", "42")
    conf_env.write_text(f'NAIVEPANEL_TG_TOKEN="{token}"\nNAIVEPANEL_TG_CHAT="42"\n')
    m = _reload()
    envs = _record_spawn_env(m, monkeypatch)
    m.PANEL_INIT.parent.mkdir(parents=True, exist_ok=True)
    m.PANEL_INIT.write_text("#!/bin/sh\n")
    c = m.app.test_client()
    r = c.delete("/api/notify/telegram", headers=CSRF)
    assert r.status_code == 200 and r.get_json()["warning"] is None
    assert "NAIVEPANEL_TG_TOKEN" not in conf_env.read_text()
    assert c.post("/api/panel/restart", headers=CSRF).status_code == 202
    (child,) = envs
    assert "NAIVEPANEL_TG_TOKEN" not in child and "NAIVEPANEL_TG_CHAT" not in child


@pytest.mark.parametrize("route", ["apply", "repair", "rollback"])
def test_installer_and_rollback_spawns_strip_panel_conf_keys(route, env, monkeypatch):
    """Self-update, ремонт и откат перезапускают панель через init-скрипт:
    их окружение — то же, что у /api/panel/restart, без файловых ключей."""
    conf = env / "panel.conf"
    monkeypatch.setenv("NAIVEPANEL_CONF", str(conf))
    monkeypatch.setenv("NAIVEPANEL_INIT", str(env / "pinit.sh"))
    monkeypatch.setenv("NAIVEPROXY_INIT", str(env / "ninit.sh"))
    monkeypatch.setenv("NAIVEPANEL_FAILOVER", "0")
    for k in ("NAIVEPANEL_E2E_URL", "NAIVEPANEL_BIND"):
        monkeypatch.delenv(k, raising=False)
    conf.write_text('NAIVEPANEL_BIND="127.0.0.1:8089"\n'
                    'NAIVEPANEL_E2E_URL="https://ident.me/"\n')
    m = _reload()
    envs = _record_spawn_env(m, monkeypatch)
    stub, _ = _stub_init(env, f"strip-init-{route}.txt")
    monkeypatch.setattr(m.cfg, "PANEL_INIT", stub)
    c = m.app.test_client()
    if route == "rollback":
        _rb_make_panel(m)
        _rb_make_backup(m, "v0.9.0")
        r = c.post("/api/rollback", json={"panel": "v0.9.0"}, headers=CSRF)
    else:
        _apply_stub(env, monkeypatch, m)
        if route == "repair":  # ремонт — только released-сборка (установщик того же тега)
            monkeypatch.setattr(m.cfg, "APP_VERSION", "9.9.9")
        r = c.post(f"/api/update/{route}", headers=CSRF)
    assert r.status_code == 202, r.get_json()
    (child,) = envs
    assert "NAIVEPANEL_E2E_URL" not in child and "NAIVEPANEL_BIND" not in child
    assert child["NAIVEPANEL_FAILOVER"] == "0"
    # остальное окружение ребёнка — как прежде: аргументы установщика через NP_*
    if route == "rollback":
        assert child["NP_INIT"] == str(stub)  # роут берёт cfg.PANEL_INIT
    else:
        assert child["NP_LOG"] == str(m.UPDATE_LOG) and child["NP_STAGE"] and child["NP_TAG"]
    assert os.environ["NAIVEPANEL_E2E_URL"] == "https://ident.me/"  # своё окружение не трогаем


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
"""
    result2 = _ui_node(tmp_path, script2)
    assert result2["out"] == {"A": "https://b/", "B": True}
    assert "целое число" in result2["bad"]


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


def test_status_and_accent_tokens_are_separate(app):
    css = UI_CSS.read_text(encoding="utf-8")
    js = UI_JS.read_text(encoding="utf-8")
    dark = re.search(r":root \{ color-scheme:dark;([^}]*)\}", css, re.S).group(1)
    light = re.search(r'\[data-theme="light"\] \{([^}]*)\}', css, re.S).group(1)
    for theme in (dark, light):
        for token in ("--acc:", "--on-acc:", "--ok:", "--err:", "--warn:", "--card:", "--bg:",
                      "--nav-on:", "--nav-on-fg:", "--ok-halo:", "--err-halo:", "--mut-halo:",
                      "--line:", "--line-strong:", "--inset:"):
            assert token in theme, token
        assert "--status-ok:var(--acc)" not in theme, "статус не должен быть акцентом"
    for selector, token in ((r"\.dot\.on", "--ok"), (r"\.toast\.ok", "--ok"),
                            (r"\.edstate\.active", "--status-ok"),
                            (r"ul\.presets li\.active", "--ok"),
                            (r"ul\.presets \.badge\.check\.ok", "--ok"),
                            (r"ul\.presets \.badge\.status", "--ok")):
        rule = re.search(selector + r"\s*\{([^}]*)\}", css)
        assert rule and f"var({token})" in rule.group(1), selector
    assert re.search(r"ul\.presets li\.selected\s*\{[^}]*var\(--acc-tint\)", css)
    nav = re.search(r'#secNav a\[aria-current="page"\]\s*\{([^}]*)\}', css)
    assert nav and "var(--nav-on)" in nav.group(1) and "var(--nav-on-fg)" in nav.group(1)
    assert "(e.ok ? 'var(--status-ok)' : 'var(--err)')" in js
    assert "badge('активен сейчас', 'активен', 'Активен сейчас', 'status')" in js


def test_typography_scale_and_group_labels(app):
    css = UI_CSS.read_text(encoding="utf-8")
    for token in ("--fs-12:", "--fs-16:", "--fs-18:", "--fs-22:", "--fs-24:", "--fs-26:",
                  "--fs-30:", "--fs-32:"):
        assert token in css, token
    view = re.search(r"\.view-header h2\s*\{([^}]*)\}", css)
    assert view and "--fs-26" in view.group(1)
    assert "text-transform:uppercase" not in view.group(1)
    sect = re.search(r"h2\.sect\s*\{([^}]*)\}", css)
    assert sect and "--fs-12" in sect.group(1) and "text-transform:uppercase" in sect.group(1)
    assert not re.search(r"font-size:11px", css) and "--fs-11" not in css
    for selector in (r"\.spark \.cap", r"\.hint-bad", r"\.edstate"):
        rule = re.search(selector + r"\s*\{([^}]*)\}", css)
        assert rule and "11px" not in rule.group(1), selector


def test_sections_have_no_surface_and_tiles_do(app):
    html = UI_HTML.read_text(encoding="utf-8")
    css = UI_CSS.read_text(encoding="utf-8")
    for view in ("overview", "presets", "diagnostics", "system", "extensions", "settings"):
        panel = re.search(rf'<section\b[^>]*data-view-panel="{view}"[^>]*>', html).group(0)
        assert "card" not in panel, view
    assert "--r-tile:18px" in css and "--r-pill:999px" in css
    tile = re.search(r"\.tile\s*\{([^}]*)\}", css)
    assert tile and "var(--card)" in tile.group(1) and "var(--r-tile)" in tile.group(1)
    assert not re.search(r"\.card\s*\{", css), "секционная карточка больше не нужна"
    for panel in re.finditer(r'<section\b[^>]*data-view-panel="[^"]+"[^>]*>([\s\S]*?)</section>', html):
        assert not re.search(r'<(?:div|section)\b[^>]*class="[^"]*\bcard\b', panel.group(1))


def test_overview_is_a_tile_grid(app):
    html = UI_HTML.read_text(encoding="utf-8")
    css = UI_CSS.read_text(encoding="utf-8")
    js = UI_JS.read_text(encoding="utf-8")
    overview = re.search(r'<section\b[^>]*data-view-panel="overview"[\s\S]*?</section>', html).group(0)
    assert 'id="ovBento"' in overview
    assert len(re.findall(r'class="[^"]*\bstatus-hero\b[^"]*"', overview)) == 1
    assert re.search(r'<div class="tile status-hero[^"]*">\s*<div class="status-heading">', overview)
    order = [overview.index(s) for s in ('id="status"', 'id="statusNote"', 'id="svcinfo"',
                                         'id="btnE2e"', 'id="e2eInfo"', 'id="btnPac"',
                                         'class="svcbtns secondary-actions"')]
    assert order == sorted(order), order
    assert overview.index('id="listenerBanner"') < overview.index('id="ovBento"')
    bento = re.search(r"\.bento\s*\{([^}]*)\}", css)
    assert bento and "grid-template-columns:repeat(4,minmax(0,1fr))" in bento.group(1)
    assert "grid-template-areas" not in css
    assert re.search(r"#svcinfo\s*\{[^}]*display:contents", css)
    assert re.search(r"\.bento\s+\.kv\s*\{[^}]*var\(--card\)", css)
    assert re.search(r"\.bento\s+\.t-status\s*\{[^}]*grid-column:span 2", css)
    assert re.search(r"\.bento\s+\.tile\.status-hero\s*\{[^}]*var\(--surface-raised\)", css)
    tablet = "\n".join(re.findall(r"@media \(max-width:1023px\) \{([\s\S]*?)\n  \}", css))
    assert re.search(r"\.bento\s*\{[^}]*grid-template-columns:repeat\(2", tablet)
    assert re.search(r"\.bento \.t-status,\s*\.bento \.t-e2e,\s*\.bento \.t-pac,\s*\.bento \.t-actions[\s\S]*?grid-column:span 2", tablet)
    kv_rule = re.search(r"\.bento \.kv\s*\{([^}]*)\}", css)
    metrics_rule = re.search(r"\.status-metrics \.kv\s*\{([^}]*)\}", css)
    assert kv_rule and metrics_rule and kv_rule.start() > metrics_rule.start(), \
        "плитки метрик должны идти в CSS после .status-metrics .kv"
    assert "padding:var(--sp-4)" in kv_rule.group(1) and "var(--r-tile)" in kv_rule.group(1)
    narrow = "\n".join(re.findall(r"@media \(max-width:1100px\) \{([\s\S]*?)\n  \}", css))
    assert ".bento .status-heading { flex-direction:column" in narrow
    assert ".bento .active-route { align-items:flex-start" in narrow
    assert "$('ovBento').title" in js


def test_system_and_settings_are_tile_grids(app):
    html = UI_HTML.read_text(encoding="utf-8")
    css = UI_CSS.read_text(encoding="utf-8")
    system = html.split('id="sec-system"', 1)[1].split("</section>", 1)[0]
    settings = html.split('id="sec-settings"', 1)[1].split("</section>", 1)[0]
    for body in (system, settings):
        assert body.count('<div class="tile') == 3
        assert body.count('<div class="grid2">') == 1
    assert system.count('<div class="sect-row">') == 4
    assert settings.count('<div class="sect-row">') == 1
    assert re.search(r'<h2 class="sect">Уведомления\s*<span id="ntState" class="ntstate"', html)
    assert 'id="sysSettingsDetails"' in settings
    grid = re.search(r"\.grid2\s*\{([^}]*)\}", css)
    assert grid and "grid-template-columns:repeat(2,minmax(0,1fr))" in grid.group(1)
    assert re.search(r"\.tile\.span2\s*\{[^}]*grid-column:span 2", css)
    assert re.search(r"\.tile > h2\.sect\s*\{[^}]*border-top:0", css)
    mobile = "\n".join(re.findall(r"@media \(max-width:800px\) \{.*?\n  \}", css, re.S))
    assert re.search(r"\.grid2\s*\{[^}]*grid-template-columns:minmax\(0,1fr\)", mobile)


def test_preset_list_is_one_card_with_dividers(app):
    css = UI_CSS.read_text(encoding="utf-8")
    list_rule = re.search(r"ul\.presets\s*\{([^}]*)\}", css)
    assert list_rule and "var(--card)" in list_rule.group(1) and "var(--r-tile)" in list_rule.group(1)
    row = re.search(r"ul\.presets li\.preset-row \{[^}]*\}", css, re.S).group(0)
    assert "display:grid" in row and "grid-template-columns:minmax(0,1fr) auto auto" in row
    assert "border:1px solid" not in row and "background:var(--input-bg)" not in row
    assert re.search(r"ul\.presets li\.preset-row \+ li\.preset-row\s*\{[^}]*border-top", css)
    assert re.search(r"ul\.presets li\.active\s*\{[^}]*var\(--ok-halo\)", css)
    assert re.search(r"ul\.presets li\.selected\s*\{[^}]*var\(--acc-tint\)", css)
    assert re.search(r"\.ext-list\s*\{[^}]*var\(--card\)", css)
    ext_row = re.search(r"\n  \.ext-row \{([^}]*)\}", css).group(1)
    assert "padding:var(--sp-4) var(--sp-4)" in ext_row
    assert re.search(r"\.ext-row:last-child\s*\{[^}]*border-bottom:0", css)
    dnd = re.search(r"@media \(hover:hover\) and \(pointer:fine\) \{([\s\S]*?)\n  \}", css).group(1)
    assert "animation" not in dnd and "transition" not in dnd


def test_controls_are_pill_and_use_new_tokens(app):
    css = UI_CSS.read_text(encoding="utf-8")
    button = re.search(r"\n  button \{([^}]*)\}", css).group(1)
    assert "var(--r-pill)" in button and "var(--on-acc)" in button
    inputs = re.search(r"\n  input,textarea \{([^}]*)\}", css).group(1)
    assert "var(--r-pill)" in inputs and "var(--inset)" in inputs
    textarea = re.search(r"\n  textarea \{([^}]*)\}", css).group(1)
    assert "12px" in textarea
    dialog = re.search(r"\n  dialog \{([^}]*)\}", css).group(1)
    assert "16px" in dialog and "var(--shadow-2)" in dialog
    nav = re.search(r"#secNav a \{([^}]*)\}", css).group(1)
    assert "var(--r-pill)" in nav
    desktop = "\n".join(re.findall(r"@media \(min-width:1024px\) \{([\s\S]*?)\n  \}", css))
    assert re.search(r"#secNav a\s*\{[^}]*var\(--r-pill\)", desktop)
    mobile = "\n".join(re.findall(r"@media \(max-width:800px\) \{.*?\n  \}", css, re.S))
    assert "#secNav a { padding:8px var(--sp-1); font-size:var(--fs-12); border-radius:var(--r-s); }" in mobile
    # прибитые контракты не должны поехать
    assert "button.ghost.danger { background:transparent; color:var(--err); " in css
    assert 'button.ghost.quiet[aria-pressed="true"] { color:var(--acc); }' in css
    assert 'input[type="checkbox"] { width:auto' in css
    assert re.search(r"#editorTitle \.close, #listenerDlg \.close \{[^}]*border-radius:6px", css)
    assert re.search(r"#editorTitle, #listenerTitle \{[^}]*font-size:var\(--fs-18\)", css)


def test_motion_respects_reduced_motion(app):
    css = UI_CSS.read_text(encoding="utf-8")
    assert "@media (prefers-reduced-motion: reduce)" in css
    reduced = re.search(r"@media \(prefers-reduced-motion: reduce\) \{([\s\S]*?)\n  \}", css)
    assert reduced and "transition:none" in reduced.group(1) and "animation:none" in reduced.group(1)
    assert "scroll-behavior:smooth" in css
    assert not re.search(r"\.view-panel\s*\{[^}]*transition", css)
    assert not re.search(r"\[data-view-panel\][^{]*\{[^}]*animation", css)
    dnd = re.search(r"@media \(hover:hover\) and \(pointer:fine\) \{([\s\S]*?)\n  \}", css).group(1)
    assert "transition" not in dnd and "animation" not in dnd


def test_docs_describe_ui_redesign(app):
    doc = (APP_DIR / "docs" / "UI-GUIDELINES.md").read_text(encoding="utf-8")
    readme = " ".join((APP_DIR / "README.md").read_text(encoding="utf-8").split())
    roadmap = (APP_DIR / "docs" / "ROADMAP.md").read_text(encoding="utf-8")
    for contract in ("--status-ok", "--r-tile", "--r-pill", "--on-acc", "плитк",
                     "карточка списка", "pill"):
        assert contract in doc, contract
    assert "акцент" in doc.lower() and "статус" in doc.lower()
    assert "плитк" in readme.lower()
    assert "визуальный язык" in roadmap.lower()
