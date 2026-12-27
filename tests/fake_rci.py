"""Заглушка Keenetic RCI: модель ответов ndm для тестов и ручной проверки UI.

Формы ответов сняты с Keenetic Ultra (KN-1811, KeeneticOS 5.02.C.2.0-1) и с
опубликованной документации RCI. Поведение записи — то, что проверено на нём
тестом переключения: ndm отвечает 200 даже на отказ (ошибка — в status тела),
роутер сам снимает conform при назначении политики и не возвращает его при
снятии, конфигурация сохраняется только явным save.

Это модель, а не настоящий ndm: непроверенные на железе ветки (отказ в теле
ответа, 401 без токена, непрошедший save) включаются здесь явными режимами.

Запуск без pytest — стенд для ручной проверки UI (MAC и имена — синтетика):
    python3 tests/fake_rci.py                       # порт 18079, без токена
    FAKE_TOKEN=secret FAKE_NO_POLICY=1 python3 tests/fake_rci.py
Панель направляют на заглушку окружением NAIVEPANEL_KEENETIC_RCI (по умолчанию
заглушка слушает 18079) и NAIVEPANEL_XKEEN_BIN (любой существующий файл —
признак установленного XKeen). Настоящий RCI живёт на порту 79: его можно занять
только с root/CAP_NET_BIND_SERVICE, поэтому стенд держит высокий порт.
"""
from __future__ import annotations

import copy
import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

POLICIES: dict[str, dict[str, Any]] = {
    "Policy0": {"description": "XKeen", "mark": "ffffaaa", "table4": 4096, "table6": 4096,
                "route4": [{"destination": "0.0.0.0/0", "gateway": "10.0.0.1",
                            "interface": "GigabitEthernet1"}], "route6": []},
    "Policy1": {"description": "VPN", "mark": "ffffaab", "table4": 4097, "table6": 4097,
                "route4": [], "route6": []},
}


def _host(mac: str, name: str, ip: str = "192.168.1.100", *, active: bool = True,
          registered: bool = True, live: str = "", saved: Any = False,
          conform: Any = None, hostname: str = "", access: str = "permit") -> dict[str, Any]:
    """Строка устройства: live — политика в живом списке, saved — в running-config."""
    return {"mac": mac, "name": name, "hostname": hostname or name.lower(), "ip": ip,
            "active": active, "registered": registered, "live": live,
            "saved": saved, "conform": conform, "access": access}


# Синтетические MAC (префикс A4:CF:12 — как у подделки, к реальным устройствам
# отношения не имеют). Смесь состояний с настоящего роутера: в политике, вне её
# с conform, без того и другого, незарегистрированное, без доступа, в другой политике.
HOSTS: list[dict[str, Any]] = [
    _host("a4:cf:12:00:00:01", "Phone", "192.168.1.23", live="Policy0", saved="Policy0"),
    _host("a4:cf:12:00:00:02", "TV", "0.0.0.0", active=False, live="Policy0", saved="Policy0"),
    _host("a4:cf:12:00:00:03", "Laptop", "192.168.1.31", conform=True),
    _host("a4:cf:12:00:00:04", "NAS", "192.168.1.32"),
    _host("a4:cf:12:00:00:05", "Tablet", "192.168.1.33", registered=False),
    _host("a4:cf:12:00:00:06", "Kid", "192.168.1.34", live="Policy0", saved="Policy0", conform=True),
    _host("a4:cf:12:00:00:07", "Box", "", active=False),
    _host("a4:cf:12:00:00:08", "Cam", "192.168.1.35", conform=True, access="deny"),
    _host("a4:cf:12:00:00:09", "", "192.168.1.36", hostname="android-9f2a", conform=True),
    _host("a4:cf:12:00:00:10", "Console", "192.168.1.37", live="Policy1", saved="Policy1"),
]


def _st(status: str, ident: str, message: str) -> dict[str, Any]:
    """Одно status-сообщение ndm — как в теле ответа 200."""
    return {"status": status, "code": "72746300", "ident": ident, "message": message}


class FakeRci:
    """Keenetic RCI в потоке теста. Режимы отказа переключаются атрибутами."""

    def __init__(self, *, token: str = "", hosts: list[dict[str, Any]] | None = None,
                 policies: dict[str, dict[str, Any]] | None = None) -> None:
        self.token = token
        self.policies = copy.deepcopy(policies if policies is not None else POLICIES)
        self.mode = "ok"            # ok | refuse (status=error) | silent (200 без эффекта)
        self.save_refused = False   # save отвечает status=error
        self.sc_stale = False       # save отвечает «saving», но startup-config не меняется
        self.sc_available = True
        self.policy_form = "dict"   # dict (PolicyN → объект) | list
        self.garbage = False        # на POST — HTML вместо JSON
        self.raw_get: dict[str, str] = {}   # путь → тело как есть (мусор вместо JSON)
        self.requests: list[dict[str, Any]] = []
        self.saves = 0
        self.hosts: list[dict[str, Any]] = []
        self.rc: dict[str, dict[str, Any]] = {}
        self.sc: dict[str, dict[str, Any]] = {}
        for row in (hosts if hosts is not None else HOSTS):
            self.hosts.append({
                "mac": row["mac"], "name": row["name"], "hostname": row["hostname"],
                "ip": row["ip"], "active": row["active"], "registered": row["registered"],
                "policy": row["live"], "access": row["access"], "schedule": "",
                "interface": {"id": "Bridge0", "name": "Home", "description": "Домашняя сеть"},
            })
            if row["registered"]:
                rec: dict[str, Any] = {"mac": row["mac"], "access": row["access"],
                                       "policy": row["saved"]}
                if row["conform"] is not None:
                    rec["conform"] = row["conform"]
                self.rc[row["mac"]] = rec
        self.sc = copy.deepcopy(self.rc)
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.base = ""

    # --- жизнь сервера --------------------------------------------------------

    def start(self, port: int = 0) -> "FakeRci":
        """port=0 — свободный порт (тесты); иначе заданный (стенд, обычно 79)."""
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args: Any) -> None:
                pass

            def do_GET(self) -> None:
                fake._handle(self, "GET")

            def do_POST(self) -> None:
                fake._handle(self, "POST")

        self._server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
        self._server.daemon_threads = True
        self.base = f"http://127.0.0.1:{self._server.server_address[1]}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._thread.join(timeout=5)
            self._server = None

    # --- журнал запросов ------------------------------------------------------

    def posts(self) -> list[Any]:
        """Тела всех POST — в порядке отправки."""
        return [r["body"] for r in self.requests if r["method"] == "POST"]

    def sent_tokens(self) -> list[str | None]:
        return [r["token"] for r in self.requests]

    # --- HTTP -----------------------------------------------------------------

    @staticmethod
    def _send(h: BaseHTTPRequestHandler, code: int, payload: Any, *, raw: str | None = None) -> None:
        body = raw.encode() if raw is not None else json.dumps(payload).encode()
        h.send_response(code)
        h.send_header("Content-Type", "text/html" if raw is not None else "application/json")
        h.send_header("Content-Length", str(len(body)))
        h.end_headers()
        h.wfile.write(body)

    def _handle(self, h: BaseHTTPRequestHandler, method: str) -> None:
        path = h.path.split("?")[0]
        token = h.headers.get("X-Ndma-Tkn")
        body: Any = None
        if method == "POST":
            raw = h.rfile.read(int(h.headers.get("Content-Length") or 0))
            try:
                body = json.loads(raw or b"null")
            except ValueError:
                body = None
        self.requests.append({"method": method, "path": path, "body": body, "token": token})
        if self.token and token != self.token:
            return self._send(h, 401, {"error": "unauthorized"})
        if method == "GET":
            return self._get(h, path)
        return self._post(h, path, body)

    def _hosts_payload(self, which: str) -> dict[str, Any]:
        rows = (self.hosts if which == "live"
                else list(self.rc.values() if which == "rc" else self.sc.values()))
        return {"host": copy.deepcopy(rows)}

    def _get(self, h: BaseHTTPRequestHandler, path: str) -> None:
        routes = {
            "/rci/show/ip/hotspot": "live",
            "/rci/show/rc/ip/hotspot": "rc",
            "/rci/show/sc/ip/hotspot": "sc",
        }
        if path in self.raw_get:
            return self._send(h, 200, None, raw=self.raw_get[path])
        if path == "/rci/show/ip/policy":
            data: Any = self.policies
            if self.policy_form == "list":
                data = [dict(p, name=k) for k, p in self.policies.items()]
            return self._send(h, 200, data)
        if path not in routes:
            return self._send(h, 404, {"error": "not found"})
        if path == "/rci/show/sc/ip/hotspot" and not self.sc_available:
            return self._send(h, 404, {"error": "not found"})
        self._send(h, 200, self._hosts_payload(routes[path]))

    def _post(self, h: BaseHTTPRequestHandler, path: str, body: Any) -> None:
        if self.garbage:
            return self._send(h, 200, None, raw="<html>oops</html>")
        if path != "/rci/" or not isinstance(body, (list, dict)):
            return self._send(h, 404, {"error": "not found"})
        out = []
        for cmd in (body if isinstance(body, list) else [body]):
            hot = (cmd.get("ip") or {}).get("hotspot") if isinstance(cmd, dict) else None
            known = (cmd.get("known") or {}).get("host") if isinstance(cmd, dict) else None
            save = ((cmd.get("system") or {}).get("configuration", {}).get("save")
                    if isinstance(cmd, dict) else None)
            if isinstance(hot, dict) and isinstance(hot.get("host"), dict):
                out.append({"ip": {"hotspot": {"host": self._apply_host(hot["host"])}}})
            elif isinstance(known, dict):
                out.append({"known": {"host": self._apply_known_host(known)}})
            elif save is not None:
                out.append({"system": {"configuration": {"save": self._save()}}})
            else:
                out.append({"status": [_st("error", "RCI", "unsupported in fake")]})
        self._send(h, 200, out if isinstance(body, list) else out[0])

    def _apply_known_host(self, host: dict[str, Any]) -> dict[str, Any]:
        """known/host: имя регистрирует устройство из show/ip/hotspot."""
        mac = str(host.get("mac") or "").lower()
        row = next((r for r in self.hosts if str(r["mac"]).lower() == mac), None)
        if row is None or host.get("no"):
            return {"host": {"status": [_st("error", "Hotspot::Manager",
                                            f'host "{mac}" is not found.')]}}
        if self.mode == "refuse":
            return {"name": {"status": [_st("error", "Hotspot::Manager", "refused by fake")]}}
        if self.mode == "silent":
            return {"name": {"status": [_st("message", "Hotspot::Manager", "accepted")]}}
        name = host.get("name")
        if isinstance(name, str) and name:
            row["name"] = name
        row["registered"] = True
        if mac not in self.rc:
            self.rc[mac] = {"mac": mac, "access": row["access"], "policy": False}
        return {"name": {"status": [_st("message", "Hotspot::Manager",
                                        f'host "{mac}" registered.')]}}

    def _apply_host(self, host: dict[str, Any]) -> dict[str, Any]:
        """Одна команда ip hotspot host → узел ответа с status."""
        mac = str(host.get("mac") or "").lower()
        key = "policy" if "policy" in host else "conform" if "conform" in host else "host"
        rec = self.rc.get(mac)
        if rec is None:
            return {key: {"status": [_st("error", "Hotspot::Manager", f'host "{mac}" is not known.')]}}
        if self.mode == "refuse":
            return {key: {"status": [_st("error", "Hotspot::Manager", "refused by fake")]}}
        if self.mode == "silent":
            return {key: {"status": [_st("message", "Hotspot::Manager", "accepted")]}}
        if key == "policy":
            value = host["policy"]
            if value is False or value == {"no": True}:
                rec["policy"] = False
                self._live(mac, "")
                return {key: {"status": [_st("message", "Hotspot::Manager",
                                             f'policy removed from host "{mac}".')]}}
            name = value.get("policy") if isinstance(value, dict) else value
            if name not in self.policies:
                return {key: {"status": [_st("error", "Hotspot::Manager",
                                             f'policy "{name}" does not exist.')]}}
            if rec.get("policy") != name:
                rec.pop("conform", None)   # роутер снимает conform сам и не возвращает
            rec["policy"] = name
            self._live(mac, name)
            return {key: {"status": [_st("message", "Hotspot::Manager",
                                         f'policy "{name}" applied to host "{mac}".')]}}
        if key == "conform":
            rec["conform"] = bool(host["conform"])
            return {key: {"status": [_st("message", "Hotspot::Manager",
                                         f'conform applied to host "{mac}".')]}}
        return {key: {"status": [_st("error", "Hotspot::Manager", "nothing to do.")]}}

    def _live(self, mac: str, policy: str) -> None:
        for row in self.hosts:
            if row["mac"] == mac:
                row["policy"] = policy

    def _save(self) -> dict[str, Any]:
        if self.save_refused:
            return {"status": [_st("error", "Core::System::StartupConfig", "flash is full")]}
        if not self.sc_stale:
            self.sc = copy.deepcopy(self.rc)
        self.saves += 1
        return {"status": [_st("message", "Core::System::StartupConfig", "saving (http/rci).")]}


def demo() -> FakeRci:
    """Стенд для ручной проверки UI: 22 устройства, 12 в политике — как на роутере."""
    names = ["Phone", "TV", "Laptop", "NAS", "Tablet", "Kid", "Box", "Cam", "Console",
             "Speaker", "Printer", "Watch", "PC", "Raspberry", "Camera-2", "Doorbell",
             "E-reader", "Thermostat", "Smart-light", "Radio", "VR", "Old-phone"]
    hosts = []
    for i, name in enumerate(names, start=1):
        in_policy = i <= 12
        hosts.append(_host(
            f"a4:cf:12:00:00:{i:02x}", name,
            "" if i % 7 == 0 else f"192.168.1.{20 + i}",
            active=i % 4 != 0,
            live="Policy0" if in_policy else "",
            saved="Policy0" if in_policy else False,
            conform=True if (not in_policy and i % 3 != 0) else None))
    return FakeRci(token=os.environ.get("FAKE_TOKEN", ""), hosts=hosts)


if __name__ == "__main__":
    import sys

    fake = demo()
    if os.environ.get("FAKE_NO_POLICY") == "1":   # стенд: XKeen проксирует всех
        fake.policies = {"Policy0": {"description": "Something else"}}
    fake.start(port=int(os.environ.get("FAKE_PORT", "18079")))
    sys.stderr.write(f"fake rci on {fake.base}, token "
                     f"{'set' if fake.token else 'none'}, {len(fake.hosts)} devices\n")
    sys.stderr.flush()
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        fake.stop()
