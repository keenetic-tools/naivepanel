"""Расширение «clients»: клиенты роутера и политика XKeen.

XKeen не хранит список клиентов: он перехватывает трафик по метке политики
доступа Keenetic (description — «xkeen» либо `.xkeen.policy_name` в
/opt/etc/xkeen/xkeen.json). «Клиент под XKeen» — устройство в этой политике,
поэтому переключатель — операция над роутером через его локальный API (RCI,
http://127.0.0.1:79/rci), тот же путь, что страница «Политики доступа» в
веб-интерфейсе Keenetic. Ядро XKeen перезапускать не нужно: NDM сам перевешивает
метки и вызывает хук XKeen.

Это расширение, а не ядро панели: функция меняет роутер, а не NaiveProxy.
Ставится отдельно (install.sh --ext clients), роуты — /api/ext/clients…,
ядро знает о ней только как о файле panel/ext_clients.py (docs/EXTENSIONS.md).
Всё нужное от ядра приходит в register(ctx): аудит, атомарная запись, каталог
панели, ключ panel.conf с токеном.

Незарегистрированное устройство при включении сначала регистрируется в
Keenetic (`known/host` с текущим именем) и остаётся зарегистрированным после
выключения политики.

Что проверено на Keenetic Ultra (KeeneticOS 5.02.C.2.0-1):
- ndm отвечает HTTP 200 даже на отказ — ошибку читаем в `status` тела, а каждую
  запись сверяем чтением;
- роутер сам снимает `conform` при назначении политики и не возвращает его при
  снятии — прежнее состояние помним в файле панели, чтобы вернуть точно;
- конфигурация сама не сохраняется — после переключения нужен явный save;
- токен (`X-Ndma-Tkn`) на 5.2 анонсирован, но не везде обязателен: посылаем,
  если найден (NAIVEPANEL_KEENETIC_TOKEN в panel.conf, затем xkeen.json), иначе
  работаем без.

Снимок стоит трёх GET к RCI — в 3-секундный `/api/status` его не тянем:
устройства отдаёт только `/api/ext/clients`.
"""
from __future__ import annotations

import copy
import http.client
import json
import logging
import os
import re
import subprocess
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable

from flask import abort, jsonify, request

if TYPE_CHECKING:
    from panel.extensions import ExtContext

log = logging.getLogger("naivepanel.ext.clients")

EXT = {
    "id": "clients",
    "title": "Устройства и XKeen",
    "version": "1.2.0",
    "api": 2,
    # ключ panel.conf, который читает расширение (env перекрывает его)
    "conf": ("NAIVEPANEL_KEENETIC_TOKEN",),
}

# --- Адреса и пути. Env — для тестов и стендов; из panel.conf есть только токен
RCI_BASE = os.environ.get("NAIVEPANEL_KEENETIC_RCI", "http://127.0.0.1:79").rstrip("/")
XKEEN_BIN = Path(os.environ.get("NAIVEPANEL_XKEEN_BIN", "/opt/sbin/xkeen"))
XKEEN_JSON = Path(os.environ.get("NAIVEPANEL_XKEEN_JSON", "/opt/etc/xkeen/xkeen.json"))
# Что было у устройства до включения политики (conform, иная политика): роутер
# это состояние не помнит, а вернуть нужно точно. Файл панели, не прокси.
# По умолчанию — в каталоге панели; путь появляется в register().
STATE_FILE: Path | None = (Path(os.environ["NAIVEPANEL_KEENETIC_STATE"])
                           if os.environ.get("NAIVEPANEL_KEENETIC_STATE") else None)

DEFAULT_POLICY_DESC = "xkeen"
MAC_RE = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")
# токен идёт в заголовок: никаких пробелов, CR/LF и прочих сюрпризов
_TOKEN_RE = re.compile(r"^[A-Za-z0-9._~+/=-]+$")

_TIMEOUT = 6.0
_MAX_BODY = 4 << 20
_CACHE_TTL = 2.0

_LOCK = threading.Lock()          # RCI сериализует и чтения, и записи
_CACHE: dict[str, Any] = {"at": 0.0, "data": None}
_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

_SAVE_CMD = {"system": {"configuration": {"save": {}}}}

_CTX: ExtContext | None = None


class RciError(Exception):
    """RCI недоступен, требует токен или отклонил команду.

    kind: «unreachable» — транспорт; «auth» — 401/403 (нужен токен);
    «refused» — status=error в теле либо команда без эффекта; «unsaved» —
    команда применена, но конфигурация роутера не сохранилась. Строка
    исключения — технический ключ для API (скрипт расширения переводит его
    в понятный текст), токена не содержит.
    """

    def __init__(self, kind: str, detail: str = "") -> None:
        key = {"unreachable": "keenetic unavailable",
               "auth": "keenetic token required",
               "unsaved": "keenetic config not saved"}.get(kind, "keenetic rci refused")
        # технические детали транспорта — только в лог (exc.detail)
        verbose = detail if kind in ("refused", "unsaved") else ""
        super().__init__(key + (": " + verbose if verbose else ""))
        self.kind = kind
        self.detail = detail


def _ctx() -> ExtContext:
    if _CTX is None:
        raise RuntimeError("clients extension is not registered")
    return _CTX


def _state_file() -> Path:
    if STATE_FILE is None:
        raise RuntimeError("clients extension is not registered")
    return STATE_FILE


def installed() -> bool:
    """XKeen установлен на роутере."""
    return XKEEN_BIN.exists()


# --- Токен и xkeen.json -------------------------------------------------------

def _strip_jsonc(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    text = re.sub(r"^[ \t]*//.*", "", text, flags=re.M)
    return re.sub(r",(\s*[}\]])", r"\1", text)


def _xkeen_config() -> dict[str, Any]:
    """Объект `xkeen` из xkeen.json (допускает комментарии); нет/битый — {}."""
    try:
        raw = XKEEN_JSON.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return {}
    data: Any = None
    try:
        data = json.loads(raw)
    except ValueError:
        try:
            data = json.loads(_strip_jsonc(raw))
        except ValueError:
            data = None
    xk = data.get("xkeen") if isinstance(data, dict) else None
    return xk if isinstance(xk, dict) else {}


def _token() -> str:
    raw = (_ctx().conf("NAIVEPANEL_KEENETIC_TOKEN") or "").strip()
    if not raw:
        raw = str(_xkeen_config().get("rci_token") or "").strip()
    return raw if _TOKEN_RE.match(raw) else ""


def _policy_desc(config: dict[str, Any] | None = None) -> str:
    desc = str((config if config is not None else _xkeen_config()).get("policy_name") or "").strip()
    return desc or DEFAULT_POLICY_DESC


# --- Транспорт ----------------------------------------------------------------

def _call(path: str, payload: Any = None) -> Any:
    """GET (payload=None) или POST к RCI; ответ — разобранный JSON."""
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(RCI_BASE + path, data=data,
                                 method="POST" if data is not None else "GET")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    token = _token()
    if token:
        req.add_header("X-Ndma-Tkn", token)
    try:
        with _opener.open(req, timeout=_TIMEOUT) as resp:
            body = resp.read(_MAX_BODY + 1)
    except urllib.error.HTTPError as exc:
        code = exc.code
        exc.close()
        if code in (401, 403):
            raise RciError("auth") from None
        raise RciError("refused", f"HTTP {code} on {path}") from None
    except (urllib.error.URLError, OSError, ValueError,
            http.client.HTTPException) as exc:
        raise RciError("unreachable", f"{type(exc).__name__} on {path}") from None
    if len(body) > _MAX_BODY:
        raise RciError("unreachable", "oversized reply")
    text = body.decode("utf-8", "replace")
    if not text.strip():
        return None
    try:
        return json.loads(text)
    except ValueError:
        kind = "unreachable" if data is None else "refused"
        raise RciError(kind, f"non-JSON reply on {path}") from None


def _statuses(node: Any) -> list[tuple[str, str]]:
    """Все status-сообщения ndm: роутер отвечает 200, а в теле message или error."""
    out: list[tuple[str, str]] = []
    if isinstance(node, dict):
        state = node.get("status")
        if state in ("message", "error"):
            out.append((state, str(node.get("message") or "")))
        for value in node.values():
            out.extend(_statuses(value))
    elif isinstance(node, list):
        for value in node:
            out.extend(_statuses(value))
    return out


def _post(cmds: list[dict[str, Any]]) -> list[tuple[str, str]]:
    """Пакетная запись. Отказ — status=error в теле ответа 200."""
    states = _statuses(_call("/rci/", list(cmds)))
    errors = [msg for state, msg in states if state == "error"]
    if errors:
        raise RciError("refused", "; ".join(errors))
    return states


def _get_hosts(path: str) -> list[dict[str, Any]]:
    data = _call(path)
    rows = data.get("host") if isinstance(data, dict) else data
    return [h for h in rows if isinstance(h, dict)] if isinstance(rows, list) else []


def _policies() -> dict[str, dict[str, Any]]:
    data = _call("/rci/show/ip/policy")
    items: Any = ()
    if isinstance(data, dict):
        items = data.items()
    elif isinstance(data, list):
        items = ((p.get("name") or p.get("id"), p) for p in data if isinstance(p, dict))
    return {str(k): v for k, v in items if isinstance(v, dict)}


def _truthy(value: Any) -> bool:
    return value is True or str(value).lower() == "true"


def _main_policy(policies: dict[str, dict[str, Any]],
                 config: dict[str, Any] | None = None) -> str | None:
    """PolicyN, чей description совпадает с именем политики XKeen (без регистра)."""
    want = _policy_desc(config).casefold()
    return next((pid for pid, p in policies.items()
                 if str(p.get("description") or "").strip().casefold() == want), None)


# --- Устройства ---------------------------------------------------------------

def _device(host: dict[str, Any], saved: dict[str, Any] | None,
            main_id: str | None, policies: dict[str, dict[str, Any]]) -> dict[str, Any]:
    mac = str(host.get("mac") or "").lower()
    policy = str((saved or {}).get("policy") or "") or str(host.get("policy") or "")
    ip = str(host.get("ip") or "")
    access = (saved or host).get("access")
    conform = (saved or {}).get("conform")
    return {
        "mac": mac,
        "name": str(host.get("name") or host.get("hostname") or mac),
        "ip": "" if ip in ("", "0.0.0.0") else ip,  # nosec B104 — сравнение, не bind
        "active": _truthy(host.get("active")),
        # незарегистрированное устройство регистрируется при включении политики
        "registered": (_truthy(host.get("registered")) if "registered" in host
                       else saved is not None),
        "access": not (access is False or str(access).lower() in ("false", "deny")),
        "schedule": str(host.get("schedule") or ""),
        "policy": policy,
        "policy_desc": str((policies.get(policy) or {}).get("description") or ""),
        "in_xkeen": bool(policy) and policy == main_id,
        "conform": None if conform is None else _truthy(conform),
    }


def _devices(main_id: str | None, policies: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    """Живой список + running-config; сначала онлайн, затем по имени."""
    saved_by_mac = {str(h.get("mac") or "").lower(): h
                    for h in _get_hosts("/rci/show/rc/ip/hotspot") if h.get("mac")}
    out = []
    for host in _get_hosts("/rci/show/ip/hotspot"):
        mac = str(host.get("mac") or "").lower()
        if MAC_RE.match(mac):
            out.append(_device(host, saved_by_mac.get(mac), main_id, policies))
    out.sort(key=lambda d: (not d["active"], d["name"].casefold(), d["mac"]))
    return out


def _counts(devices: list[dict[str, Any]]) -> dict[str, int]:
    return {"total": len(devices),
            "online": sum(1 for d in devices if d["active"]),
            "in_xkeen": sum(1 for d in devices if d["in_xkeen"])}


def _empty(error: str | None = None) -> dict[str, Any]:
    """XKeen нет (available=False) либо RCI недоступен (available=True, state=error)."""
    return {"available": error is not None, "state": "error" if error else "off", "error": error,
            "policy": None, "core": {"running": False},
            "counts": {"total": 0, "online": 0, "in_xkeen": 0}, "devices": []}


def _pidof(name: str) -> str:
    for cmd in (["pidof", name], ["/opt/bin/pidof", name], ["/bin/pidof", name]):
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=5)  # nosec B603 — фиксированная команда
        except (OSError, subprocess.SubprocessError):
            continue
        if r.returncode == 0 and r.stdout.strip():
            return r.stdout.strip()
    return ""


def core_running() -> bool:
    """Запущено ли ядро XKeen (xray или mihomo)."""
    return bool(_pidof("xray") or _pidof("mihomo"))


# --- Снимок -------------------------------------------------------------------

def _snapshot() -> dict[str, Any]:
    """Свежий снимок без кэша; ошибки RCI — RciError."""
    policies = _policies()
    config = _xkeen_config()
    main_id = _main_policy(policies, config)
    devices = _devices(main_id, policies)
    return {
        "available": True,
        "state": "ok" if main_id else "no_policy",
        "error": None,
        "policy": {"id": main_id, "description": _policy_desc(config)} if main_id else None,
        "core": {"running": core_running()},
        "counts": _counts(devices),
        "devices": devices,
    }


def api_snapshot(*, force: bool = False) -> dict[str, Any]:
    """Для роута и UI. RCI-ошибки не бросает: state=error + error=kind."""
    if not installed():
        return _empty()
    with _LOCK:
        if (not force and _CACHE["data"] is not None
                and time.monotonic() - _CACHE["at"] < _CACHE_TTL):
            return copy.deepcopy(_CACHE["data"])
        try:
            data = _snapshot()
        except RciError as exc:
            log.warning("keenetic: rci %s (%s)", exc.kind, exc.detail)
            data = _empty(exc.kind)
            data["core"] = {"running": core_running()}
        _CACHE["at"] = time.monotonic()
        _CACHE["data"] = data
        return copy.deepcopy(data)


# --- Переключение -------------------------------------------------------------

def _host_cmd(mac: str, **fields: Any) -> dict[str, Any]:
    return {"ip": {"hotspot": {"host": dict({"mac": mac}, **fields)}}}


def _readback(mac: str, main_id: str,
              policies: dict[str, dict[str, Any]]) -> dict[str, Any]:
    saved_by_mac = {str(h.get("mac") or "").lower(): h
                    for h in _get_hosts("/rci/show/rc/ip/hotspot") if h.get("mac")}
    for host in _get_hosts("/rci/show/ip/hotspot"):
        if str(host.get("mac") or "").lower() == mac:
            return _device(host, saved_by_mac.get(mac), main_id, policies)
    raise RciError("refused", f"host {mac} disappeared from show/ip/hotspot")


def _apply(mac: str, main_id: str, policies: dict[str, dict[str, Any]],
           cmds: list[dict[str, Any]], check: Callable[[dict[str, Any]], bool]) -> None:
    """Записать и подтвердить чтением: 200 без эффекта успехом не считается."""
    try:
        _post(cmds)
    except RciError as exc:
        if exc.kind == "auth":
            raise
        # ответ не получен или не разобрался — команда всё же могла примениться
        # (обрыв после записи): решает чтение, а не догадка
        try:
            applied = check(_readback(mac, main_id, policies))
        except RciError:
            applied = False
        if not applied:
            raise exc from None
        log.warning("keenetic: write reply lost (%s), applied confirmed by read-back",
                    exc.detail)
        return
    if not check(_readback(mac, main_id, policies)):
        raise RciError("refused", "router accepted the command but the device did not change")


def _load_state() -> dict[str, Any]:
    try:
        data = json.loads(_state_file().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        data = None
    devices = data.get("devices") if isinstance(data, dict) else None
    return {"version": 1, "devices": devices if isinstance(devices, dict) else {}}


def _save_state(state: dict[str, Any]) -> None:
    _ctx().save_json(_state_file(), state)   # атомарно и с 0600 — средствами ядра


def _forget(mac: str) -> None:
    state = _load_state()
    state["devices"].pop(mac, None)
    if state["devices"]:
        _save_state(state)
    else:
        _state_file().unlink(missing_ok=True)


def _save_config(mac: str, want: dict[str, Any]) -> None:
    """Явный save; сверяется по startup-config, когда роутер его отдаёт."""
    try:
        states = _statuses(_call("/rci/", [_SAVE_CMD]))
    except RciError as exc:   # политика уже применена — говорим именно о несохранении
        raise RciError("unsaved", exc.detail or exc.kind) from None
    errors = [msg for state, msg in states if state == "error"]
    if errors:
        raise RciError("unsaved", "; ".join(errors))
    try:
        started = next((h for h in _get_hosts("/rci/show/sc/ip/hotspot")
                        if str(h.get("mac") or "").lower() == mac), None)
    except RciError:
        return   # startup-config недоступен — верим ответу на save
    if started is None or str(started.get("policy") or "") != (want["policy"] or ""):
        raise RciError("unsaved", "startup-config differs from running-config")


def set_policy(mac: str, enabled: bool) -> dict[str, Any]:
    """Включить/выключить политику XKeen для устройства.

    Возвращает {enabled, device, saved}. ValueError — неверный MAC; KeyError —
    неизвестное устройство; LookupError — XKeen не установлен или политики в
    роутере нет; RciError — роутер недоступен, требует токен, отклонил команду
    или не сохранил конфиг. Незарегистрированное устройство при включении
    сначала регистрируется в Keenetic (known/host) и остаётся зарегистрированным.
    """
    mac = str(mac or "").strip().lower()
    if not MAC_RE.match(mac):
        raise ValueError("invalid mac")
    with _LOCK:
        if not installed():
            raise LookupError("xkeen not installed")
        policies = _policies()
        main_id = _main_policy(policies)
        if not main_id:
            raise LookupError("keenetic policy not found")
        device = next((d for d in _devices(main_id, policies) if d["mac"] == mac), None)
        if device is None:
            raise KeyError("device not found")
        enabled = bool(enabled)
        if enabled == device["in_xkeen"]:
            return {"enabled": enabled, "device": device, "saved": True}
        state = _load_state()
        entry = state["devices"].get(mac)
        if not isinstance(entry, dict):
            entry = None
        created = False
        try:
            if enabled:
                if not device["registered"]:
                    # политику Keenetic назначает только хосту из known/host;
                    # имя регистрирует устройство и остаётся после выключения XKeen
                    _apply(mac, main_id, policies,
                           [{"known": {"host": {"mac": mac, "name": device["name"]}}}],
                           lambda d: d["registered"])
                if entry is None:
                    # запоминаем, что было до нас: conform снимет сам роутер
                    state["devices"][mac] = {
                        "conform": True if device["conform"] else None,
                        "policy": "" if device["policy"] == main_id else device["policy"],
                    }
                    _save_state(state)
                    created = True
                _apply(mac, main_id, policies, [_host_cmd(mac, policy=main_id)],
                       lambda d: d["policy"] == main_id)
            else:
                previous = str(entry.get("policy") or "") if entry else ""
                _apply(mac, main_id, policies,
                       [_host_cmd(mac, policy=previous or {"no": True})],
                       lambda d: (d["policy"] or "") == previous)
                # conform роутер при снятии политики не возвращает: вернём
                # то, что помним; без памяти (файл потерян) — true, как веб-интерфейс
                conform = True if entry is None else bool(entry.get("conform"))
                if conform and not _readback(mac, main_id, policies)["conform"]:
                    _apply(mac, main_id, policies, [_host_cmd(mac, conform=True)],
                           lambda d: bool(d["conform"]))
                if entry is not None:
                    _forget(mac)
            final = _readback(mac, main_id, policies)
            if final["in_xkeen"] != enabled:
                raise RciError("refused", "device state does not match the request")
            _save_config(mac, final)
        except Exception as exc:
            # включить не вышло — память о прежнем состоянии не нужна. Кроме
            # «unsaved»: политика применена, устройство в ней и ждёт возврата
            if created and not (isinstance(exc, RciError) and exc.kind == "unsaved"):
                try:
                    _forget(mac)
                except OSError:
                    log.exception("keenetic: cannot drop remembered state for %s", mac)
            raise
        finally:
            _CACHE["at"] = 0.0
        return {"enabled": final["in_xkeen"], "device": final, "saved": True}


# --- Роуты: только внутри /api/ext/clients (иначе ctx.route откажет) ----------

def api_clients_get():
    """Устройства роутера и их политика XKeen. RCI-ошибки не 5xx, а state=error:
    раздел необязательный — «Обзор» не должен падать из-за XKeen."""
    resp = jsonify(api_snapshot())
    resp.headers["Cache-Control"] = "no-store"
    return resp


def api_clients_put(mac: str):
    """Включить/выключить политику XKeen для устройства: {enabled: true|false}."""
    data = request.get_json(silent=True)
    enabled = data.get("enabled") if isinstance(data, dict) else None
    if not isinstance(enabled, bool):
        abort(400, description="enabled must be true or false")
    try:
        result = set_policy(mac, enabled)
    except KeyError:
        abort(404, description="device not found")
    except ValueError as exc:
        abort(400, description=str(exc))
    except LookupError as exc:
        abort(409, description=str(exc))
    except RciError as exc:
        abort(409 if exc.kind == "auth" else 502, description=str(exc))
    _ctx().audit("clients.policy", mac=mac.strip().lower(), enabled=result["enabled"])
    resp = jsonify(result)
    resp.headers["Cache-Control"] = "no-store"
    return resp


def register(ctx: ExtContext) -> None:
    """Подключение к панели (вызывает загрузчик): роуты и файл состояния."""
    global _CTX, STATE_FILE
    _CTX = ctx
    if STATE_FILE is None:
        STATE_FILE = ctx.panel_dir / "keenetic-state.json"
    ctx.route("/api/ext/clients")(api_clients_get)
    ctx.route("/api/ext/clients/<mac>", methods=["PUT"])(api_clients_put)


__all__ = [
    "EXT", "DEFAULT_POLICY_DESC", "MAC_RE", "RCI_BASE", "RciError",
    "XKEEN_BIN", "XKEEN_JSON", "api_snapshot", "core_running", "installed",
    "register", "set_policy",
]
