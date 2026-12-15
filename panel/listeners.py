"""Общий локальный вход (listen): модель, интерфейсы, listener.json.

`listen` — свойство сервиса, а не пресета: один naive слушает один набор
адресов. Значение хранится в `listener.json` и раздаётся во все пресеты;
activate/фейловер по-прежнему копируют готовый файл пресета.

Модуль не импортирует `presets` на верхнем уровне: presets импортирует нас
ради current_uris/apply_to_preset. Функции, которым нужны `_load_json`/
`_save_json`, импортируют presets лениво.
"""
from __future__ import annotations

import fcntl
import json
import logging
import re
import socket
import struct
import sys
from pathlib import Path
from typing import Any

from panel import config as cfg

log = logging.getLogger("naivepanel")

DEFAULT_LISTEN = "socks://127.0.0.1:1080"
LISTEN_SCHEMES = ("socks", "socks5", "http")
_DEFAULT_PORTS = {"socks": 1080, "http": 8080}


def _canonical_scheme(scheme: str) -> str | None:
    scheme = (scheme or "").strip().lower()
    if scheme in ("socks", "socks5"):
        return "socks"
    if scheme == "http":
        return "http"
    return None


def parse_uri(uri: str) -> dict[str, Any] | None:
    """Один listen-URI → {scheme, address, port}; None — не listen.

    Понимает `host:port`, `socks://host:port`, `socks5://…`, `http://…`,
    IPv6 в скобках. Порт по умолчанию: 1080 socks, 8080 http.
    """
    raw = (uri or "").strip()
    if not raw:
        return None
    scheme = "socks"
    rest = raw
    if "://" in raw:
        prefix, _, rest = raw.partition("://")
        canon = _canonical_scheme(prefix)
        if canon is None:
            return None
        scheme = canon
    if not rest or "@" in rest or any(c in rest for c in "/?#"):
        return None

    address = ""
    port_str = ""
    if rest.startswith("["):
        end = rest.find("]")
        if end == -1:
            return None
        address = rest[1:end]
        tail = rest[end + 1:]
        if tail:
            if not tail.startswith(":") or not tail[1:]:
                return None
            port_str = tail[1:]
    else:
        if ":" in rest:
            if rest.count(":") != 1:  # голый IPv6 без скобок не поддерживаем
                return None
            address, port_str = rest.split(":", 1)
            if not port_str:
                return None
        else:
            address = rest

    if (not address or any(c.isspace() for c in address)
            or not re.search(r"[A-Za-z0-9]", address)):
        return None
    if address.lower() == "localhost":
        address = "127.0.0.1"
    if port_str:
        if not port_str.isdigit():
            return None
        port = int(port_str)
        if not 1 <= port <= 65535:
            return None
    else:
        port = _DEFAULT_PORTS[scheme]
    return {"scheme": scheme, "address": address, "port": port}


def normalize_uri(uri: str) -> str | None:
    """listen-URI → канонический вид; None — невалидный/не listen."""
    parsed = parse_uri(uri)
    if parsed is None:
        return None
    return _format_uri(parsed)


def _format_uri(row: dict[str, Any]) -> str:
    scheme = _canonical_scheme(str(row.get("scheme") or "socks"))
    address = str(row.get("address") or "").strip()
    port = row.get("port")
    if (scheme is None or not address or isinstance(port, bool)
            or not isinstance(port, int) or not 1 <= port <= 65535):
        raise ValueError("invalid listener row")
    host = f"[{address}]" if ":" in address and not address.startswith("[") else address
    return f"{scheme}://{host}:{port}"


def normalize_rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Строки UI → канонические {scheme,address,port} (без валидации).

    Неизвестная схема сохраняется как есть: `_format_uri` её отвергнет, и
    `validate_rows` вернёт 400, а не молча превратит `quic` в `socks`.
    """
    out: list[dict[str, Any]] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        raw_scheme = row.get("scheme")
        scheme = ("socks" if raw_scheme in (None, "")
                  else str(raw_scheme).strip().lower())
        canonical = _canonical_scheme(scheme)
        if canonical is not None:
            scheme = canonical
        address = str(row.get("address") or "").strip()
        port_raw = row.get("port")
        try:
            if isinstance(port_raw, bool):
                port = 0
            elif port_raw in (None, ""):
                port = _DEFAULT_PORTS.get(scheme, 1080)
            else:
                port = int(port_raw)
        except (TypeError, ValueError):
            port = 0
        out.append({"scheme": scheme, "address": address, "port": port})
    return out


def rows_to_uris(rows: list[dict[str, Any]]) -> list[str]:
    """Строки → URI; невалидная строка даёт пустую строку (её отсеет validate)."""
    out: list[str] = []
    for row in normalize_rows(rows):
        try:
            out.append(_format_uri(row))
        except ValueError:
            out.append("")
    return out


def uris_to_rows(uris: list[str]) -> list[dict[str, Any]]:
    """URI → строки; невалидные пропускаются."""
    out: list[dict[str, Any]] = []
    for uri in uris:
        parsed = parse_uri(uri)
        if parsed is not None:
            out.append(parsed)
    return out


def _current_addresses() -> set[str]:
    return {i["address"] for i in list_interfaces() if i.get("available")}


def validate_uris(uris: list[str], *, allow_legacy: bool = False) -> list[str]:
    """Список URI → ошибки (пустой список = ок)."""
    errors: list[str] = []
    if not uris:
        return ["нужен хотя бы один адрес"]
    if len(uris) > cfg.LISTEN_MAX:
        errors.append(f"не больше {cfg.LISTEN_MAX} привязок (адрес + порт)")
    known = _current_addresses() | {"127.0.0.1", "::1", "0.0.0.0", "::"}  # nosec B104 — сравнение, не bind
    seen: set[tuple[str, int]] = set()
    wildcard_ports: dict[int, str] = {}
    for uri in uris:
        parsed = parse_uri(uri)
        if parsed is None:
            errors.append(f"некорректный адрес: {uri!r}")
            continue
        address, port = parsed["address"], parsed["port"]
        if address in ("0.0.0.0", "::"):  # nosec B104 — сравнение, не bind
            wildcard_ports[port] = address
        key = (address, port)
        if key in seen:
            errors.append(f"порт {port} для {address} указан дважды")
        seen.add(key)
        if not allow_legacy and address not in known:
            errors.append(f"адрес {address} не найден на роутере")
    for port, wildcard in wildcard_ports.items():
        for address, p in seen:
            if p == port and address != wildcard:
                errors.append(
                    f"{wildcard} на порту {port} конфликтует с {address}")
                break
    return errors


def validate_rows(rows: list[dict[str, Any]]) -> list[str]:
    return validate_uris(rows_to_uris(rows))


def uris_from_listen(value: str | list[str] | None) -> list[str]:
    """Значение поля listen (строка/массив) → канонические URI."""
    if isinstance(value, str):
        raw = [value]
    elif isinstance(value, list):
        raw = [v for v in value if isinstance(v, str)]
    else:
        raw = []
    out: list[str] = []
    for uri in raw:
        normalized = normalize_uri(uri)
        if normalized is not None:
            out.append(normalized)
    return out


def _listen_value(uris: list[str]) -> str | list[str]:
    return uris[0] if len(uris) == 1 else list(uris)


def _preset_files() -> list[Path]:
    return sorted(cfg.CONF_D.glob("*.json"))


def _read_json(path: Path) -> dict[str, Any] | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def load_conf() -> dict[str, Any] | None:
    """listener.json → dict; отсутствует/битый/без listen — None."""
    data = _read_json(cfg.LISTENER_CONF)
    if data is None:
        return None
    listen = data.get("listen")
    if not isinstance(listen, list) or not listen or not all(
            isinstance(u, str) for u in listen):
        return None
    return data


def save_conf(conf: dict[str, Any]) -> None:
    from panel import presets as pres  # lazy: presets импортирует нас
    pres._save_json(cfg.LISTENER_CONF, conf)


def current_uris() -> list[str]:
    """Текущий общий listen: listener.json → config.json → дефолт (read-only)."""
    conf = load_conf()
    if conf is not None:
        uris = uris_from_listen(conf.get("listen"))
        if uris:
            return uris
    data = _read_json(cfg.ACTIVE_CONFIG)
    if data is not None:
        uris = uris_from_listen(data.get("listen"))
        if uris:
            return uris
    return [DEFAULT_LISTEN]


def current_rows() -> list[dict[str, Any]]:
    return uris_to_rows(current_uris())


def missing_addresses(uris: list[str]) -> list[str]:
    """Конкретные адреса, которых нет на интерфейсах (wildcard/lo — всегда ок)."""
    available = _current_addresses() | {"127.0.0.1", "::1", "0.0.0.0", "::"}  # nosec B104 — сравнение, не bind
    out: list[str] = []
    for uri in uris:
        parsed = parse_uri(uri)
        if parsed is None:
            continue
        address = parsed["address"]
        if ":" in address:
            # IPv6 не перечисляем (SIOCGIFADDR только IPv4); legacy-адреса
            # сохраняем и не блокируем ими activate/фейловер.
            continue
        if address not in available and address not in out:
            out.append(address)
    return out


def _migration_source() -> list[str]:
    """Живой config.json → .active-пресет → все согласны → дефолт."""
    data = _read_json(cfg.ACTIVE_CONFIG)
    if data is not None:
        uris = uris_from_listen(data.get("listen"))
        if uris:
            return uris
    try:
        active = cfg.ACTIVE_POINTER.read_text(encoding="utf-8").strip()
    except OSError:
        active = ""
    if active and cfg.NAME_RE.match(active):
        preset = _read_json(cfg.CONF_D / f"{active}.json")
        if preset is not None:
            uris = uris_from_listen(preset.get("listen"))
            if uris:
                return uris
    variants = []
    for path in _preset_files():
        preset = _read_json(path)
        if preset is None:
            continue
        uris = uris_from_listen(preset.get("listen"))
        if uris:
            variants.append(uris)
    if variants and all(v == variants[0] for v in variants):
        return variants[0]
    return [DEFAULT_LISTEN]


def _migration_found(working: list[str], overflow: list[str]) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    seen: set[str] = set()
    for path in _preset_files():
        preset = _read_json(path)
        if preset is None:
            continue
        for uri in uris_from_listen(preset.get("listen")):
            if uri in working or uri in seen:
                continue
            seen.add(uri)
            found.append({"uri": uri, "preset": path.stem,
                          "available": not missing_addresses([uri]),
                          "overflow": False})
    for uri in overflow:
        if uri in working or uri in seen:
            continue
        seen.add(uri)
        found.append({"uri": uri, "preset": "config.json",
                      "available": not missing_addresses([uri]),
                      "overflow": True})
    return found


def ensure_initialized() -> dict[str, Any]:
    """Создать/починить listener.json и раздать listen пресетам.

    Вызывать БЕЗ захваченного pres._PRESET_LOCK: функция берёт его сама.
    Сервис не рестартит — это делает monitor.
    """
    from panel import presets as pres  # lazy: presets импортирует нас
    with pres._PRESET_LOCK:
        cfg.CONF_D.mkdir(parents=True, exist_ok=True)
        if cfg.LISTENER_CONF.exists():
            conf = load_conf()
            if conf is not None:
                sync_presets(current_uris(), strict=False)
                return conf
            bad = cfg.LISTENER_CONF.with_suffix(".json.bad")
            try:
                cfg.LISTENER_CONF.replace(bad)
            except OSError:
                pass
            log.warning("listeners: corrupt %s moved to %s",
                        cfg.LISTENER_CONF.name, bad.name)
        source = _migration_source()
        working = source[:cfg.LISTEN_MAX]
        overflow = source[cfg.LISTEN_MAX:]
        found = _migration_found(working, overflow)
        conf = {
            "version": 1,
            "listen": working,
            "migration": {"notice": bool(found), "found": found},
        }
        save_conf(conf)
        sync_presets(working, strict=False)
        log.info("listeners: initialized from live config: %s",
                 ", ".join(working))
        if overflow:
            log.warning("listeners: %d address(es) overflowed the %d limit",
                        len(overflow), cfg.LISTEN_MAX)
        return conf


def sync_presets(uris: list[str], *, strict: bool = False) -> list[str]:
    """Записать общий listen во все conf.d/*.json; вернуть изменённые имена.

    strict=True: битый пресет — ValueError до первой записи.
    """
    canonical = uris_from_listen(list(uris))
    if not canonical or len(canonical) != len(uris):
        raise ValueError("invalid listener URI")
    value = _listen_value(canonical)
    loaded: list[tuple[Path, dict[str, Any]]] = []
    for path in _preset_files():
        data = _read_json(path)
        if data is None:
            if strict:
                raise ValueError(f"{path.name}: invalid JSON")
            log.warning("listeners: skipping %s: invalid JSON", path.name)
            continue
        loaded.append((path, data))
    from panel import presets as pres  # lazy
    changed: list[str] = []
    for path, data in loaded:
        if uris_from_listen(data.get("listen")) == canonical:
            continue
        data["listen"] = value
        pres._save_json(path, data)
        changed.append(path.stem)
    return changed


def apply_to_preset(cfgd: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    """Копия конфига с общим listen; changed=True, если значение менялось."""
    uris = current_uris()
    value = _listen_value(uris)
    new = dict(cfgd)
    changed = uris_from_listen(new.get("listen")) != uris
    if changed:
        new["listen"] = value
    return new, changed


def api_snapshot() -> dict[str, Any]:
    conf = load_conf() or {}
    uris = current_uris()
    migration = conf.get("migration")
    if not isinstance(migration, dict):
        migration = {"notice": False, "found": []}
    return {
        "listen": uris,
        "rows": uris_to_rows(uris),
        "interfaces": list_interfaces(),
        "migration": migration,
        "invalid": missing_addresses(uris),
    }


def status_block() -> dict[str, Any]:
    conf = load_conf() or {}
    migration = conf.get("migration")
    if not isinstance(migration, dict):
        migration = {"notice": False, "found": []}
    uris = current_uris()
    return {"listen": uris, "migration": migration,
            "invalid": missing_addresses(uris)}


_SIOCGIFADDR = 0x8915
_SIOCGIFFLAGS = 0x8913
_IFF_UP = 0x1
_IFF_LOOPBACK = 0x8


def _ioctl_ifreq(name: str, request: int) -> bytes | None:
    """ioctl с 256-байтным ifreq; None — ошибка/интерфейса нет."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            buf = struct.pack("256s", name.encode()[:15])
            return fcntl.ioctl(sock.fileno(), request, buf)
    except (OSError, ValueError):
        return None


def _iface_ipv4(name: str) -> str | None:
    """Первичный IPv4 интерфейса; None — нет адреса/интерфейса."""
    res = _ioctl_ifreq(name, _SIOCGIFADDR)
    if not res or len(res) < 24:
        return None
    try:
        return socket.inet_ntoa(res[20:24])
    except OSError:
        return None


def _iface_flags(name: str) -> int | None:
    res = _ioctl_ifreq(name, _SIOCGIFFLAGS)
    if not res or len(res) < 18:
        return None
    return struct.unpack_from("H", res, 16)[0]


def _default_route_iface() -> str | None:
    """Имя интерфейса default route из /proc/net/route; None — не нашли."""
    try:
        lines = Path("/proc/net/route").read_text(encoding="utf-8").splitlines()
    except OSError:
        return None
    for line in lines[1:]:
        parts = line.split()
        if len(parts) < 8:
            continue
        if parts[1] == "00000000" and parts[7] == "00000000":
            return parts[0]
    return None


def _iface_kind(name: str, default_iface: str | None) -> str:
    if name == "lo":
        return "loopback"
    if name.startswith("br"):
        return "lan"
    if name == default_iface or name.startswith("ppp"):
        return "wan"
    return "advanced"


def list_interfaces() -> list[dict[str, Any]]:
    """IPv4-адреса интерфейсов; на не-Linux — только lo (dev/тесты)."""
    lo = {"name": "lo", "address": "127.0.0.1", "kind": "loopback",
          "family": "ipv4", "available": True}
    if not sys.platform.startswith("linux"):
        return [lo]
    try:
        names = [name for _, name in socket.if_nameindex()]
    except OSError:
        return [lo]
    default_iface = _default_route_iface()
    out: list[dict[str, Any]] = []
    for name in names:
        address = "127.0.0.1" if name == "lo" else _iface_ipv4(name)
        if not address:
            continue
        flags = _iface_flags(name)
        if name != "lo" and (flags is None or not flags & _IFF_UP):
            continue
        out.append({"name": name, "address": address,
                    "kind": _iface_kind(name, default_iface),
                    "family": "ipv4", "available": True})
    if not any(i["name"] == "lo" for i in out):
        out.insert(0, lo)
    return out


__all__ = [
    "DEFAULT_LISTEN", "LISTEN_SCHEMES",
    "_default_route_iface", "_iface_flags", "_iface_ipv4",
    "api_snapshot", "apply_to_preset", "current_rows", "current_uris",
    "ensure_initialized", "list_interfaces", "load_conf", "missing_addresses",
    "normalize_rows", "normalize_uri", "parse_uri", "rows_to_uris",
    "save_conf", "status_block", "sync_presets", "uris_from_listen",
    "uris_to_rows", "validate_rows", "validate_uris",
]
