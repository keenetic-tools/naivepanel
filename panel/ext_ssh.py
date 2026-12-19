"""Расширение «ssh»: SSH-сервер роутера — состояние и перезапуск.

SSH меняет роутер, а не NaiveProxy, поэтому живёт вне ядра. Панель умеет
только перезапускать SSH, не останавливать: stop из браузера — это
гарантированная потеря удалённого доступа к роутеру (особенно если панель
открыта через SSH-туннель), а start после загрузки делает init-скрипт.

Явный путь задаётся в panel.conf (NAIVEPANEL_SSH_INIT); без него берётся
первый существующий из кандидатов — штатный dropbear Entware на Keenetic,
затем OpenSSH и OpenWrt. Путь пересчитывается на каждый вызов: автопоиск
увидит скрипт, появившийся позже, без перезапуска панели, а ключ из
panel.conf применяется после её рестарта.
"""
from __future__ import annotations

import subprocess
import threading
from pathlib import Path
from typing import TYPE_CHECKING, Any

from flask import abort, jsonify

if TYPE_CHECKING:
    from panel.extensions import ExtContext

EXT = {
    "id": "ssh",
    "title": "SSH роутера",
    "version": "1.0.0",
    "api": 1,
    "conf": ("NAIVEPANEL_SSH_INIT",),
}

INIT_CANDIDATES: tuple[Path, ...] = (
    Path("/opt/etc/init.d/S51dropbear"),   # Entware dropbear (Keenetic), по умолчанию
    Path("/opt/etc/init.d/S50dropbear"),   # старый Entware
    Path("/opt/etc/init.d/S51sshd"),       # OpenSSH из Entware
    Path("/etc/init.d/dropbear"),          # OpenWrt
    Path("/etc/init.d/ssh"),               # Debian-подобные
)

_LOCK = threading.Lock()  # два клика не должны рестартовать SSH одновременно
_CTX: ExtContext | None = None


def ssh_init() -> dict[str, Any]:
    """Каким init-скриптом перезапускать SSH: `{available, init_script}`.

    Явный путь из panel.conf важнее автопоиска — в том числе отсутствующий:
    панель честно показывает заданный путь, а не подставляет чужой скрипт.
    """
    raw = (_CTX.conf("NAIVEPANEL_SSH_INIT") if _CTX else "").strip()
    if raw:
        return {"available": Path(raw).exists(), "init_script": raw}
    for candidate in INIT_CANDIDATES:
        if candidate.exists():
            return {"available": True, "init_script": str(candidate)}
    return {"available": False, "init_script": None}


def api_ssh_get():
    resp = jsonify(ssh_init())
    resp.headers["Cache-Control"] = "no-store"
    return resp


def api_ssh_restart():
    """Перезапустить SSH-сервер роутера: `<init> restart`, как из консоли.

    Таймаут как у сервиса naive: stop+start dropbear на слабом роутере иногда
    занимает несколько секунд, а убитый посреди рестарта /bin/sh оставил бы
    SSH в неопределённом состоянии. 503 — скрипта нет (подсказка в тексте).
    """
    info = ssh_init()
    if not info["available"]:
        abort(503, description=(
            "SSH init script not found — set NAIVEPANEL_SSH_INIT in panel.conf "
            f"(default: {INIT_CANDIDATES[0]})"))
    with _LOCK:
        result = _run(["/bin/sh", info["init_script"], "restart"], timeout=30)
    result["init_script"] = info["init_script"]
    _CTX.audit("ssh.restart", rc=result["rc"])
    return jsonify(result)


def _run(cmd: list[str], timeout: int) -> dict[str, Any]:
    """`{rc, stdout, stderr}`; нет команды — 500, не уложился — 504."""
    try:
        # фиксированный argv, путь — из panel.conf или известного списка
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)  # nosec B603
    except FileNotFoundError as exc:
        abort(500, description=f"command not found: {exc.filename}")
    except subprocess.TimeoutExpired:
        abort(504, description=f"timeout running {' '.join(cmd)}")
    return {"rc": r.returncode, "stdout": r.stdout.strip(), "stderr": r.stderr.strip()}


def register(ctx: ExtContext) -> None:
    global _CTX
    _CTX = ctx
    ctx.route("/api/ext/ssh")(api_ssh_get)
    ctx.route("/api/ext/ssh/restart", methods=["POST"])(api_ssh_restart)


__all__ = ["EXT", "INIT_CANDIDATES", "_run", "api_ssh_get", "api_ssh_restart",
           "register", "ssh_init"]
