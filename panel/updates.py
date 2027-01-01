"""Обновления панели и бинарника naive, откат из бэкапов (ARCH-01, шаг 6/7).

Перенесено из naivepanel.py дословно: резолв релизов, state/логи апдейтов,
фоновый воркер бинарника naive, rollback панели/бинарника. Роуты
(/api/update/*, /api/naive/*, /api/rollback*) остаются в naivepanel.py и
зовут функции отсюда через `upd.*`.

Конфигурация — cfg.*, пресеты — pres.*, сервис — svc.*; сетевой хелпер и
статус прокси — mon.*. Логгер — тот же 'naivepanel'.
"""

import json
import logging
import os
import platform
import re
import shutil
import subprocess  # nosec B404 — только фиксированные argv, shell=False
import tarfile
import threading
import time
from pathlib import Path
from typing import Any

try:  # не весь Entware-минималистичный python3 несёт lzma
    import lzma  # noqa: F401
    _HAS_LZMA = True
except ImportError:
    _HAS_LZMA = False

from flask import abort, jsonify, request

from panel import config as cfg
from panel import monitor as mon
from panel import presets as pres
from panel import security as sec
from panel import service as svc

log = logging.getLogger("naivepanel")


class UpdateLaunchError(Exception):
    """Отказ запуска обновления: code — HTTP-код для роута, description — текст."""

    def __init__(self, code: int, description: str) -> None:
        super().__init__(description)
        self.code = code
        self.description = description


def _download_installer(tag: str) -> str:
    """install.sh нужного тега — до лока: сеть не должна держать лок."""
    try:
        return mon._http_get(f"{cfg.UPDATE_RAW_BASE}/{cfg.UPDATE_REPO}/{tag}/install.sh",
                             timeout=30.0)
    except RuntimeError as exc:
        raise UpdateLaunchError(
            502, f"cannot download install.sh@{tag}: {exc}") from exc


def _ext_operation_running() -> dict[str, Any] | None:
    """Идущая операция с расширением (локальный импорт: extensions -> updates)."""
    from panel import extensions as ext
    running = ext.op_state()
    if running.get("phase") == "running" and not running.get("stale"):
        return running
    return None


def _spawn_panel_installer(tag: str, repair: bool = False,
                           auto: bool = False) -> dict[str, Any]:
    """Отсоединённо запустить `install.sh --yes --from-update --ref <tag>`.

    Общий запуск для /api/update/apply, /api/update/repair и автообновления:
    скачивает install.sh (до лока), проверяет state/операции расширений, делает
    бэкап, пишет лог и spawn'ит установщик в новой сессии. Установщик в конце
    сам перезапускает панель, поэтому ошибки — через UpdateLaunchError для
    роутов и фонового цикла.
    """
    from panel import extensions as ext
    kind = "repair" if repair else "self-update"
    installer = _download_installer(tag)
    with _UPDATE_LAUNCH_LOCK:
        state = _update_state()
        if state.get("phase") == "running" and not state.get("stale"):
            raise UpdateLaunchError(
                409, f"update to {state.get('target')} already in "
                     f"progress — installer log: {cfg.UPDATE_LOG}")
        ext_op = _ext_operation_running()
        if ext_op is not None:
            raise UpdateLaunchError(
                409, "extension operation already in progress "
                     f"({ext_op.get('op')} {ext_op.get('id')})")
        try:
            cfg.PANEL_DIR.mkdir(parents=True, exist_ok=True)
            # бэкап заменяемых файлов — для отката из UI после неудачного апдейта.
            # Ремонт ставит ту же версию: её «бэкап» был бы бессмысленной строкой
            # в списке отката (сервер и так отвергает откат на себя)
            if not repair:
                _backup_panel_files()
            stage = cfg.PANEL_DIR / ".update-install.sh"
            stage.write_text(installer, encoding="utf-8")
            os.chmod(stage, 0o700)
            cfg.UPDATE_LOG.parent.mkdir(parents=True, exist_ok=True)
            # Пролог панелью, а не установщиком: реальный кейс (v0.9.0, роутер) —
            # ребёнок умер до первой строки скрипта (OOM при exec) и лог остался
            # пустым, ничего не отличалось от «лог не создан». Теперь пустой лог
            # после пролога сам по себе диагноз.
            cfg.UPDATE_LOG.write_text(
                f"== {kind} {cfg.APP_VERSION} -> {tag}, "
                f"spawn {time.strftime('%Y-%m-%d %H:%M:%S')}\n",
                encoding="utf-8")
        except OSError as exc:
            raise UpdateLaunchError(500, f"cannot prepare update: {exc}") from exc
        # Команда фиксированная, а tag и пути передаются ЧЕРЕЗ ОКРУЖЕНИЕ
        # (NP_STAGE/NP_TAG/NP_LOG), не argv после -c: busybox на Keenetic
        # (Entware) не передаёт позиционные аргументы после `sh -c 'строка'`
        # — реальные $1..$3 оказываются пустыми, и v0.9.0–v0.9.1 умирали
        # молча, не сумев открыть `>>""` (кейс тихой смерти self-update).
        # Обёртка без exec дожидается установщика, дописывает его exit-код
        # в лог и возвращает его waiter'у: мгновенная смерть не невидима.
        # --from-update: установщик не трогает бинарник naive и проверяет
        # python/deps одним форком СВЕЖЕГО интерпретатора — работающая панель
        # не доказывает, что рестарт её поднимет (opkg upgrade мог сменить
        # Python); не поднимет — он умирает до подмены файлов.
        # NP_EXT — установленные расширения через запятую: они выходят тем же
        # тегом, что и панель, и обновляются вместе с ней (install.sh --ext).
        # Установщик перезапускает панель: файловые ключи panel.conf ему не
        # передаются (cfg.child_env) — преемник перечитает их из файла.
        env = cfg.child_env({
            "NP_STAGE": str(stage), "NP_TAG": tag, "NP_LOG": str(cfg.UPDATE_LOG),
            "NP_EXT": ",".join(ext.installed_ids())})
        try:
            proc = subprocess.Popen(  # nosec B603
                ["/bin/sh", "-c",
                 '/bin/sh "$NP_STAGE" --yes --from-update --ref "$NP_TAG" '
                 '--ext "${NP_EXT:-}" '
                 '>>"$NP_LOG" 2>&1; '
                 'rc=$?; echo "installer exit code: $rc" >>"$NP_LOG"; exit "$rc"'],
                env=env,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
        except OSError as exc:
            # спавн не удался — не оставляем «ничего не происходило»:
            # фиксируем failed в той же критической секции
            failed = {"phase": "failed", "target": tag,
                      "finished": time.time(),
                      "error": f"cannot spawn installer: {exc}"}
            if auto:
                failed["auto"] = True
            _emit_auto_update_result(failed)
            _update_state_write(failed)
            raise UpdateLaunchError(
                500, f"cannot spawn installer: {exc}") from exc
        # pid в state: умерший установщик распознаётся при следующем же запросе,
        # а не через 15 минут (upd._update_state помечает такой state «failed»)
        started = time.time()
        running = {"phase": "running", "target": tag, "started": started,
                   "pid": proc.pid, "boot_id": _boot_id()}
        if repair:
            running.update(repair=True, panel_pid=os.getpid())
        if auto:
            running["auto"] = True
            running["from"] = cfg.APP_VERSION
        _update_state_write(running)
        _start_update_waiter(proc, tag, started)
    return {"started": True, "attempt_started": started,
            "target": tag, "current": cfg.APP_VERSION,
            "pid": proc.pid, "log": str(cfg.UPDATE_LOG)}


def _emit_auto_naive_result(st: dict[str, Any], text: str) -> None:
    """Озвучить итог авто-обновления naive ровно один раз (флаг notified)."""
    if not st.get("auto") or st.get("notified"):
        return
    event = ("auto_update_naive_done" if st.get("phase") == "done"
             else "auto_update_naive_failed")
    mon._notify(event, text, dedupe_s=3600)
    st["notified"] = True


def _start_naive_update(tag: str, auto: bool = False) -> dict[str, Any]:
    """Запустить фоновый воркер обновления naive (общий для роута и цикла)."""
    with _NAIVE_UPDATE_LAUNCH_LOCK:
        st = _naive_state()
        if st.get("phase") == "running" and not st.get("stale"):
            raise UpdateLaunchError(
                409, f"naive update to {st.get('target')} already "
                     f"in progress — log: {cfg.NAIVE_UPDATE_LOG}")
        try:
            cfg.NAIVE_UPDATE_LOG.parent.mkdir(parents=True, exist_ok=True)
            cfg.NAIVE_UPDATE_LOG.write_text(
                f"== naive binary update -> {tag}, "
                f"{time.strftime('%Y-%m-%d %H:%M:%S')}\n", encoding="utf-8")
        except OSError:
            pass  # лог не критичен
        running = {"phase": "running", "target": tag, "started": time.time()}
        if auto:
            running["auto"] = True
        _naive_state_write(running)
        try:
            threading.Thread(target=_naive_update_worker, name="naive-update",
                             daemon=True).start()
        except RuntimeError as exc:
            # поток не создался — не висеть «running» до тайм-аута stale
            failed = {"phase": "failed", "target": tag,
                      "finished": time.time(),
                      "error": f"cannot start worker: {exc}"}
            if auto:
                failed["auto"] = True
                _emit_auto_naive_result(
                    failed,
                    f"⚠️ Автообновление naive до {tag} не удалось: "
                    f"{failed['error']}")
            _naive_state_write(failed)
            raise UpdateLaunchError(
                500, f"cannot start update worker: {exc}") from exc
    return {"started": True, "target": tag, "log": str(cfg.NAIVE_UPDATE_LOG)}


# --- Self-update: проверка и установка обновлений из UI ---------------------

def _http_download(url: str, dst: Path, timeout: float = 300.0) -> None:
    """Скачивание бинарного файла через curl/wget — как mon._http_get, но в файл.

    Архив бинарника (~3.5МБ) не проходит через stdout-подстановку; таймаут
    щедрый — на медленном линке роутера качается заметно дольше JSON.
    """
    for cmd in (["curl", "-fsSL", "--max-time", str(int(timeout)),
                 "-o", str(dst), url],
                ["wget", "-q", "-T", "60", "-t", "2", "-O", str(dst), url]):
        try:
            # cmd — фиксированный шаблон, url передаётся argv-элементом
            r = subprocess.run(cmd, capture_output=True, text=True,
                               timeout=timeout + 30)  # nosec B603
        except (FileNotFoundError, subprocess.TimeoutExpired):
            continue
        if r.returncode == 0 and dst.exists() and dst.stat().st_size > 0:
            return
    raise RuntimeError(f"download {url} failed")


def _ver_key(v: str) -> tuple[int, ...]:
    """Версия → числовой кортеж для сравнения: 0.10.0 > 0.9.0 (строкой — нет)."""
    parts: list[int] = []
    for p in v.strip().lstrip("vV").split("."):
        m = re.match(r"\d+", p)
        parts.append(int(m.group()) if m else 0)
    return tuple(parts) or (0,)


def _latest_release() -> dict[str, Any]:
    """Самый свежий тег репозитория + notes релиза, если тот оформлен.

    `releases/latest` отстаёт от тегов (релиз-ноту создают не под каждый
    тег), поэтому сверяем и список тегов, выбирая максимум по версии —
    независимо от порядка, который GitHub API не гарантирует.
    """
    rel: dict[str, Any] = {}
    try:
        data = json.loads(mon._http_get(f"{cfg.UPDATE_API_BASE}/repos/{cfg.UPDATE_REPO}/releases/latest"))
        tag = data.get("tag_name") or ""
        if cfg._TAG_RE.match(tag):
            rel = {"tag": tag,
                   "notes": (data.get("body") or "").strip()[:4000],
                   "url": data.get("html_url") or ""}
    except (RuntimeError, ValueError):
        pass  # релизов нет или API недоступен — решит список тегов
    best: str | None = None
    try:
        tags = json.loads(mon._http_get(f"{cfg.UPDATE_API_BASE}/repos/{cfg.UPDATE_REPO}/tags?per_page=10"))
        names = (t.get("name") or "" for t in tags if isinstance(t, dict))
        best = max((n for n in names if cfg._TAG_RE.match(n)),
                   key=_ver_key, default=None)
    except (RuntimeError, ValueError) as exc:
        if not rel:
            raise RuntimeError(f"cannot reach {cfg.UPDATE_API_BASE}: {exc}") from exc
    if best and (not rel or _ver_key(best) > _ver_key(rel["tag"])):
        return {"tag": best, "notes": "",
                "url": f"https://github.com/{cfg.UPDATE_REPO}/releases/tag/{best}"}
    if rel:
        return rel
    raise RuntimeError(f"no vX.Y.Z tags/releases found in {cfg.UPDATE_REPO}")


def _update_state_read() -> dict[str, Any]:
    try:
        st = json.loads(cfg.UPDATE_STATE.read_text(encoding="utf-8"))
        return st if isinstance(st, dict) else {}
    except (OSError, ValueError):
        return {}


# Резервирование запуска update-операций: резолв релиза и скачивание идут
# по сети секунды и выполняются ВНЕ лока; сам запуск (re-check state →
# spawn → запись «running») — под локом. Без этого два параллельных запроса
# на медленной сети проходят гейт до первой записи «running» и поднимают
# два установщика/воркера над одними файлами.
_UPDATE_LAUNCH_LOCK = threading.RLock()       # panel apply + panel rollback + waiter
_UPDATE_WAITERS: set[tuple[int, float]] = set()
_NAIVE_UPDATE_LAUNCH_LOCK = threading.Lock()  # naive update + naive rollback


def _update_state_write(st: dict[str, Any]) -> None:
    try:
        # атомарно (rename): неатомарный write_text оставлял читателю пустой
        # файл, ридер возвращал {} — панель сочла бы апдейт завершённым
        pres._save_json(cfg.UPDATE_STATE, st)
        fd = os.open(cfg.UPDATE_STATE.parent,
                     os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError as exc:  # state не критичен: обновление переживёт и без него
        log.warning("cannot write %s: %s", cfg.UPDATE_STATE, exc)


def _start_update_waiter(proc: subprocess.Popen, target: str,
                         started: float) -> threading.Thread:
    """Дождаться своего установщика и сохранить код его сбоя."""
    key = (proc.pid, started)

    def wait() -> None:
        try:
            rc = proc.wait()
            if rc == 0:
                return
            with _UPDATE_LAUNCH_LOCK:
                st = _update_state_read()
                if (st.get("phase") == "running" and st.get("target") == target
                        and st.get("pid") == proc.pid and st.get("started") == started):
                    st.update({"phase": "failed", "finished": time.time(),
                               "exit_code": rc,
                               "error": f"installer exited with code {rc}"})
                    _emit_auto_update_result(st)
                    _update_state_write(st)
        finally:
            with _UPDATE_LAUNCH_LOCK:
                _UPDATE_WAITERS.discard(key)

    waiter = threading.Thread(target=wait, name=f"panel-update-{proc.pid}", daemon=True)
    with _UPDATE_LAUNCH_LOCK:
        _UPDATE_WAITERS.add(key)
        waiter.start()
    return waiter


def _boot_id() -> str | None:
    """Идентификатор текущей загрузки Linux, если procfs доступен."""
    try:
        return Path("/proc/sys/kernel/random/boot_id").read_text(
            encoding="utf-8").strip() or None
    except OSError:
        return None


def _pid_alive(pid: Any) -> bool:
    """Жив ли процесс из старого state, не забирая его exit status.

    Зомби на Linux считается мёртвым по /proc/<pid>/stat. Своих детей здесь
    не жнём: waiter владеет proc.wait() и кодом возврата установщика.
    """
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return False  # pid нет (state от версии до v0.8.1) — считаем мёртвым
    if pid <= 0:
        return False
    try:
        # поле state — первое после «)»: имя процесса может содержать скобки
        stat = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
        return stat.rsplit(")", 1)[1].split()[0] != "Z"
    except (OSError, IndexError):
        pass
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True  # существует, но чужой — на роутере один пользователь
    return True


def _emit_auto_update_result(st: dict[str, Any]) -> None:
    """Озвучить итог авто-обновления панели ровно один раз (флаг notified)."""
    if not st.get("auto") or st.get("notified"):
        return
    phase = st.get("phase")
    tag = str(st.get("target") or "")
    if phase == "done":
        frm = str(st.get("from") or "")
        text = (f"✅ Панель обновлена автоматически: v{frm} → {tag}"
                if frm else f"✅ Панель обновлена автоматически: {tag}")
        mon._notify("auto_update_panel_done", text, dedupe_s=3600)
    elif phase == "failed":
        err = str(st.get("error") or "неизвестная ошибка")
        mon._notify("auto_update_panel_failed",
                    f"⚠️ Автообновление панели до {tag} не удалось: {err}",
                    dedupe_s=3600)
    else:
        return
    st["notified"] = True


def _update_state() -> dict[str, Any]:
    """Состояние обновления с самодиагностикой после рестарта панели.

    Успешный апдейт перезапускает панель: новый процесс видит state
    «running» с целью, равной собственной версии, и закрывает его как
    «done». Умерший установщик (сеть/checksum/диск) распознаём по pid —
    state помечается «failed» и не блокирует retry фиктивным
    «already in progress». Записи без pid протухают через _UPDATE_STALE_S.

    Ремонт зависимостей (/api/update/repair) переустанавливает ту же
    версию: цель равна версии уже у запустившего процесса, и он не вправе
    закрыть своё же «running» как «done», пока установщик работает. Такой
    state несёт panel_pid — закрывает его только ДРУГОЙ процесс, т.е.
    панель, реально переживший рестарт.
    """
    with _UPDATE_LAUNCH_LOCK:
        st = _update_state_read()
        if st.get("phase") == "running":
            if (str(st.get("target") or "").lstrip("vV") == cfg.APP_VERSION
                    and st.get("panel_pid") != os.getpid()):
                st = {**st, "phase": "done", "finished": time.time()}
                _emit_auto_update_result(st)
                _update_state_write(st)
            elif (st.get("boot_id") and (current_boot := _boot_id())
                  and st["boot_id"] != current_boot):
                st.update({"phase": "failed", "finished": time.time(),
                           "error": "update interrupted by router reboot"})
                _emit_auto_update_result(st)
                _update_state_write(st)
            elif not _pid_alive(st.get("pid")):
                if (st.get("pid"), st.get("started")) not in _UPDATE_WAITERS:
                    st.update({"phase": "failed", "finished": time.time(),
                               "error": "installer process is not running"})
                    _emit_auto_update_result(st)
                    _update_state_write(st)
            elif time.time() - float(st.get("started") or 0) > cfg._UPDATE_STALE_S:
                st["stale"] = True
        return st


def _backup_panel_files() -> Path:
    """Снапшот заменяемых файлов панели в backup/v{APP_VERSION}.

    Вызывается и перед self-update, и перед откатом: оба пути обязаны быть
    обратимыми. Файл хранится под именем оригинала — откат ищет по имени.
    """
    backup = cfg.PANEL_DIR / "backup" / f"v{cfg.APP_VERSION}"
    backup.mkdir(parents=True, exist_ok=True)
    for src in cfg.PANEL_UPDATE_FILES:
        if src.exists():
            shutil.copy2(src, backup / src.name)
    # backend-пакет (ARCH-01): backup/vX/panel/*.py, откат знает ту же схему
    pkg = cfg.PANEL_DIR / "panel"
    if pkg.is_dir():
        pkg_backup = backup / "panel"
        pkg_backup.mkdir(parents=True, exist_ok=True)
        for f in pkg.glob("*.py"):
            shutil.copy2(f, pkg_backup / f.name)
        # статика UI (ARCH-03): backup/vX/panel/static/* — откат меняет код
        # панели, HTML и JS/CSS должны вернуться на месте вместе с ним
        static_dir = pkg / "static"
        if static_dir.is_dir():
            static_backup = pkg_backup / "static"
            static_backup.mkdir(parents=True, exist_ok=True)
            for f in static_dir.glob("*"):
                if f.is_file():
                    shutil.copy2(f, static_backup / f.name)
    return backup


_update_check_cache: dict[str, Any] = {}


# --- Бинарник naive: проверка версии и обновление из UI ----------------------

def _naive_bin_version() -> str | None:
    """Версия из самого бинарника: `naive --version` → «naive 154.0.8037.49».

    Бинарника нет или он не запускается (битая ручная установка) → None.
    """
    if not cfg.NAIVE_BIN.exists():
        return None
    try:
        r = subprocess.run([str(cfg.NAIVE_BIN), "--version"], capture_output=True,
                           text=True, timeout=15)  # nosec B603
    except (OSError, subprocess.TimeoutExpired):
        return None
    out = (r.stdout or "").strip()
    if r.returncode != 0 or not out:
        return None
    line = out.splitlines()[0].strip()
    if line.lower().startswith("naive "):
        line = line[len("naive "):].strip()
    return line or None


def _naive_ver_key(tag_or_ver: str) -> tuple[int, ...]:
    """«v154.0.8037.49-2» → (154, 0, 8037, 49, 2) — для сравнения версий.

    Суффикс пересборки (-N) учитывается: v154...-2 новее v154...-1, а вывод
    `naive --version` без суффикса даёт (... ,0) — старше любого -N.
    """
    s = (tag_or_ver or "").strip().lower().lstrip("v")
    build = 0
    head, sep, tail = s.rpartition("-")
    if sep and tail.isdigit():
        s, build = head, int(tail)
    parts: list[int] = []
    for p in s.split("."):
        m = re.match(r"\d+", p)
        parts.append(int(m.group()) if m else 0)
    return (*parts, build)


def _naive_read(path: Path) -> str | None:
    try:
        v = path.read_text(encoding="utf-8").strip()
    except OSError:
        return None
    return v or None


def _naive_detect_target() -> str | None:
    """openwrt-таргет по железу — зеркало detect_naive_target из install.sh.

    NAIVEPROXY_UNAME_M / NAIVEPROXY_CPUINFO / NAIVEPROXY_ELF переопределяют
    источники (тесты); в проде — platform.machine(), /proc/cpuinfo и
    ELF-заголовок /bin/sh (энддиан MIPS: байт 5, 1=LE 2=BE). None — prebuilt
    под такое железо не существует (big-endian MIPS, экзотическая arch).
    """
    machine = (os.environ.get("NAIVEPROXY_UNAME_M") or platform.machine()).lower()
    try:
        info = Path(os.environ.get("NAIVEPROXY_CPUINFO", "/proc/cpuinfo")) \
            .read_text(encoding="utf-8", errors="replace")
    except OSError:
        info = ""

    def field(name: str) -> str:
        for line in info.splitlines():
            key, sep, value = line.partition(":")
            if sep and key.strip() == name:
                return value.strip()
        return ""

    part = field("CPU part").lower()
    if machine in ("x86_64", "amd64"):
        return "x86_64"
    if re.fullmatch(r"i[3-6]86", machine):
        return "x86"
    if machine in ("aarch64", "arm64"):
        return {"0xd03": "aarch64_cortex-a53",
                "0xd08": "aarch64_cortex-a72",
                "0xd0e": "aarch64_cortex-a76"}.get(part, "aarch64_generic")
    if machine.startswith("armv7"):
        feats = set(field("Features").split())
        neon, vfp4 = "neon" in feats, "vfpv4" in feats
        if part == "0xc05":
            return "arm_cortex-a5_vfpv4"
        if part == "0xc08":
            return "arm_cortex-a8_vfpv3"
        if part == "0xc09":
            return "arm_cortex-a9_neon" if neon else "arm_cortex-a9"
        if part == "0xc0f":
            return "arm_cortex-a15_neon-vfpv4"
        if neon and vfp4:
            return "arm_cortex-a7_neon-vfpv4"
        if vfp4:
            return "arm_cortex-a7_vfpv4"
        return "arm_cortex-a7"
    if machine.startswith("armv6"):
        return "arm_arm1176jzf-s_vfp"
    if machine.startswith("armv5"):
        return "arm_arm926ej-s"
    if machine == "mips":
        try:
            data = Path(os.environ.get("NAIVEPROXY_ELF", "/bin/sh")).read_bytes()
        except OSError:
            data = b""
        if data[5:6] == b"\x02":
            return None  # big-endian: prebuilt-сборок нет
        model = field("cpu model")
        if any(k in model for k in ("24Kc", "24KEc", "34Kc", "1004Kc", "mips32r2")):
            return "mipsel_24kc"
        return "mipsel_mips32"
    return None


def _naive_pick_asset(assets: list[tuple[str, str]],
                      target: str | None) -> tuple[str, str] | None:
    """Лучший (имя, url) ассета под таргет: точный → arch-фолбэк,
    в каждом сначала -static (musl, без зависимостей от библиотек /opt/lib).
    """
    if not target:
        return None
    fallback = ""
    if target.startswith("aarch64_"):
        fallback = "aarch64_generic"
    elif target.startswith("arm_"):
        fallback = "arm_cortex-a7"
    elif target.startswith("mipsel_"):
        fallback = "mipsel_mips32"
    for cand in (target, fallback):
        if not cand:
            continue
        for flavor in (f"{cand}-static", cand):
            for name, url in assets:
                if name.endswith(f"-openwrt-{flavor}.tar.xz"):
                    return name, url
    return None


def _naive_release() -> dict[str, Any]:
    """Последний релиз klzgrad/naiveproxy: тег + ассеты (+ заметка)."""
    data = json.loads(mon._http_get(f"{cfg.NAIVE_SRC_API}/repos/{cfg.NAIVE_SRC_REPO}/releases/latest"))
    tag = data.get("tag_name") or ""
    assets = [(a.get("name") or "", a.get("browser_download_url") or "")
              for a in data.get("assets") or [] if isinstance(a, dict)]
    if not tag or not assets:
        raise RuntimeError(f"unexpected release payload from {cfg.NAIVE_SRC_REPO}")
    return {"tag": tag, "notes": (data.get("body") or "").strip()[:4000],
            "url": data.get("html_url") or "", "assets": assets}


def _naive_state_read() -> dict[str, Any]:
    try:
        st = json.loads(cfg.NAIVE_UPDATE_STATE.read_text(encoding="utf-8"))
        return st if isinstance(st, dict) else {}
    except (OSError, ValueError):
        return {}


def _naive_state_write(st: dict[str, Any]) -> None:
    try:
        cfg.NAIVEPROXY_DIR.mkdir(parents=True, exist_ok=True)
        # атомарно, как _update_state_write — по той же причине
        pres._save_json(cfg.NAIVE_UPDATE_STATE, st)
    except OSError as exc:  # state не критичен: обновление переживёт и без него
        log.warning("cannot write %s: %s", cfg.NAIVE_UPDATE_STATE, exc)


def _naive_state() -> dict[str, Any]:
    """State обновления бинарника; «running» без прогресса → stale.

    Воркер живёт потоком внутри панели: её рестарт убивает поток, pid для
    проверки взять неоткуда — потому только тайм-аут (скачивание ~3.5МБ
    укладывается в него с запасом, а реальный прогресс виден в логе).
    """
    st = _naive_state_read()
    if st.get("phase") == "running":
        if time.time() - float(st.get("started") or 0) > cfg._NAIVE_STALE_S:
            st["stale"] = True
    return st


def _naive_log(msg: str) -> None:
    try:
        with cfg.NAIVE_UPDATE_LOG.open("a", encoding="utf-8") as fh:
            fh.write(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {msg}\n")
    except OSError:
        pass  # лог не критичен


def _validate_tar_members(tgz: Path) -> None:
    """Проверка ВСЕХ members архива до распаковки (SEC-03).

    Артефакт приходит из внешнего релиза: member с absolute path/`..` или
    symlink/hardlink мог бы писать вне stage. Основной путь — stdlib
    tarfile (одинаковая семантика на всех платформах); без python3-lzma
    (минимальные Entware-сборки) — хотя бы имена из `tar -tf`: path
    traversal отсекаем, типы members — нет. Распаковка в обоих случаях
    остаётся системному tar (зависимость xz не меняется).
    """
    if _HAS_LZMA:
        with tarfile.open(tgz, "r:xz") as archive:
            for member in archive.getmembers():
                member_path = Path(member.name)
                if member_path.is_absolute() or ".." in member_path.parts:
                    raise RuntimeError(f"unsafe archive path: {member.name!r}")
                if member.issym() or member.islnk() \
                        or not (member.isfile() or member.isdir()):
                    raise RuntimeError(f"unsupported archive member: {member.name!r}")
        return
    r = subprocess.run(["tar", "-tf", str(tgz)], capture_output=True,
                       text=True, timeout=60)  # nosec B603
    if r.returncode != 0:
        raise RuntimeError("cannot list archive (tar/xz missing?): "
                           + (r.stderr.strip() or f"rc={r.returncode}"))
    for name in r.stdout.splitlines():
        member_path = Path(name)
        if member_path.is_absolute() or ".." in member_path.parts:
            raise RuntimeError(f"unsafe archive path: {name!r}")


def _untar_xz(tgz: Path, dest: Path) -> None:
    """Распаковка .tar.xz: `tar -xJf`, при неудаче — `xz -dc | tar -xf -`.

    busybox-тар новых фидов Entware (1.38) не умеет -J, и пакет xz опцию в
    таре не появляется — распаковываем по частям: настоящий xz наружу
    (best-effort `opkg install xz`, как в install.sh), plain tar из stdin.
    """
    # nosec на последних строках вызовов (bandit привязывает их так);
    # частичный PATH ("tar"/"xz") осознан: busybox или GNU выбирает окружение
    r = subprocess.run(["tar", "-xJf", str(tgz), "-C", str(dest)],
                       capture_output=True, text=True, timeout=120)  # nosec B603
    if r.returncode == 0:
        return
    why = r.stderr.strip() or f"rc={r.returncode}"
    subprocess.run(["opkg", "install", "xz"], capture_output=True,
                   timeout=120)  # nosec B603 — best-effort, xz мог уже стоять
    try:
        xz = subprocess.Popen(["xz", "-dc", str(tgz)],
                              stdout=subprocess.PIPE)  # nosec B603
    except FileNotFoundError as exc:
        raise RuntimeError(f"tar -xJf failed ({why}); xz not found either") from exc
    try:
        tar = subprocess.run(["tar", "-xf", "-", "-C", str(dest)],
                             stdin=xz.stdout, capture_output=True, text=True,
                             timeout=120)  # nosec B603
    finally:
        if xz.stdout:
            xz.stdout.close()
        xz_rc = xz.wait(timeout=120)
    if tar.returncode != 0 or xz_rc != 0:
        raise RuntimeError("xz -dc | tar -xf failed: "
                           + (tar.stderr.strip()
                              or f"tar rc={tar.returncode}, xz rc={xz_rc}"))


def _naive_update_worker() -> None:
    """Фоновое обновление /opt/bin/naive (запускается потоком из apply).

    Порядок страховит: скачали → распаковали → ПРОВЕРИЛИ `--version` →
    только тогда заменили (rename: работающий naive продолжает старый инод)
    и перезапустили сервис, если он работал. Любой сбой до rename не трогает
    рабочий бинарник; прежний образ остаётся бэкапом naive.previous.
    """
    st0 = _naive_state_read()
    auto = bool(st0.get("auto"))
    target0 = str(st0.get("target") or "")
    prev_tag = _naive_read(cfg.NAIVE_TAG) or ""
    tag = target0
    try:
        rel = _naive_release()
        tag = rel["tag"]
        build = _naive_read(cfg.NAIVE_BUILD) or ""
        target = build.removesuffix("-static") or _naive_detect_target()
        picked = _naive_pick_asset(rel["assets"], target)
        if not picked:
            raise RuntimeError(f"release {tag} has no openwrt asset for "
                               f"target {target!r}")
        name, url = picked
        _naive_log(f"{tag}: asset {name} ({target})")
        stage = cfg.NAIVEPROXY_DIR / ".naive-update"
        shutil.rmtree(stage, ignore_errors=True)
        stage.mkdir(parents=True, exist_ok=True)
        tgz = stage / "naive.tar.xz"
        _naive_log(f"downloading {url}")
        _http_download(url, tgz)
        _validate_tar_members(tgz)  # до распаковки: вне stage писать нельзя
        _untar_xz(tgz, stage)  # busybox-тар без -J — см. фолбэк внутри
        bins = sorted(stage.glob("naiveproxy-*/naive"))
        if not bins:
            raise RuntimeError("tarball contains no naiveproxy-*/naive")
        new_bin = bins[0]
        new_bin.chmod(0o755)
        rv = subprocess.run([str(new_bin), "--version"], capture_output=True,
                            text=True, timeout=15)  # nosec B603
        if rv.returncode != 0:
            raise RuntimeError("downloaded binary failed --version check "
                               "(wrong target?) — keeping the current one")
        new_ver = (rv.stdout or "").strip().splitlines()[0].strip()
        _naive_log(f"check ok: {new_ver}")
        was_active = mon._status()["active"]
        if cfg.NAIVE_BIN.exists():
            backup = cfg.NAIVEPROXY_DIR / "backup" / "naive.previous"
            backup.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(cfg.NAIVE_BIN, backup)
            # тег откатываемой версии: без него откатчик не знает, что вернёт
            prev_tag = _naive_read(cfg.NAIVE_TAG)
            if prev_tag:
                backup.with_name(backup.name + ".tag").write_text(
                    prev_tag + "\n", encoding="utf-8")
        # cp в тот же каталог + os.replace = rename внутри ФС: открытый
        # для записи работающий бинарник дал бы ETXTBSY, а rename оставляет
        # старый образ выполняющемуся процессу
        placed = cfg.NAIVE_BIN.with_name(cfg.NAIVE_BIN.name + ".new")
        shutil.copy2(new_bin, placed)
        placed.chmod(0o755)
        os.replace(placed, cfg.NAIVE_BIN)
        cfg.NAIVE_TAG.write_text(tag + "\n", encoding="utf-8")
        cfg.NAIVE_BUILD.write_text(
            name.rsplit(".tar.xz", 1)[0].rsplit("-openwrt-", 1)[-1] + "\n",
            encoding="utf-8")
        shutil.rmtree(stage, ignore_errors=True)
        _naive_log(f"installed {tag} -> {cfg.NAIVE_BIN}")
        restarted = False
        restart_rc = None
        if was_active and cfg.INIT_SCRIPT.exists():
            with mon._SERVICE_LOCK:
                rst = svc._service("restart")
            restart_rc = rst["rc"]
            restarted = restart_rc == 0  # как в rollback: rc==0 или честный провал
            _naive_log(f"service restart rc={restart_rc}")
        done = {"phase": "done", "target": tag,
                "finished": time.time(), "version": new_ver,
                "restarted": restarted, "restart_rc": restart_rc}
        if auto:
            done["auto"] = True
            text = (f"✅ naive обновлён автоматически: "
                    f"{prev_tag or '—'} → {tag}")
            if was_active and not restarted:
                text += f"; сервис не перезапущен (rc={restart_rc})"
            _emit_auto_naive_result(done, text)
        _naive_state_write(done)
        log.info("naive binary updated to %s (%s)", tag, name)
    except Exception as exc:  # любая ошибка воркера — в state и лог, не в панель
        _naive_log(f"failed: {exc}")
        log.warning("naive update failed", exc_info=True)
        err = str(exc)[:500]
        failed = {"phase": "failed", "target": tag, "error": err,
                  "finished": time.time()}
        if auto:
            failed["auto"] = True
            text = (f"⚠️ Автообновление naive до {tag} не удалось: {err}"
                    if tag else f"⚠️ Автообновление naive не удалось: {err}")
            _emit_auto_naive_result(failed, text)
        _naive_state_write(failed)


_naive_check_cache: dict[str, Any] = {}


# --- Автообновление: фоновый цикл проверки и установки ----------------------

_AUTOUPDATE_FIRST_DELAY_S = 60.0


def _tag_failed(state: dict[str, Any], tag: str) -> bool:
    """Провал именно этого тега: авто-цикл повторно его не пробует."""
    return state.get("phase") == "failed" and state.get("target") == tag


def _autoupdate_busy() -> bool:
    """Идёт обновление или операция расширения — авто-цикл ждёт."""
    panel = _update_state()
    if panel.get("phase") == "running" and not panel.get("stale"):
        return True
    naive = _naive_state()
    if naive.get("phase") == "running" and not naive.get("stale"):
        return True
    return _ext_operation_running() is not None


def _autoupdate_cycle() -> None:
    """Один проход автообновления: панель, затем naive (если панель не ставится)."""
    if not cfg.AUTOUPDATE_ENABLED or _autoupdate_busy():
        return
    try:
        rel = _latest_release()
    except (RuntimeError, ValueError) as exc:
        log.warning("autoupdate: cannot resolve panel release: %s", exc)
    else:
        tag = rel["tag"]
        if (_ver_key(tag) > _ver_key(cfg.APP_VERSION)
                and not _tag_failed(_update_state_read(), tag)):
            if not cfg.AUTOUPDATE_ENABLED or _autoupdate_busy():
                return
            try:
                _spawn_panel_installer(tag, auto=True)
            except UpdateLaunchError as exc:
                log.warning("autoupdate: panel update to %s not started: %s",
                            tag, exc.description)
            else:
                sec._audit("update.auto_apply", actor="auto-update", target=tag)
                log.warning("self-update to %s triggered by auto-update", tag)
                return
    if not cfg.AUTOUPDATE_ENABLED or _autoupdate_busy():
        return
    try:
        rel = _naive_release()
    except (RuntimeError, ValueError) as exc:
        log.warning("autoupdate: cannot resolve naive release: %s", exc)
        return
    tag = rel["tag"]
    version = _naive_bin_version()
    cur_tag = _naive_read(cfg.NAIVE_TAG)
    cur = (_naive_ver_key(cur_tag) if cur_tag
           else (_naive_ver_key(version) if version else None))
    if cur is not None and _naive_ver_key(tag) <= cur:
        return
    if _tag_failed(_naive_state_read(), tag):
        return
    build = _naive_read(cfg.NAIVE_BUILD) or ""
    target = build.removesuffix("-static") or _naive_detect_target()
    if _naive_pick_asset(rel.get("assets") or [], target) is None:
        log.warning("autoupdate: release %s has no openwrt asset for target %r",
                    tag, target)
        return
    if not cfg.AUTOUPDATE_ENABLED or _autoupdate_busy():
        return
    try:
        _start_naive_update(tag, auto=True)
    except UpdateLaunchError as exc:
        log.warning("autoupdate: naive update to %s not started: %s",
                    tag, exc.description)
    else:
        sec._audit("naive.auto_update", actor="auto-update", target=tag)
        log.warning("naive binary update to %s triggered by auto-update", tag)


def _autoupdate_loop() -> None:
    """Daemon-поток: начальная задержка, затем цикл с интервалом из настроек."""
    time.sleep(_AUTOUPDATE_FIRST_DELAY_S)
    while True:
        try:
            _autoupdate_cycle()
        except Exception:  # noqa: BLE001 — поток не должен умирать
            log.warning("autoupdate cycle failed", exc_info=True)
        time.sleep(max(1, cfg.AUTOUPDATE_INTERVAL) * 3600.0)


def _start_autoupdate() -> bool:
    """Запустить поток автообновления, если он включён настройкой."""
    if not cfg.AUTOUPDATE_ENABLED:
        log.info("autoupdate disabled by NAIVEPANEL_AUTOUPDATE=0")
        return False
    log.info("autoupdate enabled: interval=%dh", cfg.AUTOUPDATE_INTERVAL)
    threading.Thread(target=_autoupdate_loop, name="autoupdate",
                     daemon=True).start()
    return True


# --- Rollback: откат панели и бинарника из бэкапов, без SSH -------------------
# Self-update перед заменой снапшотит файлы в panel/backup/vX.Y.Z/, обновление
# бинарника — в proxy/backup/naive.previous. До v0.15 доставать их можно было
# только руками по SSH — ровно тот случай, когда консоли под рукой нет. Здесь
# — чтение бэкапов, восстановление и чистка: откат панели перезапускает её саму
# (панель продолжает работать старым кодом, пока файлы не вернутся на место),
# откат бинарника — тот же паттерн, что обновление: rename + рестарт сервиса.

NAIVE_PREV_BIN = cfg.NAIVEPROXY_DIR / "backup" / "naive.previous"
NAIVE_PREV_TAG = cfg.NAIVEPROXY_DIR / "backup" / "naive.previous.tag"

_ROLLBACK_AUTOUPDATE_WARNING = (
    "Автообновление выключено после отката — включите его снова в "
    "«Настройках → Системные настройки», когда будете готовы.")


def _disable_autoupdate_after_rollback() -> str:
    """Ручной откат выключает автообновление: runtime-флаг + panel.conf.

    Запись panel.conf не должна ломать уже выполненный откат: ошибка
    логируется и попадает в предупреждение, но не превращает успешный откат
    в 500 и не оставляет цикл включённым в текущем процессе.
    """
    cfg.AUTOUPDATE_ENABLED = False
    persisted = True
    try:
        cfg._conf_upsert({"NAIVEPANEL_AUTOUPDATE": "0"})
    except Exception:  # noqa: BLE001 — запись конфига не должна ломать откат
        persisted = False
        log.warning("autoupdate: cannot persist NAIVEPANEL_AUTOUPDATE=0",
                    exc_info=True)
    if ("NAIVEPANEL_AUTOUPDATE" in os.environ
            and "NAIVEPANEL_AUTOUPDATE" not in cfg._CONF_FILE_KEYS):
        return ("Автообновление выключено после отката, но параметр "
                "NAIVEPANEL_AUTOUPDATE задан окружением — после перезапуска "
                "панели оно снова включится; уберите его из окружения.")
    if not persisted:
        return ("Автообновление выключено после отката до перезапуска "
                "панели, но сохранить NAIVEPANEL_AUTOUPDATE=\"0\" в "
                "panel.conf не удалось — после перезапуска оно может снова "
                "включиться. Проверьте panel.conf.")
    return _ROLLBACK_AUTOUPDATE_WARNING


def _rollback_panel_versions() -> list[dict[str, Any]]:
    """Версии панели в backup/: [{version, size, ts}], новые сверху.

    Считаем только каталоги строгого vX.Y.Z — мусорные имена туда не попадают.
    """
    out: list[dict[str, Any]] = []
    try:
        dirs = [d for d in (cfg.PANEL_DIR / "backup").iterdir()
                if d.is_dir() and cfg._TAG_RE.match(d.name)]
    except OSError:
        return out
    for d in dirs:
        size = 0
        try:
            size = sum(f.stat().st_size for f in d.iterdir() if f.is_file())
            ts = int(d.stat().st_mtime)
        except OSError:
            continue
        out.append({"version": d.name, "size": size, "ts": ts})
    out.sort(key=lambda v: _ver_key(v["version"]), reverse=True)
    return out


def _rollback_binary():
    """Возврат naive.previous на место бинарника: проверили — заменили —
    перезапустили, если прокси работал. Синхронно: сеть не нужна, это
    локальный rename, сервер при этом живёт."""
    bprev = NAIVE_PREV_BIN
    if not bprev.is_file():
        abort(404, description="no naive.previous backup — nothing to roll back to")
    try:
        rv = subprocess.run([str(bprev), "--version"], capture_output=True,
                            text=True, timeout=15)  # nosec B603
    except (OSError, subprocess.TimeoutExpired) as exc:
        abort(500, description=f"cannot run backup binary: {exc}")
    out = (rv.stdout or "").strip().splitlines()
    if rv.returncode != 0 or not out:
        abort(500, description="backup binary failed --version check — "
                               "keeping the current one")
    new_ver = out[0].strip()
    prev_tag = _naive_read(NAIVE_PREV_TAG)
    was_active = mon._status()["active"]
    try:
        # тот же rename-паттерн, что обновление: работающий naive доживает
        # свой инод, ETXTBSY не бывает
        placed = cfg.NAIVE_BIN.with_name(cfg.NAIVE_BIN.name + ".new")
        shutil.copy2(bprev, placed)
        placed.chmod(0o755)
        os.replace(placed, cfg.NAIVE_BIN)
        if prev_tag:
            cfg.NAIVE_TAG.write_text(prev_tag + "\n", encoding="utf-8")
        else:
            # тег прошлой версии неизвестен; оставить тег текущей — врать
            # в /api/naive/check, лучше без тега (check возьмёт из бинарника)
            cfg.NAIVE_TAG.unlink(missing_ok=True)
    except OSError as exc:
        abort(500, description=f"cannot restore binary: {exc}")
    _naive_log(f"rollback -> {prev_tag or new_ver}")
    restarted = False
    restart_rc = None
    if was_active and cfg.INIT_SCRIPT.exists():
        with mon._SERVICE_LOCK:
            rst = svc._service("restart")
        restart_rc = rst["rc"]
        restarted = restart_rc == 0  # «перезапущен» = только при rc==0 (REL-05)
        _naive_log(f"service restart rc={restart_rc}")
    warn = _disable_autoupdate_after_rollback()
    _naive_state_write({"phase": "done", "target": prev_tag or new_ver,
                        "finished": time.time(), "version": new_ver,
                        "restarted": restarted, "restart_rc": restart_rc,
                        "rollback": True, "autoupdate_disabled": True})
    log.warning("naive binary rolled back to %s by %s",
                prev_tag or new_ver, request.remote_addr)
    return jsonify({"restored": prev_tag or new_ver, "version": new_ver,
                    "restarted": restarted, "restart_rc": restart_rc,
                    "autoupdate_disabled": True, "warning": warn})


__all__ = [
    "UpdateLaunchError",
    "_download_installer",
    "_ext_operation_running",
    "_spawn_panel_installer",
    "_start_naive_update",
    "_AUTOUPDATE_FIRST_DELAY_S",
    "_tag_failed",
    "_autoupdate_busy",
    "_autoupdate_cycle",
    "_autoupdate_loop",
    "_start_autoupdate",
    "NAIVE_PREV_BIN",
    "NAIVE_PREV_TAG",
    "_ROLLBACK_AUTOUPDATE_WARNING",
    "_disable_autoupdate_after_rollback",
    "_NAIVE_UPDATE_LAUNCH_LOCK",
    "_UPDATE_LAUNCH_LOCK",
    "_backup_panel_files",
    "_boot_id",
    "_http_download",
    "_latest_release",
    "_naive_bin_version",
    "_naive_check_cache",
    "_naive_detect_target",
    "_naive_log",
    "_naive_pick_asset",
    "_naive_read",
    "_naive_release",
    "_naive_state",
    "_naive_state_read",
    "_naive_state_write",
    "_naive_update_worker",
    "_naive_ver_key",
    "_pid_alive",
    "_rollback_binary",
    "_rollback_panel_versions",
    "_start_update_waiter",
    "_update_check_cache",
    "_update_state",
    "_update_state_read",
    "_update_state_write",
    "_untar_xz",
    "_validate_tar_members",
    "_ver_key",
]
