"""Расширения NaivePanel: загрузка panel/ext_<id>.py и изоляция от ядра.

Ядро панели управляет только NaiveProxy и самой панелью. Всё, что меняет
роутер или другое ПО (политики Keenetic, SSH, XKeen, Xray), живёт в
расширениях: их ставят отдельно (install.sh --ext <id>), у каждого свои
подписанные суммы (ext/<id>/SHA256SUMS), и self-update обновляет их тем же
тегом, что и панель.

Расширение — плоские файлы в пакете панели (так их видят бэкап и откат):
  panel/ext_<id>.py            точка входа: EXT и register(ctx)       — обязательно
  panel/ext_<id>_<имя>.py      вспомогательные модули                 — по желанию
  panel/static/ext_<id>.js     UI-скрипт, ядро подключает после app.js — по желанию
  panel/static/ext_<id>.css    стили                                  — по желанию
<id> — [a-z0-9]+: по отсутствию «_» в нём точка входа отличается от
вспомогательного модуля. Контракт (api 1) — docs/EXTENSIONS.md.

Доверие даёт подпись при установке, не загрузчик: расширение — код от root
внутри процесса панели. Задача загрузчика — чтобы сломанное расширение не
унесло панель: ошибка импорта или register() превращается в state=error,
его роуты и скрипт не подключаются, ядро работает дальше.

Кроме загрузки модуль ведёт реестр для UI: какие расширения стоят, какие есть
в каталоге этого релиза (ext/catalog.json в репозитории ставится с ядром как
ext-catalog.json и подписан тем же SHA256SUMS) и что стало с последней
установкой или удалением из UI.
"""
from __future__ import annotations

import importlib
import importlib.util
import json
import logging
import os
import re
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable

from flask import Blueprint, Flask
from flask.blueprints import BlueprintSetupState

from panel import config as cfg
from panel import monitor as mon
from panel import presets as pres
from panel import security as sec
from panel import updates as upd

if TYPE_CHECKING:
    import subprocess

log = logging.getLogger("naivepanel")

API_VERSION = 2
CATALOG_API_VERSION = 1
PACKAGE_DIR = Path(__file__).resolve().parent
_ENTRY_RE = re.compile(r"^ext_([a-z0-9]+)\.py$")
_ID_RE = re.compile(r"^[a-z0-9]+$")
_CONF_KEY_RE = re.compile(r"^NAIVEPANEL_[A-Z0-9_]+$")

STATE_OK, STATE_ERROR, STATE_INCOMPATIBLE = "ok", "error", "incompatible"


class ExtError(Exception):
    """Расширение не соответствует контракту. Текст — для лога и /api/extensions."""


@dataclass
class Extension:
    id: str
    title: str = ""
    version: str = ""
    conf: tuple[str, ...] = ()     # ключи panel.conf, которые расширение читает
    state: str = STATE_OK          # ok | error | incompatible
    error: str | None = None       # только для error / incompatible
    js: str | None = None          # имя файла в panel/static, если есть
    css: str | None = None

    def api(self) -> dict[str, Any]:
        return {"id": self.id, "title": self.title, "version": self.version,
                "state": self.state, "error": self.error}

    def ui(self) -> dict[str, Any]:
        """Для шаблона («Система» → «Расширения»): что подключить у state=ok и
        как объяснить остальные состояния."""
        return {"id": self.id, "title": self.title, "version": self.version,
                "state": self.state, "error": self.error, "js": self.js, "css": self.css}


class ExtContext:
    """API ядра для расширения (контракт api 1). Замораживается вместе с контрактом.

    Всё связывается поздно, через модули-владельцы (sec, pres, cfg): патчи тестов
    на `app.sec.*` и т.п. действуют и внутри расширений.
    """

    def __init__(self, ext_id: str, conf_keys: tuple[str, ...], blueprint: Blueprint) -> None:
        self._id = ext_id
        self._conf = frozenset(conf_keys)
        self._bp = blueprint
        self.log = logging.getLogger(f"naivepanel.ext.{ext_id}")

    @property
    def id(self) -> str:
        return self._id

    @property
    def panel_dir(self) -> Path:
        """Каталог панели: сюда расширение кладёт свои файлы состояния."""
        return cfg.PANEL_DIR

    def route(self, rule: str, **options: Any) -> Callable[[Any], Any]:
        """Декоратор роута. Пути — только внутри /api/ext/<id>/…: auth, CSRF,
        Host-allowlist и заголовки расширение получает те же, что ядро."""
        prefix = f"/api/ext/{self._id}"
        if rule != prefix and not rule.startswith(prefix + "/"):
            raise ExtError(f"{self._id}: route {rule!r} is outside {prefix}/")
        return self._bp.route(rule, **options)

    def audit(self, event: str, **fields: Any) -> None:
        """Запись в audit.jsonl: каждое действие расширения — событие в журнале."""
        sec._audit(event, **fields)

    def save_json(self, path: Path, data: Any) -> None:
        """Атомарно записать JSON с правами 0600 (секреты и состояние)."""
        pres._save_json(path, data)

    def conf(self, key: str, default: str = "") -> str:
        """Настройка расширения: env > panel.conf > default. Ключ обязан быть
        объявлен в EXT['conf'] — иначе это опечатка в коде расширения."""
        if key not in self._conf:
            raise ExtError(f"{self._id}: {key} is not declared in EXT['conf']")
        if key in os.environ:
            return os.environ[key]
        return cfg._CONF_RAW.get(key, default)


def entry_files(pkg_dir: Path | None = None) -> list[Path]:
    """Точки входа panel/ext_<id>.py по алфавиту id. Вспомогательные модули
    ext_<id>_<имя>.py в список не попадают: в их id есть «_»."""
    base = PACKAGE_DIR if pkg_dir is None else Path(pkg_dir)
    try:
        names = sorted(os.listdir(base))
    except OSError:
        return []
    return [base / name for name in names if _ENTRY_RE.match(name)]


def installed_ids(pkg_dir: Path | None = None) -> list[str]:
    """id расширений, чьи файлы стоят в пакете, — любое состояние, не только ok.

    Так self-update знает, что обновлять (install.sh --ext): расширение,
    не загрузившееся, тоже должно получить свежие файлы.
    """
    return [_ENTRY_RE.match(path.name).group(1) for path in entry_files(pkg_dir)]


def _import_entry(ext_id: str, path: Path) -> Any:
    """Импорт точки входа как panel.ext_<id> по любому пути (тесты — из tmp).

    Модуль с этим именем уже загружен и путь тот же — reload того же объекта:
    повторная загрузка панели в тестах сбрасывает состояние расширения, а
    ссылки на модуль (патчи monkeypatch) остаются действительными.
    """
    name = f"panel.ext_{ext_id}"
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ExtError(f"cannot load {path}")
    module = sys.modules.get(name)
    if module is not None and getattr(module, "__file__", None) == str(path):
        return importlib.reload(module)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    try:
        spec.loader.exec_module(module)
    except BaseException:
        sys.modules.pop(name, None)
        raise
    return module


def _manifest(ext: Extension, module: Any, path: Path) -> dict[str, Any]:
    manifest = getattr(module, "EXT", None)
    if not isinstance(manifest, dict):
        raise ExtError(f"{path.name}: EXT manifest is missing")
    if manifest.get("id") != ext.id:
        raise ExtError(f"{path.name}: EXT['id'] must be {ext.id!r}")
    api = manifest.get("api")
    title, version = manifest.get("title"), manifest.get("version")
    if not isinstance(title, str) or not isinstance(version, str):
        raise ExtError(f"{path.name}: EXT['title'] and EXT['version'] must be strings")
    title, version = title.strip(), version.strip()
    if not title or not version:
        raise ExtError(f"{path.name}: EXT needs non-empty title and version")
    if len(title) > 80 or len(version) > 32:
        raise ExtError(f"{path.name}: EXT title is limited to 80 and version to 32 characters")
    # имя и версия — до проверки api: несовместимому расширению register() не
    # звоним, а в «Системе» должно быть видно, что именно не подошло
    ext.title, ext.version = title, version
    # conf читаем тоже до проверки api: ключи установленного расширения — не
    # опечатки в panel.conf, даже если оно не загрузилось по версии контракта
    conf = manifest.get("conf") or ()
    well_formed = isinstance(conf, (list, tuple)) and all(
        isinstance(k, str) and _CONF_KEY_RE.match(k) for k in conf)
    ext.conf = tuple(conf) if well_formed else ()
    if type(api) is not int or api != API_VERSION:
        ext.state = STATE_INCOMPATIBLE
        raise ExtError(f"{path.name}: api {api!r}, this panel supports api {API_VERSION}")
    if not well_formed:
        raise ExtError(f"{path.name}: EXT['conf'] must be a tuple of NAIVEPANEL_* keys")
    return manifest


class _RuleRecorder:
    """Приложение-пустышка для BlueprintSetupState: запоминает вызовы add_url_rule,
    которые blueprint адресует настоящему приложению."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def add_url_rule(self, rule: str, endpoint: str | None = None,
                     view_func: Callable[..., Any] | None = None, **options: Any) -> None:
        self.calls.append((rule, {"endpoint": endpoint, "view_func": view_func, **options}))


def _dry_run(app: Flask, blueprint: Blueprint) -> None:
    """Прогнать роуты blueprint на отдельном приложении, не трогая app.

    Flask добавляет правило в url_map раньше, чем сверяет уникальность
    endpoint'а, поэтому сбой посреди register_blueprint оставил бы в приложении
    половину API расширения. Здесь те же вызовы (собранные самим
    BlueprintSetupState) выполняются на пустом приложении с теми же
    конвертерами: любая ошибка всплывает до первого изменения настоящего
    приложения. Остальные настройки карты на ошибки при добавлении правил не
    влияют, а их набор меняется от версии Werkzeug к версии — не копируем.
    """
    recorder = _RuleRecorder()
    state = BlueprintSetupState(blueprint=blueprint, app=recorder, options={},
                                first_registration=True)
    for deferred in blueprint.deferred_functions:
        deferred(state)
    # имя — уже импортированный модуль загрузчика: Flask ищет корень по
    # import_name и для незнакомого составного имени импортирует родительский
    # пакет. Прод стартует как `python naivepanel.py` (модуля naivepanel в
    # sys.modules нет), и имя вроде «naivepanel.…» импортировало бы точку входа
    # второй раз — панель падала на старте (Docker E2E, 2026-12-19)
    probe = Flask(__name__, static_folder=None)
    probe.url_map.converters.update(app.url_map.converters)
    for rule, options in recorder.calls:
        probe.add_url_rule(rule, **options)


def _load(app: Flask, ext_id: str, path: Path) -> Extension:
    """Одно расширение: импорт, манифест, register(). Любой сбой — state, не исключение."""
    ext = Extension(id=ext_id)
    try:
        if not _ID_RE.match(ext_id):
            raise ExtError(f"bad extension id {ext_id!r}")
        module = _import_entry(ext_id, path)
        _manifest(ext, module, path)
        register = getattr(module, "register", None)
        if not callable(register):
            raise ExtError(f"{path.name}: register(ctx) is missing")
        blueprint = Blueprint(f"ext_{ext_id}", __name__)
        register(ExtContext(ext_id, ext.conf, blueprint))
        # роуты попадают в приложение только после успешной регистрации, и все
        # сразу: сначала сухой прогон (сбой посреди регистрации не оставляет
        # половины API), затем настоящая регистрация
        _dry_run(app, blueprint)
        app.register_blueprint(blueprint)
        static = path.parent / "static"
        ext.js = f"ext_{ext_id}.js" if (static / f"ext_{ext_id}.js").is_file() else None
        ext.css = f"ext_{ext_id}.css" if (static / f"ext_{ext_id}.css").is_file() else None
    except SystemExit as exc:
        # sys.exit() из расширения — его ошибка, а не выход панели
        ext.state = STATE_ERROR
        ext.error = f"SystemExit: {exc.code}"[:300]
        log.error("extension %s called sys.exit(): %r", ext_id, exc.code)
    except Exception as exc:  # расширение не должно ронять панель
        if ext.state != STATE_INCOMPATIBLE:
            ext.state = STATE_ERROR
        ext.error = f"{type(exc).__name__}: {exc}"[:300]
        log.error("extension %s is not loaded: %s", ext_id, ext.error, exc_info=True)
    return ext


_LOADED: list[Extension] = []


def load_all(app: Flask, entries: list[Path] | None = None) -> list[Extension]:
    """Загрузить все расширения и подключить к приложению. Вызывается один раз
    при создании app; повторный вызов — на новом app (reload панели в тестах)."""
    out: list[Extension] = []
    for path in (entry_files() if entries is None else entries):
        match = _ENTRY_RE.match(path.name)
        if match:
            out.append(_load(app, match.group(1), path))
    _LOADED[:] = out
    return list(_LOADED)


def loaded() -> list[Extension]:
    return list(_LOADED)


def api_list() -> list[dict[str, Any]]:
    return [ext.api() for ext in _LOADED]


def ui_list() -> list[dict[str, Any]]:
    """Все найденные расширения — для шаблона. Скрипт и стили заполнены только у
    загрузившихся: не подключившееся расширение в «Системе» видно, но не работает."""
    return [ext.ui() for ext in _LOADED]


def claimed_conf() -> set[str]:
    """Ключи panel.conf, объявленные расширениями: ядро не считает их опечатками."""
    return {key for ext in _LOADED for key in ext.conf}


# --- Каталог релиза: что можно поставить из UI --------------------------------

def _text(value: Any, limit: int) -> str:
    return value.strip()[:limit] if isinstance(value, str) else ""


def parse_catalog(raw: str) -> tuple[list[dict[str, Any]], str | None]:
    """Разобрать ext/catalog.json: (записи, ошибка или None).

    Формат каталога версионируется отдельно от api расширений
    (CATALOG_API_VERSION): смена контракта расширений не ломает каталог.
    """
    try:
        data = json.loads(raw)
    except ValueError:
        return [], "catalog file is not valid JSON"
    if isinstance(data, dict) and (type(data.get("api")) is not int
                                   or data.get("api") != CATALOG_API_VERSION):
        return [], f"catalog has unsupported api: {data.get('api')!r}"
    items = data.get("extensions") if isinstance(data, dict) else None
    if not isinstance(items, list):
        return [], "catalog has no extensions list"
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in items:
        ext_id = item.get("id") if isinstance(item, dict) else None
        title = item.get("title") if isinstance(item, dict) else None
        if not isinstance(ext_id, str) or not _ID_RE.match(ext_id) or ext_id in seen:
            return [], f"catalog has a bad or duplicate id: {ext_id!r}"
        if not isinstance(title, str) or not title.strip():
            return [], f"catalog entry {ext_id!r} has no title"
        version = item.get("version") if isinstance(item, dict) else None
        if (not isinstance(version, str) or not version.strip()
                or len(version.strip()) > 32):
            return [], f"catalog entry {ext_id!r} has bad version: {version!r}"
        seen.add(ext_id)
        out.append({"id": ext_id, "title": _text(title, 80),
                    "version": version.strip(),
                    "summary": _text(item.get("summary"), 200),
                    "requires": _text(item.get("requires"), 120)})
    return out, None


def catalog() -> tuple[list[dict[str, Any]], str | None]:
    """Расширения этого релиза из ext-catalog.json: (записи, ошибка или None).

    Файл ставится вместе с ядром и проверен установщиком той же подписью, что
    и ядро. Здесь он всё равно читается как данные: любая ошибка формы даёт
    пустой каталог с причиной — панель предлагает только то, что описано
    правильно, и никогда не падает на содержимом файла.
    """
    try:
        raw = cfg.EXT_CATALOG.read_text(encoding="utf-8")
    except OSError:
        return [], "catalog file is missing"
    except UnicodeError:                 # битые байты UTF-8 — как нечитаемый JSON
        return [], "catalog file is not valid JSON"
    return parse_catalog(raw)


def catalog_entry(ext_id: str) -> dict[str, Any] | None:
    """Запись каталога по id или None — расширения нет в этом релизе."""
    entries, error = catalog()
    if error:
        return None
    return next((entry for entry in entries if entry["id"] == ext_id), None)


# --- Установка и удаление из UI: состояние операции между процессами панели ----
# Установщик в конце перезапускает панель, поэтому «running» записывает один
# процесс, а закрывает — уже следующий (по файлам на диске). Код возврата
# умершего установщика успевает записать waiter — как у обновления панели.

_OP_LOCK = threading.RLock()
_OP_WAITERS: set[tuple[int, float]] = set()
_OP_KEEP_S = 60 * 60          # закрытая операция остаётся видна в UI час


def op_read() -> dict[str, Any]:
    try:
        st = json.loads(cfg.EXT_OP_STATE.read_text(encoding="utf-8"))
        return st if isinstance(st, dict) else {}
    except (OSError, ValueError):
        return {}


def op_write(st: dict[str, Any]) -> None:
    try:
        pres._save_json(cfg.EXT_OP_STATE, st)
    except OSError as exc:    # state не критичен: файлы расширения важнее
        log.warning("cannot write %s: %s", cfg.EXT_OP_STATE, exc)


def _op_went_well(st: dict[str, Any]) -> bool:
    """Файлы сходятся с операцией: для пакета — по каждому id (id — все через запятую)."""
    installed = set(installed_ids())
    if st.get("op") == "apply":
        return (all(ext_id in installed for ext_id in (st.get("install") or []))
                and not any(ext_id in installed for ext_id in (st.get("remove") or [])))
    ids = st.get("ids") or [st.get("id")]
    if st.get("op") == "install":
        return all(ext_id in installed for ext_id in ids)
    return not any(ext_id in installed for ext_id in ids)


def op_state() -> dict[str, Any]:
    """Состояние операции с расширением и её самодиагностика — как у обновления.

    «running» от другого процесса панели закрывается по файлам: файлы на месте
    (для удаления — отсутствуют) — «done». Умерший установщик распознаём по
    pid: если его исход не сходится с файлами — «failed»; код возврата добавляет
    waiter. Перезагрузка роутера обрывает операцию; запись без живого pid
    протухает через _UPDATE_STALE_S и больше не блокирует новую.
    """
    with _OP_LOCK:
        st = op_read()
        if st.get("phase") == "running":
            key = (st.get("pid"), st.get("started"))
            if st.get("boot_id") and (current_boot := upd._boot_id()) \
                    and st["boot_id"] != current_boot:
                st.update(phase="failed", finished=time.time(),
                          error="interrupted by router reboot")
                op_write(st)
            elif st.get("panel_pid") != os.getpid() and _op_went_well(st):
                st.update(phase="done", finished=time.time())
                op_write(st)
            elif not upd._pid_alive(st.get("pid")) and key not in _OP_WAITERS:
                st.update(phase="done" if _op_went_well(st) else "failed",
                          finished=time.time(),
                          error=None if _op_went_well(st) else
                          "installer finished, but the extension files are not as expected")
                st.pop("exit_code", None)
                op_write(st)
            elif time.time() - float(st.get("started") or 0) > cfg._UPDATE_STALE_S:
                st["stale"] = True
        elif st.get("phase") in ("done", "failed") \
                and time.time() - float(st.get("finished") or 0) > _OP_KEEP_S:
            st = {}             # старый результат больше не показываем
        return st


def op_waiter(proc: "subprocess.Popen", started: float) -> None:
    """Дождаться своего установщика и сохранить код его сбоя."""
    key = (proc.pid, started)

    def wait() -> None:
        try:
            rc = proc.wait()
            if rc == 0:
                return
            with _OP_LOCK:
                st = op_read()
                if (st.get("phase") == "running" and st.get("pid") == proc.pid
                        and st.get("started") == started):
                    st.update(phase="failed", finished=time.time(), exit_code=rc,
                              error=f"installer exited with code {rc}")
                    op_write(st)
        finally:
            with _OP_LOCK:
                _OP_WAITERS.discard(key)

    with _OP_LOCK:
        _OP_WAITERS.add(key)
    threading.Thread(target=wait, name=f"panel-ext-{proc.pid}", daemon=True).start()


def op_view() -> dict[str, Any] | None:
    """Операция для UI; у неудачной — хвост лога установщика с причиной."""
    st = op_state()
    if not st.get("phase"):
        return None
    view = {key: st.get(key) for key in
            ("phase", "op", "id", "ids", "target", "started", "finished", "exit_code", "error",
             "stale")}
    if st.get("op") == "apply":
        view["install"] = list(st.get("install") or [])
        view["remove"] = list(st.get("remove") or [])
    # запись, сделанная до пакетных операций, жила с одним id: список — из него
    raw_ids = st.get("ids")
    if not raw_ids and st.get("op") == "apply":
        raw_ids = list(st.get("install") or []) + list(st.get("remove") or [])
    view["ids"] = list(raw_ids or ([st["id"]] if st.get("id") else []))
    if st.get("phase") == "failed":
        view["log_tail"] = mon._tail_path(cfg.UPDATE_LOG, 12)
    return view


def overview() -> dict[str, Any]:
    """Всё для блока «Расширения»: что стоит, что можно поставить, что пора
    обновить/починить, идущая операция."""
    entries, error = catalog()
    installed = set(installed_ids())
    by_id = {} if error else {entry["id"]: entry for entry in entries}
    installed_items: list[dict[str, Any]] = []
    for item in api_list():
        entry = by_id.get(item["id"]) or {}
        installed_items.append({**item,
                                "summary": entry.get("summary", ""),
                                "requires": entry.get("requires", "")})
    loaded_by_id = {ext.id: ext for ext in _LOADED}
    updates: list[dict[str, Any]] = []
    if not error:
        for entry in entries:
            if entry["id"] not in installed:
                continue
            ext = loaded_by_id.get(entry["id"])
            if ext is not None and ext.state == STATE_OK \
                    and ext.version == entry["version"]:
                continue
            updates.append({
                "id": entry["id"],
                "title": entry["title"],
                "version": entry["version"],
                "installed_version": ext.version if ext is not None else "",
                "state": ext.state if ext is not None else STATE_ERROR,
            })
    return {"installed": installed_items,
            "available": [entry for entry in entries if entry["id"] not in installed],
            "updates": updates,
            "catalog_error": error,
            "operation": op_view()}


def release_changes(tag: str) -> dict[str, Any] | None:
    """Что изменится для расширений в релизе `tag` — предпросмотр для UI.

    Каталог будущего тега читается по HTTPS как данные и только показывается:
    ставить/обновлять по нему нельзя (это делает подписанный каталог уже
    установленной панели). Сеть или форма каталога недоступны — None, проверка
    обновления панели от этого не ломается.
    """
    url = f"{cfg.UPDATE_RAW_BASE}/{cfg.UPDATE_REPO}/{tag}/ext/catalog.json"
    try:
        raw = mon._http_get(url)
    except (RuntimeError, OSError, UnicodeError):
        return None
    entries, error = parse_catalog(raw)
    if error:
        return None
    installed = set(installed_ids())
    loaded_by_id = {ext.id: ext for ext in _LOADED}
    new: list[dict[str, Any]] = []
    updated: list[dict[str, Any]] = []
    for entry in entries:
        ext_id = entry["id"]
        if ext_id not in installed:
            new.append({"id": ext_id, "title": entry["title"], "version": entry["version"]})
            continue
        ext = loaded_by_id.get(ext_id)
        if ext is not None and ext.state == STATE_OK and ext.version == entry["version"]:
            continue
        updated.append({"id": ext_id, "title": entry["title"],
                        "from": ext.version if ext is not None else "",
                        "to": entry["version"]})
    return {"new": new, "updated": updated}


__all__ = [
    "API_VERSION", "CATALOG_API_VERSION", "PACKAGE_DIR", "ExtContext", "ExtError",
    "Extension", "STATE_ERROR", "STATE_INCOMPATIBLE", "STATE_OK",
    "api_list", "catalog", "catalog_entry", "claimed_conf", "entry_files",
    "installed_ids", "load_all", "loaded", "op_read", "op_state", "op_view",
    "op_waiter", "op_write", "overview", "parse_catalog", "release_changes",
    "ui_list",
]
