"""Flask-приложение NaivePanel: фабрика app, error-хелпер и все роуты.

Шаг 7/7 модульного разделения (ARCH-01), финальный: сюда сошлись все
HTTP-маршруты; логика живёт в модулях пакета (cfg/sec/pres/svc/mon/upd),
роуты только валидируют вход, вызывают владельцев и формируют ответы.
naivepanel.py остаётся тонким entrypoint-ом (шим reload + log-trim +
_serve/main).

Патчи тестов — на модулях-владельцах (app.mon._proxy_running и т.п.),
не на функциях роутов.
"""

import json
import os
import queue
import shutil
import socket
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

from flask import (Flask, Response, abort, g, jsonify, make_response,
                   render_template, request)
from werkzeug.exceptions import HTTPException

from panel import config as cfg
from panel import extensions as ext
from panel import listeners as lst
from panel import monitor as mon
from panel import presets as pres
from panel import security as sec
from panel import service as svc
from panel import updates as upd

# --- Flask app ------------------------------------------------------------

# Имя "naivepanel" — осознанно: app.logger = тот же логгер, что во
# всех модулях пакета. template_folder — от каталога панели (panel/
# app.py смотрит на ../templates), не от root_path по import_name.
# static — panel/static: JS/CSS отделены от HTML (ARCH-03), чтобы
# отдавать их с дальним кэшем (?v=APP_VERSION бьёт кэш при обновлении).
app = Flask("naivepanel",
            template_folder=str(Path(__file__).resolve().parent.parent
                                  / "templates"),
            static_folder=str(Path(__file__).resolve().parent / "static"),
            static_url_path="/static")
# Конфиги крошечные — гигантский PUT иначе ронял бы память роутера
app.config["MAX_CONTENT_LENGTH"] = 256 * 1024

# --- Расширения --------------------------------------------------------------
# Здесь ядро заканчивается: всё, что меняет роутер или другое ПО, — расширения
# panel/ext_<id>.py (docs/EXTENSIONS.md). Загружаются до первого запроса;
# сломанное расширение остаётся в списке с state=error и не мешает панели.
_EXTENSIONS = ext.load_all(app)

# Опечатки в panel.conf не должны молча теряться (NIVEPANEL_BIND и т.п.).
# Ключи, объявленные расширениями (EXT['conf']), — не опечатки.
for _k in sorted(set(cfg._CONF_SKIPPED) - ext.claimed_conf()):
    app.logger.warning("panel.conf: ignoring unknown key %r", _k)


@app.errorhandler(HTTPException)
def _api_json_errors(exc: HTTPException):
    """Ошибки под /api/* — JSON, а не HTML-страница Flask.

    Фронтенд парсит тело ответа и показывает `error` в плашке; сырой HTML
    там выглядел мусором.
    """
    if request.path.startswith("/api/"):
        msg = exc.description or exc.name
        return jsonify({"error": msg, "description": msg}), exc.code
    return exc


# --- Security: хуки auth/CSRF/CSP (логика — panel/security.py) ----------------
# Порядок регистрации воспроизводит исходный: nonce раньше Host-allowlist
# (nonce нужен и на 403-ответах), host/fail-closed/CSRF раньше auth.
def _inject_app_version() -> dict[str, str]:
    """Версия для версионирования статики (?v= бьёт кэш при self-update)."""
    return {"app_version": cfg.APP_VERSION}


app.after_request(sec._security_headers)
app.before_request(sec._make_csp_nonce)
app.context_processor(sec._inject_csp_nonce)
app.context_processor(_inject_app_version)
app.before_request(sec._enforce_host_allowlist)
app.before_request(sec._reject_unauthenticated_exposure)
app.before_request(sec._csrf_protect)
app.before_request(sec._require_auth)


@app.after_request
def _static_cache_headers(resp: Response) -> Response:
    """Статика не меняется внутри версии — кэш на год, сброс кэша через ?v=."""
    if request.path.startswith("/static/"):
        if resp.status_code == 200:
            resp.headers["Cache-Control"] = "public, max-age=31536000, immutable"
        else:
            # 401 на статике не должен попадать в общий кэш на год
            resp.headers["Cache-Control"] = "no-store"
    return resp


app.after_request(sec._issue_session_cookie)


# --- Routes ---------------------------------------------------------------

@app.route("/")
def index() -> Response:
    # no-cache: браузер обязан ревалидировать HTML — после self-restart
    # (location.reload) Safari/др. не должны отдать эвристически закэшированную
    # старую версию панели.
    resp = make_response(render_template("index.html", extensions=ext.ui_list()))
    resp.headers["Cache-Control"] = "no-cache"
    return resp


@app.route("/api/status")
def api_status():
    return jsonify(mon._status())


@app.route("/api/extensions")
def api_extensions():
    """Реестр расширений для блока «Расширения» в «Системе».

    `installed` — то, что загрузчик нашёл в panel/ext_<id>.py: state=ok только
    у тех, чьи роуты подключены и чей скрипт ядро отдал странице; остальные — с
    причиной, чтобы неисправность была видна, а не молчала. `available` —
    расширения из каталога этого релиза, которых ещё нет; `operation` —
    установка или удаление из UI, если они идут или только что кончились.
    """
    resp = jsonify(ext.overview())
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.route("/proxy.pac")
def proxy_pac():
    """PAC-файл для устройств LAN (3.1): прокси = listen активного пресета.

    Публичный путь (cfg._PUBLIC_GET_PATHS): устройства не могут предъявить
    HTTP Basic, поэтому роут освобождён от _require_auth; Host-allowlist
    (анти-DNS-rebinding) и SEC-01 fail-closed продолжают действовать.
    Хост из Host-заголовка подставляется вместо listen на 0.0.0.0/:: —
    устройство достигнет прокси по адресу, по которому получило сам PAC.
    `?direct=1` добавляет DIRECT в конец (фолбэк «если прокси упал — ходить
    напрямую»; без параметра падение прокси = явная ошибка соединения).
    """
    direct = request.args.get("direct") in ("1", "true")
    body = mon._pac_body(request.host, direct)
    resp = Response(body, mimetype="application/x-ns-proxy-autoconfig")
    resp.headers["Cache-Control"] = "no-cache"  # пресет переключился — PAC другой
    return resp


@app.route("/api/system-settings")
def api_system_settings_get():
    """Безопасные ручки panel.conf для UI: схема, значения, источник."""
    resp = jsonify(cfg._system_settings_payload())
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.route("/api/system-settings", methods=["PUT"])
def api_system_settings_put():
    """Сохранение безопасных ручек panel.conf (только изменённые ключи)."""
    data = request.get_json(silent=True)
    values = data.get("values") if isinstance(data, dict) else None
    if not isinstance(values, dict) or not values:
        abort(400, description="values must be a non-empty object")
    try:
        payload = cfg._system_settings_save(values)
    except ValueError as exc:
        abort(400, description=str(exc))
    sec._audit("settings.update", keys=",".join(sorted(values)))
    resp = jsonify(payload)
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.route("/api/notify")
def api_notify_get():
    cfgd = mon._notify_snapshot()
    channel = mon._notify_channel(cfgd)
    bot = mon._bot_cache.get(cfgd["token"], (None, 0.0))[0] if cfgd["token"] else None
    return jsonify({
        "channel": channel,
        "enabled": channel is not None,
        "telegram": {"configured": bool(cfgd["token"] and cfgd["chat"]),
                     "chat_id": cfgd["chat"], "bot": bot},
        "pending": len(mon._notify_pending_all()),
    })


@app.route("/api/notify/telegram", methods=["POST"])
def api_notify_telegram_save():
    global _notify_test_last
    sec._require_local_or_auth()
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        data = {}
    token = str(data.get("token") or "").strip()
    chat = str(data.get("chat_id") or "").strip()
    cfgd = mon._notify_snapshot()
    if not token and not (cfgd["token"] and cfgd["chat"]):
        abort(400, description="bot token is required")
    if token and not mon._TG_TOKEN_RE.match(token):
        abort(400, description="bot token format looks wrong (123456:ABC…)")
    if not mon._TG_CHAT_RE.match(chat):
        abort(400, description="chat_id must be numeric or @channel")

    updates: dict[str, str | None] = {"NAIVEPANEL_TG_CHAT": chat}
    if token:
        updates["NAIVEPANEL_TG_TOKEN"] = token
    warning = None
    shadowed = [k for k in updates
                if k in os.environ and k not in cfg._CONF_FILE_KEYS]
    if shadowed:
        warning = ("значение задано через окружение — после рестарта "
                   "оно переопределит сохранённое")
    cfg._conf_upsert(updates)
    with mon._notify_lock:
        if token:
            mon._notify_cfg["token"] = token
        mon._notify_cfg["chat"] = chat
        _notify_test_last = 0.0  # новый канал — тест сразу разрешён
    mon._bot_cache.pop(token, None)
    if cfgd["token"]:
        mon._bot_cache.pop(cfgd["token"], None)
    bot = mon._tg_bot_name(token or cfgd["token"])
    app.logger.info("notify: telegram configured by %s", request.remote_addr)
    sec._audit("notify.telegram", enabled=bool(token or cfgd["token"]),
               chat=chat)
    return jsonify({"ok": True, "channel": mon._notify_channel(),
                    "telegram": {"configured": True, "chat_id": chat,
                                 "bot": bot},
                    "warning": warning})


@app.route("/api/notify/telegram", methods=["DELETE"])
def api_notify_telegram_delete():
    global _notify_test_last
    sec._require_local_or_auth()
    updates: dict[str, str | None] = {"NAIVEPANEL_TG_TOKEN": None,
                                      "NAIVEPANEL_TG_CHAT": None}
    shadowed = [k for k in updates
                if k in os.environ and k not in cfg._CONF_FILE_KEYS]
    warning = None
    if shadowed:
        warning = ("токен задан через окружение — после рестарта он снова "
                   "включится; уберите его из init-скрипта")
    cfg._conf_upsert(updates)
    with mon._notify_lock:
        mon._notify_cfg["token"] = ""
        mon._notify_cfg["chat"] = ""
        _notify_test_last = 0.0  # после удаления тест не должен троттлиться
    mon._bot_cache.clear()
    if mon._notify_channel() is None:
        # Telegram был единственным путём доставки — очередь и файл больше
        # некуда деть. Если настроен webhook, всё остаётся: события доставимы.
        while True:
            try:
                mon._notify_queue.get_nowait()
            except queue.Empty:
                break
        try:
            mon.NOTIFY_PENDING.unlink()
        except OSError:
            pass
    app.logger.info("notify: telegram disabled by %s", request.remote_addr)
    sec._audit("notify.telegram", enabled=False)
    return jsonify({"ok": True, "channel": mon._notify_channel(),
                    "warning": warning})


_NOTIFY_TEST_MIN = 5.0
_notify_test_last = 0.0


@app.route("/api/notify/test", methods=["POST"])
def api_notify_test():
    global _notify_test_last
    sec._require_local_or_auth()
    if mon._notify_channel() is None:
        abort(409, description="уведомления не настроены")
    now = time.monotonic()
    with mon._notify_lock:
        if now - _notify_test_last < _NOTIFY_TEST_MIN:
            abort(429, description="тестовое сообщение можно отправлять "
                                   "не чаще одного раза в "
                                   f"{int(_NOTIFY_TEST_MIN)} секунд")
        _notify_test_last = now
    ok, err = mon._notify_send("test", "NaivePanel: тестовое уведомление",
                           detail=True)
    if not ok:
        abort(502, description=f"delivery failed: {err}")
    sec._audit("notify.test")
    return jsonify({"ok": True})


@app.route("/api/configs")
def api_configs_list():
    resp = jsonify(pres._list_presets())
    resp.headers["Cache-Control"] = "no-store"  # список не должен кешироваться
    return resp


@app.route("/api/configs/<name>", methods=["GET"])
def api_configs_get(name: str):
    if not cfg.NAME_RE.match(name):
        abort(400, description="invalid name")
    cfgd = pres._load_json(cfg.CONF_D / f"{name}.json")
    resp = jsonify(pres._for_edit(cfgd))
    # username и структура ответа не для кеша (SEC-02)
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.route("/api/configs/parse", methods=["POST"])
def api_configs_parse():
    """Строка подключения → поля редактора («→ пресет» в UI, 3.2).

    Разложение делает сервер одним парсером (pres.parse_connection_uri):
    правила идентичны чтению конфигов — креды до последнего `@`,
    percent-декодирование. Ответ может содержать пароль из ТЕЛА ЗАПРОСА
    (ввод пользователя, не хранимый секрет) — no-store, как у config-GET.
    """
    data = request.get_json(silent=True) or {}
    resp = jsonify(pres.parse_connection_uri(str(data.get("uri") or "")))
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.route("/api/configs", methods=["POST"])
def api_configs_create():
    data = request.get_json(silent=True) or {}
    with pres._PRESET_LOCK:
        name = (data.get("name") or "").strip()
        if not cfg.NAME_RE.match(name):
            abort(400, description="invalid name")
        if name in cfg.RESERVED_NAMES:
            abort(400, description=f"name {name!r} is reserved")
        cfgd = pres._build_payload(data)
        pres._validate_cfg(cfgd, name)
        path = cfg.CONF_D / f"{name}.json"
        if path.exists():
            abort(409, description=f"preset {name!r} already exists")
        cfg._ensure_dirs()
        pres._save_json(path, cfgd)
    sec._audit("preset.create", name=name)
    return jsonify({"name": name, "saved": True}), 201


@app.route("/api/configs/<name>", methods=["PUT"])
def api_configs_update(name: str):
    data = request.get_json(silent=True) or {}
    result = mon._update_preset(name, data)
    sec._audit("preset.update", name=result["name"],
               previous_name=result["previous_name"], renamed=result["renamed"])
    return jsonify(result)


@app.route("/api/configs/<name>", methods=["DELETE"])
def api_configs_delete(name: str):
    with pres._PRESET_LOCK:
        if not cfg.NAME_RE.match(name):
            abort(400, description="invalid name")
        if pres._active_name() == name:
            abort(409, description="cannot delete active preset")
        path = cfg.CONF_D / f"{name}.json"
        if not path.exists():
            abort(404, description=f"preset {name!r} not found")
        path.unlink()
        # цепочка фейловера не должна ссылаться ни на удалённый пресет, ни на
        # прочие stale-имена: mon._load_failover_conf уже отфильтровывает всё, чего
        # нет в conf.d. Пишем нормализованный конфиг только если он отличается
        # от сырых значений — иначе не трогаем файл (в т.ч. битый).
        with mon._FAILOVER_LOCK:
            try:
                raw = json.loads(cfg.FAILOVER_CONF.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                raw = None
            if isinstance(raw, dict):
                conf = mon._load_failover_conf()
                stored = {"enabled": raw.get("enabled"),
                          "chain": raw.get("chain"),
                          "auto_return": raw.get("auto_return")}
                if conf != stored:
                    try:
                        pres._save_json(cfg.FAILOVER_CONF, conf)
                    except OSError as exc:
                        app.logger.warning(
                            "failover cleanup after deleting %s failed: %s",
                            name, exc)
    sec._audit("preset.delete", name=name)
    return jsonify({"name": name, "deleted": True})


@app.route("/api/configs/<name>/activate", methods=["POST"])
def api_configs_activate(name: str):
    result = mon._activate_preset(name)
    sec._audit("preset.activate", name=name)
    return jsonify(result)


@app.route("/api/configs/<name>/duplicate", methods=["POST"])
def api_configs_duplicate(name: str):
    """Копия пресета целиком, server-side — включая пароль.

    Через UI (GET → форма → POST) пароль не переносится: GET его не отдаёт,
    а create требует креды для host-only upstream. Копирование файла на
    сервере сохраняет работоспособный конфиг без повторного ввода секрета.

    Имя копии — необязательное поле `name` в теле. Правила те же, что у
    create; без поля — name-copy, name-copy2… Копия самостоятельна: в active
    и цепочку фейловера она не попадает автоматически.
    """
    data = request.get_json(silent=True)
    with pres._PRESET_LOCK:
        if not cfg.NAME_RE.match(name):
            abort(400, description="invalid name")
        src = cfg.CONF_D / f"{name}.json"
        if not src.exists():
            abort(404, description=f"preset {name!r} not found")
        cfgd = pres._load_json(src)
        cfgd, _ = lst.apply_to_preset(cfgd)
        wanted = data.get("name") if isinstance(data, dict) else None
        if wanted is not None and not isinstance(wanted, str):
            abort(400, description="invalid name")
        candidate = (wanted or "").strip()
        if candidate:
            if not cfg.NAME_RE.match(candidate):
                abort(400, description="invalid name")
            if candidate in cfg.RESERVED_NAMES:
                abort(400, description=f"name {candidate!r} is reserved")
            if (cfg.CONF_D / f"{candidate}.json").exists():
                abort(409, description=f"preset {candidate!r} already exists")
        else:
            # имя копии: name-copy, при занятости name-copy2, name-copy3…
            # cfg.NAME_RE допускает 64 символа — урезаем базу, чтобы суффикс влез
            base = f"{name}-copy"[:58]
            candidate, n = base, 2
            while (cfg.CONF_D / f"{candidate}.json").exists():
                if n > 99:
                    abort(409, description=f"too many copies of {name!r}")
                candidate = f"{base}{n}"
                n += 1
        pres._save_json(cfg.CONF_D / f"{candidate}.json", cfgd)
    sec._audit("preset.duplicate", name=candidate, copied_from=name)
    return jsonify({"name": candidate, "copied_from": name}), 201


@app.route("/api/configs/<name>/reveal", methods=["POST"])
def api_configs_reveal(name: str):
    """Сохранённый пароль upstream — по явному действию («показать» в редакторе).

    GET конфига пароль не отдаёт (SEC-02): страница редактора и список не
    несут секретов. Здесь секрет уходит только по действию админа — та же
    модель, что у экспорта: POST стоит за CSRF-защитой, ответ no-store,
    действие записывается в аудит.
    """
    if not cfg.NAME_RE.match(name):
        abort(400, description="invalid name")
    path = cfg.CONF_D / f"{name}.json"
    if not path.exists():
        abort(404, description=f"preset {name!r} not found")
    _, _, password = pres._split_proxy(pres._load_json(path).get("proxy") or "")
    sec._audit("preset.reveal", name=name)
    resp = jsonify({"password": password})
    resp.headers["Cache-Control"] = "no-store"  # ответ содержит секрет
    return resp


@app.route("/api/configs/export")
def api_configs_export():
    """Все пресеты одним JSON-файлом — бэкап / миграция на другой роутер.

    ВАЖНО: содержит proxy-URI с паролями — иначе восстановление теряло бы
    креды и не было бы бэкапом. Это единственный GET, отдающий секреты:
    осознанное действие пользователя (Content-Disposition: attachment —
    файл уходит в Downloads, а не в кеш браузера).
    """
    with pres._PRESET_LOCK, mon._FAILOVER_LOCK:
        cfg._ensure_dirs()
        presets: dict[str, Any] = {}
        for p in sorted(cfg.CONF_D.glob("*.json")):
            try:
                presets[p.stem] = pres._load_json(p)
            except Exception as exc:  # битый файл не должен ронять весь экспорт
                app.logger.warning("export: skipping %s: %s", p.name, exc)
        fo = mon._load_failover_conf()
        # цепочка должна ссылаться только на реально экспортированные пресеты:
        # нечитаемый файл пропущен выше, и импорт такой цепочки провалился бы.
        fo["chain"] = [n for n in fo["chain"] if n in presets]
        fo["enabled"] = fo["enabled"] and bool(fo["chain"])
        fo["auto_return"] = fo["auto_return"] and fo["enabled"]
    resp = jsonify({
        "format": 1,
        "version": cfg.APP_VERSION,
        "exported": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "presets": presets,
        "failover": fo,
    })
    resp.headers["Content-Disposition"] = 'attachment; filename="naivepanel-presets.json"'
    resp.headers["Cache-Control"] = "no-store"  # ответ содержит секреты
    sec._audit("presets.export")
    return resp


@app.route("/api/configs/import", methods=["POST"])
def api_configs_import():
    """Импорт пресетов из файла export-формата (поле presets: {name: cfg}).

    Существующие имена НЕ перезаписываются (причина — в ответе), каждый
    пресет проходит _validate_cfg — файл мог быть отредактирован руками.
    Блок failover применяется только на «пустой» цели: существующая цепочка
    не перезаписывается. Лимит тела 256 КБ (MAX_CONTENT_LENGTH) покрывает
    ~сотни пресетов.
    """
    data = request.get_json(silent=True) or {}
    incoming = data.get("presets")
    if not isinstance(incoming, dict):
        abort(400, description="expected {presets: {name: config}}")
    imported: list[str] = []
    skipped: list[dict[str, str]] = []
    listen_replaced: list[str] = []
    with pres._PRESET_LOCK:
        for name, pc in sorted(incoming.items()):
            if not cfg.NAME_RE.match(name or ""):
                skipped.append({"name": name, "reason": "invalid name"})
                continue
            if name in cfg.RESERVED_NAMES:
                skipped.append({"name": name, "reason": "reserved name"})
                continue
            if not isinstance(pc, dict):
                skipped.append({"name": name, "reason": "expected object"})
                continue
            pc, replaced = lst.apply_to_preset(pc)
            if replaced:
                listen_replaced.append(name)
            try:
                pres._validate_cfg(pc, name)
            except HTTPException as exc:
                skipped.append({"name": name, "reason": str(exc.description)})
                continue
            if (cfg.CONF_D / f"{name}.json").exists():
                skipped.append({"name": name, "reason": "already exists"})
                continue
            pres._save_json(cfg.CONF_D / f"{name}.json", pc)
            imported.append(name)
    fo_res: dict[str, Any] = {"applied": False, "reason": "no failover block"}
    incoming_fo = data.get("failover")
    if incoming_fo is not None:
        if not isinstance(incoming_fo, dict):
            fo_res = {"applied": False, "reason": "failover: expected object"}
        else:
            enabled = incoming_fo.get("enabled", False)
            chain = incoming_fo.get("chain")
            reason = None
            # Блокер-цель проверяем ДО разбора входящей цепочки: на роутере
            # с рабочей цепочкой причина должна быть про цель, а не про
            # случайный мусор в импортируемом файле.
            if mon._load_failover_conf()["chain"]:
                reason = "target already has a failover chain"
            elif not isinstance(enabled, bool):
                reason = "enabled must be boolean"
            elif "auto_return" in incoming_fo and not isinstance(
                    incoming_fo["auto_return"], bool):
                reason = "auto_return must be boolean"
            elif not isinstance(chain, list) or not all(
                    isinstance(n, str) for n in chain):
                reason = "failover chain must be a list of names"
            elif len(chain) > cfg.FAILOVER_CHAIN_MAX:
                reason = f"failover chain too long (max {cfg.FAILOVER_CHAIN_MAX})"
            elif len(set(chain)) != len(chain):
                reason = "failover chain has duplicates"
            elif not all(cfg.NAME_RE.match(n) for n in chain):
                reason = "failover chain has invalid preset names"
            elif not enabled and not chain:
                reason = "empty failover block"
            elif enabled and not chain:
                reason = "enabled failover needs a non-empty chain"
            elif incoming_fo.get("auto_return") is True and not enabled:
                # зеркало PUT: не понижаем молча в auto_return:false
                reason = "auto_return requires enabled chain"
            if reason is None:
                available = {p.stem for p in cfg.CONF_D.glob("*.json")}
                missing = [n for n in chain if n not in available]
                if missing:
                    reason = "unknown presets: " + ", ".join(missing)
            if reason is not None:
                fo_res = {"applied": False, "reason": reason}
            else:
                auto = incoming_fo.get("auto_return") is True
                # check-and-set под локом: параллельный PUT не должен
                # перезаписать уже существующую цепочку
                with pres._PRESET_LOCK, mon._FAILOVER_LOCK:
                    if mon._load_failover_conf()["chain"]:
                        fo_res = {"applied": False,
                                  "reason": "target already has a failover chain"}
                    else:
                        # пресет мог исчезнуть после первой проверки —
                        # существование перепроверяем прямо перед записью
                        available = {p.stem for p in cfg.CONF_D.glob("*.json")}
                        missing = [n for n in chain if n not in available]
                        if missing:
                            fo_res = {"applied": False,
                                      "reason": "unknown presets: "
                                                + ", ".join(missing)}
                        else:
                            cfg._ensure_dirs()
                            pres._save_json(cfg.FAILOVER_CONF,
                                       {"enabled": enabled, "chain": chain,
                                        "auto_return": auto})
                            fo_res = {"applied": True, "reason": None}
    if imported:
        app.logger.info("import: created %s", ", ".join(imported))
    sec._audit("presets.import", imported=len(imported),
               skipped=len(skipped))
    return jsonify({"imported": imported, "skipped": skipped,
                    "listen_replaced": listen_replaced,
                    "failover": fo_res})


@app.route("/api/listeners")
def api_listeners_get():
    lst.ensure_initialized()
    resp = jsonify(mon._listeners_snapshot())
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.route("/api/listeners", methods=["PUT"])
def api_listeners_put():
    data = request.get_json(silent=True) or {}
    lst.ensure_initialized()
    result = mon._update_listeners(data)
    sec._audit("listeners.update", count=len(result.get("listen") or []),
               ack=data.get("ack_notice") is True)
    return jsonify(result)


@app.route("/api/presets/ping", methods=["POST"])
def api_presets_ping():
    if not mon._EXPENSIVE_SEM.acquire(blocking=False):
        abort(429, description="too many concurrent checks, try later")
    try:
        resp = jsonify(mon._ping_presets())
    finally:
        mon._EXPENSIVE_SEM.release()
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.route("/api/presets/<name>/e2e", methods=["POST"])
def api_preset_e2e(name: str):
    if not cfg.NAME_RE.match(name):
        abort(400, description="invalid name")
    cfgd = mon._preset_cfg(name)
    if cfgd is None:
        abort(404, description=f"preset {name!r} not found")
    if not mon._EXPENSIVE_SEM.acquire(blocking=False):
        abort(429, description="too many concurrent checks, try later")
    try:
        result = mon._probe_preset_nowait(cfgd, timeout=10.0)
    finally:
        mon._EXPENSIVE_SEM.release()
    if result is None:
        abort(429, description="too many concurrent checks, try later")
    resp = jsonify(result)
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.route("/api/probe", methods=["POST"])
def api_probe():
    """TCP-доступность upstream: коннект с роутера, таймаут 3с.

    Отличает «прокси лежит» от «сеть/файрвол»: панель ходит с того же хоста,
    что и naive. Только TCP-коннект — без TLS-хендшейка и без отправки
    кредов; недоступность — это нормальный ответ 200 с полем error.
    """
    data = request.get_json(silent=True) or {}
    ep = pres._upstream_endpoint(data.get("upstream") or "")
    if not ep:
        abort(400, description="upstream required (host[:port] or URI)")
    host, port = ep
    if not mon._EXPENSIVE_SEM.acquire(blocking=False):
        abort(429, description="too many concurrent checks, try later")
    t0 = time.monotonic()
    try:
        with socket.create_connection(ep, timeout=3.0):
            pass
        return jsonify({"host": host, "port": port,
                        "ms": round((time.monotonic() - t0) * 1000)})
    except OSError as exc:  # refused/timeout/DNS — не ошибка панели
        return jsonify({"host": host, "port": port, "error": str(exc)})
    finally:
        mon._EXPENSIVE_SEM.release()


@app.route("/api/service/<action>", methods=["POST"])
def api_service(action: str):
    if action not in {"start", "stop", "restart"}:
        abort(400, description="action must be start|stop|restart")
    with mon._SERVICE_LOCK:
        result = svc._service(action)
    sec._audit(f"service.{action}", rc=result.get("rc"))
    return jsonify(result)


@app.route("/api/e2e", methods=["POST"])
def api_e2e():
    """E2E-проверка прокси: реальный запрос через listen-порт активного пресета.

    Тело может задать {"listen": "..."} явно; без него берётся listen из
    config.json (первый адрес, если их несколько). Недоступность прокси —
    нормальный ответ 200 с ok:false и error (как у /api/probe).
    """
    data = request.get_json(silent=True) or {}
    listen = (data.get("listen") or "").strip()
    if not listen:
        listen = mon._active_listen()
        if not listen:
            abort(400, description="no active preset with listen: activate a preset first")
    if not mon._EXPENSIVE_SEM.acquire(blocking=False):
        abort(429, description="too many concurrent checks, try later")
    try:
        resp = jsonify(mon._proxy_e2e_check(listen))
    finally:
        mon._EXPENSIVE_SEM.release()
    resp.headers["Cache-Control"] = "no-store"  # результат живой, не кешируем
    return resp


@app.route("/api/e2e/history")
def api_e2e_history():
    """История периодических E2E-проверок монитора: спарклайн в UI.

    `?last=N` — сколько последних записей отдать (1..E2E_KEEP, дефолт 120
    ≈ 2 часа при минутном интервале). Битые строки буфера пропускаются.
    """
    try:
        last = int(request.args.get("last", "120"))
    except ValueError:
        last = 120
    last = max(1, min(last, cfg.E2E_KEEP))
    entries = mon._e2e_history_load(last)
    ok_n = sum(1 for e in entries if e["ok"])
    n = len(entries)
    avg_ms = round(sum(e["ms"] for e in entries) / n) if n else None
    resp = jsonify({
        "entries": entries,
        "keep": cfg.E2E_KEEP,
        "monitor": bool(cfg.FAILOVER_ENABLED),
        "stats": {
            "total": n,
            "ok": ok_n,
            "fail": n - ok_n,
            "availability": round(100.0 * ok_n / n, 1) if n else None,
            "avg_ms": avg_ms,
            "window_s": (entries[-1]["t"] - entries[0]["t"]) if n > 1 else 0,
        },
    })
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.route("/api/failover")
def api_failover_get():
    resp = jsonify(mon._failover.snapshot())
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.route("/api/failover", methods=["PUT"])
def api_failover_put():
    """Задать цепочку: {"enabled": true, "chain": ["home", "backup"]}.

    Имена валидируются как у пресетов и проверяются на существование —
    опечатка не должна остаться в цепочке до первого сбоя. Цепочка
    валидируется и при enabled=false: сохранённая цепочка остаётся
    рабочей для следующего включения. Если при выключении chain не
    передан вовсе — сохраняется текущая (старые клиенты).
    """
    data = request.get_json(silent=True) or {}
    enabled = data.get("enabled", False)
    if not isinstance(enabled, bool):
        abort(400, description="enabled must be boolean")
    chain_raw = data.get("chain")
    # read-modify-write failover.json: chain-less PUT читает текущую цепочку,
    # поэтому чтение, зависящая от неё валидация и запись — под одним локом.
    with pres._PRESET_LOCK, mon._FAILOVER_LOCK:
        stored = mon._load_failover_conf()
        if chain_raw is None:
            if enabled:
                abort(400, description="chain required (non-empty list) when enabled")
            chain_raw = stored["chain"]
        if not isinstance(chain_raw, list):
            abort(400, description="chain must be a list")
        if len(chain_raw) > cfg.FAILOVER_CHAIN_MAX:
            abort(400, description=f"chain too long (max {cfg.FAILOVER_CHAIN_MAX})")
        seen: set[str] = set()
        for name in chain_raw:
            if not isinstance(name, str) or not cfg.NAME_RE.match(name):
                abort(400, description=f"invalid preset name: {name!r}")
            if name in seen:
                abort(400, description=f"duplicate preset in chain: {name!r}")
            seen.add(name)
            if not (cfg.CONF_D / f"{name}.json").exists():
                abort(404, description=f"preset {name!r} not found")
        if enabled and not chain_raw:
            abort(400, description="chain required (non-empty list) when enabled")
        auto_return = data.get("auto_return", False)
        if not isinstance(auto_return, bool):
            abort(400, description="auto_return must be boolean")
        # авто-возврат осмыслен только с включённым фейловером
        if auto_return and not enabled:
            abort(400, description="auto_return requires enabled chain")
        if not cfg.FAILOVER_ENABLED:
            # мастер-выключатель в panel.conf: меняем только состав/порядок
            # цепочки, сохраняя намерение enabled/auto_return из файла
            if chain_raw:
                enabled = stored["enabled"]
                auto_return = stored["auto_return"]
            else:
                enabled = False
                auto_return = False
        cfg._ensure_dirs()
        pres._save_json(cfg.FAILOVER_CONF, {"enabled": enabled, "chain": chain_raw,
                                   "auto_return": auto_return})
    sec._audit("failover.update", enabled=enabled,
               chain=",".join(chain_raw) or "-", auto_return=auto_return)
    return jsonify(mon._failover.snapshot())


@app.route("/api/failover", methods=["DELETE"])
def api_failover_delete():
    with pres._PRESET_LOCK, mon._FAILOVER_LOCK:
        try:
            cfg.FAILOVER_CONF.unlink()
        except FileNotFoundError:
            pass
        except OSError as exc:
            abort(500, description=f"cannot remove failover.json: {exc}")
    sec._audit("failover.delete")
    return jsonify(mon._failover.snapshot())


@app.route("/api/panel/restart", methods=["POST"])
def api_panel_restart():
    """Перезапуск самой панели: отсоединённо spawn'ит `S99naivepanel restart`.

    Init-скрипт через ~1с (sleep даёт ответ уйти) убивает текущий процесс и
    поднимает новый. Используется после обновления naivepanel.py/templates,
    чтобы не логиниться по SSH ради `/opt/etc/init.d/S99naivepanel restart`.
    """
    if not cfg.PANEL_INIT.exists():
        abort(503, description=f"{cfg.PANEL_INIT} not found")
    # Рестарт — последний для панели, если свежий интерпретатор её не поднимет
    # (Entware сменил minor Python и т.п.). Вердикт синхронный, не из кэша:
    # зависимости могли починить по SSH после последней фоновой проверки.
    if (block := svc._runtime_restart_block()):
        sec._audit("panel.restart_refused")
        abort(409, description=block)
    # Новая сессия → ребёнок переживёт смерть Flask-процесса. Путь — через
    # окружение, не позиционные аргументы -c: busybox на Keenetic их не
    # передаёт (тот же баг, что молча убивал self-update в v0.9.0–v0.9.1).
    # Команда фиксированная. Файловые ключи panel.conf ребёнку не передаются
    # (cfg.child_env): иначе новая панель сочла бы их окружением.
    env = cfg.child_env({"NP_INIT": str(cfg.PANEL_INIT)})
    subprocess.Popen(  # nosec B603
        ["/bin/sh", "-c", 'sleep 1; exec /bin/sh "$NP_INIT" restart'],
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    app.logger.warning("panel self-restart triggered by %s", request.remote_addr)
    sec._audit("panel.restart")
    return jsonify({"restart": True, "note": "panel restarting in ~1s"}), 202


@app.route("/api/password", methods=["POST"])
def api_password():
    """Смена пароля текущего Basic-пользователя без SSH и рестарта."""
    stored = sec._admin_pass_text()
    if stored is None:
        abort(409, description="auth is disabled — no admin.pass to update")
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        data = {}
    current = data.get("current")
    new = data.get("new")
    auth = request.authorization
    user = getattr(g, "np_session_user", "") or (auth.username if auth else "") or ""
    if not user:
        abort(401, description="authentication required")
    # str() по объекту/number дал бы «пароль» из repr и 200 — UI-баг молча
    # поставил бы непригодные креды
    if not isinstance(current, str) or not isinstance(new, str):
        abort(400, description="current and new must be strings")
    if not sec._htpasswd_verify(stored, user, current):
        abort(400, description="current password is incorrect")
    if not 8 <= len(new.encode("utf-8")) <= 72:
        abort(400, description="new password must be 8–72 bytes")
    sec._write_admin_pass(user, new)
    # Смена отпечатка инвалидировала старую cookie — этой вкладке выдаём новую.
    g.np_session_user = user
    g.np_session_refresh = True
    app.logger.info("password changed: user=%r addr=%s", user,
                    request.remote_addr)
    sec._audit("password.change", user=user)
    return jsonify({"ok": True})


@app.route("/api/logout", methods=["POST"])
def api_logout():
    """Выход: удалить сессионную cookie; Basic-кэш чистит клиент навигацией."""
    auth = request.authorization
    user = getattr(g, "np_session_user", "") or (auth.username if auth else "") or ""
    g.np_session_logout = True
    sec._audit("auth.logout",
               actor=f"{user or '?'}@{request.remote_addr}",
               user=user or None)
    return jsonify({"ok": True})


@app.route("/api/update/check")
def api_update_check():
    """Есть ли свежий релиз: cfg.APP_VERSION против тегов GitHub.

    Результат кэшируется на 6ч (?force=1 обходит кэш). Сеть/GitHub
    недоступны — 200 с полем error и available=false: UI показывает это
    тихой строкой, а не ошибкой.
    """
    force = request.args.get("force") in ("1", "true")
    arrived = time.monotonic()
    if not force and upd._update_check_cache:
        if arrived - upd._update_check_cache["at"] < upd._update_check_cache.get("ttl", cfg._UPDATE_CHECK_TTL):
            out = dict(upd._update_check_cache["data"])
            out["cached"] = True
            return jsonify(out)
    with mon._UPDATE_FETCH_LOCK:
        # кэш, заполненный ПОСЛЕ нашего прихода, — результат соседа по
        # залпу: берём его, второй внешний ход не нужен (в т.ч. для force —
        # его смысл «свежее, чем у меня», а не «обязательно лично сходить»;
        # сольный force после свежего чека ходит в сеть как раньше)
        if upd._update_check_cache and upd._update_check_cache["at"] >= arrived:
            out = dict(upd._update_check_cache["data"])
            out["cached"] = True
            return jsonify(out)
        if not mon._EXPENSIVE_SEM.acquire(blocking=False):
            abort(429, description="too many concurrent checks, try later")
        try:
            checked = time.strftime("%Y-%m-%dT%H:%M:%S%z")
            try:
                rel = upd._latest_release()
            except RuntimeError as exc:
                out = {"current": cfg.APP_VERSION, "latest": None, "available": False,
                       "error": str(exc), "extensions": None, "checked_at": checked}
                # at = момент заполнения, не входа в лок: сосед по залпу,
                # пришедший позже входа, должен увидеть at >= своего прихода
                upd._update_check_cache.update({"at": time.monotonic(),
                                            "ttl": cfg._UPDATE_ERR_TTL, "data": out})
                return jsonify(out)
            latest = rel["tag"].lstrip("vV")
            available = upd._ver_key(latest) > upd._ver_key(cfg.APP_VERSION)
            out = {
                "current": cfg.APP_VERSION,
                "latest": latest,
                "available": available,
                "notes": rel["notes"],
                "url": rel["url"],
                # предпросмотр расширений нового тега; без новой версии — без сети
                "extensions": ext.release_changes(rel["tag"]) if available else None,
                "checked_at": checked,
            }
            upd._update_check_cache.update({"at": time.monotonic(),
                                        "ttl": cfg._UPDATE_CHECK_TTL, "data": out})
            return jsonify(out)
        finally:
            mon._EXPENSIVE_SEM.release()


def _spawn_panel_installer(tag: str, repair: bool = False) -> dict[str, Any]:
    """Отсоединённо запустить `install.sh --yes --from-update --ref <tag>`.

    Общий запуск для /api/update/apply (новый релиз) и /api/update/repair
    (переустановка текущей версии: установщик проверяет зависимости СВЕЖИМ
    интерпретатором и чинит их — deps_check в install.sh). Установщик
    скачивает файлы тега, сверяет подпись и SHA256SUMS, ставит их и в конце
    сам делает `S99naivepanel restart` — Flask-процесс умирает посреди
    установки, поэтому ребёнок живёт в новой сессии (как /api/panel/restart).

    Скачивание install.sh — до лока: секунды ожидания не должны блокировать
    конкурентный запрос, который после re-check под локом получит честный 409.
    """
    kind = "repair" if repair else "self-update"
    installer = _download_installer(tag)
    with upd._UPDATE_LAUNCH_LOCK:
        state = upd._update_state()
        if state.get("phase") == "running" and not state.get("stale"):
            abort(409, description=f"update to {state.get('target')} already in "
                                   f"progress — installer log: {cfg.UPDATE_LOG}")
        _abort_if_ext_operation_running()
        try:
            cfg.PANEL_DIR.mkdir(parents=True, exist_ok=True)
            # бэкап заменяемых файлов — для отката из UI после неудачного апдейта.
            # Ремонт ставит ту же версию: её «бэкап» был бы бессмысленной строкой
            # в списке отката (сервер и так отвергает откат на себя)
            if not repair:
                upd._backup_panel_files()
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
            abort(500, description=f"cannot prepare update: {exc}")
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
            upd._update_state_write({"phase": "failed", "target": tag,
                                 "finished": time.time(),
                                 "error": f"cannot spawn installer: {exc}"})
            abort(500, description=f"cannot spawn installer: {exc}")
        # pid в state: умерший установщик распознаётся при следующем же запросе,
        # а не через 15 минут (upd._update_state помечает такой state «failed»)
        started = time.time()
        running = {"phase": "running", "target": tag, "started": started,
                   "pid": proc.pid, "boot_id": upd._boot_id()}
        if repair:
            running.update(repair=True, panel_pid=os.getpid())
        upd._update_state_write(running)
        upd._start_update_waiter(proc, tag, started)
    return {"started": True, "attempt_started": started,
            "target": tag, "current": cfg.APP_VERSION,
            "pid": proc.pid, "log": str(cfg.UPDATE_LOG)}


def _abort_if_ext_operation_running() -> None:
    """Операция с расширением идёт — второй установщик/откат не запускаем.

    Вызывается под upd._UPDATE_LAUNCH_LOCK: гейт симметричен — ext-операция
    проверяет update state, а update/repair/rollback — ext-op.state.
    """
    running = ext.op_state()
    if running.get("phase") == "running" and not running.get("stale"):
        abort(409, description="extension operation already in progress "
                               f"({running.get('op')} {running.get('id')})")


def _download_installer(tag: str) -> str:
    """install.sh нужного тега — до лока: сеть не должна держать лок."""
    try:
        return mon._http_get(f"{cfg.UPDATE_RAW_BASE}/{cfg.UPDATE_REPO}/{tag}/install.sh",
                             timeout=30.0)
    except RuntimeError as exc:
        abort(502, description=f"cannot download install.sh@{tag}: {exc}")


def _spawn_ext_installer(op: str, install_ids: list[str],
                         remove_ids: list[str]) -> dict[str, Any]:
    """Отсоединённо запустить установщик текущего релиза ради расширений.

    `install_ids` — что поставить/обновить (`--ext`), `remove_ids` — что снять
    (`--remove-ext`). Для `op="apply"` оба списка уходят в один запуск
    `install.sh --yes --from-update --ext-only --ref <свой тег>` — один
    установщик и одна перезагрузка панели. Режим --ext-only не скачивает и не
    переписывает ядро — только подписанные наборы расширений (тот же ключ, что
    у ядра), гейт зависимостей свежим интерпретатором и `S99naivepanel restart`.
    Процесс панели умирает посреди операции, поэтому ребёнок живёт в новой
    сессии (как /api/update/apply), а результат закрывает уже перезапущенная
    панель (extensions.op_state). Значения идут через окружение: busybox
    Keenetic не передаёт позиционные аргументы после `sh -c`.
    """
    tag = f"v{cfg.APP_VERSION}"
    all_ids = install_ids + remove_ids
    ext_id = ",".join(all_ids)         # в записи операции, журнале и аудите
    enable_id = ",".join(install_ids)
    disable_id = ",".join(remove_ids)
    installer = _download_installer(tag)
    with upd._UPDATE_LAUNCH_LOCK:
        update = upd._update_state()
        if update.get("phase") == "running" and not update.get("stale"):
            abort(409, description=f"update to {update.get('target')} already in "
                                   f"progress — installer log: {cfg.UPDATE_LOG}")
        _abort_if_ext_operation_running()
        try:
            cfg.PANEL_DIR.mkdir(parents=True, exist_ok=True)
            stage = cfg.PANEL_DIR / ".update-install.sh"
            stage.write_text(installer, encoding="utf-8")
            os.chmod(stage, 0o700)
            cfg.UPDATE_LOG.parent.mkdir(parents=True, exist_ok=True)
            head = (f"== ext apply enable [{enable_id}] remove [{disable_id}] @ {tag}"
                    if op == "apply" else f"== ext {op} {ext_id} @ {tag}")
            cfg.UPDATE_LOG.write_text(
                f"{head}, spawn {time.strftime('%Y-%m-%d %H:%M:%S')}\n",
                encoding="utf-8")
        except OSError as exc:
            abort(500, description=f"cannot prepare installer: {exc}")
        # Установщик перезапускает панель — файловые ключи panel.conf не едут
        # к нему через окружение (cfg.child_env)
        env = cfg.child_env({
            "NP_STAGE": str(stage), "NP_TAG": tag, "NP_LOG": str(cfg.UPDATE_LOG),
            "NP_EXT_ID": enable_id, "NP_REMOVE_EXT_ID": disable_id})
        record = ({"op": "apply", "install": install_ids, "remove": remove_ids,
                   "id": ext_id, "ids": all_ids, "target": tag}
                  if op == "apply" else
                  {"op": op, "id": ext_id, "ids": all_ids, "target": tag})
        try:
            proc = subprocess.Popen(  # nosec B603
                ["/bin/sh", "-c",
                 'if [ -n "$NP_EXT_ID" ] && [ -n "$NP_REMOVE_EXT_ID" ]; then '
                 '/bin/sh "$NP_STAGE" --yes --from-update --ext-only --ref "$NP_TAG" '
                 '--ext "$NP_EXT_ID" --remove-ext "$NP_REMOVE_EXT_ID" >>"$NP_LOG" 2>&1; '
                 'elif [ -n "$NP_EXT_ID" ]; then '
                 '/bin/sh "$NP_STAGE" --yes --from-update --ext-only --ref "$NP_TAG" '
                 '--ext "$NP_EXT_ID" >>"$NP_LOG" 2>&1; '
                 'else '
                 '/bin/sh "$NP_STAGE" --yes --from-update --ext-only --ref "$NP_TAG" '
                 '--remove-ext "$NP_REMOVE_EXT_ID" >>"$NP_LOG" 2>&1; '
                 'fi; rc=$?; echo "installer exit code: $rc" >>"$NP_LOG"; exit "$rc"'],
                env=env,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
        except OSError as exc:
            ext.op_write({**record, "phase": "failed", "finished": time.time(),
                          "error": f"cannot spawn installer: {exc}"})
            abort(500, description=f"cannot spawn installer: {exc}")
        started = time.time()
        ext.op_write({**record, "phase": "running", "started": started, "pid": proc.pid,
                      "panel_pid": os.getpid(), "boot_id": upd._boot_id()})
        ext.op_waiter(proc, started)
    return {"started": True, **record, "started_at": started, "pid": proc.pid,
            "log": str(cfg.UPDATE_LOG)}


def _ext_refusal(ext_id: str, many: bool, reason: str) -> str:
    """Текст отказа: в пакете — с именем виновного расширения, для одного — как раньше."""
    return f"extension '{ext_id}' {reason}" if many else f"extension {reason}"


def _ext_ids_from_body() -> list[str]:
    """ids пакетного запроса — непустой список [a-z0-9]+ без повторов (порядок сохранён)."""
    body = request.get_json(silent=True)
    ids = body.get("ids") if isinstance(body, dict) else None
    if (not isinstance(ids, list) or not ids
            or not all(isinstance(i, str) and ext._ID_RE.match(i) for i in ids)):
        abort(400, description='expected a JSON body {"ids": ["extension", …]}')
    return list(dict.fromkeys(ids))


def _ext_apply_ids_from_body() -> tuple[list[str], list[str]]:
    """Списки apply-запроса: install/remove — массивы [a-z0-9]+ без повторов."""
    bad = 'expected a JSON body {"install": ["extension", …], "remove": ["extension", …]}'
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        abort(400, description=bad)
    lists: dict[str, list[str]] = {}
    for key in ("install", "remove"):
        ids = body.get(key, [])
        if (not isinstance(ids, list)
                or not all(isinstance(i, str) and ext._ID_RE.match(i) for i in ids)):
            abort(400, description=bad)
        lists[key] = list(dict.fromkeys(ids))
    install_ids, remove_ids = lists["install"], lists["remove"]
    if not install_ids and not remove_ids:
        abort(400, description=bad)
    overlap = next((i for i in install_ids if i in set(remove_ids)), None)
    if overlap is not None:
        abort(400, description=f"extension '{overlap}' is in both install and remove")
    return install_ids, remove_ids


def _ext_check_changes(install_ids: list[str], remove_ids: list[str], many: bool) -> None:
    """Гейты установки/удаления — для всего списка до запуска установщика."""
    installed = set(ext.installed_ids())
    loaded = {e.id: e for e in ext.loaded()}
    for ext_id in install_ids:
        entry = ext.catalog_entry(ext_id)
        if entry is None:
            abort(404, description=_ext_refusal(ext_id, many,
                                                "is not in the catalog of this release"))
        current = loaded.get(ext_id)
        if (ext_id in installed and current is not None
                and current.state == ext.STATE_OK and current.version == entry["version"]):
            abort(409, description=_ext_refusal(ext_id, many, "is already installed"))
    for ext_id in remove_ids:
        if ext_id not in installed:
            abort(404, description=_ext_refusal(ext_id, many, "is not installed"))


def _ext_operation(op: str, ids: list[str]) -> dict[str, Any]:
    """Установить или снять список расширений одним запуском установщика.

    Ставится только то, что описано в подписанном каталоге релиза; сам набор
    установщик проверяет подписью тем же ключом, что и ядро, и исполняется от
    root — тот же гейт, что у обновления панели. Гейты проверяются для всего
    списка до запуска: отказ называет виновный id, ничего не запускается.
    """
    install_ids = ids if op == "install" else []
    remove_ids = ids if op == "remove" else []
    _ext_check_changes(install_ids, remove_ids, many=len(ids) > 1)
    if not cfg._TAG_RE.match(f"v{cfg.APP_VERSION}"):
        abort(409, description="extension install or remove needs a released vX.Y.Z build")
    d = _spawn_ext_installer(op, install_ids, remove_ids)
    app.logger.warning("extension %s %s@%s triggered by %s", op, d["id"], d["target"],
                       request.remote_addr)
    sec._audit(f"extension.{op}", id=d["id"], ids=ids)
    return d


def _ext_apply() -> dict[str, Any]:
    """Применить смешанный набор: install (установка/обновление/починка) и remove."""
    install_ids, remove_ids = _ext_apply_ids_from_body()
    _ext_check_changes(install_ids, remove_ids,
                       many=len(install_ids) + len(remove_ids) > 1)
    if not cfg._TAG_RE.match(f"v{cfg.APP_VERSION}"):
        abort(409, description="extension install or remove needs a released vX.Y.Z build")
    d = _spawn_ext_installer("apply", install_ids, remove_ids)
    app.logger.warning("extension apply install [%s] remove [%s] @%s triggered by %s",
                       ",".join(install_ids), ",".join(remove_ids), d["target"],
                       request.remote_addr)
    sec._audit("extension.apply", install=install_ids, remove=remove_ids,
               id=d["id"], ids=d["ids"])
    return d


@app.route("/api/extensions/apply", methods=["POST"])
def api_extensions_apply():
    """Смешанное применение: `{"install": [...], "remove": [...]}` одним установщиком."""
    sec._require_local_or_auth()
    return jsonify(_ext_apply()), 202


@app.route("/api/extensions/install", methods=["POST"])
def api_extensions_install_batch():
    """Поставить несколько расширений одним запуском установщика: `{"ids": […]}`."""
    sec._require_local_or_auth()
    return jsonify(_ext_operation("install", _ext_ids_from_body())), 202


@app.route("/api/extensions/remove", methods=["POST"])
def api_extensions_remove_batch():
    """Снять несколько расширений одним запуском установщика: `{"ids": […]}`."""
    sec._require_local_or_auth()
    return jsonify(_ext_operation("remove", _ext_ids_from_body())), 202


@app.route("/api/extensions/<ext_id>/install", methods=["POST"])
def api_extensions_install(ext_id: str):
    """Поставить расширение из каталога этого релиза — установщиком, как self-update."""
    sec._require_local_or_auth()
    return jsonify(_ext_operation("install", [ext_id])), 202


@app.route("/api/extensions/<ext_id>/remove", methods=["POST"])
def api_extensions_remove(ext_id: str):
    """Удалить расширение его установщиком — файлы снимает, панель перезапускает."""
    sec._require_local_or_auth()
    return jsonify(_ext_operation("remove", [ext_id])), 202


@app.route("/api/update/apply", methods=["POST"])
def api_update_apply():
    """Запуск обновления: spawn отсоединённого `install.sh --yes --from-update
    --ref <тег>` с записью exit-кода установщика в лог.

    Установщик скачивает файлы тега, сверяет SHA256SUMS, ставит их и в конце
    сам делает `S99naivepanel restart` — Flask-процесс умирает посреди
    установки, поэтому ребёнок живёт в новой сессии (как /api/panel/restart).
    Реф клиент не передаёт: сервер сам резолвит последний тег. Прокси
    (S99naiveproxy) установщик не перезапускает — соединения не рвутся.
    """
    # Обновление подменяет код панели: без пароля — только loopback-bind
    sec._require_local_or_auth()
    # сетевая фаза (резолв релиза) — до лока (см. _spawn_panel_installer)
    try:
        rel = upd._latest_release()
    except RuntimeError as exc:
        abort(502, description=str(exc))
    tag = rel["tag"]
    d = _spawn_panel_installer(tag)
    app.logger.warning("self-update to %s triggered by %s", tag, request.remote_addr)
    sec._audit("update.apply", target=tag)
    return jsonify(d), 202


@app.route("/api/update/repair", methods=["POST"])
def api_update_repair():
    """Переустановить ТЕКУЩУЮ версию установщиком — ремонт зависимостей.

    Сценарий: `opkg upgrade` в Entware сменил minor Python, pip-пакеты
    остались в каталоге старой версии. Панель ещё работает (код в памяти), но
    рестарт был бы последним. Установщик тега текущей версии проверяет
    зависимости свежим интерпретатором, доустанавливает недостающее и только
    тогда перезапускает панель; починить не вышло — умирает ДО подмены
    файлов, и эта панель продолжает работать (state уйдёт в «failed»).
    """
    # тот же гейт, что update/apply: установщик исполняется от root
    sec._require_local_or_auth()
    tag = f"v{cfg.APP_VERSION}"
    if not cfg._TAG_RE.match(tag):
        abort(409, description="repair needs a released vX.Y.Z build")
    d = _spawn_panel_installer(tag, repair=True)
    app.logger.warning("runtime repair (reinstall %s) triggered by %s",
                       tag, request.remote_addr)
    sec._audit("update.repair", target=tag)
    return jsonify({**d, "repair": True}), 202


@app.route("/api/runtime/check", methods=["POST"])
def api_runtime_check():
    """Перепроверить рантайм свежим интерпретатором — кнопка «Перепроверить».

    Фоновая проверка идёт не чаще раза в две минуты: после починки по SSH
    ждать её не нужно. POST + CSRF, не GET: пробник форкает python, и запрос
    с таким побочным эффектом не должен срабатывать от ссылки или prefetch.
    """
    svc._runtime_refresh()
    return jsonify({"runtime": svc._runtime_status()})


@app.route("/api/update/log")
def api_update_log():
    """Tail лога установщика + state (UI поллит во время апдейта).

    `panel` — короткий хвост naivepanel.log: при зависшем/умершем
    установщике причина (spawn failure, ошибка записи state) попадает
    в лог самой панели, пока она ещё жива.
    """
    try:
        lines = int(request.args.get("lines", "60"))
    except ValueError:
        lines = 60
    resp = jsonify({"lines": lines,
                    "content": mon._tail_path(cfg.UPDATE_LOG, lines),
                    "panel": mon._tail_path(cfg.PANEL_LOG, 20),
                    "state": upd._update_state()})
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.route("/api/naive/check")
def api_naive_check():
    """Версия бинарника naive против последнего релиза klzgrad/naiveproxy.

    Текущая версия — из маркера (точный тег) с фолбэком на `naive --version`
    (бинарник, поставленный руками, маркера не имеет). Сеть/GitHub недоступны
    — 200 с error и available=False, как у /api/update/check.
    """
    force = request.args.get("force") in ("1", "true")
    arrived = time.monotonic()
    if not force and upd._naive_check_cache:
        if arrived - upd._naive_check_cache["at"] < upd._naive_check_cache.get("ttl", cfg._NAIVE_CHECK_TTL):
            out = dict(upd._naive_check_cache["data"])
            out["cached"] = True
            return jsonify(out)
    with mon._NAIVE_FETCH_LOCK:
        # коалесцирование, как у /api/update/check (см. mon._UPDATE_FETCH_LOCK)
        if upd._naive_check_cache and upd._naive_check_cache["at"] >= arrived:
            out = dict(upd._naive_check_cache["data"])
            out["cached"] = True
            return jsonify(out)
        if not mon._EXPENSIVE_SEM.acquire(blocking=False):
            abort(429, description="too many concurrent checks, try later")
        try:
            checked = time.strftime("%Y-%m-%dT%H:%M:%S%z")
            version = upd._naive_bin_version()
            tag = upd._naive_read(cfg.NAIVE_TAG)
            out: dict[str, Any] = {
                "version": version,
                "tag": tag,
                "path": str(cfg.NAIVE_BIN) if cfg.NAIVE_BIN.exists() else None,
                "target": upd._naive_read(cfg.NAIVE_BUILD) or upd._naive_detect_target(),
                "checked_at": checked,
            }
            try:
                rel = upd._naive_release()
            except (RuntimeError, ValueError) as exc:
                out.update({"latest": None, "available": False, "error": str(exc)})
                # at = момент заполнения (см. /api/update/check)
                upd._naive_check_cache.update({"at": time.monotonic(),
                                           "ttl": cfg._NAIVE_ERR_TTL, "data": out})
                return jsonify(out)
            latest = rel["tag"]
            cur = upd._naive_ver_key(tag) if tag else (upd._naive_ver_key(version) if version else None)
            out.update({"latest": latest,
                        "available": cur is None or upd._naive_ver_key(latest) > cur,
                        "notes": rel["notes"], "url": rel["url"]})
            upd._naive_check_cache.update({"at": time.monotonic(),
                                       "ttl": cfg._NAIVE_CHECK_TTL, "data": out})
            return jsonify(out)
        finally:
            mon._EXPENSIVE_SEM.release()


@app.route("/api/naive/update", methods=["POST"])
def api_naive_update():
    """Обновление (или первичная установка) бинарника naive фоновым потоком.

    Панель сама не перезапускается — воркер меняет только /opt/bin/naive и
    перезапускает прокси, если тот работал. Отсюда гейт как у /api/update/
    apply: замена root-исполняемого файла в LAN без auth недопустима.
    """
    sec._require_local_or_auth()
    # резолв релиза — по сети, до лока (см. upd._NAIVE_UPDATE_LAUNCH_LOCK)
    try:
        rel = upd._naive_release()
    except (RuntimeError, ValueError) as exc:
        abort(502, description=str(exc))
    tag = rel["tag"]
    with upd._NAIVE_UPDATE_LAUNCH_LOCK:
        st = upd._naive_state()
        if st.get("phase") == "running" and not st.get("stale"):
            abort(409, description=f"naive update to {st.get('target')} already "
                                   f"in progress — log: {cfg.NAIVE_UPDATE_LOG}")
        try:
            cfg.NAIVE_UPDATE_LOG.parent.mkdir(parents=True, exist_ok=True)
            cfg.NAIVE_UPDATE_LOG.write_text(
                f"== naive binary update -> {tag}, "
                f"{time.strftime('%Y-%m-%d %H:%M:%S')}\n", encoding="utf-8")
        except OSError:
            pass  # лог не критичен
        upd._naive_state_write({"phase": "running", "target": tag,
                            "started": time.time()})
        try:
            threading.Thread(target=upd._naive_update_worker, name="naive-update",
                             daemon=True).start()
        except RuntimeError as exc:
            # поток не создался — не висеть «running» до тайм-аута stale
            upd._naive_state_write({"phase": "failed", "target": tag,
                                "finished": time.time(),
                                "error": f"cannot start worker: {exc}"})
            abort(500, description=f"cannot start update worker: {exc}")
    app.logger.warning("naive binary update to %s triggered by %s",
                       tag, request.remote_addr)
    sec._audit("naive.update", target=tag)
    return jsonify({"started": True, "target": tag, "log": str(cfg.NAIVE_UPDATE_LOG)}), 202


@app.route("/api/naive/status")
def api_naive_status():
    """State обновления бинарника + хвост лога (UI поллит из диалога)."""
    try:
        lines = int(request.args.get("lines", "40"))
    except ValueError:
        lines = 40
    resp = jsonify({"lines": lines,
                    "content": mon._tail_path(cfg.NAIVE_UPDATE_LOG, lines),
                    "state": upd._naive_state()})
    resp.headers["Cache-Control"] = "no-store"
    return resp


# --- Rollback: откат панели и бинарника из бэкапов, без SSH -------------------
# Self-update перед заменой снапшотит файлы в panel/backup/vX.Y.Z/, обновление
# бинарника — в proxy/backup/naive.previous. До v0.15 доставать их можно было
# только руками по SSH — ровно тот случай, когда консоли под рукой нет. Здесь
# — чтение бэкапов, восстановление и чистка: откат панели перезапускает её саму
# (панель продолжает работать старым кодом, пока файлы не вернутся на место),
# откат бинарника — тот же паттерн, что обновление: rename + рестарт сервиса.

@app.route("/api/rollback")
def api_rollback_get():
    """Что можно откатить: версии панели в backup/ + прошлый бинарник.

    Тег бинарника — из naive.previous.tag (пишется с v0.15; у более старых
    бэкапов неизвестен, UI так и показывает). Сам бэкап не запускаем: GET
    должен остаться дешёвым.
    """
    binary: dict[str, Any] = {"present": False, "tag": None, "size": 0}
    try:
        if upd.NAIVE_PREV_BIN.is_file():
            binary = {"present": True,
                      "tag": upd._naive_read(upd.NAIVE_PREV_TAG),
                      "size": upd.NAIVE_PREV_BIN.stat().st_size}
    except OSError:
        pass
    return jsonify({"current": cfg.APP_VERSION,
                    "panel": upd._rollback_panel_versions(),
                    "binary": binary})



@app.route("/api/rollback", methods=["POST"])
def api_rollback_post():
    """Откат панели на версию из backup/ или бинарника на naive.previous.

    Тело: {"panel": "vX.Y.Z"} или {"binary": true}. Замена кода панели и
    root-бинарника — гейт как у update/apply: без пароля только loopback.
    Откат панели тоже снапшотит текущие файлы — обратим в обе стороны.
    """
    sec._require_local_or_auth()
    body = request.get_json(silent=True) or {}
    if body.get("binary"):
        # откат бинарника синхронный: гейт + сама операция — под тем же
        # локом, что и запуск naive-update воркера (state у них общий)
        with upd._NAIVE_UPDATE_LAUNCH_LOCK:
            st = upd._naive_state()
            if st.get("phase") == "running" and not st.get("stale"):
                abort(409, description=f"naive update to {st.get('target')} already "
                                       f"in progress — log: {cfg.NAIVE_UPDATE_LOG}")
            sec._audit("rollback.binary")
            return upd._rollback_binary()
    version = str(body.get("panel") or "")
    if not cfg._TAG_RE.match(version):
        abort(400, description="bad version name — expected vX.Y.Z")
    if version.lstrip("vV") == cfg.APP_VERSION:
        abort(400, description=f"v{cfg.APP_VERSION} is already running")
    backup = cfg.PANEL_DIR / "backup" / version
    if not (backup / "naivepanel.py").is_file():
        abort(404, description=f"no usable backup {version} "
                               f"(need naivepanel.py inside)")
    # Откат заканчивается рестартом панели — тем же последним, если свежий
    # интерпретатор её не поднимет; старые файлы возвращать нельзя: процесс
    # продолжит работать новым кодом из памяти, а на диске будет смесь.
    # До лока: пробник синхронный (до 30с) и не должен держать update-лок.
    if (block := svc._runtime_restart_block()):
        sec._audit("rollback.panel_refused", target=version)
        abort(409, description=block)
    with upd._UPDATE_LAUNCH_LOCK:
        # state общий с update/apply: re-check под локом (см. upd._UPDATE_LAUNCH_LOCK)
        state = upd._update_state()
        if state.get("phase") == "running" and not state.get("stale"):
            abort(409, description=f"update to {state.get('target')} already in "
                                   f"progress — installer log: {cfg.UPDATE_LOG}")
        _abort_if_ext_operation_running()
        if not cfg.PANEL_INIT.exists():
            abort(503, description=f"{cfg.PANEL_INIT} not found")
        try:
            upd._backup_panel_files()   # откат обратим: текущая версия — тоже в бэкап
            restored = []
            for dst in cfg.PANEL_UPDATE_FILES:
                src = backup / dst.name
                if not src.is_file():
                    continue
                # через tmp+rename: середина файла не мелькает на диске, а живущий
                # в памяти процесс вообще ничего не замечает до рестарта
                tmp = dst.with_name(dst.name + ".restore")
                shutil.copy2(src, tmp)
                os.replace(tmp, dst)
                restored.append(dst.name)
            pkg_backup = backup / "panel"
            if pkg_backup.is_dir():
                # недостающие файлы пакета докатываем точечно: новый файл из
                # старого бэкапа не должен переживать откат молча
                (cfg.PANEL_DIR / "panel").mkdir(parents=True, exist_ok=True)
                for src in pkg_backup.glob("*.py"):
                    dst = cfg.PANEL_DIR / "panel" / src.name
                    tmp = dst.with_name(dst.name + ".restore")
                    shutil.copy2(src, tmp)
                    os.replace(tmp, dst)
                    restored.append("panel/" + src.name)
                # статика UI (ARCH-03) — тот же точечный возврат, иначе
                # откат оставил бы новый JS/CSS под старым HTML
                static_backup = pkg_backup / "static"
                if static_backup.is_dir():
                    (cfg.PANEL_DIR / "panel" / "static").mkdir(
                        parents=True, exist_ok=True)
                    for src in static_backup.glob("*"):
                        if not src.is_file():
                            continue
                        dst = cfg.PANEL_DIR / "panel" / "static" / src.name
                        tmp = dst.with_name(dst.name + ".restore")
                        shutil.copy2(src, tmp)
                        os.replace(tmp, dst)
                        restored.append("panel/static/" + src.name)
            if "naivepanel.py" not in restored:  # проверено выше, но после копий — надёжнее
                abort(500, description="restore produced no naivepanel.py")
            cfg.UPDATE_LOG.parent.mkdir(parents=True, exist_ok=True)
            cfg.UPDATE_LOG.write_text(
                f"== rollback {cfg.APP_VERSION} -> {version}, "
                f"spawn {time.strftime('%Y-%m-%d %H:%M:%S')}\n"
                f"restored: {', '.join(restored)}\n",
                encoding="utf-8")
        except OSError as exc:
            abort(500, description=f"cannot restore files: {exc}")
        # перезапуск — тот же отсоединённый spawn, что /api/panel/restart:
        # путь через env (NP_INIT), не позиционные аргументы busybox; файловые
        # ключи panel.conf — не через окружение (cfg.child_env)
        env = cfg.child_env({"NP_INIT": str(cfg.PANEL_INIT)})
        try:
            proc = subprocess.Popen(  # nosec B603
                ["/bin/sh", "-c", 'sleep 1; exec /bin/sh "$NP_INIT" restart'],
                env=env,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
        except OSError as exc:
            upd._update_state_write({"phase": "failed", "target": version,
                                 "finished": time.time(),
                                 "error": f"cannot spawn restarter: {exc}"})
            abort(500, description=f"cannot spawn restarter: {exc}")
        # state переиспользуем от update: поднятая старая панель увидит цель,
        # равную своей версии, и закроет «running» как «done»
        upd._update_state_write({"phase": "running", "target": version,
                             "started": time.time(), "pid": proc.pid,
                             "rollback": True})
    app.logger.warning("rollback to %s triggered by %s", version,
                       request.remote_addr)
    sec._audit("rollback.panel", target=version)
    return jsonify({"started": True, "target": version,
                    "current": cfg.APP_VERSION, "restored": restored,
                    "log": str(cfg.UPDATE_LOG)}), 202


@app.route("/api/rollback/<version>", methods=["DELETE"])
def api_rollback_delete(version: str):
    """Удалить один бэкап панели (строгий vX.Y.Z; текущая версия в бэкапах
    не лежит — удалять можно любой). Автоочистки нет: место занимает только
    по явному решению."""
    if not cfg._TAG_RE.match(version):
        abort(400, description="bad version name — expected vX.Y.Z")
    target = cfg.PANEL_DIR / "backup" / version
    if not target.is_dir():
        abort(404, description=f"no backup {version}")
    try:
        shutil.rmtree(target)
    except OSError as exc:
        abort(500, description=f"cannot remove {version}: {exc}")
    left = [v["version"] for v in upd._rollback_panel_versions()]
    app.logger.info("backup %s removed by %s, left: %s", version,
                    request.remote_addr, ", ".join(left) or "none")
    sec._audit("rollback.delete", version=version)
    return jsonify({"deleted": version, "left": left})


@app.route("/api/rollback/cleanup", methods=["POST"])
def api_rollback_cleanup():
    """Удалить все бэкапы панели, кроме N новейших (по умолчанию 1).

    Типовой сценарий: «оставить ближайший откат, хвост из десятка версий
    убрать» — без выкалачивания крестиков по одному.
    """
    body = request.get_json(silent=True) or {}
    keep = body.get("keep", 1)
    if not isinstance(keep, int) or isinstance(keep, bool) or keep < 0:
        abort(400, description="keep must be a non-negative integer")
    versions = upd._rollback_panel_versions()
    removed = []
    for v in versions[keep:]:
        try:
            shutil.rmtree(cfg.PANEL_DIR / "backup" / v["version"])
        except OSError as exc:
            abort(500, description=f"cannot remove {v['version']}: {exc}")
        removed.append(v["version"])
    if removed:
        app.logger.info("backups removed by %s: %s", request.remote_addr,
                        ", ".join(removed))
    sec._audit("rollback.cleanup", removed=len(removed))
    return jsonify({"removed": removed,
                    "left": [v["version"] for v in upd._rollback_panel_versions()]})


# Лог какого хвоста показывать: naive / панель / журнал аудита (SEC-08)
LOG_SOURCES: dict[str, Path] = {"proxy": cfg.LOG_FILE, "panel": cfg.PANEL_LOG,
                                "audit": cfg.PANEL_AUDIT}


@app.route("/api/logs")
def api_logs():
    try:
        lines = int(request.args.get("lines", "100"))
    except ValueError:
        lines = 100
    path = LOG_SOURCES.get(request.args.get("src", "proxy"), cfg.LOG_FILE)
    resp = jsonify({"lines": lines, "content": mon._tail_path(path, lines)})
    resp.headers["Cache-Control"] = "no-store"  # логи могут содержать креды
    return resp


__all__ = [
    "_NOTIFY_TEST_MIN",
    "_api_json_errors",
    "_notify_test_last",
    "api_configs_activate",
    "api_configs_create",
    "api_configs_delete",
    "api_configs_duplicate",
    "api_configs_export",
    "api_configs_get",
    "api_configs_import",
    "api_configs_list",
    "api_configs_parse",
    "api_configs_update",
    "api_e2e",
    "api_e2e_history",
    "api_extensions", "api_extensions_apply", "api_extensions_install", "api_extensions_remove",
    "api_failover_delete",
    "api_failover_get",
    "api_failover_put",
    "api_listeners_get",
    "api_listeners_put",
    "api_logout",
    "api_logs",
    "api_naive_check",
    "api_naive_status",
    "api_naive_update",
    "api_notify_get",
    "api_notify_telegram_delete",
    "api_notify_telegram_save",
    "api_notify_test",
    "api_panel_restart",
    "api_password",
    "api_preset_e2e",
    "api_presets_ping",
    "api_probe",
    "api_rollback_cleanup",
    "api_rollback_delete",
    "api_rollback_get",
    "api_rollback_post",
    "api_service",
    "api_status",
    "api_update_apply",
    "api_update_check",
    "api_update_log",
    "app",
    "index",
    "proxy_pac",
]
