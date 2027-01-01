"""Конфигурация NaivePanel: env, panel.conf, пути и константы.

Выделено из naivepanel.py поэтапным рефакторингом (ARCH-01, план аудита
2026-11-05 Task 15). Правило пакета: константы читаются здесь один раз
при (ре)импорте — тесты перечитывают env через importlib.reload; мутабельные
локи/кэши живут в своих доменных модулях, а не здесь.
"""
from __future__ import annotations

import ipaddress
import logging
import os
import re
import tempfile
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from flask import abort

_log = logging.getLogger("naivepanel")  # тот же логгер, что у Flask app

# --- panel.conf: постоянные настройки панели (переживают апгрейды) --------
# Установщик перезаписывает init-скрипт при каждом обновлении, поэтому
# настройки живут в отдельном файле, который читает сам naivepanel.py.
# Формат: KEY="VALUE" (кавычки срезаются), комментарии — только с начала
# строки. Приоритет: env > panel.conf > встроенный дефолт.
# После правок: /opt/etc/init.d/S99naivepanel restart

PANEL_CONF = Path(os.environ.get("NAIVEPANEL_CONF", "/opt/etc/naive/panel/panel.conf"))

# Ключи, которые panel.conf имеет право задавать. Остальное игнорируем:
# файл разбирается до создания Flask-приложения, и опечатка не должна
# притащить в окружение произвольную переменную. Исключение — ключи
# расширений (EXT['conf'] в panel/ext_<id>.py): ядро не знает их смысла,
# поэтому держит наготове в _CONF_RAW и не считает опечатками.
CONF_KEYS = frozenset({
    "NAIVEPANEL_BIND", "NAIVEPANEL_HOSTS", "NAIVEPANEL_PASS",
    "NAIVEPROXY_DIR", "NAIVEPROXY_INIT", "NAIVEPROXY_LOG", "NAIVEPROXY_PID",
    "NAIVEPROXY_BIN", "NAIVEPROXY_SRC_REPO", "NAIVEPROXY_SRC_API",
    "NAIVEPROXY_UPDATE_LOG",
    "NAIVEPANEL_INIT", "NAIVEPANEL_THREADS",
    "NAIVEPANEL_LOG", "NAIVEPANEL_LOG_MAX", "NAIVEPANEL_LOG_KEEP",
    "NAIVEPANEL_SELFHEAL",
    "NAIVEPANEL_WATCHDOG", "NAIVEPANEL_WATCHDOG_INTERVAL",
    "NAIVEPANEL_E2E_URL", "NAIVEPANEL_E2E_TIMEOUT",
    "NAIVEPANEL_FAILOVER", "NAIVEPANEL_FAILOVER_INTERVAL",
    "NAIVEPANEL_FAILOVER_THRESHOLD", "NAIVEPANEL_FAILOVER_FAST",
    "NAIVEPANEL_FAILOVER_RETURN_ALIVE", "NAIVEPANEL_FAILOVER_RETURN_COOLDOWN",
    "NAIVEPANEL_E2E_HISTORY", "NAIVEPANEL_E2E_KEEP",
    "NAIVEPANEL_UPTIME_HISTORY",
    "NAIVEPANEL_AUTOUPDATE", "NAIVEPANEL_AUTOUPDATE_INTERVAL",
    "NAIVEPANEL_TG_TOKEN", "NAIVEPANEL_TG_CHAT", "NAIVEPANEL_NOTIFY_URL",
})

_CONF_SKIPPED: list[str] = []
# Ключи, которые panel.conf задаёт окружению процесса: пришли из файла или
# уже лежали в env тем же значением. По ним UI отличает настоящее env-перекрытие
# (env победит сохранённое после рестарта) от файлового ключа, и их же панель
# не передаёт преемнику (child_env).
_CONF_FILE_KEYS: set[str] = set()
# NAIVEPANEL_*-ключи panel.conf, неизвестные ядру: их читают расширения
# через ExtContext.conf() (panel/extensions.py). В окружение не попадают.
_CONF_RAW: dict[str, str] = {}


def _parse_conf(path: Path, *, collect_skipped: bool = True,
                all_keys: bool = False) -> dict[str, str]:
    out: dict[str, str] = {}
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return out  # файла нет — работаем на env/дефолтах
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key, value = key.strip(), value.strip().strip('"').strip("'")
        if key not in CONF_KEYS:
            if collect_skipped:
                _CONF_SKIPPED.append(key)
            if not all_keys:
                continue
        out[key] = value
    return out


def _apply_conf_file() -> None:
    for key, value in _parse_conf(PANEL_CONF, all_keys=True).items():
        if key not in CONF_KEYS:
            if key.startswith("NAIVEPANEL_"):
                _CONF_RAW[key] = value
        elif key not in os.environ:
            os.environ[key] = value
            _CONF_FILE_KEYS.add(key)
        elif os.environ[key] == value:
            # env совпал с файлом — перекрытия нет: эффективное значение то же.
            # Так выглядит панель, поднятая перезапуском из панели прежних
            # версий: та применяла файл через os.environ и передала его
            # преемнику, и ключ файла выдавался за окружение — «Системные
            # настройки» были заблокированы («задано окружением») до
            # перезагрузки роутера.
            _CONF_FILE_KEYS.add(key)


_apply_conf_file()

# --- Конфигурация путей (на Keenetic/Entware) -----------------------------

NAIVEPROXY_DIR = Path(os.environ.get("NAIVEPROXY_DIR", "/opt/etc/naive/proxy"))
CONF_D = NAIVEPROXY_DIR / "conf.d"
ACTIVE_CONFIG = NAIVEPROXY_DIR / "config.json"
ACTIVE_POINTER = NAIVEPROXY_DIR / ".active"  # имя текущего активного пресета
INIT_SCRIPT = Path(os.environ.get("NAIVEPROXY_INIT", "/opt/etc/init.d/S99naiveproxy"))
LOG_FILE = Path(os.environ.get("NAIVEPROXY_LOG", "/opt/var/log/naiveproxy.log"))
PID_FILE = Path(os.environ.get("NAIVEPROXY_PID", "/opt/var/run/naiveproxy.pid"))
# Маркер «остановлен руками» — пишет init-скрипт S99naiveproxy в stop(),
# снимает в start(). Watchdog не поднимает прокси, пока маркер на месте:
# иначе он бы конфликтовал с сознательным stop (в т.ч. через SSH).
STOP_MARKER = NAIVEPROXY_DIR / ".stopped"

# --- Бинарник naive: источник и маркеры --------------------------------------
# Первичную установку делает install.sh (когда бинарника нет); панель лишь
# проверяет/обновляет его с релизов klzgrad/naiveproxy. Тег последней
# установки и openwrt-таргет хранятся маркерами рядом с конфигами — их пишут
# и установщик, и панель, поэтому available считается по точному тегу
# (вывод `naive --version` теряет суффикс пересборки -N).

NAIVE_BIN = Path(os.environ.get("NAIVEPROXY_BIN", "/opt/bin/naive"))
NAIVE_BUILD = NAIVEPROXY_DIR / "naive-build"    # напр. aarch64_cortex-a53-static
NAIVE_TAG = NAIVEPROXY_DIR / "naive-version"    # напр. v154.0.8037.49-2
NAIVE_SRC_REPO = os.environ.get("NAIVEPROXY_SRC_REPO", "klzgrad/naiveproxy")
NAIVE_SRC_API = os.environ.get("NAIVEPROXY_SRC_API", "https://api.github.com").rstrip("/")
NAIVE_UPDATE_LOG = Path(os.environ.get("NAIVEPROXY_UPDATE_LOG",
                                       "/opt/var/log/naivepanel-naive.log"))
NAIVE_UPDATE_STATE = NAIVEPROXY_DIR / "naive-update.state"
_NAIVE_CHECK_TTL = 6 * 3600.0    # как у панели: авто-check не должен расходовать
_NAIVE_ERR_TTL = 10 * 60.0       # лимит GitHub API; недоступный GitHub не долбим
_NAIVE_STALE_S = 15 * 60         # чаще раза в 10 минут (запись без прогресса)

PANEL_ADMIN_PASS = Path(os.environ.get("NAIVEPANEL_PASS", "/opt/etc/naive/panel/admin.pass"))
PANEL_BIND = os.environ.get("NAIVEPANEL_BIND", "127.0.0.1:8089")
# Allowlist Host-заголовков (через запятую, с портом). Пусто — проверка выкл.
ALLOWED_HOSTS = {h.strip() for h in os.environ.get("NAIVEPANEL_HOSTS", "").split(",") if h.strip()}
# Init-скрипт самой панели — для self-restart после обновления файлов.
PANEL_INIT = Path(os.environ.get("NAIVEPANEL_INIT", "/opt/etc/init.d/S99naivepanel"))

# Прод-сервер waitress, если установлен; иначе — dev-сервер Werkzeug.
# На роутере (LAN-bind) waitress ограничивает число потоков и переживает
# медленных клиентов; в dev/Mac падать не должен.
# Опечатка в panel.conf не должна ронять импорт — предупредим в _serve.
_THREADS_RAW = os.environ.get("NAIVEPANEL_THREADS", "4") or "4"
try:
    WAITRESS_THREADS = max(1, int(_THREADS_RAW))
except (TypeError, ValueError):
    WAITRESS_THREADS = 4
    _THREADS_INVALID = True
else:
    _THREADS_INVALID = False

# --- Периодическая обрезка логов -------------------------------------------
# Логи аппендятся без ограничений всё время, пока сервисы работают;
# init-скрипты обрезают их только при старте (см. инцидент с разросшимся
# /opt/var/log/naiveproxy.log на полный раздел entware). Панель и так
# крутится 24/7 — фоновый поток раз в час проверяет известные логи и у
# больших оставляет только хвост. NAIVEPANEL_LOG_MAX=0 отключает обрезку.
PANEL_LOG = Path(os.environ.get("NAIVEPANEL_LOG", "/opt/var/log/naivepanel.log"))
LOG_TRIM_INTERVAL = 3600.0
_LOG_MAX_RAW = os.environ.get("NAIVEPANEL_LOG_MAX", "5242880") or "5242880"
_LOG_KEEP_RAW = os.environ.get("NAIVEPANEL_LOG_KEEP", "524288") or "524288"


def _int_or_default(raw: str, default: int) -> tuple[int, bool]:
    try:
        return max(0, int(raw)), False
    except (TypeError, ValueError):
        return default, True


# 5 МБ — тот же порог, что у truncate_log в init-скриптах; хвост 512 КБ
LOG_TRIM_MAX, _LOG_MAX_INVALID = _int_or_default(_LOG_MAX_RAW, 5242880)
LOG_TRIM_KEEP, _LOG_KEEP_INVALID = _int_or_default(_LOG_KEEP_RAW, 524288)

# --- Watchdog: авто-рестарт упавшего naive ----------------------------------
# Поток в панели следит за переходом running→down: единственное событие, где
# рестарт однозначно нужен (после рестарта панели «изначально лежит» —
# не трогаем: неизвестно, остановили ли руками до нас). Штатный stop виден
# по маркеру STOP_MARKER (его пишет init-скрипт). Падающего в loop процесса
# не дёргаем бесконечно: после 3 рестартов за 10 минут watchdog отключается
# до перезапуска панели. NAIVEPANEL_WATCHDOG=0 в panel.conf выключает поток.
_WATCHDOG_RAW = os.environ.get("NAIVEPANEL_WATCHDOG", "1") or "1"
WATCHDOG_ENABLED = _WATCHDOG_RAW.strip().lower() not in {"0", "no", "off", "false"}
_WATCHDOG_INTERVAL_RAW = os.environ.get("NAIVEPANEL_WATCHDOG_INTERVAL", "15") or "15"
WATCHDOG_INTERVAL, _WATCHDOG_INTERVAL_INVALID = _int_or_default(_WATCHDOG_INTERVAL_RAW, 15)
WATCHDOG_INTERVAL = max(5, WATCHDOG_INTERVAL)
WATCHDOG_FLAP_MAX = 3          # рестартов за окно до отключения
WATCHDOG_FLAP_WINDOW = 600.0   # окно флаппинга, секунды
WATCHDOG_RECHECK_S = 3.0       # пауза до перепроверки up→down (гонка с stop/restart)

# --- E2E-проверка «прокси реально проксирует» --------------------------------
# В отличие от /api/probe (голый TCP до upstream), здесь запрос идёт ЧЕРЕЗ
# listen-порт naive как через настоящий прокси: CONNECT/SOCKS-туннель до
# echo-хоста + HTTPS GET. Проверяет всю цепочку: listen-сокет, креды к
# upstream, форвардинг, remote-DNS. Ответ показывает exit-IP. Хост можно
# поменять на свой (http:// тоже поддержан — для тестов без TLS).
E2E_URL = os.environ.get("NAIVEPANEL_E2E_URL", "https://api.ipify.org/")
# Таймаут одной блокирующей операции пробы (connect/CONNECT/TLS/GET), не общий
# дедлайн: медленный, но живой путь может суммарно идти дольше.
_E2E_TIMEOUT_RAW = os.environ.get("NAIVEPANEL_E2E_TIMEOUT", "10") or "10"
E2E_TIMEOUT, _E2E_TIMEOUT_INVALID = _int_or_default(_E2E_TIMEOUT_RAW, 10)
E2E_TIMEOUT = min(60, max(5, E2E_TIMEOUT))

# --- История E2E-проверок ----------------------------------------------------
# Монитор (см. фейловер ниже) проверяет активный пресет не только ради
# переключений: каждая проверка пишется в кольцевой буфер JSONL и переживает
# рестарт панели. UI рисует из него спарклайн в статус-карте — момент сбоя
# и восстановления виден без чтения логов. По умолчанию храним сутки
# проверок при 30-секундном интервале (2880 записей ≈ 90 КБ).
E2E_HISTORY = Path(os.environ.get("NAIVEPANEL_E2E_HISTORY",
                                  str(NAIVEPROXY_DIR / "e2e-history.jsonl")))
_E2E_KEEP_RAW = os.environ.get("NAIVEPANEL_E2E_KEEP", "2880") or "2880"
E2E_KEEP, _E2E_KEEP_INVALID = _int_or_default(_E2E_KEEP_RAW, 2880)
E2E_KEEP = max(60, E2E_KEEP)
_E2E_TRIM_EVERY = 100  # аппендов между обрезками буфера до E2E_KEEP

# --- Статистика аптайма (2.3) -------------------------------------------------
# Журнал ПЕРЕХОДОВ процесса naive up/down (JSONL, по записи на переход) —
# переходы редки, файл крошечный. % за 24ч/7д и рестарты считаются на лету
# из журнала + текущего состояния. Храним 30 дней (окно 7д с запасом);
# дольше — бессмысленно для роутера.
UPTIME_HISTORY = Path(os.environ.get("NAIVEPANEL_UPTIME_HISTORY",
                                     str(NAIVEPROXY_DIR / "uptime-history.jsonl")))
_UPTIME_KEEP_S = 30 * 86400
_UPTIME_MIN_SPAN_S = 60  # меньше минуты наблюдений — проценты врут, показываем «—»

# --- Автофейловер пресетов ---------------------------------------------------
# Цепочка «основной → запасной» в /opt/etc/naive/proxy/failover.json: фоновый
# поток раз в NAIVEPANEL_FAILOVER_INTERVAL секунд делает E2E-проверку активного
# пресета; NAIVEPANEL_FAILOVER_THRESHOLD неудач подряд (гистерезис против
# флаппинга) — переключение на следующий пресет цепочки тем же кодом, что и
# ручной activate. Работает только пока активен пресет из цепочки; назад, на
# основной, панель не возвращается сама — только вперёд (возврат ручной).
# Штатный stop (маркер) и активный-вне-цепочки монитор не трогают.
FAILOVER_CONF = NAIVEPROXY_DIR / "failover.json"

# --- Общий локальный вход (listen) ------------------------------------------
# listen больше не живёт в пресете: один набор адресов на сервис, раздаётся
# во все conf.d/*.json. Файл рядом с failover.json, 0600.
LISTENER_CONF = NAIVEPROXY_DIR / "listener.json"
LISTEN_MAX = 8
_FAILOVER_RAW = os.environ.get("NAIVEPANEL_FAILOVER", "1") or "1"
FAILOVER_ENABLED = _FAILOVER_RAW.strip().lower() not in {"0", "no", "off", "false"}
_FAILOVER_INTERVAL_RAW = os.environ.get("NAIVEPANEL_FAILOVER_INTERVAL", "30") or "30"
FAILOVER_INTERVAL, _FAILOVER_INTERVAL_INVALID = _int_or_default(_FAILOVER_INTERVAL_RAW, 30)
FAILOVER_INTERVAL = max(10, FAILOVER_INTERVAL)  # чаще 10с в спокойном режиме не нужно
# Двухскоростной монитор: пока прокси здоров, редкие проверки (30с); после
# первой неудачи — частые (5с), пока порог не добьётся или прокси не
# оживёт. Переключение за ~20–40с вместо минут, фоновая нагрузка та же.
_FAILOVER_FAST_RAW = os.environ.get("NAIVEPANEL_FAILOVER_FAST", "5") or "5"
FAILOVER_FAST, _FAILOVER_FAST_INVALID = _int_or_default(_FAILOVER_FAST_RAW, 5)
FAILOVER_FAST = max(2, min(FAILOVER_FAST, FAILOVER_INTERVAL))
_FAILOVER_THRESHOLD_RAW = os.environ.get("NAIVEPANEL_FAILOVER_THRESHOLD", "3") or "3"
FAILOVER_THRESHOLD, _FAILOVER_THRESHOLD_INVALID = _int_or_default(_FAILOVER_THRESHOLD_RAW, 3)
FAILOVER_THRESHOLD = min(10, max(1, FAILOVER_THRESHOLD))
FAILOVER_CHAIN_MAX = 8
# Авто-возврат на основной: N TCP-живых подряд у кандидата (раньше текущего
# в цепочке) → проба живым naive → E2E → активация. Неудачная проба кладёт
# кандидата в cooldown, чтобы не долбить больной upstream каждые полминуты.
_FAILOVER_RETURN_ALIVE_RAW = os.environ.get("NAIVEPANEL_FAILOVER_RETURN_ALIVE", "3") or "3"
FAILOVER_RETURN_ALIVE, _FAILOVER_RETURN_ALIVE_INVALID = _int_or_default(_FAILOVER_RETURN_ALIVE_RAW, 3)
FAILOVER_RETURN_ALIVE = max(1, FAILOVER_RETURN_ALIVE)
_FAILOVER_RETURN_COOLDOWN_RAW = os.environ.get("NAIVEPANEL_FAILOVER_RETURN_COOLDOWN", "900") or "900"
FAILOVER_RETURN_COOLDOWN, _FAILOVER_RETURN_COOLDOWN_INVALID = _int_or_default(_FAILOVER_RETURN_COOLDOWN_RAW, 900)
FAILOVER_RETURN_COOLDOWN = max(60, FAILOVER_RETURN_COOLDOWN)
# --- Автообновление панели и naive -------------------------------------------
# Фоновый поток раз в NAIVEPANEL_AUTOUPDATE_INTERVAL часов проверяет релизы
# панели и бинарника naive и сам ставит новые версии; выключается
# NAIVEPANEL_AUTOUPDATE=0 (или ручным откатом). По умолчанию включено.
_AUTOUPDATE_RAW = os.environ.get("NAIVEPANEL_AUTOUPDATE", "1") or "1"
AUTOUPDATE_ENABLED = _AUTOUPDATE_RAW.strip().lower() not in {"0", "no", "off", "false"}
_AUTOUPDATE_INTERVAL_RAW = os.environ.get("NAIVEPANEL_AUTOUPDATE_INTERVAL", "24") or "24"
AUTOUPDATE_INTERVAL, _AUTOUPDATE_INTERVAL_INVALID = _int_or_default(_AUTOUPDATE_INTERVAL_RAW, 24)
AUTOUPDATE_INTERVAL = min(168, max(1, AUTOUPDATE_INTERVAL))

# --- Self-update: репозиторий и пути ---------------------------------------
# Обновление из UI повторяет ручной флоу `install.sh --yes`: панель лишь
# узнаёт последний тег и отсоединённо spawn'ит установщик (см. /api/update/*).
# Базовые URL и репозиторий переопределяются env'ом — для зеркал и тестов.
UPDATE_REPO = os.environ.get("NAIVEPANEL_REPO", "keenetic-tools/naivepanel")
UPDATE_API_BASE = os.environ.get("NAIVEPANEL_UPDATE_API", "https://api.github.com").rstrip("/")
UPDATE_RAW_BASE = os.environ.get("NAIVEPANEL_UPDATE_RAW", "https://raw.githubusercontent.com").rstrip("/")
# Каталог самой панели (naivepanel.py + templates/): бэкапы и state обновления
PANEL_DIR = Path(os.environ.get("NAIVEPANEL_DIR", "/opt/etc/naive/panel"))
UPDATE_LOG = Path(os.environ.get("NAIVEPANEL_UPDATE_LOG", "/opt/var/log/naivepanel-update.log"))
UPDATE_STATE = PANEL_DIR / "update.state"
# --- Расширения ---------------------------------------------------------------
# Каталог расширений этого релиза (ext/catalog.json в репозитории): ставится
# вместе с ядром и подписан тем же SHA256SUMS — по нему панель предлагает, что
# можно поставить из UI. Сама панель расширений не знает.
EXT_CATALOG = PANEL_DIR / "ext-catalog.json"
# Состояние установки/удаления расширения из UI: установщик в конце
# перезапускает панель, и операцию закрывает уже новый процесс — по файлам.
EXT_OP_STATE = PANEL_DIR / "ext-op.state"
# Журнал аудита действий (SEC-08): кто и что менял в панели. JSONL, один
# файл — записи редки (десятки в день), читатель — /api/logs?src=audit.
PANEL_AUDIT = PANEL_DIR / "audit.jsonl"
# Ключ подписи сессионных cookie (SEC-09): переживает self-update и рестарт,
# в PANEL_UPDATE_FILES не входит. Env-переопределение — для тестов.
PANEL_SESSION_KEY = Path(os.environ.get(
    "NAIVEPANEL_SESSION_KEY", str(PANEL_DIR / "session.key")))
# Файлы, заменяемые обновлением панели — их же восстанавливает откат
# (бэкап хранит под именем оригинала; S99naivepanel/S99naiveproxy различаются)
PANEL_UPDATE_FILES = (PANEL_DIR / "naivepanel.py",
                      PANEL_DIR / "templates" / "index.html",
                      PANEL_DIR / "ext-catalog.json",
                      PANEL_INIT, INIT_SCRIPT)
# Источник обновления — только строгие vX.Y.Z: ни веток, ни хэшей, ни main
_TAG_RE = re.compile(r"^v\d+\.\d+\.\d+$")
_UPDATE_CHECK_TTL = 6 * 3600.0  # авто-check при загрузке страницы не должен
_UPDATE_ERR_TTL = 10 * 60.0     # расходовать лимит GitHub API; недоступный
_UPDATE_STALE_S = 15 * 60       # GitHub не долбим чаще раза в 10 минут

NAME_RE = re.compile(r"^[a-zA-Z0-9_\-.]{1,64}$")

# GET-пути без HTTP Basic auth: LAN-устройства не умеют предъявлять креды.
# PAC отдаёт только адрес прокси (порт и так достижим из LAN — в этом смысл
# PAC). Host-allowlist и SEC-01 (LAN-bind без пароля) на эти пути остаются.
_PUBLIC_GET_PATHS = frozenset({"/proxy.pac"})
# Разрешённые схемы proxy-URI: только реально поддерживаемые naive.
_ALLOWED_PROXY_SCHEMES = ("https://", "http://", "quic://")
# Имена, занятые статическими маршрутами /api/configs/export|import:
# такой пресет нельзя было бы получить через GET (роутинг отдаёт файл)
RESERVED_NAMES = frozenset({"export", "import"})
APP_VERSION = "0.49.1"


def _ensure_dirs() -> None:
    CONF_D.mkdir(parents=True, exist_ok=True)


def _parse_bind(bind: str) -> tuple[str, int]:
    """`HOST:PORT` → (host, port); понимает `[::1]:8089` и голый IPv6.

    Порт не задан или не числовой → 8089. Голый IPv6 (`::1`) ловим по лишнему
    `:` — rpartition иначе отрезал бы кусок адреса.
    """
    if bind.startswith("[") and "]" in bind:
        host = bind[1:bind.index("]")]
        rest = bind[bind.index("]") + 1:].lstrip(":")
        return host, (int(rest) if rest.isdigit() else 8089)
    host, sep, port = bind.rpartition(":")
    if host.count(":") > 0 or not sep or not port.isdigit():
        return bind or "127.0.0.1", 8089
    return host or "127.0.0.1", int(port)

def _default_allowed_hosts(bind: str) -> set[str]:
    """Host-заголовки, разрешённые без явного NAIVEPANEL_HOSTS.

    Прямой доступ из браузера всегда идёт на адрес bind (или loopback-алиас),
    поэтому их разрешаем; чужое имя хоста — маркер DNS-rebinding → 403.
    Reverse proxy со своим именем требует явного NAIVEPANEL_HOSTS (README).
    """
    host, port = _parse_bind(bind)
    hosts = {
        host, f"{host}:{port}",
        "localhost", f"localhost:{port}",
        "127.0.0.1", f"127.0.0.1:{port}",
    }
    if ":" in host:  # IPv6-браузеры шлют Host в квадратных скобках
        hosts |= {f"[{host}]", f"[{host}]:{port}"}
    return hosts


def _bind_is_loopback() -> bool:
    host, _ = _parse_bind(PANEL_BIND)
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False  # нераспознанный адрес считаем публичным (fail-closed)


def _conf_upsert(updates: dict[str, str | None]) -> None:
    """Атомарно обновить/удалить ключи panel.conf, сохранив остальные строки.

    Дубли ключа схлопываются: _parse_conf работает по принципу last-wins,
    поэтому оставленная старая копия победила бы после рестарта (и вернула
    бы удалённый токен). Первое вхождение переписываем, остальные выкидываем.
    """
    try:
        lines = PANEL_CONF.read_text(encoding="utf-8").splitlines()
    except OSError:
        lines = []
    pending = dict(updates)
    seen: set[str] = set()
    out: list[str] = []
    for line in lines:
        s = line.strip()
        key = (s.split("=", 1)[0].strip()
               if s and not s.startswith("#") and "=" in s else None)
        if key in pending:
            if key not in seen and pending[key] is not None:
                out.append(f'{key}="{pending[key]}"')
            seen.add(key)
            continue
        out.append(line)
    for key, value in pending.items():
        if key not in seen and value is not None:
            out.append(f'{key}="{value}"')
    text = "\n".join(out) + ("\n" if out else "")
    tmp: Path | None = None
    try:
        PANEL_CONF.parent.mkdir(parents=True, exist_ok=True)
        # Уникальный temp на каждый вызов: waitress обслуживает запросы потоками,
        # общий panel.conf.tmp давал гонку (replace → FileNotFoundError, потеря
        # ключа, чужой finally удалял файл посреди записи).
        fd, tmp_name = tempfile.mkstemp(
            dir=str(PANEL_CONF.parent), prefix=".panel.conf.", suffix=".tmp")
        tmp = Path(tmp_name)
        # install.sh кладёт panel.conf с 0644, а внутри секреты: всегда 0600.
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, PANEL_CONF)
    except OSError as exc:
        # путь в тело ответа не отдаём — только в лог
        _log.error("panel.conf write failed: %s", exc)
        abort(500, description="cannot write panel.conf")
    finally:
        if tmp is not None:
            try:
                tmp.unlink()
            except OSError:
                pass


def child_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    """Окружение для ребёнка, который перезапускает панель: без файловых ключей.

    Таких детей два вида — `S99naivepanel restart` (/api/panel/restart и откат)
    и `install.sh` (self-update, ремонт, расширения); init-скрипт наследует
    окружение родителя. Панель применяет panel.conf через os.environ, и без
    фильтра преемник принимал ключи файла за настоящие env-перекрытия: после
    перезапуска из UI «Системные настройки» блокировались («задано окружением»),
    сохранённое значение не применялось (побеждало застрявшее в env старое), а
    удалённый токен Telegram включался снова. Файловые ключи преемник
    перечитывает из panel.conf; настоящее окружение (пути, dev-флаги) остаётся.
    """
    env = {k: v for k, v in os.environ.items() if k not in _CONF_FILE_KEYS}
    if extra:
        env.update(extra)
    return env


# --- Системные настройки в UI: безопасные ручки panel.conf ------------------
# Реестр — единственный источник схемы для GET/PUT /api/system-settings.
# Опасные ключи (bind/hosts/pass, пути, init-скрипты, потоки/selfheal,
# секреты уведомлений) сюда сознательно не входят.
SYSTEM_SETTINGS: tuple[dict[str, Any], ...] = (
    {
        "key": "NAIVEPANEL_E2E_URL", "group": "E2E-проверка",
        "label": "URL echo-хоста", "kind": "url",
        "default": "https://api.ipify.org/",
        "hint": "Внешний URL для проверки прокси и определения exit-IP "
                "(http:// или https://).",
    },
    {
        "key": "NAIVEPANEL_E2E_TIMEOUT", "group": "E2E-проверка",
        "label": "Таймаут E2E-пробы, с", "kind": "int",
        "default": 10, "min": 5, "max": 60,
        "hint": "Таймаут одной блокирующей операции пробы (connect / CONNECT / "
                "TLS / GET), не общий дедлайн; 5–60 с.",
    },
    {
        "key": "NAIVEPANEL_E2E_KEEP", "group": "E2E-проверка",
        "label": "Записей E2E-истории", "kind": "int",
        "default": 2880, "min": 60,
        "hint": "Сколько последних проверок хранить для спарклайна "
                "(не меньше 60).",
    },
    {
        "key": "NAIVEPANEL_WATCHDOG", "group": "Watchdog",
        "label": "Авторестарт naive (watchdog)", "kind": "bool",
        "default": True,
        "hint": "Поднимать упавший naive автоматически. Выключение "
                "отключает только фоновый watchdog.",
    },
    {
        "key": "NAIVEPANEL_WATCHDOG_INTERVAL", "group": "Watchdog",
        "label": "Интервал watchdog, с", "kind": "int",
        "default": 15, "min": 5,
        "hint": "Как часто проверять состояние naive (не меньше 5 с).",
    },
    {
        "key": "NAIVEPANEL_FAILOVER", "group": "Фейловер",
        "label": "E2E-монитор и фейловер", "kind": "bool",
        "default": True,
        "hint": "Мастер-выключатель: периодические E2E-проверки, история, "
                "переключения и авто-возврат.",
    },
    {
        "key": "NAIVEPANEL_FAILOVER_INTERVAL", "group": "Фейловер",
        "label": "Интервал проверки, с", "kind": "int",
        "default": 30, "min": 10,
        "hint": "Проверка активного пресета, пока прокси здоров "
                "(не меньше 10 с).",
    },
    {
        "key": "NAIVEPANEL_FAILOVER_FAST", "group": "Фейловер",
        "label": "Частый интервал при сбое, с", "kind": "int",
        "default": 5, "min": 2,
        "hint": "Проверка после первой неудачи до порога или восстановления "
                "(от 2 с, не больше интервала).",
    },
    {
        "key": "NAIVEPANEL_FAILOVER_THRESHOLD", "group": "Фейловер",
        "label": "Порог неудач подряд", "kind": "int",
        "default": 3, "min": 1, "max": 10,
        "hint": "Сколько неудач подряд до переключения на следующий пресет "
                "(1–10).",
    },
    {
        "key": "NAIVEPANEL_FAILOVER_RETURN_ALIVE", "group": "Фейловер",
        "label": "Живых проб для возврата", "kind": "int",
        "default": 3, "min": 1,
        "hint": "Сколько TCP-проб подряд должен пройти основной пресет для "
                "авто-возврата.",
    },
    {
        "key": "NAIVEPANEL_FAILOVER_RETURN_COOLDOWN", "group": "Фейловер",
        "label": "Пауза после неудачной пробы, с", "kind": "int",
        "default": 900, "min": 60,
        "hint": "Сколько секунд не пробовать кандидата после неудачной "
                "E2E-пробы (не меньше 60).",
    },
    {
        "key": "NAIVEPANEL_LOG_MAX", "group": "Логи",
        "label": "Обрезать логи больше, байт", "kind": "int",
        "default": 5242880, "min": 0,
        "hint": "Файлы больше этого размера обрезаются раз в час; 0 — "
                "выключить обрезку.",
    },
    {
        "key": "NAIVEPANEL_LOG_KEEP", "group": "Логи",
        "label": "Оставлять хвост, байт", "kind": "int",
        "default": 524288, "min": 0,
        "hint": "Сколько последних байт оставлять в обрезанном логе "
                "(меньше порога обрезки).",
    },
    {
        "key": "NAIVEPANEL_AUTOUPDATE", "group": "Автообновление",
        "label": "Автообновление панели и naive", "kind": "bool",
        "default": True,
        "hint": "Автоматически проверять и устанавливать новые версии панели и "
                "naive; итоги приходят в настроенный Telegram/webhook.",
    },
    {
        "key": "NAIVEPANEL_AUTOUPDATE_INTERVAL", "group": "Автообновление",
        "label": "Интервал проверки, ч", "kind": "int",
        "default": 24, "min": 1, "max": 168,
        "hint": "Как часто проверять новые версии панели и naive (1–168 часов).",
    },
)


def _validate_system_setting(spec: dict[str, Any], value: Any) -> Any:
    """Строгая проверка типизированного значения настройки из JSON/константы."""
    kind = spec["kind"]
    key = spec["key"]
    if kind == "bool":
        if not isinstance(value, bool):
            raise ValueError(f"{key}: ожидается true/false")
        return value
    if kind == "int":
        if not isinstance(value, int) or isinstance(value, bool):
            raise ValueError(f"{key}: ожидается целое число")
        if "min" in spec and value < spec["min"]:
            raise ValueError(f"{key}: минимум {spec['min']}")
        if "max" in spec and value > spec["max"]:
            raise ValueError(f"{key}: максимум {spec['max']}")
        return value
    if kind == "url":
        if not isinstance(value, str):
            raise ValueError(f"{key}: ожидается строка URL")
        v = value.strip()
        if not v or len(v) > 2048:
            raise ValueError(f"{key}: недопустимая длина URL")
        if any(ch.isspace() or ch in "\"'" or ord(ch) < 32 or ord(ch) == 127
               for ch in v):
            raise ValueError(f"{key}: недопустимые символы в URL")
        try:
            parts = urlsplit(v)
            parts.port  # invalid port raises ValueError
        except ValueError as exc:
            raise ValueError(f"{key}: некорректный URL") from exc
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError(f"{key}: ожидается http:// или https:// URL с хостом")
        return v
    raise ValueError(f"{key}: неизвестный тип настройки")


def _system_setting_from_raw(spec: dict[str, Any], raw: str) -> Any:
    """Значение из строки panel.conf/env в типизированном виде."""
    if spec["kind"] == "bool":
        return str(raw).strip().lower() not in {"0", "no", "off", "false"}
    if spec["kind"] == "int":
        try:
            parsed = int(str(raw).strip())
        except (TypeError, ValueError) as exc:
            raise ValueError(f"{spec['key']}: ожидается целое число") from exc
        return _validate_system_setting(spec, parsed)
    if spec["kind"] == "url":
        return _validate_system_setting(spec, raw)
    raise ValueError(f"{spec['key']}: неизвестный тип настройки")


def _system_setting_runtime_value(key: str) -> Any:
    return {
        "NAIVEPANEL_E2E_URL": E2E_URL,
        "NAIVEPANEL_E2E_TIMEOUT": E2E_TIMEOUT,
        "NAIVEPANEL_E2E_KEEP": E2E_KEEP,
        "NAIVEPANEL_WATCHDOG": WATCHDOG_ENABLED,
        "NAIVEPANEL_WATCHDOG_INTERVAL": WATCHDOG_INTERVAL,
        "NAIVEPANEL_FAILOVER": FAILOVER_ENABLED,
        "NAIVEPANEL_FAILOVER_INTERVAL": FAILOVER_INTERVAL,
        "NAIVEPANEL_FAILOVER_FAST": FAILOVER_FAST,
        "NAIVEPANEL_FAILOVER_THRESHOLD": FAILOVER_THRESHOLD,
        "NAIVEPANEL_FAILOVER_RETURN_ALIVE": FAILOVER_RETURN_ALIVE,
        "NAIVEPANEL_FAILOVER_RETURN_COOLDOWN": FAILOVER_RETURN_COOLDOWN,
        "NAIVEPANEL_LOG_MAX": LOG_TRIM_MAX,
        "NAIVEPANEL_LOG_KEEP": LOG_TRIM_KEEP,
        "NAIVEPANEL_AUTOUPDATE": AUTOUPDATE_ENABLED,
        "NAIVEPANEL_AUTOUPDATE_INTERVAL": AUTOUPDATE_INTERVAL,
    }[key]


def _system_settings_payload() -> dict[str, Any]:
    """Снимок схемы безопасных настроек: значения, источник и pending."""
    conf_raw = _parse_conf(PANEL_CONF, collect_skipped=False)
    items: list[dict[str, Any]] = []
    pending = False
    for spec in SYSTEM_SETTINGS:
        key = spec["key"]
        try:
            runtime = _validate_system_setting(spec,
                                               _system_setting_runtime_value(key))
        except (TypeError, ValueError):
            runtime = spec["default"]
        if key in os.environ and key not in _CONF_FILE_KEYS:
            source = "env"
            try:
                value = _system_setting_from_raw(spec, os.environ[key])
            except ValueError:
                # невалидное сырьё конфиг нормализует при загрузке (clamp
                # или fallback) — показываем фактически применённое значение
                value = runtime
        elif key in conf_raw:
            source = "panel.conf"
            try:
                value = _system_setting_from_raw(spec, conf_raw[key])
            except ValueError:
                value = runtime
        else:
            source = "default"
            value = spec["default"]
        if value != runtime:
            pending = True
        item = {
            "key": key,
            "group": spec["group"],
            "label": spec["label"],
            "kind": spec["kind"],
            "value": value,
            "default": spec["default"],
            "source": source,
            "editable": source != "env",
            "hint": spec["hint"],
        }
        if spec["kind"] == "int":
            if "min" in spec:
                item["min"] = spec["min"]
            if "max" in spec:
                item["max"] = spec["max"]
        items.append(item)
    return {"items": items, "restart_pending": pending}


def _system_settings_save(values: dict[str, Any]) -> dict[str, Any]:
    """Провалидировать и атомарно записать изменённые безопасные ключи."""
    if not isinstance(values, dict) or not values:
        raise ValueError("values must be a non-empty object")
    specs = {spec["key"]: spec for spec in SYSTEM_SETTINGS}
    snapshot = {item["key"]: item
                for item in _system_settings_payload()["items"]}
    validated: dict[str, Any] = {}
    updates: dict[str, str] = {}
    for key, raw in values.items():
        spec = specs.get(key)
        if spec is None:
            raise ValueError(f"неизвестная настройка: {key}")
        if not snapshot[key]["editable"]:
            raise ValueError(f"{key}: задано окружением — panel.conf перекрыт")
        value = _validate_system_setting(spec, raw)
        validated[key] = value
        if spec["kind"] == "bool":
            updates[key] = "1" if value else "0"
        elif spec["kind"] == "int":
            updates[key] = str(value)
        else:
            updates[key] = value
    effective = {key: item["value"] for key, item in snapshot.items()}
    effective.update(validated)
    if (effective["NAIVEPANEL_FAILOVER_FAST"]
            > effective["NAIVEPANEL_FAILOVER_INTERVAL"]):
        raise ValueError("NAIVEPANEL_FAILOVER_FAST: должен быть не больше "
                         "NAIVEPANEL_FAILOVER_INTERVAL")
    log_max = effective["NAIVEPANEL_LOG_MAX"]
    if log_max > 0 and effective["NAIVEPANEL_LOG_KEEP"] >= log_max:
        raise ValueError("NAIVEPANEL_LOG_KEEP: должен быть меньше "
                         "NAIVEPANEL_LOG_MAX")
    _conf_upsert(updates)
    return _system_settings_payload()


__all__ = [
    "PANEL_CONF", "CONF_KEYS", "_CONF_SKIPPED", "_CONF_FILE_KEYS", "_CONF_RAW",
    "_parse_conf", "_apply_conf_file", "_conf_upsert", "child_env",
    "SYSTEM_SETTINGS", "_system_settings_payload",
    "_system_setting_from_raw", "_validate_system_setting",
    "_system_settings_save",
    "NAIVEPROXY_DIR", "CONF_D", "ACTIVE_CONFIG", "ACTIVE_POINTER",
    "INIT_SCRIPT", "LOG_FILE", "PID_FILE", "STOP_MARKER",
    "NAIVE_BIN", "NAIVE_BUILD", "NAIVE_TAG", "NAIVE_SRC_REPO",
    "NAIVE_SRC_API", "NAIVE_UPDATE_LOG", "NAIVE_UPDATE_STATE",
    "_NAIVE_CHECK_TTL", "_NAIVE_ERR_TTL", "_NAIVE_STALE_S",
    "PANEL_ADMIN_PASS", "PANEL_BIND", "ALLOWED_HOSTS", "PANEL_INIT",
    "EXT_CATALOG", "EXT_OP_STATE",
    "_THREADS_RAW", "WAITRESS_THREADS", "_THREADS_INVALID",
    "PANEL_LOG", "LOG_TRIM_INTERVAL", "_LOG_MAX_RAW", "_LOG_KEEP_RAW",
    "_int_or_default", "LOG_TRIM_MAX", "_LOG_MAX_INVALID",
    "LOG_TRIM_KEEP", "_LOG_KEEP_INVALID",
    "_WATCHDOG_RAW", "WATCHDOG_ENABLED", "_WATCHDOG_INTERVAL_RAW",
    "WATCHDOG_INTERVAL", "_WATCHDOG_INTERVAL_INVALID", "WATCHDOG_FLAP_MAX", "WATCHDOG_FLAP_WINDOW",
    "WATCHDOG_RECHECK_S",
    "E2E_URL", "_E2E_TIMEOUT_RAW", "E2E_TIMEOUT", "_E2E_TIMEOUT_INVALID",
    "E2E_HISTORY", "_E2E_KEEP_RAW", "E2E_KEEP",
    "UPTIME_HISTORY", "_UPTIME_KEEP_S", "_UPTIME_MIN_SPAN_S",
    "_E2E_KEEP_INVALID", "_E2E_TRIM_EVERY",
    "FAILOVER_CONF", "LISTENER_CONF", "LISTEN_MAX",
    "_FAILOVER_RAW", "FAILOVER_ENABLED",
    "_FAILOVER_INTERVAL_RAW", "FAILOVER_INTERVAL", "_FAILOVER_INTERVAL_INVALID",
    "_FAILOVER_FAST_RAW", "FAILOVER_FAST", "_FAILOVER_FAST_INVALID",
    "_FAILOVER_THRESHOLD_RAW", "FAILOVER_THRESHOLD",
    "_FAILOVER_THRESHOLD_INVALID", "FAILOVER_CHAIN_MAX",
    "_FAILOVER_RETURN_ALIVE_RAW", "FAILOVER_RETURN_ALIVE",
    "_FAILOVER_RETURN_ALIVE_INVALID", "_FAILOVER_RETURN_COOLDOWN_RAW",
    "FAILOVER_RETURN_COOLDOWN", "_FAILOVER_RETURN_COOLDOWN_INVALID",
    "_AUTOUPDATE_RAW", "AUTOUPDATE_ENABLED", "_AUTOUPDATE_INTERVAL_RAW",
    "AUTOUPDATE_INTERVAL", "_AUTOUPDATE_INTERVAL_INVALID",
    "UPDATE_REPO", "UPDATE_API_BASE", "UPDATE_RAW_BASE",
    "PANEL_DIR", "UPDATE_LOG", "UPDATE_STATE", "PANEL_AUDIT", "PANEL_SESSION_KEY",
    "PANEL_UPDATE_FILES",
    "_TAG_RE", "_UPDATE_CHECK_TTL", "_UPDATE_ERR_TTL", "_UPDATE_STALE_S",
    "NAME_RE", "_ALLOWED_PROXY_SCHEMES", "_PUBLIC_GET_PATHS", "RESERVED_NAMES",
    "APP_VERSION",
    "_ensure_dirs", "_parse_bind", "_default_allowed_hosts",
    "_bind_is_loopback",
]
