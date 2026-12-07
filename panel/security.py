"""Security-слой панели: CSP/nonce, Host-allowlist, CSRF, HTTP Basic auth
и сессионная cookie, аудит действий (SEC-08).

Шаг 2/7 модульного разделения (ARCH-01). Функции перенесены из naivepanel.py
дословно; регистрация хуков (before/after_request, context_processor)
остаётся в naivepanel.py рядом с созданием Flask-app — ПОРЯДОК регистрации
воспроизводит исходный: nonce раньше Host-allowlist (нужен и на 403-ответах),
host/fail-closed/CSRF раньше auth.

Конфигурацию читаем через атрибут модуля-владельца (`cfg.PANEL_ADMIN_PASS`,
`cfg._bind_is_loopback()`) — патчи тестов на `app.cfg.*` обязаны быть видны
здесь. Логгер — `logging.getLogger("naivepanel")`, тот же объект, что
Flask app.logger (как в panel/config.py).
"""

import base64
import hashlib
import hmac
import json
import logging
import os
import secrets
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

from flask import Response, abort, g, has_request_context, request

from panel import config as cfg

log = logging.getLogger("naivepanel")

# --- Security headers --------------------------------------------------------

# Скрипты: same-origin (panel/static) + inline только по nonce (уникален на
# запрос) — bootstrap темы в index.html. 'unsafe-inline' для script не нужен.
# style-src держит 'unsafe-inline' — style="" в разметке; сами стили —
# внешние, 'self'. connect-src 'self' не даёт внедрённому коду
# эксфильтрировать данные fetch'ем на сторонний домен.
def _csp(nonce: str) -> str:
    return (
        "default-src 'none'; "
        f"script-src 'self' 'nonce-{nonce}'; "
        "style-src 'self' 'unsafe-inline'; "
        "connect-src 'self'; "
        "img-src 'self' data:; "
        "base-uri 'none'; "
        "form-action 'self'; "
        "frame-ancestors 'none'"
    )


def _security_headers(resp: Response) -> Response:
    resp.headers.setdefault("Content-Security-Policy", _csp(getattr(g, "csp_nonce", "")))
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "no-referrer")
    return resp


# --- CSP nonce ---------------------------------------------------------------

# Регистрируется до Host-allowlist: nonce нужен и на 403-ответах (after_request
# читает g.csp_nonce), поэтому должен существовать раньше любого abort.

def _make_csp_nonce() -> None:
    g.csp_nonce = secrets.token_urlsafe(16)


def _inject_csp_nonce() -> dict[str, str]:
    return {"csp_nonce": getattr(g, "csp_nonce", "")}


# --- Host allowlist (анти-DNS-rebinding) -----------------------------------

# Дефолтный allowlist: адрес bind + loopback-алиасы. Прямой доступ из браузера
# всегда идёт на один из них; чужое имя в Host — маркер DNS-rebinding.
DEFAULT_ALLOWED_HOSTS = cfg._default_allowed_hosts(cfg.PANEL_BIND)


def _enforce_host_allowlist():
    """Allowlist Host-заголовков: анти-DNS-rebinding.

    При DNS-rebinding страница зловредного сайта резолвится в адрес панели, и
    браузер считает запросы same-origin: он может читать ответы и ставить
    кастомные заголовки — CSRF-проверка его не остановит. Единственный след
    атаки — чужое имя в Host. Правила: NAIVEPANEL_HOSTS задан → только эти
    точные строки (`192.168.1.1:8089,router.lan:8089`); не задан → адрес bind
    + loopback-алиасы. Reverse proxy со своим именем хоста требует явного
    NAIVEPANEL_HOSTS (см. README).
    """
    allowed = {h.lower() for h in (cfg.ALLOWED_HOSTS or DEFAULT_ALLOWED_HOSTS)}
    if request.host.lower() in allowed:
        return
    log.warning("rejected Host %r from %s", request.host, request.remote_addr)
    abort(403, description="host not allowed (see NAIVEPANEL_HOSTS)")


# --- fail-closed: LAN-bind без пароля (SEC-01) -------------------------------
# _require_auth без admin.pass пропускает всех («только 127.0.0.1, публично
# не торчим») — но это верно лишь при loopback-bind. Если панель привязана к
# LAN-интерфейсу без пароля, открыты ВСЕ маршруты: список/экспорт пресетов с
# паролями, service/panel restart, update. Один централизованный guard до
# CSRF/auth надёжнее проверок в каждом handler; _require_local_or_auth()
# остаётся на критичных роутах как defense-in-depth.

def _panel_is_exposed_without_auth() -> bool:
    return not cfg.PANEL_ADMIN_PASS.exists() and not cfg._bind_is_loopback()


def _reject_unauthenticated_exposure():
    if _panel_is_exposed_without_auth():
        abort(403, description="panel is exposed without a password — "
                               "set one (install.sh --with-auth) first")


# --- CSRF -------------------------------------------------------------------
# Basic-креды браузер прикладывает к кросс-сайтовым запросам автоматически,
# поэтому сама по себе auth от CSRF не защищает. POST без тела — «simple
# request» без preflight, так что зловредная страница могла бы дёргать
# /api/service/* и activate от имени залогиненного админа. Кастомный заголовок
# cross-origin JS не поставит без успешного CORS-preflight, а preflight-ответов
# мы не отдаём — запрос отклоняется ещё на нём.

def _csrf_protect():
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return
    if request.headers.get("X-Requested-With") != "naivepanel":
        log.warning(
            "csrf: no X-Requested-With, %s %s from %s",
            request.method, request.path, request.remote_addr,
        )
        abort(403, description="X-Requested-With header required")
    site = request.headers.get("Sec-Fetch-Site")
    if site is not None and site not in ("same-origin", "none"):
        abort(403, description="cross-site request rejected")


# --- HTTP Basic auth (опционально) ----------------------------------------

# Поллинг UI дёргает API каждые 3с: без кэша bcrypt-хэширование съедало бы CPU
# роутера постоянно. Кэшируем только УСПЕШНЫЕ проверки (ключ — sha256 креденшалов);
# смена admin.pass (mtime/size) сбрасывает кэш немедленно, как и удаление записи.
_AUTH_CACHE_TTL = 300.0
_AUTH_CACHE_LIMIT = 64
_auth_cache: dict[str, float] = {}  # sha256(user\x00pass) → expiry (monotonic)
_admin_pass_stamp: tuple[int, ...] | None = None

# Анти-перебор: счётчик неудач на IP. До лимита — обычный 401; сверх лимита —
# 429 без time.sleep (флуд не должен держать рабочие потоки роутера).
_AUTH_FAIL_WINDOW = 60.0
_AUTH_FAIL_LIMIT = 5
_auth_fails: dict[str, list] = {}  # ip -> [count, window_start_monotonic]

# --- Сессионная cookie (SEC-09) ---------------------------------------------
# Safari привязывает Basic-креды к вкладке и после смены пароля не показывает
# промпт заново; cookie переживает reload и даёт вкладке остаться авторизованной.
_SESSION_COOKIE = "np_session"
_SESSION_TTL = 12 * 3600
_session_secret_value: bytes | None = None
_session_lock = threading.Lock()


def _auth_register_failure(ip: str) -> None:
    now = time.monotonic()
    rec = _auth_fails.get(ip)
    if rec is None or now - rec[1] > _AUTH_FAIL_WINDOW:
        _auth_fails[ip] = [1, now]
    else:
        rec[0] += 1


def _auth_throttled(ip: str) -> bool:
    rec = _auth_fails.get(ip)
    if not rec:
        return False
    if time.monotonic() - rec[1] > _AUTH_FAIL_WINDOW:
        _auth_fails.pop(ip, None)
        return False
    return rec[0] >= _AUTH_FAIL_LIMIT


def _require_auth():
    """Если /opt/etc/naive/panel/admin.pass существует — требует HTTP Basic auth
    на каждый запрос. Формат файла — стандартный htpasswd: `user:bcrypt-hash`
    на строку. Создание: `htpasswd -B -c admin.pass user` (или python3-bcrypt —
    в Entware htpasswd отсутствует, см. README).

    Сначала проверяется подписанная cookie np_session (см. _session_user):
    она переживает reload после смены пароля и не требует bcrypt. Basic —
    для клиентов без cookie.

    Исключение — public GET-пути (cfg._PUBLIC_GET_PATHS, сейчас только
    /proxy.pac): устройства LAN не умеют HTTP Basic, а PAC раскрывает лишь
    адрес прокси, который и так достижим из LAN. Host-allowlist и SEC-01
    на них продолжают работать.

    Без пакета python3-bcrypt Basic fail-closed (401), в лог пишется ошибка;
    валидная cookie при этом продолжает работать — это независимый
    подписанный credential. Для Basic это намеренно: лучше сломанная панель,
    чем открытая.
    """
    global _admin_pass_stamp
    if request.path in cfg._PUBLIC_GET_PATHS:
        return  # PAC: без auth по дизайну (см. докстринг)
    if not cfg.PANEL_ADMIN_PASS.exists():
        return  # auth выключен — только 127.0.0.1, публично не торчим
    # Cookie раньше Basic: Safari шлёт закэшированные старые креды вместе с ней.
    user = _session_user()
    if user:
        g.np_session_user = user
        g.np_session_ok = True
        return
    ip = request.remote_addr or ""
    if _auth_throttled(ip):
        abort(429, description="too many failed auth attempts, try later")
    try:
        st = cfg.PANEL_ADMIN_PASS.stat()
        stamp = (st.st_mtime_ns, st.st_size, st.st_ctime_ns, st.st_ino)
    except OSError:
        stamp = None
    if stamp != _admin_pass_stamp:
        _admin_pass_stamp = stamp
        _auth_cache.clear()
    auth = request.authorization
    if auth:
        key = hashlib.sha256(
            (auth.username or "").encode() + b"\x00" + (auth.password or "").encode()
        ).hexdigest()
        now = time.monotonic()
        exp = _auth_cache.get(key)
        if exp is not None and exp > now:
            _auth_fails.pop(ip, None)
            g.np_session_user = auth.username or ""
            g.np_session_ok = False
            g.np_session_clear = False
            return
        stored = _admin_pass_text()
        if stored is None:
            log.warning("admin.pass unreadable — auth fail-closed")
            stored = ""
        if _htpasswd_verify(stored, auth.username or "", auth.password or ""):
            if len(_auth_cache) >= _AUTH_CACHE_LIMIT:
                _auth_cache.clear()
            _auth_cache[key] = now + _AUTH_CACHE_TTL
            _auth_fails.pop(ip, None)
            g.np_session_user = auth.username or ""
            g.np_session_ok = False
            g.np_session_clear = False  # битую cookie заменит новая
            return
    log.warning(
        "auth failed: user=%r addr=%s path=%s",
        auth.username if auth else None,
        request.remote_addr,
        request.path,
    )
    if auth is not None:
        # неудачи считаем только при предъявленных кредах: анонимные пробы
        # (без Authorization) за reverse-proxy с общим remote_addr иначе
        # заблокировали бы всех админов
        _auth_register_failure(ip)
    return Response(
        "auth required",
        401,
        {"WWW-Authenticate": 'Basic realm="naivepanel"'},
    )


def _htpasswd_verify(stored: str, user: str, password: str) -> bool:
    """Проверка user:password по htpasswd-файлу.

    Поддержка только bcrypt ($2y$/$2a$/$2b$). apr1 намеренно не поддерживаем —
    слабее и требует отдельной крипто-зависимости. Файл может содержать
    несколько строк `user:hash`; совпадение по user, затем bcrypt.checkpw.
    """
    try:
        import bcrypt  # type: ignore
    except ImportError:
        log.error(
            "admin.pass exists but bcrypt is not installed — auth disabled. "
            "Install python3-bcrypt in Entware or remove admin.pass."
        )
        return False
    for line in stored.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        u, h = line.split(":", 1)
        if u != user:
            continue
        if not h.startswith(("$2y$", "$2a$", "$2b$")):
            log.warning("admin.pass: unsupported hash for %r (need bcrypt)", u)
            return False
        try:
            return bcrypt.checkpw(password.encode(), h.encode())
        except ValueError:
            # битый хэш в admin.pass не должен превращать каждый запрос в 500
            log.warning("admin.pass: malformed bcrypt hash for %r", u)
            return False
    return False  # пользователь не найден


def _htpasswd_replace(stored: str, user: str, new_hash: str) -> str:
    """Заменить хэш одного пользователя, сохранив комментарии и чужие строки."""
    out: list[str] = []
    found = False
    for line in stored.splitlines():
        s = line.strip()
        if s and not s.startswith("#") and ":" in s:
            u = s.split(":", 1)[0]
            if u == user:
                out.append(f"{user}:{new_hash}")
                found = True
                continue
        out.append(line)
    if not found:
        raise LookupError(user)
    return "\n".join(out) + "\n"


def _write_admin_pass(user: str, new_password: str) -> None:
    """Атомарно заменить хэш пользователя; кэш успешных проверок сбросить."""
    global _admin_pass_stamp, _admin_pass_snapshot
    import bcrypt  # type: ignore

    # bcrypt принимает не больше 72 байт: 5.x кидает ValueError, 4.x молча
    # обрезает. Проверяем до записи, чтобы файл не остался в странном виде.
    if not 8 <= len(new_password.encode("utf-8")) <= 72:
        abort(400, description="new password must be 8–72 bytes")
    stored = _admin_pass_text()
    if stored is None:
        abort(409, description="auth is not configured")
    try:
        new_hash = bcrypt.hashpw(new_password.encode(), bcrypt.gensalt()).decode()
    except ValueError:
        abort(400, description="new password must be 8–72 bytes")
    try:
        updated = _htpasswd_replace(stored, user, new_hash)
    except LookupError:
        abort(404, description=f"user {user!r} not found in admin.pass")

    tmp = None
    try:
        cfg.PANEL_ADMIN_PASS.parent.mkdir(parents=True, exist_ok=True)
        # уникальное имя: фиксированный .tmp давал гонку между запросами
        fd, tmp = tempfile.mkstemp(dir=str(cfg.PANEL_ADMIN_PASS.parent),
                                   prefix=".admin.pass.", suffix=".tmp")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            os.fchmod(fh.fileno(), 0o600)
            fh.write(updated)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, cfg.PANEL_ADMIN_PASS)
    except OSError as exc:
        # путь в тело ответа не отдаём — только в лог
        log.error("cannot write %s: %s", cfg.PANEL_ADMIN_PASS, exc)
        abort(500, description="cannot write admin.pass")
    finally:
        if tmp is not None:
            try:
                Path(tmp).unlink()
            except OSError:
                pass
    _auth_cache.clear()
    _admin_pass_stamp = None
    _admin_pass_snapshot = (None, None)


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _session_secret_read_locked() -> bytes | None:
    """Прочитать существующий ключ (или вернуть кэш), не создавая файл."""
    global _session_secret_value
    if _session_secret_value is not None:
        return _session_secret_value
    path = cfg.PANEL_SESSION_KEY
    try:
        st = path.stat()
        if (st.st_mode & 0o777) != 0o600:
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass
        secret = _b64d(path.read_text(encoding="utf-8").strip())
        if len(secret) != 32:
            raise ValueError("bad session key length")
    except (OSError, ValueError):
        return None
    _session_secret_value = secret
    return secret


def _session_secret_read() -> bytes | None:
    with _session_lock:
        return _session_secret_read_locked()


def _session_secret() -> bytes:
    """Ключ подписи cookie; создаётся при первой выдаче (после успешного auth).

    Файл переживает рестарт и self-update. Если каталог недоступен, работаем
    на случайном ключе в памяти: панель важнее, чем сохранность сессий.
    """
    global _session_secret_value
    with _session_lock:
        secret = _session_secret_read_locked()
        if secret is not None:
            return secret
        secret = secrets.token_bytes(32)
        path = cfg.PANEL_SESSION_KEY
        tmp = None
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp = tempfile.mkstemp(dir=str(path.parent),
                                       prefix=".session.key.", suffix=".tmp")
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                os.fchmod(fh.fileno(), 0o600)
                fh.write(_b64e(secret) + "\n")
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, path)
        except OSError as exc:
            log.error("cannot persist %s: %s — sessions will not survive "
                      "restart", path, exc)
            if tmp is not None:
                try:
                    Path(tmp).unlink()
                except OSError:
                    pass
        _session_secret_value = secret
        return secret


def _make_session(user: str, fingerprint: str) -> str:
    payload = json.dumps(
        {"u": user, "f": fingerprint, "iat": int(time.time())},
        separators=(",", ":"), sort_keys=True,
    ).encode()
    body = _b64e(payload)
    sig = hmac.new(_session_secret(), body.encode(), hashlib.sha256).digest()
    return f"{body}.{_b64e(sig)}"


def _parse_session(raw: str) -> dict[str, Any] | None:
    """Проверить подпись и срок; любая ошибка — None (fail-closed)."""
    if len(raw) > 4096:  # дешёвый отсев до HMAC/секрета
        return None
    secret = _session_secret_read()
    if secret is None:
        return None  # ключа ещё нет: до первого успешного Basic cookie невалидна
    try:
        body, sig = raw.split(".", 1)
        expected = hmac.new(secret, body.encode(), hashlib.sha256).digest()
        if not hmac.compare_digest(_b64d(sig), expected):
            return None
        data = json.loads(_b64d(body))
        if not isinstance(data, dict):
            return None
        if not isinstance(data.get("u"), str) or not isinstance(data.get("f"), str):
            return None
        iat = data.get("iat")
        if not isinstance(iat, int):
            return None
        now = time.time()
        if iat > now + 60 or now - iat > _SESSION_TTL:
            return None
        return data
    except (ValueError, KeyError, TypeError):
        return None


_admin_pass_snapshot: tuple[tuple[int, ...] | None, str | None] = (None, None)


def _admin_pass_text() -> str | None:
    """Содержимое admin.pass с кэшем по (mtime_ns, size); ошибки — None."""
    global _admin_pass_snapshot
    try:
        st = cfg.PANEL_ADMIN_PASS.stat()
    except OSError:
        return None
    stamp = (st.st_mtime_ns, st.st_size, st.st_ctime_ns, st.st_ino)
    cached_stamp, cached_text = _admin_pass_snapshot
    if cached_stamp == stamp and cached_text is not None:
        return cached_text
    try:
        text = cfg.PANEL_ADMIN_PASS.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None
    _admin_pass_snapshot = (stamp, text)
    return text


def _admin_pass_fingerprint(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def _htpasswd_has_user(stored: str, user: str) -> bool:
    for line in stored.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or ":" not in s:
            continue
        if s.split(":", 1)[0] == user:
            return True
    return False


def _session_user() -> str | None:
    """Пользователь из подписанной cookie; невалидная — на удаление."""
    raw = request.cookies.get(_SESSION_COOKIE)
    if not raw:
        return None
    data = _parse_session(raw)
    if data is None:
        g.np_session_clear = True
        return None
    text = _admin_pass_text()
    if (text is None or _admin_pass_fingerprint(text) != data["f"]
            or not _htpasswd_has_user(text, data["u"])):
        g.np_session_clear = True
        return None
    return data["u"]


def _session_identity() -> str | None:
    """Кто авторизован в этом запросе (cookie или проверенный Basic)."""
    return getattr(g, "np_session_user", None)


def _issue_session_cookie(resp: Response) -> Response:
    """Выдать/обновить cookie после успешного Basic; битую — удалить."""
    if request.path.startswith("/static/"):
        # статике cookie не нужна: её ставит документ/API. Иначе Set-Cookie
        # может попасть в публичный годовой кэш статики.
        return resp
    if getattr(g, "np_session_logout", False):
        resp.delete_cookie(_SESSION_COOKIE, path="/")
        return resp
    if getattr(g, "np_session_clear", False):
        # Удаляем только на навигации: 401 фонового поллинга не должен
        # затирать cookie, которую только что выдал ответ смены пароля.
        if request.method == "GET" and request.path == "/":
            resp.delete_cookie(_SESSION_COOKIE, path="/")
        return resp
    user = getattr(g, "np_session_user", "")
    if not user:
        return resp
    if getattr(g, "np_session_ok", False) and not getattr(g, "np_session_refresh", False):
        return resp
    text = _admin_pass_text()
    if text is None:
        return resp
    resp.set_cookie(
        _SESSION_COOKIE,
        _make_session(user, _admin_pass_fingerprint(text)),
        max_age=_SESSION_TTL, httponly=True, samesite="Strict", path="/",
    )
    return resp


def _require_local_or_auth() -> None:
    """Секреты/код панели нельзя менять без пароля с внешнего интерфейса."""
    if not cfg.PANEL_ADMIN_PASS.exists() and not cfg._bind_is_loopback():
        abort(403, description="panel is exposed without a password — "
                               "set one (install.sh --with-auth) first")


# --- Аудит действий (SEC-08) -------------------------------------------------
# Кто и что менял: одна JSONL-запись на действие. Секреты сюда НЕ передаём —
# только структурированные поля (имена, версии, rc): файл читается из UI,
# и маскирование постфактум не спасёт уже записанное.

def _audit_actor() -> str:
    """Актор записи: user@addr из request-context, иначе 'system'.

    Вне запроса (потоки монитора) caller обязан передать actor явно.
    """
    if has_request_context() and request.remote_addr:
        user = getattr(g, "np_session_user", None)
        if not user and request.authorization:
            user = request.authorization.username
        return f"{user or '?'}@{request.remote_addr}"
    return "system"


def _audit(event: str, actor: str | None = None, **fields: Any) -> None:
    """Дописать событие в журнал аудита; сбой записи не должен ронять запрос."""
    try:
        rec = {"t": int(time.time()), "event": event,
               "actor": actor or _audit_actor(), **fields}
        cfg.PANEL_AUDIT.parent.mkdir(parents=True, exist_ok=True)
        with cfg.PANEL_AUDIT.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
    except OSError as exc:
        log.warning("audit write failed: %s", exc)


__all__ = [
    "DEFAULT_ALLOWED_HOSTS",
    "_AUTH_CACHE_LIMIT", "_AUTH_CACHE_TTL", "_AUTH_FAIL_LIMIT",
    "_AUTH_FAIL_WINDOW", "_admin_pass_stamp", "_auth_cache", "_auth_fails",
    "_auth_register_failure", "_auth_throttled", "_audit", "_audit_actor",
    "_csrf_protect", "_csp",
    "_enforce_host_allowlist", "_htpasswd_has_user", "_htpasswd_replace",
    "_htpasswd_verify", "_inject_csp_nonce", "_make_csp_nonce",
    "_make_session", "_panel_is_exposed_without_auth", "_parse_session",
    "_issue_session_cookie", "_reject_unauthenticated_exposure", "_require_auth",
    "_require_local_or_auth", "_security_headers", "_session_identity",
    "_session_secret", "_session_user", "_SESSION_COOKIE", "_SESSION_TTL",
    "_admin_pass_fingerprint", "_admin_pass_text", "_write_admin_pass",
]
