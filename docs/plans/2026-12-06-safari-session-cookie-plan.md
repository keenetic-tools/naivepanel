# Safari: сессионная cookie вместо повторного Basic-промпта — план реализации

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** После смены пароля вкладка, которая его меняла, остаётся авторизованной и перезагружается в рабочую панель — без листа входа Safari.

**Architecture:** `POST /api/password` ставит подписанную сессионную cookie, привязанную к отпечатку `admin.pass`. `_require_auth` проверяет cookie **до** Basic и до throttle; Basic остаётся для клиентов без cookie. Смена пароля меняет отпечаток и инвалидирует старые cookie; ответ смены сразу выдаёт новую.

**Tech Stack:** Python 3.10+, Flask 3.1, Waitress, stdlib (`hmac`, `hashlib`, `secrets`, `base64`, `json`), vanilla JS.

**Spec:** `docs/plans/2026-12-06-safari-session-cookie-design.md`

## Global Constraints

- Новых зависимостей нет: только stdlib + существующие Flask/Waitress.
- Cookie: имя `np_session`, `HttpOnly`, `SameSite=Strict`, `Path=/`, `Max-Age=43200`, **без** `Secure` (панель по HTTP).
- Cookie проверяется **раньше** Basic: Safari шлёт старые Basic-креды вместе с cookie.
- Секрет: `PANEL_DIR/session.key` (env `NAIVEPANEL_SESSION_KEY`), 0600, атомарная запись; не входит в `PANEL_UPDATE_FILES`.
- Смена пароля инвалидирует старые cookie; ответ смены выдаёт новую.
- Формат ошибок API — как в репозитории: `{"error": ..., "description": ...}`.
- Комментарии и докстринги — по-русски, в стиле окружающего кода.
- Тесты: `.venv/bin/python -m pytest -q`.

## Review Focus

1. Валидная cookie + неверный/старый `Authorization` (Safari) → cookie побеждает, запрос 200.
2. Cookie, выданная до смены пароля → после смены 401, никогда 200.
3. Битая/просроченная/подделанная cookie → 401 без 500, cookie удаляется.
4. Нет `session.key`, каталог недоступен, `admin.pass` нечитаем → панель не падает: in-memory секрет / fail-closed Basic.
5. Logout с cookie и Basic в одном запросе → cookie удалена и **не** выдаётся заново тем же ответом.

---

### Task 1: Примитивы сессии и секрет

**Files:**
- Modify: `panel/config.py` (рядом с `PANEL_AUDIT`, ~строка 270; `__all__` ~428)
- Modify: `panel/security.py` (после `_write_admin_pass`, ~строка 337; `__all__` ~374)
- Test: `tests/test_naivepanel.py` (после `_pass_file`, ~строка 360)

**Interfaces:**
- Produces:
  - `cfg.PANEL_SESSION_KEY: Path`
  - `sec._SESSION_COOKIE: str = "np_session"`
  - `sec._SESSION_TTL: int = 43200`
  - `sec._session_secret() -> bytes`
  - `sec._make_session(user: str, fingerprint: str) -> str`
  - `sec._parse_session(raw: str) -> dict[str, Any] | None` (ключи `u`, `f`, `iat`)
  - `sec._admin_pass_text() -> str | None` (кэш по `(mtime_ns, size)`,
    глобал `_admin_pass_snapshot`; ошибки чтения/декодирования → `None`)
  - `sec._admin_pass_fingerprint(text: str) -> str`
  - `sec._htpasswd_has_user(stored: str, user: str) -> bool`
- Consumes: `cfg.PANEL_SESSION_KEY`, `cfg.PANEL_ADMIN_PASS`.

- [ ] **Step 1: Write the failing tests**

```python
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
    tampered = token[:-1] + ("A" if token[-1] != "A" else "B")
    assert sec._parse_session(tampered) is None
    assert sec._parse_session("garbage") is None


def test_session_token_expired(app, monkeypatch):
    sec = app.sec
    token = sec._make_session("admin", "abc123")
    monkeypatch.setattr(sec, "_SESSION_TTL", -1)
    assert sec._parse_session(token) is None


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
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `.venv/bin/python -m pytest -q tests/test_naivepanel.py -k "session or fingerprint"`

Expected: FAIL — `AttributeError: module 'panel.config' has no attribute 'PANEL_SESSION_KEY'` / `_session_secret` missing.

- [ ] **Step 3: Implement config and primitives**

В `panel/config.py` рядом с `PANEL_AUDIT`:

```python
# Ключ подписи сессионных cookie (SEC-09): переживает self-update и рестарт,
# в PANEL_UPDATE_FILES не входит. Env-переопределение — для тестов.
PANEL_SESSION_KEY = Path(os.environ.get(
    "NAIVEPANEL_SESSION_KEY", str(PANEL_DIR / "session.key")))
```

Добавить `"PANEL_SESSION_KEY"` в `__all__`.

В `panel/security.py`:

```python
_SESSION_COOKIE = "np_session"
_SESSION_TTL = 12 * 3600
_session_secret_value: bytes | None = None
_session_lock = threading.Lock()
```

- `_session_secret()`: под `threading.Lock`; читает base64 из `cfg.PANEL_SESSION_KEY`;
  если файла нет — 32 случайных байта, атомарная запись (`mkstemp` + `fchmod 0600`
  + `fsync` + `os.replace`); при `OSError`/`ValueError` — `log.error` и
  `secrets.token_bytes(32)` в памяти.
- `_make_session(user, fingerprint)`: payload
  `json.dumps({"u": user, "f": fingerprint, "iat": int(time.time())},
  separators=(",", ":"), sort_keys=True)`; base64url без `=`; подпись
  `hmac.new(secret, payload_b64.encode(), hashlib.sha256)`; результат
  `f"{payload_b64}.{sig_b64}"`.
- `_parse_session(raw)`: split по `.`, ровно 2 части; base64url-decode с
  восстановлением `=`; `hmac.compare_digest`; JSON; проверить `u`/`f` — строки,
  `iat` — int; `0 <= time.time() - iat <= _SESSION_TTL` и `iat <= time.time() + 60`.
  Любая ошибка → `None`.
- `_admin_pass_text()`: `stat()` → `(mtime_ns, size)`; если совпал с
  `_admin_pass_snapshot[0]` — вернуть кэш; иначе `read_text(encoding="utf-8")`,
  сохранить `(stamp, text)`. `OSError`/`UnicodeDecodeError` → `None`
  (fail-closed, не 500).
- `_admin_pass_fingerprint(text)`: `hashlib.sha256(text.encode()).hexdigest()[:16]`.
- `_htpasswd_has_user(stored, user)`: пропускать пустые/`#`/без `:`; сравнить
  `line.split(":", 1)[0]` с `user`.

Добавить новые имена в `__all__`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `.venv/bin/python -m pytest -q tests/test_naivepanel.py -k "session or fingerprint"`

Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add panel/config.py panel/security.py tests/test_naivepanel.py
git commit -m "feat(auth): add signed session token primitives and key storage"
```

---

### Task 2: Cookie в `_require_auth` и выдача в after_request

**Files:**
- Modify: `panel/security.py` (`_require_auth`, ~174-236; новый `_session_user`, `_issue_session_cookie`)
- Modify: `panel/app.py` (регистрация after_request, ~76-83)
- Test: `tests/test_naivepanel.py` (auth-секция, ~268-345; порядок хуков ~7220)

**Interfaces:**
- Consumes: Task 1 (`_make_session`, `_parse_session`, `_admin_pass_fingerprint`,
  `_htpasswd_has_user`, `_SESSION_COOKIE`, `_SESSION_TTL`).
- Produces:
  - `sec._session_user() -> str | None`
  - `sec._issue_session_cookie(resp: Response) -> Response`
  - `g.np_session_user: str`, `g.np_session_ok: bool`,
    `g.np_session_refresh: bool`, `g.np_session_clear: bool`

- [ ] **Step 1: Write the failing tests**

```python
def _session_cookie(resp, name="np_session"):
    for h in resp.headers.getlist("Set-Cookie"):
        if h.startswith(name + "="):
            return h.split(";", 1)[0].split("=", 1)[1]
    return None


def test_session_cookie_set_after_basic(client, env):
    (env / "admin.pass").write_text(_pass_file(env, "s3cret"))
    r = client.get("/api/status", headers=_basic("admin", "s3cret"))
    assert r.status_code == 200
    hdr = next(h for h in r.headers.getlist("Set-Cookie")
               if h.startswith("np_session="))
    assert "HttpOnly" in hdr and "SameSite=Strict" in hdr
    assert "Path=/" in hdr and "Max-Age=43200" in hdr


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
    r = client.get("/api/status")
    assert r.status_code == 401
    hdr = next((h for h in r.headers.getlist("Set-Cookie")
                if h.startswith("np_session=")), "")
    assert "Max-Age=0" in hdr


def test_session_cookie_not_issued_when_auth_disabled(client, env):
    r = client.get("/api/status")
    assert r.status_code == 200
    assert _session_cookie(r) is None
    assert not (env / "panel" / "session.key").exists()
```

Обновить порядок:

```python
assert [f.__name__ for f in app.app.after_request_funcs[None]] == \
    ["_security_headers", "_static_cache_headers", "_issue_session_cookie"]
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `.venv/bin/python -m pytest -q tests/test_naivepanel.py -k "session_cookie or security_extraction"`

Expected: FAIL — cookie не ставится, `_issue_session_cookie` отсутствует.

- [ ] **Step 3: Implement**

- `_session_user()`: `request.cookies.get(_SESSION_COOKIE)`; нет → `None`.
  `_parse_session`; `_admin_pass_text()` (кэш Task 1); при ошибке/`None`/
  несовпадении отпечатка/отсутствии пользователя — `g.np_session_clear = True`,
  `None`. Иначе вернуть `u`.
- `_require_auth`: после проверки `PANEL_ADMIN_PASS.exists()` и **до**
  `_auth_throttled`:
  ```python
  user = _session_user()
  if user:
      g.np_session_user = user
      g.np_session_ok = True
      return
  ```
  В обеих ветках успешного Basic (кэш и свежая проверка) перед `return`:
  ```python
  g.np_session_user = auth.username
  g.np_session_ok = False
  g.np_session_clear = False  # битую cookie заменит новая
  ```
- `_issue_session_cookie(resp)`:
  1. `g.np_session_clear` → `resp.delete_cookie(_SESSION_COOKIE, path="/")`, return;
  2. `user = getattr(g, "np_session_user", "")`; если пусто → return;
  3. если `g.np_session_ok` и не `g.np_session_refresh` → return;
  4. `text = _admin_pass_text()`; `None` → return;
  5. `resp.set_cookie(_SESSION_COOKIE, _make_session(user, _admin_pass_fingerprint(text)),
     max_age=_SESSION_TTL, httponly=True, samesite="Strict", path="/")`.
- В `panel/app.py`: `app.after_request(sec._issue_session_cookie)` после
  `_static_cache_headers`; добавить `_session_user`, `_issue_session_cookie`,
  `_SESSION_COOKIE`, `_SESSION_TTL` в `__all__` security.

- [ ] **Step 4: Run tests to verify they pass**

Run: `.venv/bin/python -m pytest -q tests/test_naivepanel.py -k "session_cookie or security_extraction"`

Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add panel/security.py panel/app.py tests/test_naivepanel.py
git commit -m "feat(auth): accept signed session cookie before Basic"
```

---

### Task 3: Смена пароля ротирует cookie

**Files:**
- Modify: `panel/security.py` (`_write_admin_pass`, сброс снимка `admin.pass`)
- Modify: `panel/app.py` (`api_password`, ~757-785)
- Test: `tests/test_naivepanel.py` (парольные тесты, ~357-459)

**Interfaces:**
- Consumes: Task 2 (`g.np_session_user`, `g.np_session_refresh`).
- Produces: после `POST /api/password` ответ содержит свежий `np_session`.

- [ ] **Step 1: Write the failing tests**

```python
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
```

Обновить существующие тесты, где после смены проверяется старый Basic:
добавить `client.delete_cookie("np_session")` перед проверкой, иначе cookie
из ответа смены замаскирует 401:

- `test_password_change_invalidates_old_credentials` (строка ~362);
- `test_password_change_preserves_other_users` (строка ~427) — перед запросом
  от `alice`.

- [ ] **Step 2: Run tests to verify they fail**

Run: `.venv/bin/python -m pytest -q tests/test_naivepanel.py -k "password_change"`

Expected: FAIL — ответ смены не содержит `np_session`; старый Basic-тест
получает 200 из-за cookie.

- [ ] **Step 3: Implement**

- `_write_admin_pass`: объявить в `global` и `_admin_pass_stamp`, и
  `_admin_pass_snapshot`; после `os.replace` сбросить оба
  (`_admin_pass_stamp = None`, `_admin_pass_snapshot = (None, None)`), иначе
  after_request выдаст cookie со старым отпечатком.
- `api_password`:
  ```python
  auth = request.authorization
  user = (auth.username if auth else "") or getattr(g, "np_session_user", "") or ""
  ...
  sec._write_admin_pass(user, new)
  g.np_session_user = user
  g.np_session_refresh = True
  ```
  Импортировать `g` из Flask в `panel/app.py`.
  Проверка `current` остаётся обязательной и для cookie-пользователя.

- [ ] **Step 4: Run tests to verify they pass**

Run: `.venv/bin/python -m pytest -q tests/test_naivepanel.py -k "password_change"`

Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add panel/security.py panel/app.py tests/test_naivepanel.py
git commit -m "feat(auth): rotate session cookie on password change"
```

---

### Task 4: Logout endpoint и UI

**Files:**
- Modify: `panel/app.py` (новый роут после `api_password`; `__all__`)
- Modify: `panel/static/app.js` (`doLogout`, ~309-321: вызов `POST` и точный
  текст подтверждения)
- Test: `tests/test_naivepanel.py` (~307; UI-тест ~8014)

**Interfaces:**
- Consumes: Task 2 (`g.np_session_clear`, `_SESSION_COOKIE`), `sec._audit`.
- Produces: `POST /api/logout` → `{"ok": true}` + удаление cookie.

- [ ] **Step 1: Write the failing tests**

```python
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
    hdr = next((h for h in r.headers.getlist("Set-Cookie")
                if h.startswith("np_session=")), "")
    assert "Max-Age=0" in hdr
    client.delete_cookie("np_session")
    client.set_cookie("np_session", value)
    assert client.get("/api/status").status_code == 401
```

UI-тест (`test_ui_logout_button`): заменить финальный assert на

```python
assert "jpost('/api/logout')" in fn
assert "location.protocol + '//logout@' + location.host" in fn
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `.venv/bin/python -m pytest -q tests/test_naivepanel.py -k "logout"`

Expected: FAIL — 404 на `/api/logout`, UI без вызова.

- [ ] **Step 3: Implement**

Роут:

```python
@app.route("/api/logout", methods=["POST"])
def api_logout():
    auth = request.authorization
    user = (auth.username if auth else "") or getattr(g, "np_session_user", "") or ""
    g.np_session_clear = True
    sec._audit("auth.logout",
               actor=f"{user or '?'}@{request.remote_addr}",
               user=user or None)
    return jsonify({"ok": True})
```

Добавить `"api_logout"` в `__all__`.

UI (`doLogout`), текст подтверждения — точно такой:

```js
async function doLogout() {
  const ok = await askConfirm(
    'Выйти из панели?\nСессия будет закрыта. Safari с сохранённым паролем '
    + 'может войти снова.',
    {ok: 'Выйти'});
  if (!ok) return;
  // Сессионную cookie убирает сервер; навигация ниже чистит Basic-кэш
  // Chrome/Firefox. Safari с сохранённым в Keychain паролем может войти снова.
  try { await jpost('/api/logout'); } catch (e) { /* cookie уже истекла */ }
  location.href = location.protocol + '//logout@' + location.host + '/';
}
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `.venv/bin/python -m pytest -q tests/test_naivepanel.py -k "logout"`

Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add panel/app.py panel/static/app.js tests/test_naivepanel.py
git commit -m "feat(auth): clear session cookie on logout"
```

---

### Task 5: Документация и поправка дизайн-дока

**Files:**
- Modify: `README.md` (auth-раздел ~105-112; «Смена пароля из UI» ~872-877)
- Modify: `docs/ROADMAP.md` (3.3 ~41; SEC-09 ~39)
- Modify: `docs/plans/2026-12-06-safari-session-cookie-design.md` (раздел тестов)

- [ ] **Step 1: README**

- В auth-раздел: cookie `np_session` выдаётся после Basic, 12 ч,
  `HttpOnly; SameSite=Strict`, без `Secure` поверх HTTP; смена пароля
  инвалидирует; `session.key` лежит в каталоге панели.
- «Смена пароля из UI»: вкладка остаётся авторизованной; другие вкладки
  Safari со старым Basic-кэшем потребуют новую вкладку; Firefox/Chrome
  переспрашивают как раньше.
- «Выход»: `POST /api/logout` чистит cookie + прежняя навигация `logout@`.

- [ ] **Step 2: ROADMAP**

- 3.3: добавить сессионную cookie и ротацию при смене.
- SEC-09: заменить «нет session-альтернативы» на cookie-сессию и её границы
  (HTTP без `Secure`, Safari-Keychain).

- [ ] **Step 3: Дизайн-док**

В разделе «Тесты» заменить пункт про E2E: `docker-e2e.sh --with-auth` требует
интерактивного ввода пароля, поэтому cookie-раундтрип там не автоматизируется;
покрыто unit-тестами Flask-клиента. Остальное не менять.

- [ ] **Step 4: Commit**

```bash
git add README.md docs/ROADMAP.md docs/plans/2026-12-06-safari-session-cookie-design.md
git commit -m "docs: describe session cookie and Safari limits"
```

---

### Task 6: Полная проверка и живой Safari

**Files:** без изменений.

- [ ] **Step 1: Полный прогон тестов**

Run: `.venv/bin/python -m pytest -q`

Expected: все тесты PASS, без warning-регрессий.

- [ ] **Step 2: Проверка JS и shell**

Run: `node --check panel/static/app.js` (если node есть) и `sh -n docker-e2e.sh`

Expected: без ошибок.

- [ ] **Step 3: Живая проверка (пользователь, Safari)**

1. Открыть панель в Safari, войти старым паролем.
2. Сменить пароль в UI: страница должна перезагрузиться и остаться рабочей,
   без серого листа входа.
3. Открыть новую вкладку Safari — должен пустить (cookie или запрос пароля).
4. Firefox: смена пароля по-прежнему работает, новая вкладка — новый пароль.
5. «Выход»: cookie удалена; Chrome/Firefox спрашивают пароль. В Safari с
   сохранённым паролем выход может не сработать — это известное ограничение.

- [ ] **Step 4: Финальный коммит, если остались правки**

```bash
git status --short
# только если есть осмысленные правки после проверки:
git add -A && git commit -m "test: verify session cookie flow"
```
