# UI Redesign Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Перевести UI панели на новый визуальный язык (палитра с разделением акцента и статуса, pill-контролы, плитки в «Обзоре», «Системе» и «Настройках», карточка списка в «Пресетах») без изменения информационной архитектуры, поведения и контрактов доступности, и выпустить это релизом v0.50.0.

**Architecture:** Токены и роли → типографика → поверхности → плитки трёх разделов → карточка списка → компоненты → движение → документация → браузерная проверка → релиз. Плитки — это обёртки `<div class="tile">` вокруг существующих блоков шаблона: ID, `data-action`, `.sect-row`, `.actions`, `.svcbtns` и порядок DOM сохраняются, поэтому большинство контракт-тестов остаются зелёными. Метрики «Обзора» становятся плитками без изменения логики `renderStatus` — через `display:contents` на `#svcinfo`.

**Tech Stack:** Python 3.10+ (Flask, stdlib), vanilla HTML/CSS/JS без сборки и CDN, system font stack, nonce-CSP без inline-обработчиков, pytest + Node contract/behavior tests, Docker Entware E2E.

**Spec:** `docs/plans/2027-01-02-ui-redesign-design.md`

## Global Constraints

- Python 3.10+; новых зависимостей не добавлять. UI: vanilla HTML/CSS/JS без build step и CDN, только токены темы, system font stack; нативные `<dialog>` на каркасе `.edlg-*`; без inline-обработчиков и внешних origin'ов; единственный inline-скрипт (bootstrap темы) не трогать.
- Файлы расширений (`panel/ext_*.py`, `panel/static/ext_*`) не изменять и их наборы не переподписывать. Два правила ядра остаются байт-в-байт: `#editorTitle .close, #listenerDlg .close {…}` и `#editorTitle, #listenerTitle {…}` (их посимвольно сравнивает `tests/test_ext_clients.py::test_ui_extension_css_uses_dialog_frame_and_tokens`).
- Имена существующих токенов сохраняются; `--status-ok` перестаёт ссылаться на `--acc`. В стилях расширений нет собственных цветов — только токены.
- Внутри `data-view-panel` не должно быть классов, содержащих `card`; в «Обзоре» ровно один `status-hero`, присутствуют `status-heading` и `status-metrics`; `grid-template-areas` в CSS не использовать; `--content-w:1040px` и `--nav-w:216px` без изменений.
- Сохранить прибитые контракты: внутренности `.sect-row` / `.actions` / `.svcbtns` (сетка 2×N с нечётным хвостом, компактный ряд на ≥801px, `#btnStart` во всю ширину); `#log` max-height; правила `.ntstate`; правила `.ext-*`; префикс `button.ghost.danger { background:transparent; color:var(--err); `; строку `button.ghost.quiet[aria-pressed="true"] { color:var(--acc); }`; `--err-tint:` объявлен ровно два раза (обе темы); `ul.presets li.preset-row` содержит `display:grid` и `grid-template-columns:minmax(0,1fr) auto auto`; в блоке DnD нет `animation`/`transition`; мобильные строки `#secNav` без изменений.
- Вторичный текст не мельче 12px; `font-size:11px` и `--fs-11` не вводить. Тап-цели ≥44px, поля 16px на телефоне, горизонтальный скролл страницы на 375px — баг, строка пресета ≤72px.
- Работать в ветке `feat/ui-redesign`; в `main` не коммитить до squash; релиз — по флоу проекта; тег и пуш в origin — не выполнять без отдельной команды владельца.
- Секреты: `naivepanel-release.sec` не читать и не выводить — передавать инструменту только путь.
- Меняешь UI — обновляй тесты, `docs/UI-GUIDELINES.md`, `README.md`, `docs/ROADMAP.md` в том же изменении.
- Проверочный набор задач 1–9: `./.venv/bin/python -m pytest -q tests/test_naivepanel.py tests/test_extensions.py tests/test_ext_clients.py tests/test_ext_ssh.py`. Тесты сумм и подписи лежат в `tests/test_ci_config.py` и `tests/test_release_sign.py` — они краснеют после правки shipped-файлов и проверяются в Task 11.

## Review Focus

1. 375px: плитки и pill-контролы не должны давать горизонтальный скролл страницы; длинные значения (аптайм с процентами, маска адреса, длинные имена пресетов) сжимаются внутри плитки, а не выталкивают кнопки. Проверяется в Task 10.
2. Появление и исчезновение `#listenerBanner`, `#statusNote` и offline-баннера: баннер стоит над сеткой и не ломает раскладку плиток; тосты и offline-баннер не перекрывают кнопки плиток. Проверяется в Task 10.
3. Светлая тема: контраст акцентных и статусных бейджей, текста на плитках и активного пункта навигации — AA. Токенные пары закрыты тестом Task 1; визуальная проверка — Task 10.
4. `prefers-reduced-motion: reduce`: анимаций нет, переход между представлениями мгновенный. Закрыто тестом Task 8 и проверкой в Task 10.
5. Длинные значения в плитках метрик (`аптайм` с 24ч/7д и подсказкой, `pid`, `соединений`) не разрывают сетку и не дублируются в плитке статуса. Закрыто тестом Task 4 и проверкой в Task 10.

---

### Task 0: Ветка и план

**Files:**
- Modify: `docs/plans/2027-01-02-ui-redesign-plan.md` (этот файл)

**Interfaces:**
- Consumes: ветка `feat/ui-redesign` с закоммиченным `docs/plans/2027-01-02-ui-redesign-design.md`.
- Produces: план в git; все следующие задачи работают в этой же ветке.

- [ ] **Step 1: Проверить ветку и чистоту дерева**

Run: `git branch --show-current && git status --short`
Expected: ветка `feat/ui-redesign`; в статусе только незакоммиченный план.

- [ ] **Step 2: Закоммитить план**

```bash
git add docs/plans/2027-01-02-ui-redesign-plan.md
git commit -m "docs(ui): Add UI redesign implementation plan"
```

- [ ] **Step 3: Убедиться, что база зелёная**

Run: `./.venv/bin/python -m pytest -q`
Expected: PASS (до правок shipped-файлов тесты сумм и подписи зелёные).

---

### Task 1: Палитра, роли токенов и разделение акцента и статуса

**Files:**
- Modify: `panel/static/styles.css:3-46` (блоки `:root` и `:root[data-theme="light"]`, семантические токены)
- Modify: `panel/static/styles.css:66-79, 135-160, 262-296, 448-456, 613, 634-638` — правила статуса и акцента (`.on`, `.dot.on`, `.toast.ok`, `.edstate.active`, `ul.presets li.selected/active`, `ul.presets .badge*`, `#secNav a[aria-current="page"]`)
- Modify: `panel/static/app.js:3022` (заливка столбиков спарклайна), `panel/static/app.js:2431-2439` (модификатор класса у бейджа «активен сейчас»)
- Test: `tests/test_naivepanel.py` (`test_p0_badge_contrast`, новый `test_status_and_accent_tokens_are_separate`)

**Interfaces:**
- Consumes: значения палитры из §5.1 дизайн-документа.
- Produces: токены `--on-acc`, `--inset`, `--line`, `--line-strong`, `--ok-halo`, `--err-halo`, `--mut-halo`, `--nav-on`, `--nav-on-fg`; `--status-ok` как собственный цвет; `badge(full, short, title, cls)` — четвёртый параметр опциональный, `activeBadge` получает `cls = 'status'`.

- [ ] **Step 1: Инвентаризировать прибитые проверки токенов**

Run:
```bash
grep -n -- '--acc\|--badge-bg\|--acc-tint\|--status-ok\|--err-tint\|--dot-halo\|li\.active\|li\.selected\|toast\.ok\|edstate\.active' \
  tests/test_naivepanel.py tests/test_extensions.py tests/test_ext_clients.py tests/test_ext_ssh.py
```
Expected: список утверждений, которые поедут при смене токенов — их обновляем в этой задаче.

- [ ] **Step 2: Написать падающий тест на разделение акцента и статуса**

Добавить в `tests/test_naivepanel.py`:

```python
def test_status_and_accent_tokens_are_separate(app):
    css = UI_CSS.read_text(encoding="utf-8")
    js = UI_JS.read_text(encoding="utf-8")
    dark = re.search(r":root \{ color-scheme:dark;([^}]*)\}", css, re.S).group(1)
    light = re.search(r'\[data-theme="light"\] \{([^}]*)\}', css, re.S).group(1)
    for theme in (dark, light):
        for token in ("--acc:", "--on-acc:", "--ok:", "--err:", "--warn:", "--card:", "--bg:",
                      "--nav-on:", "--nav-on-fg:", "--ok-halo:", "--err-halo:", "--mut-halo:",
                      "--line:", "--line-strong:", "--inset:"):
            assert token in theme, token
        assert "--status-ok:var(--acc)" not in theme, "статус не должен быть акцентом"
    for selector, token in ((r"\.dot\.on", "--ok"), (r"\.toast\.ok", "--ok"),
                            (r"\.edstate\.active", "--status-ok"),
                            (r"ul\.presets li\.active", "--ok"),
                            (r"ul\.presets \.badge\.check\.ok", "--ok"),
                            (r"ul\.presets \.badge\.status", "--ok")):
        rule = re.search(selector + r"\s*\{([^}]*)\}", css)
        assert rule and f"var({token})" in rule.group(1), selector
    assert re.search(r"ul\.presets li\.selected\s*\{[^}]*var\(--acc-tint\)", css)
    nav = re.search(r'#secNav a\[aria-current="page"\]\s*\{([^}]*)\}', css)
    assert nav and "var(--nav-on)" in nav.group(1) and "var(--nav-on-fg)" in nav.group(1)
    assert "(e.ok ? 'var(--status-ok)' : 'var(--err)')" in js
    assert "badge('активен сейчас', 'активен', 'Активен сейчас', 'status')" in js
```

- [ ] **Step 3: Запустить тест и убедиться, что он падает**

Run: `./.venv/bin/python -m pytest -q tests/test_naivepanel.py::test_status_and_accent_tokens_are_separate`
Expected: FAIL — нет `--on-acc`, `--status-ok` всё ещё `var(--acc)`.

- [ ] **Step 4: Обновить `test_p0_badge_contrast` под новую палитру**

В `tests/test_naivepanel.py::test_p0_badge_contrast` заменить регулярное выражение
`r"--acc-tint:rgba\(11,122,83,([0-9.]+)\)"` на `r"--acc-tint:rgba\(70,85,214,([0-9.]+)\)"`
и добавить проверки новых пар:

```python
    assert _wcag_contrast(tok("on-acc"), tok("acc")) >= 4.5
    assert _wcag_contrast(tok("ok"), tok("card")) >= 4.5
    assert _wcag_contrast(tok("warn"), tok("card")) >= 4.5
    assert _wcag_contrast(tok("nav-on-fg"), _composite_hex(tok("acc"), 0.10)) >= 4.5
```

- [ ] **Step 5: Прописать палитру и семантические токены в обеих темах**

В `:root { color-scheme:dark; … }` (значения стартовые и проходят контраст-тесты):

```
--bg:#0b0d14; --card:#12151f; --surface-raised:#161a26; --inset:#0e1119;
--fg:#eceef5; --mut:#97a0b8;
--acc:#7d8cff; --on-acc:#0a0c16; --btn-fg:#0a0c16;
--ok:#4fd6a5; --err:#ff7d8a; --warn:#e0b657;
--line:rgba(150,165,255,.11); --line-strong:rgba(150,165,255,.28);
--border:rgba(150,165,255,.11); --border-sel:rgba(150,165,255,.28);
--sel-bg:rgba(255,255,255,.04); --hov:rgba(255,255,255,.07);
--acc-tint:rgba(125,140,255,.10); --badge-bg:rgba(125,140,255,.16);
--mut-tint:rgba(151,160,184,.16); --badge-mut:#aab3c5;
--err-tint:rgba(255,125,138,.14);
--ok-halo:rgba(79,214,165,.16); --err-halo:rgba(255,125,138,.14); --mut-halo:rgba(151,160,184,.14);
--nav-on:rgba(125,140,255,.15); --nav-on-fg:#aab4ff;
--input-bg:#0e1119; --log-bg:#000; --log-fg:#bfe;
--hdr-bg:rgba(11,13,20,.96); --hdr-blur:rgba(11,13,20,.78);
--dot-halo:rgba(125,140,255,.16);
```

В `:root[data-theme="light"]` — те же имена: `--acc:#4655d6`, `--on-acc:#ffffff`,
`--btn-fg:#ffffff`, `--badge-bg:#e8eafd`, `--mut-tint:#eceef3`, `--badge-mut:#4f5762`,
`--mut:#5f6880`, `--card:#ffffff`, `--bg:#f6f7fb`, `--err:#c53d4f`, `--warn:#8a6a1d`,
`--ok:#0f8f68`, `--ok-halo:rgba(15,143,104,.12)`, `--err-tint:rgba(197,61,79,.10)`,
`--err-halo:rgba(197,61,79,.10)`, `--mut-halo:rgba(95,104,128,.12)`,
`--acc-tint:rgba(70,85,214,0.06)`, `--nav-on:rgba(70,85,214,.10)`, `--nav-on-fg:#3f4fd0`,
`--line:rgba(20,24,60,.10)`, `--line-strong:rgba(20,24,60,.26)`,
`--border:rgba(20,24,60,.10)`, `--border-sel:rgba(20,24,60,.26)`,
`--sel-bg:rgba(0,0,0,.04)`, `--hov:rgba(0,0,0,.06)`, `--input-bg:#f2f4fa`,
`--surface-raised:#ffffff`, `--inset:#f2f4fa`, `--dot-halo:rgba(70,85,214,.16)`,
`--hdr-bg:#ffffff`, `--hdr-blur:rgba(255,255,255,.72)`, `--log-bg:#fbfcfd`, `--log-fg:#24292f`.

В семантическом блоке `:root` заменить `--status-ok:var(--acc)` на
`--status-ok:var(--ok)`; `--status-err` и `--status-warn` оставить. `--err-tint:`
объявлен ровно два раза (по одному на тему). Существующие имена
(`--sp-*`, `--fs-*`, `--font-mono`, `--r-*`, `--z-*`, `--focus-ring`,
`--conn-banner-h`, `--hdr-h`, `--nav-h`, `--nav-w`, `--content-w`) сохраняются.

- [ ] **Step 6: Перенаправить статусные правила на статус, акцентные — на акцент**

Статус (`--ok` / `--status-ok`):
- `.on { color:var(--ok); }`, `.dot.on { background:var(--ok); color:var(--ok); }`
- `.toast.ok { border-color:var(--ok); color:var(--ok); }`
- `.edstate.active { color:var(--status-ok); border-color:var(--ok); }`
- `ul.presets li.selected { background:var(--acc-tint); }`
- `ul.presets li.active { background:var(--ok-halo); box-shadow:inset 2px 0 0 var(--ok); }`
- `ul.presets .badge.check.ok { background:var(--ok-halo); color:var(--ok); }`
- новое `ul.presets .badge.status { background:var(--ok-halo); color:var(--ok); }`
- ореол точки: `.dot` — `box-shadow:0 0 0 3px var(--ok-halo)`, `.dot.off` — `var(--err-halo)`

Акцент (без изменений): `button`, `button.ghost[aria-pressed="true"]`,
`button.ghost.quiet[aria-pressed="true"]`, `input:focus` (рамка `--acc`, ореол
`--dot-halo`), `input[type="checkbox"]`, `.rbrow input[type="radio"]`, ссылки и
их hover, индикатор вставки DnD, `.nav-flag`, `.ntstate.telegram`,
`.ext-row .ext-title:enabled`, `.ext-upd`, `.ext-switch input:checked + .ext-track`,
`.upd-status`, базовый `ul.presets .badge`.
`#secNav a[aria-current="page"]` — `color:var(--nav-on-fg); background:var(--nav-on);`.

В `panel/static/app.js`:
- строка 3022: `'var(--acc)'` → `'var(--status-ok)'` в выражении
  `(e.ok ? 'var(--acc)' : 'var(--err)')`;
- `const badge = (full, short, title) => '<span class="badge" title="' + (title || full) + '">'`
  заменить на
  `const badge = (full, short, title, cls) => '<span class="badge' + (cls ? ' ' + cls : '') + '" title="' + (title || full) + '">'`;
- `const activeBadge = badge('активен сейчас', 'активен', 'Активен сейчас', 'status');`
  Внутренние `badge-full` / `badge-short` / `sr-only` не трогать.

- [ ] **Step 7: Прогнать проверочный набор**

Run: `./.venv/bin/python -m pytest -q tests/test_naivepanel.py tests/test_extensions.py tests/test_ext_clients.py tests/test_ext_ssh.py`
Expected: PASS. Тесты сумм и подписи (`tests/test_ci_config.py`, `tests/test_release_sign.py`) красные — это ожидаемо до Task 11.

- [ ] **Step 8: Закоммитить**

```bash
git add panel/static/styles.css panel/static/app.js tests/test_naivepanel.py
git commit -m "feat(ui): Split accent and status tokens

New palette with a cold accent and a separate status green. Token names
are preserved so extension CSS inherits the palette; status badges, the
running-preset row and the E2E sparkline move to the status token."
```

---

### Task 2: Типографика и шкала

**Files:**
- Modify: `panel/static/styles.css` (семантический блок `:root`, `.view-header h2`, `h2.sect`, `.status-title`, `.status-metrics .kv b`, `.status-metrics .kv span`)
- Test: `tests/test_naivepanel.py` (`test_calm_design_tokens_and_typography`, новый `test_typography_scale_and_group_labels`)

**Interfaces:**
- Consumes: токены Task 1.
- Produces: токены `--fs-22`, `--fs-26`, `--fs-30`; `h2.sect` как uppercase-подпись 12px; подписи метрик 12px uppercase.

- [ ] **Step 1: Написать падающий тест на шкалу и подписи**

```python
def test_typography_scale_and_group_labels(app):
    css = UI_CSS.read_text(encoding="utf-8")
    for token in ("--fs-12:", "--fs-16:", "--fs-18:", "--fs-22:", "--fs-24:", "--fs-26:",
                  "--fs-30:", "--fs-32:"):
        assert token in css, token
    view = re.search(r"\.view-header h2\s*\{([^}]*)\}", css)
    assert view and "--fs-26" in view.group(1)
    assert "text-transform:uppercase" not in view.group(1)
    sect = re.search(r"h2\.sect\s*\{([^}]*)\}", css)
    assert sect and "--fs-12" in sect.group(1) and "text-transform:uppercase" in sect.group(1)
    assert not re.search(r"font-size:11px", css) and "--fs-11" not in css
    for selector in (r"\.spark \.cap", r"\.hint-bad", r"\.edstate"):
        rule = re.search(selector + r"\s*\{([^}]*)\}", css)
        assert rule and "11px" not in rule.group(1), selector
```

- [ ] **Step 2: Запустить тест и убедиться, что он падает**

Run: `./.venv/bin/python -m pytest -q tests/test_naivepanel.py::test_typography_scale_and_group_labels`
Expected: FAIL — нет `--fs-22/26/30`, `h2.sect` без uppercase.

- [ ] **Step 3: Обновить `test_calm_design_tokens_and_typography`**

Заменить `assert view_heading and "--fs-24" in view_heading.group(1)` на
`assert view_heading and "--fs-26" in view_heading.group(1)`. Остальные
утверждения теста (`.card h2` без uppercase, отсутствие 11px,
`tabular-nums` в `.status-metrics`) оставить — `.card` уйдёт в Task 3.

- [ ] **Step 4: Дополнить шкалу и типографику**

В семантический блок `:root` добавить `--fs-22:22px; --fs-26:26px; --fs-30:30px;`.
Правила:
- `.view-header h2 { font-size:var(--fs-26); font-weight:700; letter-spacing:-.025em; }`
- `h2.sect { margin-top:var(--sp-8); padding-top:var(--sp-5); border-top:1px solid var(--line); font-size:var(--fs-12); font-weight:600; text-transform:uppercase; letter-spacing:.08em; color:var(--mut); }`
- `.status-title { font-size:var(--fs-30); }` (на ≤800px — `var(--fs-26)`)
- `.status-metrics .kv b { font-size:var(--fs-26); }` (на ≤800px — `var(--fs-22)`);
  `.status-metrics .metric-uptime b` оставить `var(--fs-16)`
- `.status-metrics .kv span { font-size:var(--fs-12); text-transform:uppercase; letter-spacing:.07em; }`

- [ ] **Step 5: Прогнать проверочный набор**

Run: `./.venv/bin/python -m pytest -q tests/test_naivepanel.py tests/test_extensions.py tests/test_ext_clients.py tests/test_ext_ssh.py`
Expected: PASS.

- [ ] **Step 6: Закоммитить**

```bash
git add panel/static/styles.css tests/test_naivepanel.py
git commit -m "feat(ui): Add type scale and uppercase group labels

View title 26px, status 30px, metric numbers 26px, group headings and
metric captions 12px uppercase. The 12px readability floor stays."
```

---

### Task 3: Поверхности и радиусы

**Files:**
- Modify: `templates/index.html` (класс `card` у пяти секций: `#sec-presets`, `#sec-diag`, `#sec-system`, `#sec-extensions`, `#sec-settings`)
- Modify: `panel/static/styles.css:94-98, 684` (правила `.card`, `.card h2`, мобильный `.card, .status-hero`)
- Test: `tests/test_naivepanel.py` (`test_calm_design_tokens_and_typography`, новый `test_sections_have_no_surface_and_tiles_do`)

**Interfaces:**
- Consumes: токены Task 1, типографика Task 2.
- Produces: токены `--r-tile:18px`, `--r-pill:999px`; `.view-panel` как контейнер без поверхности; правила `.tile`, `.list-surface`, `.tile > .panel-section`.

- [ ] **Step 1: Написать падающий тест на поверхности**

```python
def test_sections_have_no_surface_and_tiles_do(app):
    html = UI_HTML.read_text(encoding="utf-8")
    css = UI_CSS.read_text(encoding="utf-8")
    for view in ("overview", "presets", "diagnostics", "system", "extensions", "settings"):
        panel = re.search(rf'<section\b[^>]*data-view-panel="{view}"[^>]*>', html).group(0)
        assert "card" not in panel, view
    assert "--r-tile:18px" in css and "--r-pill:999px" in css
    tile = re.search(r"\.tile\s*\{([^}]*)\}", css)
    assert tile and "var(--card)" in tile.group(1) and "var(--r-tile)" in tile.group(1)
    assert not re.search(r"\.card\s*\{", css), "секционная карточка больше не нужна"
    for panel in re.finditer(r'<section\b[^>]*data-view-panel="[^"]+"[^>]*>([\s\S]*?)</section>', html):
        assert not re.search(r'<(?:div|section)\b[^>]*class="[^"]*\bcard\b', panel.group(1))
```

- [ ] **Step 2: Запустить тест и убедиться, что он падает**

Run: `./.venv/bin/python -m pytest -q tests/test_naivepanel.py::test_sections_have_no_surface_and_tiles_do`
Expected: FAIL — у пяти секций есть `card`, нет `--r-tile` / `--r-pill`.

- [ ] **Step 3: Убрать секционную поверхность**

В `templates/index.html` заменить `class="card view-panel"` на `class="view-panel"` у
`#sec-presets`, `#sec-diag`, `#sec-system`, `#sec-extensions`, `#sec-settings`.
Секцию «Обзор» (`class="view-panel status-hero"`) не трогать — `status-hero`
переедет на плитку статуса в Task 4.
В `panel/static/styles.css`:
- удалить правила `.card { … }` и `.card h2 { … }`;
- мобильное `.card, .status-hero { padding:var(--sp-5); }` заменить на
  `.status-hero { padding:var(--sp-5); }`;
- добавить `.view-panel { min-width:0; }`;
- добавить в семантический блок `--r-tile:18px; --r-pill:999px;`;
- добавить
  `.tile { background:var(--card); border:1px solid var(--line); border-radius:var(--r-tile); padding:var(--sp-6); box-shadow:var(--shadow-1); min-width:0; }`,
  `.list-surface { background:var(--card); border:1px solid var(--line); border-radius:var(--r-tile); box-shadow:var(--shadow-1); overflow:hidden; }`,
  `.tile > .panel-section { margin-top:0; padding-top:0; border-top:0; }`;
- тени: `--shadow-1` в тёмной теме — `0 1px 0 rgba(255,255,255,.04) inset, 0 12px 32px rgba(0,0,0,.34)`,
  в светлой — `0 1px 2px rgba(20,24,60,.05), 0 10px 28px rgba(20,24,60,.07)`; `--shadow-2` оставить.

- [ ] **Step 4: Обновить `test_calm_design_tokens_and_typography`**

Удалить из теста три строки про `.card h2`:
`headings = re.search(r"\.card h2\s*\{([^}]*)\}", css)`,
`assert headings and "text-transform:uppercase" not in headings.group(1)` и
следующую за ними строку с `headings.group(1)`. Утверждение про
`--surface-raised:` оставить (токен используется плиткой статуса).

- [ ] **Step 5: Прогнать проверочный набор**

Run: `./.venv/bin/python -m pytest -q tests/test_naivepanel.py tests/test_extensions.py tests/test_ext_clients.py tests/test_ext_ssh.py`
Expected: PASS, включая `test_overview_has_single_status_hero` (пока `status-hero` на секции «Обзора», ровно один раз) и `test_content_column_is_1040_and_centered`.

- [ ] **Step 6: Закоммитить**

```bash
git add templates/index.html panel/static/styles.css tests/test_naivepanel.py
git commit -m "ref(ui): Make content groups the only surfaces

Sections become layout containers on the canvas; tiles and list cards
carry the surface. Adds --r-tile and --r-pill."
```

---

### Task 4: «Обзор» — плитки

**Files:**
- Modify: `templates/index.html:61-112` (секция «Обзор»)
- Modify: `panel/static/styles.css` (сетка `.bento`, плитки, `#svcinfo`, мобильные правила)
- Modify: `panel/static/app.js:1779-1780` (перенос `title` на обёртку сетки)
- Test: `tests/test_naivepanel.py` (новый `test_overview_is_a_tile_grid`)

**Interfaces:**
- Consumes: `.tile` из Task 3, токены Task 1–2.
- Produces: `#ovBento` (обёртка сетки), `.bento`, классы `t-status`, `t-e2e`, `t-pac`, `t-actions`; три плитки метрик из `.kv` внутри `#svcinfo`; `ul.presets`-независимо.

- [ ] **Step 1: Написать падающий тест на сетку «Обзора»**

```python
def test_overview_is_a_tile_grid(app):
    html = UI_HTML.read_text(encoding="utf-8")
    css = UI_CSS.read_text(encoding="utf-8")
    js = UI_JS.read_text(encoding="utf-8")
    overview = re.search(r'<section\b[^>]*data-view-panel="overview"[\s\S]*?</section>', html).group(0)
    assert 'id="ovBento"' in overview
    assert len(re.findall(r'class="[^"]*\bstatus-hero\b[^"]*"', overview)) == 1
    assert re.search(r'<div class="tile status-hero[^"]*">\s*<div class="status-heading">', overview)
    order = [overview.index(s) for s in ('id="status"', 'id="statusNote"', 'id="svcinfo"',
                                         'id="btnE2e"', 'id="e2eInfo"', 'id="btnPac"',
                                         'class="svcbtns secondary-actions"')]
    assert order == sorted(order), order
    assert overview.index('id="listenerBanner"') < overview.index('id="ovBento"')
    bento = re.search(r"\.bento\s*\{([^}]*)\}", css)
    assert bento and "grid-template-columns:repeat(4,minmax(0,1fr))" in bento.group(1)
    assert "grid-template-areas" not in css
    assert re.search(r"#svcinfo\s*\{[^}]*display:contents", css)
    assert re.search(r"\.bento\s+\.kv\s*\{[^}]*var\(--card\)", css)
    assert re.search(r"\.bento\s+\.t-status\s*\{[^}]*grid-column:span 2", css)
    assert re.search(r"\.bento\s+\.tile\.status-hero\s*\{[^}]*var\(--surface-raised\)", css)
    mobile = "\n".join(re.findall(r"@media \(max-width:800px\) \{.*?\n  \}", css, re.S))
    assert re.search(r"\.bento\s*\{[^}]*grid-template-columns:repeat\(2", mobile)
    assert "$('ovBento').title" in js
```

- [ ] **Step 2: Запустить тест и убедиться, что он падает**

Run: `./.venv/bin/python -m pytest -q tests/test_naivepanel.py::test_overview_is_a_tile_grid`
Expected: FAIL — нет `#ovBento` и правил `.bento`.

- [ ] **Step 3: Собрать сетку в шаблоне**

Секция «Обзор» приводится к виду (порядок DOM и внутренности блоков сохраняются,
плитки — `div`, не `section`):

```html
<section class="view-panel" id="sec-overview" data-view-panel="overview">
  <div class="view-header"><h2 data-view-title tabindex="-1">Обзор</h2></div>
  <div id="listenerBanner" class="listener-banner" role="status" hidden>…</div>
  <div class="bento" id="ovBento">
    <div class="tile status-hero t-status">
      <div class="status-heading">… существующее содержимое без изменений …</div>
    </div>
    <div class="svcinfo status-metrics" id="svcinfo"></div>
    <div class="tile t-e2e"><div class="status-check panel-section">…</div></div>
    <div class="tile t-pac"><div class="status-pac panel-section">…</div></div>
    <div class="tile t-actions"><div class="svcbtns secondary-actions" role="group" aria-label="Управление прокси">…</div></div>
  </div>
</section>
```

Новой разметки внутри плитки статуса не добавлять: чип «активен» и строка
«аптайм · PID» не создаются. Классы `status-pac panel-section`,
`status-check panel-section`, `svcbtns secondary-actions`, `status-heading`,
`svcinfo status-metrics` и все ID сохраняются. `status-hero` переезжает с
секции на плитку статуса (в секции его больше нет).

- [ ] **Step 4: Описать сетку в CSS**

```css
.bento { display:grid; grid-template-columns:repeat(4,minmax(0,1fr)); gap:var(--sp-3); }
.bento .t-status { grid-column:span 2; grid-row:span 2; }
.bento .tile.status-hero { background:var(--surface-raised); border-radius:var(--r-tile); padding:var(--sp-6); }
.bento .t-e2e { grid-column:span 2; }
.bento .t-pac { grid-column:span 2; }
.bento .t-actions { grid-column:span 4; }
.bento .kv { background:var(--card); border:1px solid var(--line); border-radius:var(--r-tile);
             padding:var(--sp-4); box-shadow:var(--shadow-1); min-width:0; }
.bento .kv.metric-uptime { grid-column:span 2; }
#svcinfo { display:contents; }
```

На ≤800px (внутри существующего мобильного блока):
`.bento { grid-template-columns:repeat(2,minmax(0,1fr)); }`,
`.bento .t-status, .bento .t-e2e, .bento .t-pac, .bento .t-actions, .bento .kv.metric-uptime { grid-column:span 2; }`,
`.bento .t-status { grid-row:auto; }`.
Правила `.status-heading`, `.active-route`, `.status-check` и их мобильные
переопределения сохраняются и остаются после базовых правил (порядок в файле
проверяет `test_calm_mobile_hero_rules_follow_base_cascade`).

- [ ] **Step 5: Перенести подсказку «обновлено …» на обёртку сетки**

В `panel/static/app.js` заменить `$('svcinfo').title = 'обновлено ' + …` на
`$('ovBento').title = 'обновлено ' + …` (одна строка; остальной код
`renderStatus` не трогать).

- [ ] **Step 6: Прогнать проверочный набор**

Run: `./.venv/bin/python -m pytest -q tests/test_naivepanel.py tests/test_extensions.py tests/test_ext_clients.py tests/test_ext_ssh.py`
Expected: PASS, включая `test_overview_has_single_status_hero`, `test_ui_overview_button_grid`, `test_ui_actions_button_grid`, `test_ui_uptime_stats_row`, `test_ui_overview_system_split`.

- [ ] **Step 7: Закоммитить**

```bash
git add templates/index.html panel/static/styles.css panel/static/app.js tests/test_naivepanel.py
git commit -m "feat(ui): Tile the Overview

Status, uptime, PID, connections, proxy check, PAC and service actions
become tiles in a four-column grid. No new markup inside the status
tile; metrics become tiles through display:contents on #svcinfo."
```

---

### Task 5: «Система» и «Настройки» — плитки

**Files:**
- Modify: `templates/index.html:210-242` (секция «Система»), `templates/index.html:265-307` (секция «Настройки»)
- Modify: `panel/static/styles.css` (сетка `.grid2`, правила плиток с заголовками)
- Test: `tests/test_naivepanel.py` (новый `test_system_and_settings_are_tile_grids`)

**Interfaces:**
- Consumes: `.tile` из Task 3.
- Produces: `.grid2` (сетка 2 колонки), `.tile.span2`, правило `.tile > h2.sect`.

- [ ] **Step 1: Написать падающий тест**

```python
def test_system_and_settings_are_tile_grids(app):
    html = UI_HTML.read_text(encoding="utf-8")
    css = UI_CSS.read_text(encoding="utf-8")
    system = html.split('id="sec-system"', 1)[1].split("</section>", 1)[0]
    settings = html.split('id="sec-settings"', 1)[1].split("</section>", 1)[0]
    for body in (system, settings):
        assert body.count('<div class="tile') == 3
        assert body.count('<div class="grid2">') == 1
    assert system.count('<div class="sect-row">') == 4
    assert settings.count('<div class="sect-row">') == 1
    assert re.search(r'<h2 class="sect">Уведомления\s*<span id="ntState" class="ntstate"', html)
    assert 'id="sysSettingsDetails"' in settings
    grid = re.search(r"\.grid2\s*\{([^}]*)\}", css)
    assert grid and "grid-template-columns:repeat(2,minmax(0,1fr))" in grid.group(1)
    assert re.search(r"\.tile\.span2\s*\{[^}]*grid-column:span 2", css)
    assert re.search(r"\.tile > h2\.sect\s*\{[^}]*border-top:0", css)
    mobile = "\n".join(re.findall(r"@media \(max-width:800px\) \{.*?\n  \}", css, re.S))
    assert re.search(r"\.grid2\s*\{[^}]*grid-template-columns:minmax\(0,1fr\)", mobile)
```

- [ ] **Step 2: Запустить тест и убедиться, что он падает**

Run: `./.venv/bin/python -m pytest -q tests/test_naivepanel.py::test_system_and_settings_are_tile_grids`
Expected: FAIL — в секциях нет `.grid2` и плиток.

- [ ] **Step 3: Обернуть группы в плитки**

«Система»: `<div class="grid2">` с тремя плитками — «Прокси (naive)» и «Бэкапы и
откат» (по одной колонке), «Панель» с классом `tile span2` (две строки
`.sect-row` внутри). «Настройки»: «Панель» (пароль) и «Уведомления» (заголовок
`h2.sect` с чипом `#ntState`, строка `.nt-line`, форма `#tgForm`) по одной
колонке, «Системные настройки» — `tile span2` с
`<details id="sysSettingsDetails" class="sys-settings">`.
Внутренности `.sect-row`, `.actions`, формы и `details` не меняются; количество
`<div class="sect-row">` остаётся 4 и 1.

- [ ] **Step 4: Описать сетку в CSS**

```css
.grid2 { display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); gap:var(--sp-3); }
.tile.span2 { grid-column:span 2; }
.tile > h2.sect { margin-top:0; padding-top:0; border-top:0; }
```

На ≤800px: `.grid2 { grid-template-columns:minmax(0,1fr); }` и
`.tile.span2 { grid-column:auto; }`.

- [ ] **Step 5: Прогнать проверочный набор**

Run: `./.venv/bin/python -m pytest -q tests/test_naivepanel.py tests/test_extensions.py tests/test_ext_clients.py tests/test_ext_ssh.py`
Expected: PASS, включая `test_ui_desktop_actions_are_compact_and_sections_are_rows`, `test_ui_notifications_section`, `test_ui_actions_button_grid`, `test_ui_overview_system_split`.

- [ ] **Step 6: Закоммитить**

```bash
git add templates/index.html panel/static/styles.css tests/test_naivepanel.py
git commit -m "feat(ui): Tile System and Settings

Each group becomes a tile in a two-column grid; the panel group and the
system settings spoiler span both columns. Section rows and forms are
unchanged inside the tiles."
```

---

### Task 6: «Пресеты» — карточка списка

**Files:**
- Modify: `panel/static/styles.css:262-331` (`ul.presets`, `li.preset-row`, hover, `.ext-list`)
- Test: `tests/test_naivepanel.py` (новый `test_preset_list_is_one_card_with_dividers`)

**Interfaces:**
- Consumes: `.list-surface` и токены Task 1–3; состояния `li.selected` / `li.active` заданы в Task 1 и здесь не меняются.
- Produces: `ul.presets` как одна карточка со строками-разделителями; `.ext-list` получает ту же поверхность.

- [ ] **Step 1: Написать падающий тест**

```python
def test_preset_list_is_one_card_with_dividers(app):
    css = UI_CSS.read_text(encoding="utf-8")
    list_rule = re.search(r"ul\.presets\s*\{([^}]*)\}", css)
    assert list_rule and "var(--card)" in list_rule.group(1) and "var(--r-tile)" in list_rule.group(1)
    row = re.search(r"ul\.presets li\.preset-row \{[^}]*\}", css, re.S).group(0)
    assert "display:grid" in row and "grid-template-columns:minmax(0,1fr) auto auto" in row
    assert "border:1px solid" not in row and "background:var(--input-bg)" not in row
    assert re.search(r"ul\.presets li\.preset-row \+ li\.preset-row\s*\{[^}]*border-top", css)
    assert re.search(r"ul\.presets li\.active\s*\{[^}]*var\(--ok-halo\)", css)
    assert re.search(r"ul\.presets li\.selected\s*\{[^}]*var\(--acc-tint\)", css)
    assert re.search(r"\.ext-list\s*\{[^}]*var\(--card\)", css)
    dnd = re.search(r"@media \(hover:hover\) and \(pointer:fine\) \{([\s\S]*?)\n  \}", css).group(1)
    assert "animation" not in dnd and "transition" not in dnd
```

- [ ] **Step 2: Запустить тест и убедиться, что он падает**

Run: `./.venv/bin/python -m pytest -q tests/test_naivepanel.py::test_preset_list_is_one_card_with_dividers`
Expected: FAIL — у строк свои рамки, у списка нет поверхности.

- [ ] **Step 3: Сделать список одной карточкой**

- `ul.presets` — поверхность: `background:var(--card); border:1px solid var(--line); border-radius:var(--r-tile); box-shadow:var(--shadow-1); overflow:hidden;` (существующие `list-style:none; padding:0; margin:0` сохраняются).
- `ul.presets li.preset-row` — убрать `border`, `border-radius`, `margin-bottom`, `background:var(--input-bg)`; оставить `display:grid`, `grid-template-columns:minmax(0,1fr) auto auto`, `align-items:center`, `min-width:0` и `transition` (переход по фону; правило не входит в блок DnD).
- `ul.presets li.preset-row + li.preset-row { border-top:1px solid var(--line); }`
- `ul.presets li.preset-row:hover { background:var(--hov); }`
- `li.in-chain`, `.sel`, `.ptop`, `.pmeta`, `.proxy`, `.pbadges`, `.badge*`, `.kebab`, `.reorder`, `.reorder-btn`, `.chain-add`, `.preset-group`, `.group-empty`, `.empty`, `.skel` и мобильные правила (`.reorder { display:none }`, `.badge-full` / `.badge-short`) не трогать; состояния `li.selected` / `li.active` — из Task 1.
- `.ext-list` — та же поверхность списка (фон `--card`, граница `--line`, радиус `--r-tile`); строки `.ext-row` сохраняют свои разделители.

- [ ] **Step 4: Прогнать проверочный набор**

Run: `./.venv/bin/python -m pytest -q tests/test_naivepanel.py tests/test_extensions.py tests/test_ext_clients.py tests/test_ext_ssh.py`
Expected: PASS, включая `test_p0_preset_row_two_lines_and_menu`, `test_ui_ping_all_controls_and_contracts`, `test_chain_dnd_has_no_animation_requirement`, `test_ui_chain_order_lives_in_row_menu_on_phones`, `test_mobile_badges_have_compact_accessible_labels`, `test_ui_extensions_toggle_css_contract`.

- [ ] **Step 5: Закоммитить**

```bash
git add panel/static/styles.css tests/test_naivepanel.py
git commit -m "feat(ui): Make the preset list one card

Rows become dividers inside a single list card; the running preset keeps
the status highlight, the selected one the accent. The extensions list
gets the same surface."
```

---

### Task 7: Компоненты: кнопки, поля, бейджи, навигация, диалоги, тосты

**Files:**
- Modify: `panel/static/styles.css:334-384` (`button`, `.iconbtn`, `input,textarea`, `textarea`), `panel/static/styles.css:450` (`.toast`), `panel/static/styles.css:474` (`dialog`), `panel/static/styles.css:608-613, 670` (`#secNav a`)
- Test: `tests/test_naivepanel.py` (новый `test_controls_are_pill_and_use_new_tokens`)

**Interfaces:**
- Consumes: токены Task 1–3.
- Produces: pill-радиус у кнопок, однострочных полей и навигации; `--on-acc` на primary-кнопках; диалоги 16px.

- [ ] **Step 1: Написать падающий тест**

```python
def test_controls_are_pill_and_use_new_tokens(app):
    css = UI_CSS.read_text(encoding="utf-8")
    button = re.search(r"\n  button \{([^}]*)\}", css).group(1)
    assert "var(--r-pill)" in button and "var(--on-acc)" in button
    inputs = re.search(r"\n  input,textarea \{([^}]*)\}", css).group(1)
    assert "var(--r-pill)" in inputs and "var(--inset)" in inputs
    textarea = re.search(r"\n  textarea \{([^}]*)\}", css).group(1)
    assert "12px" in textarea
    dialog = re.search(r"\n  dialog \{([^}]*)\}", css).group(1)
    assert "16px" in dialog and "var(--shadow-2)" in dialog
    nav = re.search(r"#secNav a \{([^}]*)\}", css).group(1)
    assert "var(--r-pill)" in nav
    desktop = "\n".join(re.findall(r"@media \(min-width:1024px\) \{([\s\S]*?)\n  \}", css))
    assert re.search(r"#secNav a\s*\{[^}]*var\(--r-pill\)", desktop)
    mobile = "\n".join(re.findall(r"@media \(max-width:800px\) \{.*?\n  \}", css, re.S))
    assert "#secNav a { padding:8px var(--sp-1); font-size:var(--fs-12); border-radius:var(--r-s); }" in mobile
    # прибитые контракты не должны поехать
    assert "button.ghost.danger { background:transparent; color:var(--err); " in css
    assert 'button.ghost.quiet[aria-pressed="true"] { color:var(--acc); }' in css
    assert 'input[type="checkbox"] { width:auto' in css
    assert re.search(r"#editorTitle \.close, #listenerDlg \.close \{[^}]*border-radius:6px", css)
    assert re.search(r"#editorTitle, #listenerTitle \{[^}]*font-size:var\(--fs-18\)", css)
```

- [ ] **Step 2: Запустить тест и убедиться, что он падает**

Run: `./.venv/bin/python -m pytest -q tests/test_naivepanel.py::test_controls_are_pill_and_use_new_tokens`
Expected: FAIL — у кнопок и полей `var(--r-s)`, у диалога `var(--r-l)`, у десктопной навигации `var(--r-s)`.

- [ ] **Step 3: Перевести контролы на pill и новые токены**

- `button { … border-radius:var(--r-pill); color:var(--on-acc); … }`; `button.ghost`, `button.ghost.danger`, `button.ghost.quiet`, `button:disabled` — без структурных изменений.
- `.iconbtn { border-radius:var(--r-pill); }`.
- `input,textarea { border-radius:var(--r-pill); background:var(--inset); }`; `textarea { min-height:120px; resize:vertical; border-radius:12px; }`.
- `dialog { border-radius:16px; box-shadow:var(--shadow-2); }`.
- `.toast { border-radius:12px; }`.
- Навигация: в базовом `#secNav a` заменить `border-radius:999px` на `var(--r-pill)`; в
  `@media (min-width:1024px)` правило `#secNav a { border-radius:var(--r-s); }` заменить на
  `var(--r-pill)`. Мобильную строку
  `#secNav a { padding:8px var(--sp-1); font-size:var(--fs-12); border-radius:var(--r-s); }`
  не трогать.
- Бейджи `.badge`, `.nav-flag`, `.ntstate`, `.edstate` — радиус уже `999px`; менять
  только токены фона по ролям из Task 1.

Не трогать: `#editorTitle .close, #listenerDlg .close {…}` и
`#editorTitle, #listenerTitle {…}` (байт-в-байт), правила `.ext-*`, `#log`,
`.actions` / `.svcbtns` / `.sect-row`, блок DnD.

- [ ] **Step 4: Прогнать проверочный набор**

Run: `./.venv/bin/python -m pytest -q tests/test_naivepanel.py tests/test_extensions.py tests/test_ext_clients.py tests/test_ext_ssh.py`
Expected: PASS, включая `test_ui_extensions_toggle_css_contract` и `test_ui_extension_css_uses_dialog_frame_and_tokens`.

- [ ] **Step 5: Закоммитить**

```bash
git add panel/static/styles.css tests/test_naivepanel.py
git commit -m "feat(ui): Pill controls and dialog polish

Buttons, single-line inputs and navigation use the pill radius; dialogs
get 16px and the dialog shadow. The dialog close button and dialog
title rules stay byte-identical for the extension contract."
```

---

### Task 8: Движение

**Files:**
- Modify: `panel/static/styles.css` (переходы hover/press, блок `prefers-reduced-motion: reduce`)
- Test: `tests/test_naivepanel.py` (новый `test_motion_respects_reduced_motion`)

**Interfaces:**
- Consumes: существующие `@media (prefers-reduced-motion: no-preference)` блоки.
- Produces: переходы только внутри `no-preference`; при `reduce` анимаций нет; переключение представлений мгновенное.

- [ ] **Step 1: Написать падающий тест**

```python
def test_motion_respects_reduced_motion(app):
    css = UI_CSS.read_text(encoding="utf-8")
    assert "@media (prefers-reduced-motion: reduce)" in css
    reduced = re.search(r"@media \(prefers-reduced-motion: reduce\) \{([\s\S]*?)\n  \}", css)
    assert reduced and "transition:none" in reduced.group(1) and "animation:none" in reduced.group(1)
    assert "scroll-behavior:smooth" in css
    assert not re.search(r"\.view-panel\s*\{[^}]*transition", css)
    assert not re.search(r"\[data-view-panel\][^{]*\{[^}]*animation", css)
    dnd = re.search(r"@media \(hover:hover\) and \(pointer:fine\) \{([\s\S]*?)\n  \}", css).group(1)
    assert "transition" not in dnd and "animation" not in dnd
```

- [ ] **Step 2: Запустить тест и убедиться, что он падает**

Run: `./.venv/bin/python -m pytest -q tests/test_naivepanel.py::test_motion_respects_reduced_motion`
Expected: FAIL — нет блока `prefers-reduced-motion: reduce`.

- [ ] **Step 3: Добавить переходы и блок `reduce`**

- В существующих `@media (prefers-reduced-motion: no-preference)` блоках добавить
  hover/press-переходы кнопок и строк (≈150ms); `toast-in` и shimmer скелетонов
  (`skel`) уже там — оставить.
- Добавить блок:
  ```css
  @media (prefers-reduced-motion: reduce) {
    *, *::before, *::after { transition:none !important; animation:none !important; }
    html { scroll-behavior:auto; }
  }
  ```
- Переходы между представлениями не добавлять: `.view-panel` и
  `[data-view-panel]` остаются без `transition` / `animation`.

- [ ] **Step 4: Прогнать проверочный набор**

Run: `./.venv/bin/python -m pytest -q tests/test_naivepanel.py tests/test_extensions.py tests/test_ext_clients.py tests/test_ext_ssh.py`
Expected: PASS.

- [ ] **Step 5: Закоммитить**

```bash
git add panel/static/styles.css tests/test_naivepanel.py
git commit -m "feat(ui): Add reduced-motion-safe transitions

Hover, press, toast and skeleton transitions live behind
prefers-reduced-motion; the reduce block turns them off. View switching
stays instant."
```

---

### Task 9: Документация

**Files:**
- Modify: `docs/UI-GUIDELINES.md`
- Modify: `README.md`
- Modify: `docs/ROADMAP.md` (пункт 3.6)
- Test: `tests/test_naivepanel.py` (новый `test_docs_describe_ui_redesign`)

**Interfaces:**
- Consumes: фактические правила и токены из Task 1–8.
- Produces: документация, соответствующая коду; формулировка 3.6 в ROADMAP.

- [ ] **Step 1: Написать падающий тест на документацию**

```python
def test_docs_describe_ui_redesign(app):
    doc = (APP_DIR / "docs" / "UI-GUIDELINES.md").read_text(encoding="utf-8")
    readme = " ".join((APP_DIR / "README.md").read_text(encoding="utf-8").split())
    roadmap = (APP_DIR / "docs" / "ROADMAP.md").read_text(encoding="utf-8")
    for contract in ("--status-ok", "--r-tile", "--r-pill", "--on-acc", "плитк",
                     "карточка списка", "pill"):
        assert contract in doc, contract
    assert "акцент" in doc.lower() and "статус" in doc.lower()
    assert "плитк" in readme.lower()
    assert "визуальный язык" in roadmap.lower()
```

- [ ] **Step 2: Запустить тест и убедиться, что он падает**

Run: `./.venv/bin/python -m pytest -q tests/test_naivepanel.py::test_docs_describe_ui_redesign`
Expected: FAIL — в документации нет новых токенов и плиток.

- [ ] **Step 3: Обновить `docs/UI-GUIDELINES.md`**

- «Дизайн-токены»: новая таблица токенов с ролями (`--status-ok` отдельно от
  `--acc`, `--on-acc`, `--inset`, `--line`, `--line-strong`, `--ok-halo`,
  `--err-halo`, `--mut-halo`, `--nav-on`, `--nav-on-fg`, `--r-tile`, `--r-pill`),
  шкала `--fs-*` с новыми токенами, пол 12px.
- «Информационная архитектура»: «Обзор», «Система» и «Настройки» — плитки
  (сетка 4 и 2 колонки, на ≤800px 2 и 1), «Пресеты» — карточка списка,
  «Диагностика» — блок журнала, «Расширения» — список; секции больше не
  поверхности.
- «Desktop и mobile»: радиусы, pill-контролы, навигация.
- «Расширения в UI»: токены ядра сохраняют имена, файлы расширений не
  меняются; два правила ядра (`✕` и заголовок диалога) не трогаются.
- «Движение»: переходы под `prefers-reduced-motion`, переключение разделов
  мгновенное.
- Сохранить контракты, которые проверяют тесты документации:
  `data-view-panel`, `PUT`, `↑↓`, `DnD`, `основной`, `активен сейчас`,
  `sidebar`, `sticky`, `Alt+1…6`, `переименование`, `--sp-4`, `inline-SVG`,
  `nav-flag`, `#navStatus`, `.sect-row`, `Alt+1`, `Перейти к содержанию`,
  `Выше в цепочке`, `Изменить адреса…`, `#e2eLogLink`, `#statusNote`,
  `presetDlg`, `1040px`, `полноэкран`, `«показать»`, `не правка`, `фонов`.

- [ ] **Step 4: Обновить `README.md` и `docs/ROADMAP.md`**

В README описать новый вид разделов (плитки в «Обзоре», «Системе»,
«Настройках»; карточка списка в «Пресетах»; pill-контролы), сохранив
контракты, которые проверяют тесты: `Alt+1`, `Перейти к содержанию`,
`Выше в цепочке`, `nav-flag`, `«Остановлен»`, `Открыть журнал`,
`свободную высоту`, `Шесть представлений`, `` `PUT` | `/api/configs/<name>` ``,
`previous_name`, `renamed`, `без перезапуска`, `ровно один restart`, `↑↓`, `DnD`,
`основной`, `активен сейчас`, `не переименование`, `1040`, `диалоге`,
`` `POST /api/configs/<name>/reveal` ``, `preset.reveal`,
`opkg upgrade python3`, `S99naivepanel`, `NAIVEPANEL_SELFHEAL`, `deps repair`,
`схему панель теперь сохраняет`, `quic://host:443` — и не добавляя устаревших
строк: `Отдельного переименования`, `порядок — в отдельном диалоге`,
`Три колонки на широких экранах`, `активный всегда первый`,
`Пресет не выбран`, `стрелки остаются полным сценарием`.
В `docs/ROADMAP.md` пункт 3.6 переформулировать: «визуальный язык и раскладка
(палитра, типографика, плитки, карточка списка); информационная архитектура и
навигация не меняются», статус — «в работе (v0.50.0)».

- [ ] **Step 5: Прогнать проверочный набор**

Run: `./.venv/bin/python -m pytest -q tests/test_naivepanel.py tests/test_extensions.py tests/test_ext_clients.py tests/test_ext_ssh.py`
Expected: PASS, включая `test_ui_guidelines_doc_pins_structure`,
`test_readme_describes_navigation_and_control_changes`,
`test_readme_documents_rename_and_unified_failover`,
`test_docs_describe_dialog_editor_and_1040_column`,
`test_docs_describe_password_reveal`, `test_docs_describe_preserved_proxy_scheme`,
`test_docs_describe_python_upgrade_selfheal`.

- [ ] **Step 6: Закоммитить**

```bash
git add docs/UI-GUIDELINES.md README.md docs/ROADMAP.md tests/test_naivepanel.py
git commit -m "docs(ui): Document the redesign

Token roles, tiles, list card, pill controls and motion rules in the UI
guidelines; README and the roadmap 3.6 wording follow the shipped UI."
```

---

### Task 10: Браузерная проверка

**Files:**
- Create: `tmp/ui-redesign-browser-check.mjs` (gitignored, в репозиторий не попадает)

**Interfaces:**
- Consumes: собранный UI из Task 1–9.
- Produces: отчёт о проверке на пяти ширинах в обеих темах; список найденных дефектов (при наличии — возврат к задаче, которая их внесла).

- [ ] **Step 1: Поднять панель на фикстурах**

Run:
```bash
NAIVEPROXY_DIR=./etc/naiveproxy NAIVEPROXY_INIT=./etc/init.d/S99naiveproxy \
NAIVEPROXY_LOG=./var/log/naiveproxy.log NAIVEPANEL_BIND=127.0.0.1:8089 \
./.venv/bin/python naivepanel.py
```
Expected: панель отвечает на `http://127.0.0.1:8089/`. Для диалогов расширений
поднять стенд `python3 tests/fake_rci.py` и задать
`NAIVEPANEL_KEENETIC_RCI=http://127.0.0.1:18079` и
`NAIVEPANEL_XKEEN_BIN=<существующий файл>`.

- [ ] **Step 2: Написать одноразовый скрипт проверки**

`tmp/ui-redesign-browser-check.mjs` — сырой CDP через глобальный `WebSocket`
Node (без новых зависимостей), по образцу gitignored `tmp/ext-browser-check.mjs`:
открывает страницу в ширинах 375, 390, 768, 1024, 1440 в тёмной и светлой
темах, снимает скриншоты в `tmp/ui-redesign/` и проверяет:
`document.documentElement.scrollWidth <= innerWidth` на 375/390, высота строки
пресета ≤72px, шапка не перекрыта навигацией, плитки не выходят за контейнер,
`#listenerBanner` не ломает сетку, тосты и offline-баннер не перекрывают кнопки.

- [ ] **Step 3: Прогнать проверку и просмотреть скриншоты**

Run: `node tmp/ui-redesign-browser-check.mjs`
Expected: скриншоты в `tmp/ui-redesign/`, автоматические проверки зелёные.
Просмотреть глазами в обеих темах: «Обзор» (плитки, статус, метрики),
«Пресеты» (карточка списка, бейджи, маска), «Система», «Настройки» (форма
Telegram в плитке), «Диагностика», «Расширения», открытые `#presetDlg`
(включая полноэкранный режим на 375), `#listenerDlg`, диалоги `clients` и `ssh`.

- [ ] **Step 4: Зафиксировать результат**

Найденный дефект — вернуться к задаче, которая его внесла, и исправить с
тестом. Скрипт и скриншоты в git не добавлять. В отчёте указать, что проверено,
а что нет (если браузерной автоматизации не было — ручная проверка).

---

### Task 11: Релиз v0.50.0

**Files:**
- Modify: `panel/config.py` (`APP_VERSION`), `install.sh` (`REF` и URL), `docker-e2e.sh` (`REF`/`NEXT_REF`), `README.md`, `tests/` (`-dev`-пин)
- Modify: `SHA256SUMS`, `SHA256SUMS.minisig`
- Create: `tmp/release-notes-v0.50.0.md` (gitignored)

**Interfaces:**
- Consumes: зелёная ветка `feat/ui-redesign` после Task 1–10.
- Produces: squash-коммит в `main`, релизный коммит `chore(release): Release v0.50.0` поверх него, подписанные суммы, результат E2E.

- [ ] **Step 1: Поднять версию**

`APP_VERSION` в `panel/config.py` → `0.50.0`; синхронизировать `install.sh`
(`REF` и URL), `docker-e2e.sh` (`REF`/`NEXT_REF`), упоминания версии в
`README.md` и `-dev`-пин в тестах.

- [ ] **Step 2: Пересоздать и подписать суммы**

```bash
python3 - <<'PY'
import hashlib, pathlib
root = pathlib.Path('.')
pkg = sorted(p.name for p in (root / 'panel').glob('*.py'))
static = sorted(p.name for p in (root / 'panel' / 'static').glob('*'))
names = ["S99naivepanel", "S99naiveproxy", "naivepanel.py", "templates/index.html",
         "ext/catalog.json",
         *[f"panel/{n}" for n in pkg if not n.startswith('ext_')],
         *[f"panel/static/{n}" for n in static if not n.startswith('ext_')]]
(root / 'SHA256SUMS').write_text(
    "".join(f"{hashlib.sha256((root / n).read_bytes()).hexdigest()}  {n}\n" for n in names),
    encoding='utf-8')
PY
python3 tools/release_sign.py sign --secret naivepanel-release.sec \
    --data SHA256SUMS --out SHA256SUMS.minisig
python3 tools/release_sign.py verify-repo
```
Expected: `OK  SHA256SUMS` и `OK` для каждого `ext/<id>/SHA256SUMS`. Файл секрета
передаётся только путём. Если файла нет или keyid не совпадает с ключом в
`install.sh` — остановиться и попросить владельца подписать.

- [ ] **Step 3: Полный набор проверок**

Run:
```bash
./.venv/bin/python -m pytest -q
./.venv/bin/ruff check .
./.venv/bin/bandit -q -ll -r naivepanel.py panel
sh -n install.sh S99naiveproxy S99naivepanel docker-e2e.sh
for f in panel/static/*.js; do node --check "$f"; done
```
Expected: всё зелёное, включая тесты сумм и подписи.

- [ ] **Step 4: Собрать ветку в один коммит и положить в `main`**

Сначала проверить, что локальный `main` совпадает с `origin/main`:
`git fetch origin main && git rev-parse main origin/main`.
Expected: одинаковые sha. Если разошлись — остановиться и спросить владельца,
как обновлять `main` (ff-only merge или reset).

```bash
git checkout feat/ui-redesign
git reset --soft "$(git merge-base HEAD origin/main)"
git commit -m "feat(ui): Redesign the panel UI

New palette with separate accent and status tokens, pill controls, tiles
in Overview, System and Settings, one list card in Presets. Navigation,
behaviour and accessibility contracts are unchanged."
git checkout main
git merge --ff-only feat/ui-redesign
```
Expected: в `main` один коммит с редизайном. Пуш в origin не выполнять.

- [ ] **Step 5: Релизный коммит и заметки**

Написать `tmp/release-notes-v0.50.0.md` (что изменилось в UI, что не
менялось, миграция не требуется) и закоммитить релиз:

```bash
git add panel/config.py install.sh docker-e2e.sh README.md tests SHA256SUMS SHA256SUMS.minisig
git commit -m "chore(release): Release v0.50.0"
```

- [ ] **Step 6: Прогнать E2E**

Run: `./docker-e2e.sh`
Expected: успех, включая сценарий расширений (`--ext clients`, установку и
удаление `ssh` через `/api/extensions/<id>/install|remove`, `--remove-ext`,
выживание при апгрейде, обновление при self-update). Нужны Docker и сеть; при
недоступности — остановиться и сообщить, E2E не считать пройденным.

- [ ] **Step 7: Отчитаться и остановиться**

В отчёте: что проверено (pytest, ruff, bandit, shellcheck, node --check, браузер
на пяти ширинах в обеих темах, E2E), что не проверено, и что тег и пуш в origin
не делались — их делает владелец после успешного E2E.
